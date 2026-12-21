"""Orchestrates the investigation stages: acquire, parse, analyse, correlate, report.
(Enrichment runs separately and asynchronously; see jobs/.)"""
from __future__ import annotations

import dataclasses
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from config.settings import Settings
from config.user_config import UserConfig, load_user_config
from database.repository import Repository, new_reference
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import IngestError, ParsedMessage, parse_eml
from engine.ingest import SourceMessage, Unpacked, from_paste, unpack
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.inspection import empty_inspection, inspect_message, inspection_findings
from engine.scanners import scan_message
from engine.ip_intelligence import annotate_report, geoip_from_settings
from reports.report_generator import build_report, write_json_report

log = logging.getLogger("phishtriage.pipeline")


def load_rules_version() -> str:
    try:
        return str(load_rules().get("version", "unknown"))
    except (OSError, ValueError):
        return "unknown"


@dataclass
class InvestigationResult:
    reference: str
    investigation_id: int
    report: dict[str, Any]
    json_report_path: Path | None                 # None when the file could not be written (the row is kept)
    parsed: ParsedMessage


def _parse_findings(parsed: ParsedMessage) -> list[Finding]:
    return [
        Finding("PARSE-001", Category.PARSING, Severity.INFO, "Parsing limitation", w, "parser",
                EvidenceStatus.INCONCLUSIVE)
        for w in parsed.warnings
    ]


def analyze_eml(
    raw: bytes, filename: str, settings: Settings, repo: Repository, *,
    user_config: UserConfig | None = None, rules: dict[str, Any] | None = None,
    dns_txt: Callable[..., Any] | None = None, parsed: ParsedMessage | None = None,
    isolate_inspection: bool = True, geoip_factory: Callable[[str], Any] | None = None,
    source: dict[str, Any] | None = None, evidence: tuple[bytes, str] | None = None,
) -> InvestigationResult:
    """Run the pipeline on uploaded bytes. Raises IngestError for rejected input.

    Files written during a failed run are removed so no orphans are left behind.
    """
    settings.ensure_dirs()
    user = user_config or load_user_config(settings.data_dir)
    rules = rules or load_rules()
    limits = settings.limits
    if source and source.get("fidelity") == "converted":   # base64-encoding Outlook's attachments adds about a third
        limits = dataclasses.replace(limits, max_eml_bytes=limits.max_eml_bytes * 3 // 2)
    keep = user.inspect_attachments or any(user.scanners.values())     # bytes stay in memory only, never on disk
    parsed = parsed or parse_eml(raw, limits, keep_payloads=keep)        # 1-2: acquire + parse
    if source:
        parsed.source = source
    analysis = run_local_analysis(AnalysisContext.build(parsed, user, rules, dns_txt))   # 3: analyse
    # Opt-in local ClamAV / YARA. Runs BEFORE inspection, which releases the attachment bytes when it is done.
    scan_found, scanners = scan_message(parsed, user, isolate=isolate_inspection)
    inspection = empty_inspection(False)
    inspection_found: list[Finding] = []
    if user.inspect_attachments:                                            # opt-in: contents of ZIP-type attachments
        inspection = {"enabled": True, "results": inspect_message(parsed, isolate=isolate_inspection,
                                                                  max_attachments=settings.limits.inspect_max_attachments)}
        inspection_found = inspection_findings(inspection["results"])
    assessment, findings = assess(parsed, _parse_findings(parsed) + analysis.findings + inspection_found + scan_found, rules,  # 5
                                  analysis.authentication)
    rules_version = str(rules.get("version", "unknown"))
    reference = new_reference()

    written: list[Path] = []
    file_problems: list[str] = []
    try:
        eml_path: Path | None = None
        if settings.retain_original_eml:            # keep what the analyst provided (e.g. the .msg itself)
            data, suffix = evidence or (parsed.raw, ".eml")
            try:
                eml_path = settings.evidence_dir / f"{reference}{suffix}"
                eml_path.write_bytes(data)
                written.append(eml_path)
            except OSError as exc:                  # the analysis is still worth keeping without the copy
                eml_path = None
                file_problems.append(f"The original message copy could not be saved ({_why(exc)}).")
                log.warning("Original copy for %s not written: %s", reference, _why(exc))

        report = build_report(parsed, findings, reference=reference, source_filename=filename,
                              rules_version=rules_version, assessment=assessment,
                              authentication=analysis.authentication, inspection=inspection,
                              hidden=analysis.hidden)
        if scanners:
            report["scanners"] = scanners
        geo = geoip_from_settings(user.geoip_city_db, user.geoip_asn_db, geoip_factory)
        if geo is not None:                 # offline country/AS notes for public IPs: informational, never scored
            try:
                annotate_report(report, geo)
            except Exception:
                log.exception("Offline GeoIP annotation failed; continuing without it")
            finally:
                geo.close()
        json_path: Path | None = None
        try:                                # 6: report file. The database row below is the record of truth: if the
            json_path = write_json_report(report, settings.json_reports_dir, reference)   # file cannot be written
            written.append(json_path)       # (disk full, permissions, a locked folder) the investigation is kept
        except OSError as exc:
            file_problems.append(f"The JSON report file could not be written ({_why(exc)}). The investigation is "
                                 "saved; write the file again from the Export tab.")
            log.warning("JSON report for %s not written: %s", reference, _why(exc))
        if file_problems:
            report["investigation"]["file_problems"] = file_problems

        inv_id = repo.save(
            parsed, findings, reference=reference, source_filename=filename, rules_version=rules_version,
            report_dict=report, json_report_path=str(json_path) if json_path else None,
            original_eml_path=str(eml_path) if eml_path else None,
            risk_band=assessment["risk_band"], confidence=assessment["confidence"],
            risk_score=assessment["risk_score"],
        )
    except Exception:
        for p in written:
            p.unlink(missing_ok=True)
        log.exception("Investigation failed; partial files removed")
        raise
    log.info("Investigation %s saved (sha256=%s, band=%s, incomplete=%s)", reference, parsed.sha256[:12],
             assessment["risk_band"], parsed.incomplete)
    return InvestigationResult(reference, inv_id, report, json_path, parsed)


def rewrite_report_file(repo: Repository, settings: Settings, reference: str) -> tuple[bool, str]:
    """Write the JSON report file again from the stored investigation (after a failed write). Never raises."""
    report = repo.get_by_reference(reference)
    if report is None:
        return False, "That investigation no longer exists."
    inv = report["investigation"]
    for k in ("id", "created_at"):                     # row metadata added on read, not part of the report
        inv.pop(k, None)
    problems = [p for p in inv.get("file_problems", []) if not p.startswith("The JSON report file")]
    if problems:
        inv["file_problems"] = problems
    else:
        inv.pop("file_problems", None)
    try:
        path = write_json_report(report, settings.json_reports_dir, reference)
    except OSError as exc:
        return False, f"The file still could not be written ({_why(exc)})."
    repo.set_report_file(reference, str(path), report)
    return True, f"Report file written: {path.name}"


def _why(exc: OSError) -> str:
    """A short, safe reason: the error type and the OS message, never a full path."""
    return f"{type(exc).__name__}: {exc.strerror}" if getattr(exc, "strerror", None) else type(exc).__name__


@dataclass
class BatchResult:
    """Everything analysed from one upload or paste: one result per message, plus what was skipped and why."""
    format: str
    results: list[InvestigationResult] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _run_batch(unpacked: Unpacked, settings: Settings, repo: Repository, evidence_suffix: str | None,
               container: bytes | None, **kw: Any) -> BatchResult:
    out = BatchResult(unpacked.format, skipped=list(unpacked.skipped), notes=list(unpacked.notes))
    single = len(unpacked.messages) == 1
    for m in unpacked.messages:
        evidence = (container, evidence_suffix) if single and container is not None and evidence_suffix else None
        try:
            out.results.append(analyze_eml(m.raw, m.label, settings, repo, source=m.source, evidence=evidence, **kw))
        except IngestError as exc:
            if single:
                raise
            out.skipped.append((m.label, str(exc)))
    return out


def analyze_upload(data: bytes, filename: str, settings: Settings, repo: Repository, **kw: Any) -> BatchResult:
    """Any supported file: .eml, Outlook .msg, Apple Mail .emlx or an mbox mailbox (analysed as a batch).
    Raises IngestError when nothing in the file can be analysed."""
    unpacked = unpack(data, filename, settings.limits)
    suffix = {"msg": ".msg", "emlx": ".emlx"}.get(unpacked.format, ".eml")
    return _run_batch(unpacked, settings, repo, suffix, data if unpacked.format in ("msg", "emlx") else None, **kw)


def analyze_paste(text: str, settings: Settings, repo: Repository, **kw: Any) -> BatchResult:
    """Raw message source pasted as text."""
    return _run_batch(from_paste(text), settings, repo, None, None, **kw)


__all__ = ["analyze_eml", "analyze_upload", "analyze_paste", "BatchResult", "InvestigationResult", "IngestError",
           "load_rules_version"]
