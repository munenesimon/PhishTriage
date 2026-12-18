"""Orchestrates the investigation stages: acquire, parse, analyse, correlate, report.
(Enrichment runs separately and asynchronously; see jobs/.)"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from config.settings import Settings
from config.user_config import UserConfig, load_user_config
from database.repository import Repository, new_reference
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import IngestError, ParsedMessage, parse_eml
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.inspection import empty_inspection, inspect_message, inspection_findings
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
    json_report_path: Path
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
) -> InvestigationResult:
    """Run the pipeline on uploaded bytes. Raises IngestError for rejected input.

    Files written during a failed run are removed so no orphans are left behind.
    """
    settings.ensure_dirs()
    user = user_config or load_user_config(settings.data_dir)
    rules = rules or load_rules()
    parsed = parsed or parse_eml(raw, settings.limits, keep_payloads=user.inspect_attachments)   # 1-2: acquire + parse
    analysis = run_local_analysis(AnalysisContext.build(parsed, user, rules, dns_txt))   # 3: analyse
    inspection = empty_inspection(False)
    inspection_found: list[Finding] = []
    if user.inspect_attachments:                                            # opt-in: contents of ZIP-type attachments
        inspection = {"enabled": True, "results": inspect_message(parsed, isolate=isolate_inspection,
                                                                  max_attachments=settings.limits.inspect_max_attachments)}
        inspection_found = inspection_findings(inspection["results"])
    assessment, findings = assess(parsed, _parse_findings(parsed) + analysis.findings + inspection_found, rules,  # 5: correlate
                                  analysis.authentication)
    rules_version = str(rules.get("version", "unknown"))
    reference = new_reference()

    written: list[Path] = []
    try:
        eml_path: Path | None = None
        if settings.retain_original_eml:
            eml_path = settings.evidence_dir / f"{reference}.eml"
            eml_path.write_bytes(parsed.raw)
            written.append(eml_path)

        report = build_report(parsed, findings, reference=reference, source_filename=filename,
                              rules_version=rules_version, assessment=assessment,
                              authentication=analysis.authentication, inspection=inspection,
                              hidden=analysis.hidden)
        geo = geoip_from_settings(user.geoip_city_db, user.geoip_asn_db, geoip_factory)
        if geo is not None:                 # offline country/AS notes for public IPs: informational, never scored
            try:
                annotate_report(report, geo)
            except Exception:
                log.exception("Offline GeoIP annotation failed; continuing without it")
            finally:
                geo.close()
        json_path = write_json_report(report, settings.json_reports_dir, reference)   # 6: report
        written.append(json_path)

        inv_id = repo.save(
            parsed, findings, reference=reference, source_filename=filename, rules_version=rules_version,
            report_dict=report, json_report_path=str(json_path),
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


__all__ = ["analyze_eml", "InvestigationResult", "IngestError", "load_rules_version"]
