"""Local scanners: ClamAV and YARA, run on attachment bytes held in memory. Opt-in; nothing leaves the machine.

ClamAV runs as its own program (`clamdscan` when the ClamAV daemon is available, otherwise `clamscan`) with the bytes
on standard input, so nothing is written to disk. It unpacks archives and documents itself. Exit code 0 means no
signature matched (which is not the same as safe), 1 means a match, anything else is an error. No signature
database, a timeout or a crash are reported as 'unavailable', never as clean.

YARA uses the analyst's own rules (a folder of .yar/.yara files) through yara-python, with a per-scan timeout. A
rule can set `severity = "low" | "medium" | "high" | "critical"` (or a 0-100 `score`, as YARA Forge does) and `description` in its meta section.

Results become findings (AV-001, YAR-001, SCN-001) and a 'scanners' section of the report. Findings carry only rule
or signature names; matched bytes are never stored.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from engine.findings import Category, EvidenceStatus, Finding, Severity

CLAMAV_TIMEOUT = 120          # clamscan loads its database on every run; clamdscan answers in about a second
YARA_TIMEOUT = 10
DEFAULT_CLAMAV_DIRS = (r"C:\Program Files\ClamAV", r"C:\Program Files (x86)\ClamAV")
MAX_SCAN_BYTES = 30 * 1024 * 1024
MAX_YARA_FILES = 500
_FOUND = re.compile(r"^stdin:\s*(.+?)\s+FOUND\s*$", re.M)
SEVERITIES = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH}


@dataclass
class ScanTarget:
    ref: str                  # "attachment:1" or "message"
    name: str
    data: bytes = field(repr=False)


def _clip(s: Any, n: int = 120) -> str:
    return "".join(ch for ch in str(s) if ch.isprintable())[:n]


# --------------------------------------------------------------------------------------------- ClamAV
class ClamAV:
    """`command` is the scanner and any fixed arguments, e.g. ["clamscan"] or ["clamdscan", "--fdpass"]."""

    def __init__(self, command: list[str], timeout: float = CLAMAV_TIMEOUT,
                 runner: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> None:
        self.command, self.timeout, self.run = list(command), timeout, runner

    @classmethod
    def locate(cls, configured: str = "") -> "ClamAV | None":
        """A configured path wins; otherwise clamdscan (fast, needs the daemon) then clamscan from PATH."""
        if configured:
            p = Path(configured)
            return cls([str(p)]) if p.is_file() else None
        for name in ("clamdscan", "clamscan"):
            found = shutil.which(name)
            if found:
                return cls([found])
        for folder in DEFAULT_CLAMAV_DIRS:                  # the Windows installer does not add itself to PATH
            p = Path(folder) / "clamscan.exe"                # clamdscan needs the daemon; clamscan works on its own
            if p.is_file():
                return cls([str(p)])
        return None

    def version(self) -> str:
        try:
            out = self.run(self.command + ["--version"], capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScannerError(f"ClamAV could not be started ({type(exc).__name__}).") from None
        text = (out.stdout or b"").decode("utf-8", "replace").strip()
        if out.returncode != 0 or not text:
            raise ScannerError("ClamAV did not report a version; check the path.")
        return _clip(text.splitlines()[0], 120)

    def scan(self, data: bytes) -> dict[str, Any]:
        """{'status': 'clean'|'infected'|'unavailable', 'signatures': [...], 'note': str}."""
        if len(data) > MAX_SCAN_BYTES:
            return {"status": "unavailable", "signatures": [], "note": "larger than the scan limit"}
        try:
            out = self.run(self.command + ["--no-summary", "-"], input=data, capture_output=True,
                           timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "unavailable", "signatures": [], "note": f"ClamAV did not finish within {self.timeout:g} s"}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"status": "unavailable", "signatures": [], "note": f"ClamAV could not be started ({type(exc).__name__})"}
        text = (out.stdout or b"").decode("utf-8", "replace")
        if out.returncode == 1:
            sigs = [_clip(s, 120) for s in _FOUND.findall(text)][:10] or ["(signature name not reported)"]
            return {"status": "infected", "signatures": sigs, "note": ""}
        if out.returncode == 0:
            return {"status": "clean", "signatures": [], "note": "no signature matched (not proof of safety)"}
        err = (out.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        return {"status": "unavailable", "signatures": [],
                "note": "ClamAV reported an error" + (f": {_clip(err[-1], 160)}" if err else "")}


class ScannerError(Exception):
    """Configuration problem that is safe to show."""


# --------------------------------------------------------------------------------------------- YARA
_YARA_CACHE: dict[tuple[str, str], Any] = {}


def _rules_signature(files: list[Path]) -> str:
    h = hashlib.sha256()
    for f in files:
        st = f.stat()
        h.update(f"{f}|{st.st_size}|{st.st_mtime_ns}".encode())
    return h.hexdigest()


def yara_severity(meta: dict) -> str:
    """A rule's own label wins (critical counts as high); otherwise a 0-100 `score` as used by YARA Forge and
    THOR (80+ alert -> high, 60-79 suspicious -> medium, below 60 -> low); otherwise medium."""
    label = str(meta.get("severity", "")).strip().lower()
    if label in ("critical", "high"):
        return "high"
    if label in SEVERITIES:
        return label
    try:
        score = float(meta.get("score"))
    except (TypeError, ValueError):
        return "medium"
    return "high" if score >= 80 else "medium" if score >= 60 else "low"


def load_yara_rules(folder: str) -> tuple[Any, int]:
    """Compile every .yar/.yara file in the folder (one namespace per file). Returns (rules, file count)."""
    try:
        import yara
    except ImportError:
        raise ScannerError("YARA needs the 'yara-python' package (pip install yara-python).") from None
    root = Path(folder)
    if not folder:
        raise ScannerError("No YARA rules folder is set. Set a folder of .yar files in Settings > Local "
                           "scanners (the grey text in that box is only a hint).")
    if not root.is_dir():
        raise ScannerError("The YARA rules folder does not exist.")
    files = sorted(p for p in root.rglob("*") if p.suffix.lower() in (".yar", ".yara") and p.is_file())[:MAX_YARA_FILES]
    if not files:
        raise ScannerError("The YARA rules folder contains no .yar or .yara files.")
    key = (str(root.resolve()), _rules_signature(files))
    if key not in _YARA_CACHE:
        try:
            _YARA_CACHE.clear()
            _YARA_CACHE[key] = yara.compile(filepaths={f"r{i}_{f.stem}"[:60]: str(f) for i, f in enumerate(files)})
        except yara.Error as exc:
            raise ScannerError(f"A YARA rule did not compile: {_clip(exc, 200)}") from None
    return _YARA_CACHE[key], len(files)


def yara_scan(rules: Any, data: bytes) -> dict[str, Any]:
    import yara
    try:
        matches = rules.match(data=data[:MAX_SCAN_BYTES], timeout=YARA_TIMEOUT)
    except yara.TimeoutError:
        return {"status": "unavailable", "matches": [], "note": f"YARA did not finish within {YARA_TIMEOUT} s"}
    except yara.Error as exc:
        return {"status": "unavailable", "matches": [], "note": f"YARA error: {_clip(exc, 160)}"}
    out = []
    for m in matches[:20]:
        meta = m.meta if isinstance(m.meta, dict) else {}
        out.append({"rule": _clip(m.rule, 80), "tags": [_clip(t, 40) for t in m.tags[:10]],
                    "severity": yara_severity(meta),
                    "description": _clip(meta.get("description", ""), 200)})
    return {"status": "matched" if out else "no_match", "matches": out, "note": ""}


# --------------------------------------------------------------------------------------------- orchestration
def run_scanners(targets: list[ScanTarget], *, clamav: ClamAV | None, clamav_wanted: bool,
                 yara_rules: Any | None, yara_wanted: bool, yara_error: str = "",
                 clamav_error: str = "") -> tuple[list[Finding], dict[str, Any]]:
    """Scan each target with each wanted scanner. Returns (findings, report section)."""
    findings: list[Finding] = []
    section: dict[str, Any] = {}
    if clamav_wanted:
        sec = section["clamav"] = {"status": "ok", "note": "", "results": []}
        if clamav is None:
            sec.update(status="unavailable", note=clamav_error or "ClamAV was not found on this computer.")
        else:
            for t in targets:
                r = clamav.scan(t.data)
                sec["results"].append({"ref": t.ref, "name": _clip(t.name, 120), **r})
                if r["status"] == "infected":
                    findings.append(Finding(
                        "AV-001", Category.ATTACHMENT, Severity.HIGH, f"ClamAV detected {r['signatures'][0]}",
                        f"ClamAV matched {', '.join(r['signatures'])} in {_clip(t.name, 80)}. Antivirus signatures can "
                        "occasionally misfire; confirm before acting on it alone.", t.ref, EvidenceStatus.VERIFIED,
                        {"signatures": r["signatures"]}, signal_group=f"{t.ref}:av"))
    if yara_wanted:
        sec = section["yara"] = {"status": "ok", "note": "", "results": []}
        if yara_rules is None:
            sec.update(status="unavailable", note=yara_error or "No YARA rules are configured.")
        else:
            for t in targets:
                r = yara_scan(yara_rules, t.data)
                sec["results"].append({"ref": t.ref, "name": _clip(t.name, 120), **r})
                for m in r["matches"]:
                    findings.append(Finding(
                        "YAR-001", Category.ATTACHMENT if t.ref.startswith("attachment") else Category.CONTENT,
                        SEVERITIES[m["severity"]], f"YARA rule {m['rule']} matched",
                        f"Your YARA rule {m['rule']} matched {_clip(t.name, 80)}"
                        + (f": {m['description']}" if m["description"] else "") + ". A rule is only as good as its author.",
                        t.ref, EvidenceStatus.VERIFIED, {"rule": m["rule"], "tags": m["tags"]},
                        signal_group=f"{t.ref}:yara:{m['rule']}"))
    unavailable = [n for n, s in section.items() if s["status"] == "unavailable"
                   or any(r["status"] == "unavailable" for r in s["results"])]
    if unavailable:
        findings.append(Finding(
            "SCN-001", Category.ATTACHMENT, Severity.INFO, "A local scanner could not give a result",
            "Not scanned or not finished: " + "; ".join(
                f"{n}: " + (section[n]["note"] or "; ".join(sorted({r['note'] for r in section[n]['results'] if r['status'] == 'unavailable'})))
                for n in unavailable) + ". This is unknown, not clean.",
            "scanners", EvidenceStatus.UNAVAILABLE, {"scanners": unavailable}))
    return findings, section


def scan_message(parsed: Any, user: Any) -> tuple[list[Finding], dict[str, Any]]:
    """Run the scanners the user switched on against the message's attachments (bytes kept in memory)."""
    want_av, want_yara = bool(user.scanners.get("clamav")), bool(user.scanners.get("yara"))
    if not (want_av or want_yara):
        return [], {}
    targets = [ScanTarget(f"attachment:{i}", a.filename or f"attachment {i}", a.data)
               for i, a in enumerate(parsed.attachments, 1) if getattr(a, "data", None)]
    if want_yara and parsed.raw:
        targets.append(ScanTarget("message", "the message source", parsed.raw))
    clam = ClamAV.locate(user.clamav_path) if want_av else None
    clam_err = ("The configured ClamAV program was not found." if user.clamav_path
                else "ClamAV (clamdscan or clamscan) was not found on this computer.") if want_av and clam is None else ""
    rules, yara_err = None, ""
    if want_yara:
        try:
            rules, _ = load_yara_rules(user.yara_rules_dir)
        except ScannerError as exc:
            yara_err = str(exc)
    av_targets = [t for t in targets if t.ref != "message"]
    f1, s1 = run_scanners(av_targets, clamav=clam, clamav_wanted=want_av, yara_rules=None, yara_wanted=False,
                          clamav_error=clam_err)
    f2, s2 = run_scanners(targets, clamav=None, clamav_wanted=False, yara_rules=rules, yara_wanted=want_yara,
                          yara_error=yara_err)
    unavailable = [f for f in f1 + f2 if f.rule_id == "SCN-001"]
    findings = [f for f in f1 + f2 if f.rule_id != "SCN-001"]
    if unavailable:                                  # one combined note, not one per scanner
        notes = "; ".join(f.rationale.removeprefix("Not scanned or not finished: ").removesuffix(". This is unknown, not clean.")
                          for f in unavailable)
        findings.append(Finding("SCN-001", Category.ATTACHMENT, Severity.INFO, "A local scanner could not give a result",
                                f"Not scanned or not finished: {notes}. This is unknown, not clean.", "scanners",
                                EvidenceStatus.UNAVAILABLE, {"scanners": sorted(set(s1) | set(s2))}))
    return findings, {**s1, **s2}
