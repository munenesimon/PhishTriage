"""Structured (JSON) report generation. PDF export is added in Phase 4."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from config.settings import APP_VERSION
from engine.defang import defang
from engine.email_parser import ParsedMessage
from engine.findings import Finding

REPORT_SCHEMA_VERSION = "1"

LIMITATIONS = [
    "A risk assessment is a triage aid, not proof that a message is malicious or safe.",
    "An exported .eml may omit transport and authentication evidence; missing evidence is "
    "unavailable, not a pass or a fail.",
    "Header values in an imported message are untrusted input.",
    "A missing reputation record from any provider means unknown, not clean.",
]


def build_report(
    parsed: ParsedMessage,
    findings: Iterable[Finding],
    *,
    reference: str,
    source_filename: str,
    rules_version: str,
    assessment: dict[str, Any] | None = None,
    authentication: dict[str, Any] | None = None,
    inspection: dict[str, Any] | None = None,
    hidden: dict[str, Any] | None = None,
) -> dict[str, Any]:
    message = parsed.to_dict()
    for u in message["urls"]:
        u["defanged"] = defang(u["url"])
    for ip in message["ips"]:
        ip["defanged"] = defang(ip["ip"])
    message["domains_defanged"] = [defang(d) for d in message["domains"]]
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "investigation": {
            "reference": reference,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "app_version": APP_VERSION,
            "rules_version": rules_version,
            "source_filename": source_filename,
            "message_sha256": parsed.sha256,
            "source": parsed.source,
        },
        "message": message,
        "findings": [f.to_dict() for f in findings],
        "authentication": authentication or {},
        "inspection": inspection or {"enabled": False, "results": {}},
        "hidden_content": hidden or {"hidden_text": [], "invisible_chars": [], "decoded": []},
        "provider_results": [],
        "assessment": assessment
        or {
            "status": "not_assessed",
            "risk_band": None,
            "confidence": None,
            "rationale": "Local rule analysis and scoring have not run for this investigation.",
        },
        "limitations": LIMITATIONS,
    }


def write_json_report(report: dict[str, Any], directory: Path, reference: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{reference}.json"
    tmp = path.with_suffix(".json.tmp")
    text = json.dumps(report, indent=2, ensure_ascii=False)
    # Safety net: a stray unpaired surrogate from any untrusted field must not make the save fail.
    tmp.write_text(re.sub("[\ud800-\udfff]", "\ufffd", text), encoding="utf-8")
    tmp.replace(path)
    return path
