"""Export an investigation as PDF or JSON, optionally redacted. Files are saved locally under the data dir."""
from __future__ import annotations

import json
from pathlib import Path

from config.settings import Settings
from database.repository import Repository
from engine.redaction import redact_report
from config.user_config import load_user_config
from engine.ip_intelligence import GeoIP, locate_all
from reports.pdf_report import build_pdf


class ExportError(Exception):
    pass


def export_pdf(repo: Repository, settings: Settings, reference: str, *, redacted: bool = False, raw_indicators: bool = False) -> Path:
    report = repo.get_by_reference(reference)
    if report is None:
        raise ExportError(f"Investigation {reference} was not found.")
    if redacted and raw_indicators:
        raise ExportError("A redacted export cannot include the raw-indicator view.")
    suffix = "-redacted" if redacted else "-raw" if raw_indicators else ""
    path = settings.pdf_reports_dir / f"{reference}{suffix}.pdf"
    out = redact_report(report) if redacted else report
    cfg = load_user_config(settings.data_dir)
    try:                                   # every extracted IP, located offline (redacted reports carry no private addresses)
        with GeoIP(cfg.geoip_city_db, cfg.geoip_asn_db) as geo:
            out["ip_locator"], _ = locate_all(out, geo if geo.configured else None)
    except Exception:
        out["ip_locator"] = []
    build_pdf(out, path, raw_indicators=raw_indicators)
    if not suffix:
        repo.set_pdf_path(report["investigation"]["id"], str(path))
    return path


def export_json(repo: Repository, settings: Settings, reference: str, *, redacted: bool = False) -> Path:
    report = repo.get_by_reference(reference)
    if report is None:
        raise ExportError(f"Investigation {reference} was not found.")
    out = redact_report(report) if redacted else report
    path = settings.json_reports_dir / f"{reference}{'-redacted' if redacted else ''}.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    return path
