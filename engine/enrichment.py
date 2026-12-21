"""Fold provider observations into an investigation and re-score it."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

from config.settings import Settings
from database.repository import Repository
from engine.context import load_rules
from engine.correlation import assess
from config.user_config import load_user_config
from engine.findings import Finding
from engine.indicator_roles import indicator_classes
from engine.watchlist import build_watchlist
from integrations.findings import observations_to_findings
from integrations.ti_weighting import trusted_relay_ips
from reports.report_generator import write_json_report

log = logging.getLogger(__name__)


def facts_from_report(report: dict[str, Any]) -> SimpleNamespace:
    """The few facts scoring needs, rebuilt from a stored report (the raw message is not kept)."""
    msg = report["message"]
    top = msg["messages"][0]
    return SimpleNamespace(
        incomplete=msg["incomplete"], urls=msg["urls"], attachments=msg["attachments"],
        top=SimpleNamespace(text_body=top["text_body"]["text"], html_source=top["html_source"]["text"], from_=top["from"]))


def reassess(repo: Repository, settings: Settings, investigation_id: int, rules: dict[str, Any] | None = None) -> dict[str, Any]:
    """Re-score using the latest stored observations. Local findings are kept; TI-*/COR-* are rebuilt."""
    report = repo.get_report_by_id(investigation_id)
    if report is None:
        raise KeyError(investigation_id)
    rules = rules or load_rules()
    observations = repo.get_observations(investigation_id)
    local = [Finding.from_dict(f) for f in report["findings"] if not f["rule_id"].startswith(("TI-", "COR-"))]
    user = load_user_config(settings.data_dir)
    brands = {w.domain for w in build_watchlist(user) if w.kind == "brand"}
    roles = indicator_classes(report, brands)
    weighting = {"cfg": rules["scoring"].get("ti_weighting", {}), "at": datetime.now(timezone.utc),
                 "trusted_ips": trusted_relay_ips(report, user.trusted_authserv_ids)}
    assessment, findings = assess(facts_from_report(report), local + observations_to_findings(observations, roles, weighting),
                                  rules, report.get("authentication"), observations)
    report["findings"] = [f.to_dict() for f in findings]
    report["assessment"] = assessment
    report["provider_results"] = observations
    report["investigation"]["rules_version"] = str(rules.get("version", "unknown"))
    report["investigation"]["enriched_at"] = datetime.now(timezone.utc).isoformat()
    repo.update_assessment(investigation_id, report, findings, assessment["risk_band"], assessment["risk_score"],
                           assessment["confidence"])
    path = settings.json_reports_dir / f"{report['investigation']['reference']}.json"
    if path.exists():
        try:
            write_json_report(report, settings.json_reports_dir, report["investigation"]["reference"])
        except OSError:                     # the database already holds the new assessment; the file is a copy
            log.warning("Report file for %s not refreshed after lookups", report["investigation"]["reference"])
    return assessment
