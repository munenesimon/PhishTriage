"""Run all local analyzers. A bug in one analyzer is recorded and never aborts the investigation."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from engine.attachment_analyzer import analyze_attachments
from engine.auth_analyzer import analyze_authentication
from engine.content_analyzer import analyze_content
from engine.context import AnalysisContext
from engine.dkim_check import verify_local_dkim
from engine.domain_analyzer import analyze_domains
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.header_analyzer import analyze_headers
from engine.hidden_content import analyze_hidden
from engine.url_analyzer import analyze_urls

log = logging.getLogger("phishtriage.analysis")


@dataclass
class AnalysisOutput:
    findings: list[Finding] = field(default_factory=list)
    authentication: dict[str, Any] = field(default_factory=dict)
    hidden: dict[str, Any] = field(default_factory=dict)


def _safe(name: str, fn: Callable[[], Any], out: AnalysisOutput) -> Any:
    try:
        return fn()
    except Exception:
        log.exception("Analyzer %s failed", name)
        out.findings.append(Finding("PARSE-002", Category.PARSING, Severity.INFO, f"Analyzer '{name}' failed",
                                    "An internal error stopped this check. The result for it is unknown, not clean.",
                                    f"analyzer:{name}", EvidenceStatus.INCONCLUSIVE))
        return None


def run_local_analysis(ctx: AnalysisContext) -> AnalysisOutput:
    out = AnalysisOutput()
    for name, fn in (("headers", analyze_headers), ("content", analyze_content), ("urls", analyze_urls),
                     ("domains", analyze_domains), ("attachments", analyze_attachments)):
        res = _safe(name, lambda fn=fn: fn(ctx), out)
        if res:
            out.findings.extend(res)

    auth = _safe("authentication", lambda: analyze_authentication(ctx), out)
    summary: dict[str, Any] = {}
    if auth:
        out.findings.extend(auth[0])
        summary = auth[1]
    dk = _safe("dkim", lambda: verify_local_dkim(ctx), out)
    if dk:
        out.findings.extend(dk[0])
        summary["dkim_local"] = dk[1]
    out.authentication = summary
    hid = _safe("hidden", lambda: analyze_hidden(ctx), out)
    if hid:
        out.findings.extend(hid[0])
        out.hidden = hid[1]
    return out
