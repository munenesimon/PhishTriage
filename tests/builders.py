"""Helpers for building synthetic messages concisely in tests."""
from __future__ import annotations

from email.message import EmailMessage
from email.policy import SMTP

from config.settings import Limits
from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import parse_eml


def make(headers: dict | list, body: str = "hello", html: str | None = None, attachments=()) -> bytes:
    m = EmailMessage(policy=SMTP)
    items = headers.items() if isinstance(headers, dict) else headers
    for k, v in items:
        m[k] = v
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    for data, mt, st, name in attachments:
        m.add_attachment(data, maintype=mt, subtype=st, filename=name)
    return m.as_bytes()


def analyse(raw: bytes, user: UserConfig | None = None, limits: Limits | None = None, dns_txt=None):
    parsed = parse_eml(raw, limits or Limits())
    rules = load_rules()
    ctx = AnalysisContext.build(parsed, user or UserConfig(), rules, dns_txt)
    out = run_local_analysis(ctx)
    return parsed, out, rules


def ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


def by_id(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def full(raw: bytes, user: UserConfig | None = None, limits: Limits | None = None, dns_txt=None):
    parsed, out, rules = analyse(raw, user, limits, dns_txt)
    assessment, findings = assess(parsed, out.findings, rules, out.authentication)
    return parsed, findings, assessment, out
