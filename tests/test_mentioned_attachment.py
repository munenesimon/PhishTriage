"""An attachment that is only MENTIONED in the text (name and hash) is not an attachment: nothing is claimed as
scanned, no hash is taken from the text for lookups, and Received hops are reported as unverified claims."""
from config.user_config import UserConfig
from engine.risk_scoring import score
from integrations.manager import build_plan
from tests.builders import analyse
from tests.fakes import ScriptedProvider

RAW = b"""Return-Path: <billing@paypa1-secure-check.com>
Received: from mail.paypa1-secure-check.com (unknown [203.0.113.45])
Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=paypa1-secure-check.com; dkim=none; dmarc=fail
From: "PayPal Support" <billing@paypa1-secure-check.com>
Reply-To: account-review@protonmail-relay.net
To: employee@example.org
Subject: Action required: unusual activity on your account
Date: Thu, 01 Oct 2026 08:14:02 +0000
Content-Type: text/plain; charset="utf-8"

We noticed unusual activity on your account. Verify your details:
https://paypa1-secure-check.com/verify/session?id=88213

Invoice attached (Invoice_88213.zip, SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855).
"""
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_mentioned_attachment_is_not_an_attachment():
    parsed, out, rules = analyse(RAW)
    assert not [f for f in out.findings if f.rule_id.startswith("ATT-")]
    assert score(out.findings, rules)["score"] >= 40               # still High on its real evidence


def test_hash_in_the_text_is_never_looked_up():
    from tests.test_lookup_plan_order import report as _r
    from config.settings import Settings
    from database.repository import Repository
    from engine.pipeline import analyze_paste
    import tempfile
    from pathlib import Path
    s = Settings(data_dir=Path(tempfile.mkdtemp()))
    rep = analyze_paste(RAW.decode(), s, Repository(s)).results[0].report
    assert rep["message"]["attachments"] == []
    prov = {"vt": ScriptedProvider(name="vt", types={"ip", "domain", "file_hash", "url"})}
    plan = build_plan(rep, UserConfig(), prov, max_items=50)
    assert not [i for i in plan.items if i.indicator_type == "file_hash"]
    assert EMPTY_SHA256 not in {i.indicator for i in plan.items}
    assert not [i for i in plan.items if i.indicator == "203.0.113.45"]   # documentation range: never sent


def test_pdf_says_relays_are_unverified(tmp_path):
    from pypdf import PdfReader
    from config.settings import Settings
    from database.repository import Repository
    from engine.pipeline import analyze_paste
    from reports.exports import export_pdf
    s = Settings(data_dir=tmp_path)
    repo = Repository(s)
    ref = analyze_paste(RAW.decode(), s, repo).results[0].reference
    text = " ".join(p.extract_text() for p in PdfReader(export_pdf(repo, s, ref)).pages)
    assert "not verified" in text and "receiving system not named" in text
    assert "Attachments (metadata only; never opened or stored)\nNone." in text
