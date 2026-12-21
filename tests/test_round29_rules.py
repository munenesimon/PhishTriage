"""Rules added or changed when detection was unfrozen (rules 1.6.0-rc15; CALIBRATION.md round 29). Synthetic text."""
import json
from pathlib import Path

import pytest

import engine.content_analyzer as content
from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import parse_eml


def hits(text: str) -> set[str]:
    return {rid for rid, _, _, _, pats in content._COMPILED if any(p.search(text) for p in pats)}


@pytest.mark.parametrize("text,rule,expected", [
    # CNT-016 advance-fee story
    ("the sum of US$15.5 million belonging to my late client; I want you to stand as the next of kin", "CNT-016", True),
    ("we will transfer this fund into your bank account within days", "CNT-016", True),
    ("30% of the total sum will be for you for your assistance", "CNT-016", True),
    ("you will receive 25% of the total fund", "CNT-016", True),
    ("the consignment box is with the diplomatic courier company", "CNT-016", True),
    ("we hold 22 % of the total market", "CNT-016", False),
    ("62 percent of the total was spent on transport", "CNT-016", False),
    ("Please update the next of kin details on your HR record", "CNT-016", False),
    # CNT-017 CEO-fraud favours
    ("I'm in a meeting and need help getting some Amazon Gift Cards", "CNT-017", True),
    ("Can you send me all our employee's W-2 forms today", "CNT-017", True),
    ("I want to change my direct deposit account before Friday", "CNT-017", True),
    ("Buy a gift card for the holidays", "CNT-017", False),
    ("Your W-2 is now available in the portal", "CNT-017", False),
    ("You can update your direct deposit in the HR portal", "CNT-017", False),
    # CNT-004 openers, CNT-001 'verify your account', CNT-015 'tu cuenta'
    ("Are you available ?", "CNT-004", True),
    ("No calls, text only", "CNT-004", True),
    ("View the Text Only version", "CNT-004", False),
    ("you might want to put 50 percent of the money in bonds", "CNT-016", False),
    ("Are you available for a call tomorrow at 3?", "CNT-004", False),
    ("Kindly verify your email account to avoid closure", "CNT-001", True),
    ("Tu cuenta ha sido bloqueada.", "CNT-015", True),
])
def test_wording(text, rule, expected):
    assert (rule in hits(text)) is expected


def analyse(raw: bytes):
    parsed = parse_eml(raw)
    rules = load_rules()
    local = run_local_analysis(AnalysisContext.build(parsed, UserConfig(), rules, None))
    assessment, findings = assess(parsed, local.findings, rules, local.authentication)
    return assessment, {f.rule_id: f for f in findings}


def test_two_from_headers_reach_medium_alone():
    raw = (b'From: "Real" <real@example.com>\nFrom: "Other" <other@example.org>\nTo: u@example.com\n'
           b"Subject: hello\nDate: Tue, 3 Jul 2007 15:02:39 +0500\n\nHello.\n")
    assessment, found = analyse(raw)
    assert "SND-005" in found and assessment["risk_band"] == "medium"


def test_broken_from_line_counts_as_second_from():
    raw = (b'From\n: "Attacker" <bad@attack.example>\nFrom: "Real" <real@example.com>\nTo: u@example.com\n'
           b"Subject: hello\nDate: Tue, 3 Jul 2007 15:02:39 +0500\n\nbody\n")
    assessment, found = analyse(raw)
    assert found["SND-005"].evidence["broken_from_line_before_headers"] is True
    assert assessment["risk_band"] == "medium"


def test_broken_non_from_line_is_not_a_second_from():
    raw = b"b64(x)@attack.example\nFrom: a@example.com\nTo: u@example.com\nSubject: s\n\nbody"
    _, found = analyse(raw)
    assert "SND-005" not in found


def test_attachment_mentioned_but_missing_is_a_zero_point_note():
    raw = b"From: a@example.com\nTo: u@example.com\nSubject: Invoice\n\nPlease find attached the invoice.\n"
    assessment, found = analyse(raw)
    assert found["ATT-010"].evidence["phrase"].lower().startswith("please find attached")
    assert all(c["rule_id"] != "ATT-010" or c["counted_points"] == 0 for c in assessment["contributions"])


def test_no_note_when_the_attachment_is_there():
    raw = (b"From: a@example.com\nTo: u@example.com\nSubject: Invoice\nMIME-Version: 1.0\n"
           b'Content-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain\n\nPlease find attached.\n'
           b'--b\nContent-Type: application/pdf\nContent-Disposition: attachment; filename="i.pdf"\n\n%PDF-1.4\n--b--\n')
    _, found = analyse(raw)
    assert "ATT-010" not in found


def test_weights():
    w = json.loads(Path("config/scoring_rules.json").read_text(encoding="utf-8"))["weights"]
    assert (w["SND-005"], w["CNT-016"], w["CNT-017"], w["ATT-010"]) == (15, 14, 14, 0)
