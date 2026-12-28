"""Rules rc17 (CALIBRATION.md round 31): false alarms found on genuine security alerts. Synthetic messages."""
from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.email_parser import parse_eml
from engine.hidden_content import URLISH


def findings(html: str):
    raw = ("From: Service <alerts@service.example>\nTo: u@example.net\nSubject: Security alert\nMIME-Version: 1.0\n"
           "Content-Type: text/html; charset=utf-8\n\n" + html).encode()
    parsed = parse_eml(raw)
    return {f.rule_id: f for f in run_local_analysis(AnalysisContext.build(parsed, UserConfig(), load_rules(), None)).findings}


PREVIEW = "A new sign-in to your account " + "was detected from a new device. " * 16      # about 500 visible characters


def test_preview_line_written_twice_is_counted_once():
    html = (f'<div style="display:none">{PREVIEW}</div><span style="font-size:0">{PREVIEW}</span>'
            "<p>We noticed a new sign-in.</p>")
    assert findings(html)["CNT-010"].severity.value == "info"


def test_long_hidden_text_still_scores():
    html = f'<div style="display:none">{PREVIEW}</div><span style="font-size:0">{PREVIEW[::-1]}</span><p>Hello</p>'
    assert findings(html)["CNT-010"].severity.value == "medium"


def test_email_address_in_hidden_text_is_not_a_link():
    assert not URLISH.search("Sign-in to amina@example.net")
    assert URLISH.search("go to https://evil.example/login") and URLISH.search("www.evil.example")


def test_change_notice_is_not_a_payment_change_request():
    html = "<p>If you didn't update the payment information on your account, contact us.</p>"
    assert "CNT-002" not in findings(html)


def test_payment_change_request_still_counts():
    html = "<p>Update your account payment information to keep your subscription.</p>"
    assert "CNT-002" in findings(html)
