import json

from config.settings import Settings
from database.repository import Repository
from engine.pipeline import analyze_eml
from engine.redaction import mask_email, redact_report, redact_text, redact_url
from tests.builders import make

SECRET = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"


def test_url_query_values_userinfo_fragment_and_tokens_masked():
    u = redact_url(f"https://user:pw@example.org/reset/{SECRET}/confirm?token=abc123&email=a@b.example&x#frag")
    assert "pw" not in u and "abc123" not in u and "a@b.example" not in u and "frag" not in u and SECRET not in u
    assert u == "https://example.org/reset/[token]/confirm?token=[redacted]&email=[redacted]&x"


def test_ordinary_paths_and_public_hosts_are_kept():
    assert redact_url("https://www.example.org/docs/page") == "https://www.example.org/docs/page"
    assert redact_url("https://8.8.8.8/x") == "https://8.8.8.8/x"
    assert redact_url("http://10.0.0.5/admin") == "http://[private-ip]/admin"


def test_long_slug_without_digits_is_not_treated_as_token():
    assert redact_url("https://example.org/a-very-long-readable-article-title-here") == "https://example.org/a-very-long-readable-article-title-here"


def test_text_redaction_emails_urls_and_private_ips():
    t = redact_text("mail jane.doe@example.com from 192.168.1.20 and 8.8.8.8 see https://x.example/p?sid=SECRET1.")
    assert "jane.doe" not in t and "192.168.1.20" not in t and "SECRET1" not in t
    assert "j***@example.com" in t and "8.8.8.8" in t and t.endswith(".")


def test_mask_email_helper():
    assert mask_email("alice", "example.com") == "a***@example.com"


def _investigation(tmp_path):
    s = Settings(data_dir=tmp_path / "d")
    repo = Repository(s)
    raw = make([("From", '"Jane Doe" <jane.doe@example.com>'), ("To", "victim.person@example.net"),
                ("Subject", "Reset for victim.person@example.net"), ("Reply-To", "x@example.org"),
                ("Message-ID", "<tokenvalue123@example.com>"),
                ("Received", "from a (a [10.1.2.3]) by mx.example.net for <victim.person@example.net>; Mon, 30 Nov 2026 09:00:00 +0000")],
               body=f"Click https://evil.example/login?session={SECRET} and call me. Verify your password now.",
               attachments=[(b"MZ\x90", "application", "octet-stream", "invoice.exe")])
    res = analyze_eml(raw, "x.eml", s, repo)
    return res.report, res


def test_redacted_report_leaks_nothing_sensitive(tmp_path):
    report, res = _investigation(tmp_path)
    red = redact_report(report)
    blob = json.dumps(red)
    for leak in ("jane.doe", "victim.person", SECRET, "Jane Doe", "tokenvalue123", "10.1.2.3", "Click https://evil"):
        assert leak not in blob, leak
    # indicators and structure survive
    assert res.parsed.attachments[0].sha256 in blob
    assert red["investigation"]["message_sha256"] == res.parsed.sha256
    assert "evil.example" in blob and red["redacted"] is True
    assert red["findings"] and red["assessment"]["risk_band"] == report["assessment"]["risk_band"]
    # original is untouched
    assert "jane.doe" in json.dumps(report)


def test_redacted_urls_stay_defanged(tmp_path):
    report, _ = _investigation(tmp_path)
    red = redact_report(report)
    assert all(u["defanged"].startswith("hxxp") for u in red["message"]["urls"])
