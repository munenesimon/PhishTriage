import pytest

from config.user_config import UserConfig
from engine import analysis
from engine.findings import EvidenceStatus
from tests import samples
from tests.builders import analyse, by_id, full, ids, make

BASE = {"From": "Alice <alice@example.com>", "To": "bob@example.net", "Subject": "hi"}


# ------------------------------------------------------------------ content
def test_credential_request_cites_the_phrase():
    _, out, _ = analyse(make(BASE, body="Please verify your password within 24 hours or your account will be suspended."))
    f = by_id(out.findings, "CNT-001")[0]
    assert any("password" in m["phrase"].lower() for m in f.evidence["matches"])
    assert "CNT-003" in ids(out.findings)            # urgency / suspension


def test_benign_text_has_no_content_findings():
    _, out, _ = analyse(make(BASE, body="Lunch at noon? The agenda for Thursday's meeting is attached to the calendar invite."))
    assert not [i for i in ids(out.findings) if i.startswith("CNT")]


def test_html_visible_text_is_analysed_but_script_is_not():
    html = "<p>Update your bank details now</p><script>var s='gift card'</script>"
    _, out, _ = analyse(make(BASE, body="plain", html=html))
    assert "CNT-002" in ids(out.findings)
    assert "CNT-006" not in ids(out.findings)


def test_mfa_and_giftcard_rules():
    _, out, _ = analyse(make(BASE, body="Reply with the verification code we sent. Also buy gift cards."))
    assert {"CNT-005", "CNT-006"} <= ids(out.findings)


# ---------------------------------------------------------------------- urls
def test_anchor_text_mismatch_and_raw_ip():
    _, out, _ = analyse(samples.html_phish())
    assert "URL-001" in ids(out.findings) and "URL-002" in ids(out.findings)
    f = by_id(out.findings, "URL-001")[0]
    assert f.evidence["shown_domain"] == "example-bank.test" and f.evidence_status == EvidenceStatus.VERIFIED


def test_matching_anchor_is_not_flagged():
    html = '<a href="https://www.example.org/x">https://example.org/x</a>'
    _, out, _ = analyse(make(BASE, body="x", html=html))
    assert "URL-001" not in ids(out.findings)


def test_subdomain_of_same_site_is_not_a_mismatch_but_different_suffix_is():
    ok = '<a href="https://login.example.co.uk/a">www.example.co.uk</a>'
    bad = '<a href="https://example.co.uk.evil.example/a">www.example.co.uk</a>'
    assert "URL-001" not in ids(analyse(make(BASE, body="x", html=ok))[1].findings)
    assert "URL-001" in ids(analyse(make(BASE, body="x", html=bad))[1].findings)


@pytest.mark.parametrize("href,rule", [
    ("javascript:alert(1)", "URL-004"),
    ("https://paypal.com@evil.example/login", "URL-006"),
    ("https://bit.ly/abc123", "URL-003"),
    ("https://example.org:8443/x", "URL-008"),
    ("https://files.example.zip/doc", "URL-009"),
])
def test_url_rules(href, rule):
    _, out, _ = analyse(make(BASE, body="x", html=f'<a href="{href}">click</a>'))
    assert rule in ids(out.findings)


def test_form_and_active_content_and_remote_images():
    html = ('<form action="https://collect.example.net/p"><input type="password"></form>'
            '<img src="https://t.example.org/p.gif"><iframe src="https://f.example.org/x"></iframe>')
    _, out, _ = analyse(make(BASE, body="x", html=html))
    assert by_id(out.findings, "URL-013")[0].severity.value in ("medium", "low")
    assert any(f.severity.value == "medium" for f in by_id(out.findings, "URL-013"))
    assert "URL-014" in ids(out.findings)


def test_heavy_percent_encoding():
    url = "https://example.org/" + "%41%42%43" * 20
    _, out, _ = analyse(make(BASE, body=url))
    assert "URL-007" in ids(out.findings)


def test_urls_are_never_fetched(monkeypatch):
    import socket
    def blocked(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    analyse(samples.html_phish())            # would raise if anything resolved or connected


# ------------------------------------------------------------------- domains
@pytest.mark.parametrize("domain,rule", [
    ("paypa1.com", "LKD-002"),                       # digit swap
    ("rnicrosoft.com", "LKD-002"),                   # rn -> m
    ("paypal.com.account-verify.example", "LKD-004"),  # brand as subdomain of another domain
    ("secure-paypal-login.example", "LKD-004"),      # brand inside hyphenated label
    ("paypall.com", "LKD-003"),                      # typosquat
])
def test_lookalike_rules(domain, rule):
    _, out, _ = analyse(make(BASE, body=f"Sign in at https://{domain}/x"))
    assert rule in ids(out.findings), [f.rule_id for f in out.findings]


def test_mixed_script_homograph():
    # Cyrillic 'а' and 'р' with Latin letters
    _, out, _ = analyse(make(BASE, body="visit https://р\u0430ypal.com/login"))
    got = ids(out.findings)
    assert "LKD-001" in got
    assert by_id(out.findings, "LKD-001")[0].severity.value == "high"


def test_legitimate_and_unrelated_domains_are_not_flagged():
    body = ("https://www.paypal.com/x https://support.microsoft.com/y https://login.microsoftonline.com/z "
            "https://apply.example.org/ https://appleseed.example.org/")
    _, out, _ = analyse(make(BASE, body=body))
    assert not [i for i in ids(out.findings) if i.startswith("LKD")], [f.title for f in out.findings if f.rule_id.startswith("LKD")]


def test_short_label_distance_guard_apple_vs_apply():
    _, out, _ = analyse(make(BASE, body="https://apply.com/ https://appel.com/"))
    assert "LKD-003" not in ids(out.findings)


def test_own_domain_lookalike_is_high_severity():
    user = UserConfig(own_domains=["acmecorp.com"])
    _, out, _ = analyse(make(BASE, body="https://acmecorpp.com/login"), user)
    f = by_id(out.findings, "LKD-003")[0]
    assert f.severity.value == "high" and f.evidence["watch_kind"] == "own"


def test_sender_domain_is_checked_too():
    raw = make({"From": "IT <it@rnicrosoft.com>", "Subject": "x"})
    _, out, _ = analyse(raw)
    assert "LKD-002" in ids(out.findings)
    assert by_id(out.findings, "LKD-002")[0].evidence_ref.startswith("header:From")


def test_private_suffix_tenants_are_distinct():
    from engine.domains import registrable_domain
    assert registrable_domain("a.github.io") != registrable_domain("b.github.io")
    assert registrable_domain("x.y.evil.co.uk") == "evil.co.uk"


# --------------------------------------------------------------- attachments
def test_attachment_findings_for_disguised_executable():
    _, out, _ = analyse(samples.with_attachments())
    refs = {}
    for f in out.findings:
        if f.category.value == "attachment":
            refs.setdefault(f.evidence_ref, set()).add(f.rule_id)
    assert "attachment:1" not in refs                                        # report.pdf is clean
    assert {"ATT-001", "ATT-002", "ATT-003", "ATT-004"} <= refs["attachment:2"]
    assert "ATT-005" in refs["attachment:3"] and by_id(out.findings, "ATT-005")[0].severity.value == "high"


def test_html_attachment_with_password_form():
    html = b"<html><form action='x'><input type='password'></form><script>1</script></html>"
    raw = make(BASE, attachments=[(html, "text", "html", "statement.html")])
    _, out, _ = analyse(raw)
    f = by_id(out.findings, "ATT-008")[0]
    assert f.severity.value == "high" and "html_password_form" in f.evidence["flags"]


def test_encrypted_zip_and_macro_flags():
    enc = b"PK\x03\x04\x14\x00\x01\x00" + b"\x00" * 30
    macro = b"PK\x03\x04\x14\x00\x00\x00" + b"word/vbaProject.bin" + b"\x00" * 10
    raw = make(BASE, attachments=[(enc, "application", "zip", "invoice.zip"), (macro, "application", "octet-stream", "q3.docx")])
    _, out, _ = analyse(raw)
    assert "ATT-006" in ids(out.findings) and "ATT-007" in ids(out.findings)


def test_pdf_with_launch_action_and_plain_pdf():
    bad = b"%PDF-1.4 /OpenAction /Launch /JavaScript"
    raw = make(BASE, attachments=[(bad, "application", "pdf", "a.pdf"), (b"%PDF-1.4 plain", "application", "pdf", "b.pdf")])
    _, out, _ = analyse(raw)
    assert [f.evidence_ref for f in by_id(out.findings, "ATT-009")] == ["attachment:1"]


def test_mismatched_declared_type():
    raw = make(BASE, attachments=[(b"MZ\x90\x00", "application", "pdf", "scan.pdf")])
    _, out, _ = analyse(raw)
    assert "ATT-002" in ids(out.findings) and "ATT-001" in ids(out.findings)


# -------------------------------------------------------------- robustness
def test_analyzer_failure_is_isolated(monkeypatch):
    def boom(ctx):
        raise RuntimeError("bug")
    monkeypatch.setattr(analysis, "analyze_content", boom)
    _, out, _ = analyse(make(BASE, body="verify your password", html='<a href="https://paypa1.com">x</a>'))
    got = ids(out.findings)
    assert "PARSE-002" in got and "LKD-002" in got       # other analyzers still ran
    assert by_id(out.findings, "PARSE-002")[0].evidence_status == EvidenceStatus.INCONCLUSIVE
