"""Calibration round 11: a shared, already-defanged bank 'digital token' phish was rated Low.

Modelled on a real sample (not stored here): display name of a bank, sender on a free app-platform project
(name.firebaseapp.com), the bank's real logo hotlinked from the bank's own site, a button with white text on red,
and links defanged by whoever shared it. All names and domains below are synthetic.
"""
import pytest

from engine.correlation import assess
from engine.email_parser import parse_eml, undo_defanging
from tests.builders import analyse, make

BASE = [("To", "me@corp.example"), ("Subject", "Account Notice: Digital Token Update Needed")]
TEXT = ("Dear Customer,\n\nWe are writing to let you know that the authentication token associated with your "
        "Lionbank account is no longer valid. As a result, certain online banking services may be temporarily "
        "affected.\n\nTo ensure uninterrupted access to your digital banking services, please complete the update "
        "of your Lionbank Digital Token.\n")


def lure_html(defanged: bool = True) -> str:
    s, d = ("hxxps://", "[.]") if defanged else ("https://", ".")
    return (f'<table><tr><td style="background-color:#000000"><img src="{s}www{d}lionbank{d}example/edm/logo{d}png" '
            f'alt="Logo"></td></tr><tr><td><p>{TEXT}</p><p><a style="color:#ffffff;background-color:#d9232d;padding:12px" '
            f'href="{s}email{d}notify{d}coursesite{d}example/c/eJwczEFOxS">Update Your Lionbank Digital Token</a></p>'
            f'<p style="color:#777"><a href="{s}search{d}example">Unsubscribe</a></p></td></tr></table>')


def lure(defanged: bool = True, display: str = "Lionbank/LB.", sender: str = "noreply@substackss.firebaseapp.com"):
    return make([("From", f'"{display}" <{sender}>')] + BASE, body=TEXT, html=lure_html(defanged))


def ids(out):
    return {f.rule_id for f in out.findings}


def by(out, rule):
    return [f for f in out.findings if f.rule_id == rule]


# ------------------------------------------------------------------------------------------------ end to end
@pytest.mark.parametrize("defanged", [True, False])
def test_the_bank_token_lure_is_rated_high_whether_or_not_it_was_defanged(defanged):
    parsed, out, rules = analyse(lure(defanged))
    assert {"SND-010", "SND-011", "CNT-001", "CNT-003"} <= ids(out)
    assert not {"URL-015", "CNT-010"} & ids(out)            # no 'malformed URL' noise; the red button is not hidden text
    assessment, findings = assess(parsed, out.findings, rules, out.authentication)
    assert assessment["risk_band"] == "high" and "COR-001" in {f.rule_id for f in findings}
    assert ("URL-016" in ids(out)) == defanged


# ------------------------------------------------------------------------------------------------ defanged links
@pytest.mark.parametrize("given,expected", [
    ("hxxps://www[.]bank[.]example/a[.]png", "https://www.bank.example/a.png"),
    ("hxxp://x(.)example/p", "http://x.example/p"),
    ("hXXps[:]//a[dot]example", "https://a.example"),
    ("fxp://files[.]example/x", "ftp://files.example/x"),
])
def test_defanged_links_are_read_as_the_links_they_stand_for(given, expected):
    assert undo_defanging(given) == expected


def test_defanged_links_in_plain_text_are_found_and_marked():
    parsed = parse_eml(make([("From", "a@x.example")] + BASE, body="Go to hxxps://login[.]evil[.]example/verify now"))
    u = parsed.urls[0]
    assert u.url == "https://login.evil.example/verify" and u.host == "login.evil.example"
    assert "defanged in source" in u.sources


# ------------------------------------------------------------------------------------------------ SND-010 platforms
@pytest.mark.parametrize("sender,hit", [("noreply@substackss.firebaseapp.com", "firebaseapp.com"),
                                        ("a@proj-123.web.app", "web.app"), ("x@tenant.onmicrosoft.com", "onmicrosoft.com"),
                                        ("a@notfirebaseapp.com", None), ("a@firebaseapp.com.evil.example", None)])
def test_free_platform_senders_are_matched_by_suffix_only(sender, hit):
    _, out, _ = analyse(make([("From", f"Team <{sender}>")] + BASE, body="hi"))
    found = by(out, "SND-010")
    assert (found[0].evidence["platform"] if found else None) == hit


# ------------------------------------------------------------------------------------------------ SND-011
def test_brand_named_in_display_and_logo_domain_but_sent_elsewhere():
    _, out, _ = analyse(lure(False))
    f = by(out, "SND-011")[0]
    assert f.evidence == {"display_name": "Lionbank/LB.", "image_domain": "lionbank.example",
                          "actual_domain": "substackss.firebaseapp.com"}


@pytest.mark.parametrize("display,sender", [
    ("Lionbank Cloud", "noreply@lionbank.example"),           # the brand itself
    ("Lionbank Cloud", "noreply@lionbank-mail.example"),      # the brand's mailing domain carries its name
    ("Azure Updates", "noreply@azurelion.example"),            # the logo's brand is not named in the display name
])
def test_no_brand_claim_when_the_sender_is_the_brand_or_carries_its_name(display, sender):
    _, out, _ = analyse(lure(False, display=display, sender=sender))
    assert "SND-011" not in ids(out)


def test_one_company_with_several_domains_is_not_an_impersonation():
    """Real newsletter pattern: 'Microsoft Azure' <...@microsoft.com> with images on azure.net."""
    html = '<img src="https://cdn.azure.net/logo.png"><p>Your monthly update</p>'
    _, out, _ = analyse(make([("From", '"Contoso Azure" <noreply@contoso.example>')] + BASE, body="x", html=html))
    assert "SND-011" not in ids(out)


def test_logos_inside_a_forwarded_message_do_not_count_for_the_outer_sender():
    from email import message_from_bytes
    from email.message import EmailMessage
    from email.policy import SMTP
    outer = EmailMessage(policy=SMTP)
    outer["From"], outer["To"], outer["Subject"] = "Lionbank Fan <me@home.example>", "me@corp.example", "Fwd: look"
    outer.set_content("look at this")
    outer.add_attachment(message_from_bytes(lure(False), _class=EmailMessage, policy=SMTP))
    parsed, out, _ = analyse(outer.as_bytes())
    assert len(parsed.messages) == 2                                   # the forwarded message really was parsed
    refs = [f.evidence_ref for f in by(out, "SND-011")]
    assert refs and all(r.startswith("header:From@") for r in refs)    # raised for the inner sender only


# ------------------------------------------------------------------------------------------------ wording
@pytest.mark.parametrize("text,rule,expected", [
    ("please complete the update of your Lionbank Digital Token", "CNT-001", True),
    ("re-activate your secure key today", "CNT-001", True),
    ("You can update your API token in the developer settings.", "CNT-001", False),
    ("the token associated with your account is no longer valid", "CNT-003", True),
    ("card services may be temporarily affected", "CNT-003", True),
    ("To ensure uninterrupted access, renew now", "CNT-003", True),
    ("Our office will be closed on Friday.", "CNT-003", False),
])
def test_token_lure_wording(text, rule, expected):
    _, out, _ = analyse(make([("From", "a@x.example")] + BASE, body=text))
    assert (rule in ids(out)) == expected


# ============================================================ review of report PT-20261220-B5041E (round 12)
@pytest.mark.parametrize("text,is_request", [
    ("You've successfully reset your password. No further action is required.", False),
    ("Reminder: you can update your account details at any time in Settings.", False),
    ("We will never ask you to verify your password or provide your PIN by email.", False),
    ("Your Digital Token was updated on 12 Feb. If this wasn't you, call the number on your card.", False),
    ("If you did not make this change, reset your password.", True),       # ambiguous on purpose: phish use it too
    ("Your password has been updated, please verify your login now.", True),   # a request cue wins
    ("We will never ask for your PIN. Click here to verify your password.", True),   # judged per sentence
    ("No action is required. Verify your password below to keep access.", True),
])
def test_credential_rule_needs_a_request_not_a_notice_promise_or_option(text, is_request):
    _, out, _ = analyse(make([("From", "a@x.example")] + BASE, body=text))
    assert ("CNT-001" in ids(out)) == is_request


def test_sender_platform_and_brand_claim_are_independent_facts():
    """SND-010 = who can create the address; SND-011 = what identity it claims. Each fires without the other."""
    _, platform_only, _ = analyse(make([("From", "Project <noreply@proj-1.firebaseapp.com>")] + BASE, body="hi"))
    assert "SND-010" in ids(platform_only) and "SND-011" not in ids(platform_only)
    _, claim_only, _ = analyse(lure(False, sender="noreply@secure-notices.example"))
    assert "SND-011" in ids(claim_only) and "SND-010" not in ids(claim_only)
    sender_groups = {f.rule_id: f.signal_group for f in claim_only.findings + platform_only.findings
                     if f.rule_id in ("SND-010", "SND-011")}
    assert sender_groups["SND-010"] != sender_groups["SND-011"]           # deliberately scored separately


def test_summary_names_every_contributor():
    parsed, out, rules = analyse(lure())
    assessment, _ = assess(parsed, out.findings, rules, out.authentication)
    counted = [c["rule_id"] for c in assessment["contributions"] if c["counted_points"] > 0]
    assert len(counted) == 5 and all(r in assessment["rationale"] for r in counted)
    assert "Main contributors (3 of 5)" in assessment["rationale"] and "Also counted: " in assessment["rationale"]


def test_microsoft_style_authentication_results_without_authserv_id():
    from engine.auth_analyzer import parse_authentication_results
    p = parse_authentication_results("spf=pass (sender IP is 192.0.2.7) smtp.mailfrom=a.example; dkim=pass "
                                     "(signature was verified) header.d=a.example;dmarc=permerror action=none "
                                     "header.from=a.example;compauth=pass reason=111")
    assert p["authserv_id"] == "" and [r["method"] for r in p["results"]] == ["spf", "dkim", "dmarc", "compauth"]
    assert parse_authentication_results("mx.example; spf=fail smtp.mailfrom=b.example")["authserv_id"] == "mx.example"
    raw = make([("Authentication-Results", "spf=pass (sender IP is 192.0.2.7) smtp.mailfrom=a.example; dkim=pass "
                 "header.d=a.example"), ("From", "a@a.example")] + BASE, body="hi")
    _, out, _ = analyse(raw, user=__import__("config.user_config", fromlist=["UserConfig"]).UserConfig(
        trusted_authserv_ids=["mx.example"]))
    spf = out.authentication["spf"]
    assert spf["status"] == "unverified" and spf["result"] == "pass"       # shown, never trusted
    assert any("names no receiving system" in f.rationale for f in out.findings if f.rule_id == "AUTH-001")


def test_report_says_why_there_are_no_lookups_and_when_there_is_nothing_to_scan():
    from integrations.findings import lookup_status_text
    assert "were not run" in lookup_status_text({}) and "Enrichment tab" in lookup_status_text({})
    assert "returned no results" in lookup_status_text({"enriched_at": "2026-12-20T09:05:00+00:00"})


def test_pdf_explains_missing_lookups_and_an_attachment_free_clamav_run(settings, repo, tmp_path):
    from pypdf import PdfReader
    from engine.pipeline import analyze_eml
    from reports.pdf_report import build_pdf
    res = analyze_eml(lure(), "x.eml", settings, repo)
    report = repo.get_by_reference(res.reference)
    report["scanners"] = {"clamav": {"status": "ran", "results": [], "note": ""}}
    text = " ".join(" ".join(p.extract_text().split()) for p in PdfReader(str(build_pdf(report, tmp_path / "r.pdf"))).pages)
    assert "ClamAV: nothing to scan (the message has no attachments)" in text
    assert "lookups were not run for this investigation" in text and "No external lookups were performed" not in text


@pytest.mark.parametrize("text,is_request", [
    ("You recently requested to reset your password for your account. Use the link below.", False),   # round 18
    ("We received a request to reset your password. Click here to verify your account now.", True),
    ("You requested a password change? Please verify your password immediately.", True),
])
def test_a_reset_the_reader_asked_for_is_a_notice(text, is_request):
    _, out, _ = analyse(make([("From", "a@x.example")] + BASE, body=text))
    assert ("CNT-001" in ids(out)) == is_request
