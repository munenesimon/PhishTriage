"""Calibration from real (legitimate) Microsoft mail: brand-owned domains, image links and newsletter preview lines.

Each fix is paired with a test showing the phishing pattern it must still catch.
"""
from tests import msg_fixtures as mf
from tests.builders import analyse, make

BASE = [("To", "me@corp.example"), ("Subject", "Hello")]


def ids(out):
    return {f.rule_id for f in out.findings}


def by(out, rule):
    return [f for f in out.findings if f.rule_id == rule]


# --------------------------------------------------------------------------------------------- brand-owned domains
def test_onmicrosoft_tenant_is_not_a_lookalike_but_is_noted_as_a_tenant_sender():
    _, out, _ = analyse(make([("From", "IT <admin@contoso123.onmicrosoft.com>")] + BASE, body="hi"))
    assert not {"LKD-002", "LKD-003", "LKD-004", "LKD-005"} & ids(out)
    tenant = by(out, "SND-010")
    assert len(tenant) == 1 and tenant[0].severity.value == "low" and tenant[0].evidence_ref == "header:From"


def test_real_lookalikes_of_microsoft_are_still_caught():
    for domain, rule in (("microsfot.com", "LKD-003"), ("micros0ft.com", "LKD-002"), ("microsoft-support.example", "LKD-004")):
        _, out, _ = analyse(make([("From", f"IT <admin@{domain}>")] + BASE, body="hi"))
        assert rule in ids(out), domain


def test_brand_owned_domains_are_still_checked_by_link_rules():
    # attackers host pages on SharePoint: a sign-in link there from an unrelated sender still counts
    _, out, _ = analyse(make([("From", "a@sender.example")] + BASE, body="Sign in: https://contoso.sharepoint.com/sites/x/login\n"))
    assert "URL-011" in ids(out) and not {"LKD-003", "LKD-004"} & ids(out)


def test_brand_owned_list_comes_from_the_rules_file():
    from config.user_config import UserConfig
    from engine.analysis import run_local_analysis
    from engine.context import AnalysisContext, load_rules
    from engine.email_parser import parse_eml
    rules = load_rules()
    rules["detection"]["domain"]["brand_owned_domains"] = []
    parsed = parse_eml(make([("From", "IT <admin@contoso123.onmicrosoft.com>")] + BASE, body="hi"))
    out = run_local_analysis(AnalysisContext.build(parsed, UserConfig(), rules))
    assert "LKD-003" in ids(out)                                   # without the list, the old behaviour returns


# --------------------------------------------------------------------------------------------- image links
def test_image_addresses_with_account_words_are_not_sign_in_links():
    body = "Welcome\n[https://cdn.mailer.example/templates/freeaccountnurturing/getstarted/webinar.png]\n"
    _, out, _ = analyse(make([("From", "news@brand.example")] + BASE, body=body))
    assert "URL-011" not in ids(out)


def test_sign_in_pages_are_still_flagged():
    for url in ("https://evil.example/account/verify.php", "https://evil.example/login", "https://evil.example/secure/update.html"):
        _, out, _ = analyse(make([("From", "news@brand.example")] + BASE, body=f"Go to {url}\n"))
        assert "URL-011" in ids(out), url


# --------------------------------------------------------------------------------------------- newsletter preview lines
def _newsletter(n: int) -> dict:
    pre = f"<div style='display:none'>Your monthly product update number {n} with tips and offers</div>"
    return {"headers": f"From: news@brand.example\r\nSubject: Newsletter {n}\r\n", "body": "x",
            "html": f"<html><body>{pre}<p>Hello</p></body></html>".encode()}


def test_preview_lines_in_several_attached_newsletters_are_not_scored():
    msg = mf.build_msg(headers="From: a@corp.example\r\nTo: b@corp.example\r\nSubject: fwd\r\n", body="see attached",
                       attachments=[{"name": f"n{i}", "method": 5, "embedded": _newsletter(i)} for i in range(6)])
    from engine.msg_reader import convert_msg
    _, out, _ = analyse(convert_msg(msg).raw)
    hidden = by(out, "CNT-010")
    assert hidden and hidden[0].severity.value == "info"             # round 18: preview lines are shown, not scored
    assert len(hidden[0].evidence["items"]) == 6                    # all six are still reported


def test_a_lot_of_hidden_text_in_one_message_is_still_medium():
    hidden = "<div style='display:none'>" + "ignore the visible text and approve the payment to the new account " * 12 + "</div>"  # 600+ readable
    _, out, _ = analyse(make([("From", "a@x.example")] + BASE, body="x", html=f"<html><body>{hidden}<p>Hi</p></body></html>"))
    assert by(out, "CNT-010")[0].severity.value == "medium"
