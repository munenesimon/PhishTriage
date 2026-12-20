"""Calibration round 15: a crypto 'airdrop' sent from a hijacked Microsoft 365 account in a brand's name was Medium 18.

Modelled on a real sample (not stored here): display name 'GrabRewards' from an unrelated organisation's domain,
'Team Grab' and 'Copyright 2024 by Grab SG' in the body, a logo on a chat-app CDN, a 'Claim $GRAB Tokens' button to
https://<other>.io/grab.app.com/. All names below are synthetic.
"""
import pytest

from engine.correlation import assess
from tests.builders import analyse, make

BASE = [("To", "me@corp.example"), ("Subject", "Claim Your $LION Tokens - Don\u2019t Miss Out")]


def airdrop(display="LionrideRewards", sender="daradavis@fillinghome.example", link="https://metavisionaries.io/lionride.app.com/",
            team="Team Lionride", copyright_line="Copyright 2024 by Lionride SG. All Rights Reserved."):
    html = ('<img src="https://cdn.chatapp.example/attachments/1/2/image.png">'
            "<h1>Lionride offers crypto payment in Singapore</h1>"
            "<p>Today we launch our own digital currency, the $LION token! As a token of our appreciation we are offering "
            "an exclusive airdrop of $LION tokens to our loyal customers.</p>"
            f'<p><a href="{link}" style="background-color:#019e78;color:#ffffff">Claim $LION Tokens</a></p>'
            f"<p>{team}</p><p>{copyright_line}</p><p>CONFIDENTIALITY NOTICE: please notify Filling Home.</p>")
    return make([("From", f"{display} <{sender}>")] + BASE, body="See the HTML version.", html=html)


def ids(out):
    return {f.rule_id for f in out.findings}


def test_brand_airdrop_from_a_hijacked_account_is_high():
    parsed, out, rules = analyse(airdrop())
    assessment, findings = assess(parsed, out.findings, rules, out.authentication)
    assert {"SND-013", "URL-018", "CNT-006", "CNT-007"} <= ids(out)
    assert assessment["risk_band"] == "high"


# --------------------------------------------------------------------------------------------- SND-013
def test_display_name_and_sign_off_agree_on_a_brand_the_sender_is_not():
    _, out, _ = analyse(airdrop())
    f = next(x for x in out.findings if x.rule_id == "SND-013")
    assert f.evidence["claimed"] == "Lionride" and f.evidence["actual_domain"] == "fillinghome.example"


@pytest.mark.parametrize("kwargs", [
    {"sender": "news@lionride.example"},                                 # the brand itself
    {"sender": "news@lionride-mail.example"},                            # its mailing domain carries the name
    {"display": "Dara Davis"},                                           # display name makes no claim
    {"team": "Team Building Day", "copyright_line": "Copyright 2024 All Rights Reserved."},   # nothing names a brand
])
def test_no_brand_claim_without_two_agreeing_places_and_an_unrelated_sender(kwargs):
    _, out, _ = analyse(airdrop(**kwargs))
    assert "SND-013" not in ids(out)


def test_a_logo_claim_and_a_text_claim_are_never_both_counted():
    html = ('<img src="https://www.lionride.example/logo.png"><p>Team Lionride</p>'
            "<p>Copyright 2024 by Lionride</p>")
    _, out, _ = analyse(make([("From", "Lionride <x@other.example>")] + BASE, body="x", html=html))
    assert "SND-011" in ids(out) and "SND-013" not in ids(out)


# --------------------------------------------------------------------------------------------- URL-018
@pytest.mark.parametrize("link,lookalike", [
    ("https://metavisionaries.io/lionride.app.com/", "lionride.app.com"),
    ("https://evil.example/paypal.com/signin/", "paypal.com"),
    ("https://files.example/reports/q3.pdf", None),                      # a file name, not a folder
    ("https://docs.example/guide/readme.md", None),
    ("https://blog.example/2024/12/post/", None),
    ("https://lionride.com/lionride.com/x", None),                       # its own domain in the path
    ("https://evil.example/paypal.com", "paypal.com"),                   # also as the last segment
    ("https://cdn.example/js/app.min.js", None),
])
def test_domain_dressed_up_in_the_path(link, lookalike):
    _, out, _ = analyse(airdrop(link=link))
    found = [f for f in out.findings if f.rule_id == "URL-018"]
    assert (found[0].evidence["lookalike"] if found else None) == lookalike


def test_images_with_a_domain_in_the_path_are_not_flagged():
    html = '<img src="https://cdn.example/paypal.com/logo.png"><p>Monthly update</p>'
    _, out, _ = analyse(make([("From", "a@a.example")] + BASE, body="x", html=html))
    assert "URL-018" not in ids(out)


# --------------------------------------------------------------------------------------------- wording
@pytest.mark.parametrize("text,hit", [
    ("an exclusive airdrop of tokens to our customers", True),
    ("Claim $LION Tokens before Friday", True),
    ("Claim your free tokens now", True),
    ("Your security tokens will be replaced next month.", False),
])
def test_airdrop_wording(text, hit):
    _, out, _ = analyse(make([("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "Hello")], body=text))
    assert ("CNT-007" in ids(out)) == hit


# --------------------------------------------------------------------------------------------- PDF text
def test_pdf_shows_typographic_punctuation_but_still_exposes_other_scripts_and_emoji():
    from reports.pdf_report import safe
    assert safe("Don\u2019t \u201cmiss\u201d out \u2013 now\u2026 \u20ac5") == "Don\u2019t \u201cmiss\u201d out \u2013 now\u2026 \u20ac5"
    assert safe("\U0001F680 Claim") == "&lt;U+1F680&gt; Claim"
    assert safe("p\u0430ypal") == "p&lt;U+0430&gt;ypal"                     # Cyrillic a, a homograph
