"""Round 23: 1,705 real promotional emails (the user's own Gmail export, analysed on their machine, not stored).

Marketing mail names the sender's own site in link text and routes the link through tracking or partner domains,
sends from the brand's mailing domain, and includes an AMP version of the body. Names below are synthetic.
"""
import pytest
from email.message import EmailMessage
from email.policy import SMTP

from tests.builders import analyse, make

BASE = [("To", "me@corp.example"), ("Subject", "Offers this week")]


def link(sender, shown, href):
    return make([("From", f"Shop <news@{sender}>")] + BASE, body="See HTML", html=f'<p><a href="{href}">{shown}</a></p>')


def ids(out):
    return {f.rule_id for f in out.findings}


@pytest.mark.parametrize("sender,shown,href,rule", [
    ("brand.example", "brand.example", "https://t.brand-cdm.example/c/123", "URL-019"),   # own site, tracking domain
    ("zoomy.example", "zoomy.com", "https://zoomy.us/j/1", "URL-019"),                     # same name, other ending
    ("brand.example", "brand.example", "http://198.51.100.9/login", "URL-001"),           # raw IP: never tracking
    ("brand.example", "brand.example", "https://bit.ly/x1", "URL-001"),                   # shortener
    ("brand.example", "brand.example", "https://brand-login.weebly.com/", "URL-001"),     # free host
    ("brand.example", "brand.example", "https://brand-login.top/", "URL-001"),            # abuse-prone ending
    ("shop.example", "paypal.com", "https://evil.example/login", "URL-001"),              # someone else's site
])
def test_link_text_naming_the_senders_own_site(sender, shown, href, rule):
    _, out, _ = analyse(link(sender, shown, href))
    assert rule in ids(out) and ({"URL-001", "URL-019"} - {rule}).isdisjoint(ids(out))


@pytest.mark.parametrize("display,sender,flagged", [
    ("Academia.edu", "updates@academia-mail.com", False),        # the brand's mailing domain
    ("MQL5.community", "news@mql5.com", False),                   # same name, other ending
    ("paypal.com", "alerts@paypal-security-alert.example", True), # not a mailing suffix
    ("paypal.com", "alerts@shop.example", True),
])
def test_display_name_domain_of_the_brands_own_mailing_domain(display, sender, flagged):
    _, out, _ = analyse(make([("From", f'"{display}" <{sender}>')] + BASE, body="hi"))
    assert ("SND-003" in ids(out)) == flagged


def test_gmail_amp_body_is_body_text_not_an_attachment():
    m = EmailMessage(policy=SMTP)
    m["From"], m["To"], m["Subject"] = "Shop <news@shop.example>", "me@corp.example", "Sale"
    m.set_content("Sale today")
    m.add_alternative("<html amp4email><body><p>AMP version</p></body></html>", subtype="x-amp-html")
    m.add_alternative("<html><body><p>HTML version</p></body></html>", subtype="html")
    parsed, out, _ = analyse(m.as_bytes())
    assert parsed.attachments == [] and "ATT-008" not in ids(out)
    assert "AMP version" in parsed.top.html_visible_text and "HTML version" in parsed.top.html_visible_text
