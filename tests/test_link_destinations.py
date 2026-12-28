"""The evaluation tool behind VALIDATION.md's third-party destination study. Synthetic messages only."""
from tools.link_destinations import analyse, classify, unwrap


def msg(from_dom: str, href: str, text: str = "Sign in to review") -> bytes:
    return (f"From: Service <alerts@{from_dom}>\nTo: u@example.net\nSubject: Security alert: new sign-in\n"
            "MIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n"
            f'<p>We noticed a new sign-in.</p><a href="{href}">{text}</a>').encode()


def test_safe_links_are_unwrapped():
    assert unwrap("https://na01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fx.example%2Fa&data=1") == "https://x.example/a"


def test_classes():
    assert classify("billing.stripe.com") == "billing platform"
    assert classify("u1.ct.sendgrid.net", "/ls/click") == "click tracking (email service)"
    assert classify("www.google.com", "/url") == "redirect through a big platform"
    assert classify("storage.googleapis.com") == "free hosting / file / form service"
    assert classify("unknown-site.example") == "other third party"


def test_own_site_same_company_and_third_party():
    assert analyse(msg("service.example", "https://account.service.example/login"), "a")["kinds"] == ["sender's own site"]
    assert analyse(msg("google.com", "https://c.gle/abc"), "b")["kinds"] == ["same company, other domain"]
    r = analyse(msg("service.example", "https://pay.stripe.com/invoice/1", "View invoice"), "c")
    assert r["notice"] and r["kinds"] == ["billing platform"]
