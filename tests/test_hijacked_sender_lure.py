"""Calibration round 13: a lure sent from a real company's mail account was Medium 15 without lookups.

Modelled on a real sample (not stored here): an authenticated sender on a real company domain (via a bulk-mail service),
Reply-To a personal webmail box, "There's a new message for you on your dashboard", a "View Message" button to a free
website-builder page. All names and domains below are synthetic or generic providers.
"""
import pytest

from engine.correlation import assess
from tests.builders import analyse, make
from tests.fakes import FakeResponse

BASE = [("To", "me@corp.example"), ("Subject", "New message waiting for you")]


def lure(reply_to="victimco@hotmail.com", link="https://collabwidgets.unicornplatform.page/",
         text="There's a new message for you on your dashboard"):
    html = (f'<img src="https://assets.unlayer.com/projects/0/logo.png"><p>Hi,</p><p>{text}</p>'
            f'<a href="{link}" style="background-color:#ce4222;color:#ffffff">View Message</a>'
            '<a href="https://facebook.com/"><img src="https://cdn.tools.unlayer.com/social/facebook.png"></a>')
    headers = [("From", "Info <noreply@acmelocks.example>")] + ([("Reply-To", reply_to)] if reply_to else []) + BASE
    return make(headers, body=f"Hi,\n\n{text}\n\nView Message ( {link} )\n", html=html)


def ids(out):
    return {f.rule_id for f in out.findings}


def score(raw):
    parsed, out, rules = analyse(raw)
    assessment, findings = assess(parsed, out.findings, rules, out.authentication)
    return assessment, {f.rule_id for f in findings}


# --------------------------------------------------------------------------------------------- end to end
def test_hijacked_account_lure_is_high_without_any_lookup():
    assessment, rules = score(lure())
    assert {"SND-012", "URL-017", "CNT-013", "COR-003"} <= rules and "SND-001" not in rules   # one fact, counted once
    assert assessment["risk_band"] == "high"


# --------------------------------------------------------------------------------------------- SND-012
@pytest.mark.parametrize("reply_to,expected", [
    ("victimco@hotmail.com", "SND-012"),            # organisation -> personal webmail
    ("billing@other-company.example", "SND-001"),   # organisation -> another organisation (unchanged)
    ("noreply@acmelocks.example", None),            # same organisation
])
def test_reply_to_webmail_is_the_stronger_form_of_reply_to_mismatch(reply_to, expected):
    _, out, _ = analyse(lure(reply_to=reply_to))
    found = ids(out) & {"SND-001", "SND-012"}
    assert found == ({expected} if expected else set())


def test_webmail_to_webmail_is_not_flagged_as_a_hijacked_organisation():
    raw = make([("From", "Jane <jane@gmail.com>"), ("Reply-To", "jane.backup@hotmail.com")] + BASE, body="hi")
    _, out, _ = analyse(raw)
    assert "SND-012" not in ids(out)


# --------------------------------------------------------------------------------------------- URL-017
@pytest.mark.parametrize("link,platform", [
    ("https://collabwidgets.unicornplatform.page/", "unicornplatform.page"),
    ("https://login-update.weebly.com/x", "weebly.com"),
    ("https://acme.github.io/portal", "github.io"),
    ("https://www.acme-locks.example/", None),                 # a normal site
    ("https://weebly.com.evil.example/", None),                # suffix tricks do not count
])
def test_links_to_free_site_builders(link, platform):
    _, out, _ = analyse(lure(link=link))
    found = [f for f in out.findings if f.rule_id == "URL-017"]
    assert (found[0].evidence["platform"] if found else None) == platform


def test_images_on_a_site_builder_are_not_links():
    html = '<img src="https://cdn.acme.weebly.com/logo.png"><p>Monthly update</p>'
    _, out, _ = analyse(make([("From", "a@acme.example")] + BASE, body="x", html=html))
    assert "URL-017" not in ids(out)


# --------------------------------------------------------------------------------------------- CNT-013
@pytest.mark.parametrize("text,hit", [
    ("There's a new message for you on your dashboard", True),
    ("You have a new voicemail", True),
    ("A secure document is waiting for you", True),
    ("Alex sent you a message about the budget review", False),
    ("We sent the document to your manager yesterday.", False),
])
def test_vague_waiting_lure(text, hit):
    _, out, _ = analyse(make([("From", "a@x.example"), ("To", "me@corp.example"), ("Subject", "Hello")], body=text))
    assert ("CNT-013" in ids(out)) == hit


# --------------------------------------------------------------------------------------------- legitimate counterparts
@pytest.mark.parametrize("raw", [
    # a small organisation whose events mailbox is a webmail address, linking to its own site
    make([("From", "Riverside Choir <news@riversidechoir.example>"), ("Reply-To", "riversidechoir@gmail.com")] + BASE,
         body="Rehearsal moves to Thursday. Details on https://riversidechoir.example/events"),
    # a real notification: says who wrote, links to the service's own domain
    make([("From", "Social <notify@social.example>")] + BASE,
         body="You have a new message from Alex Example. Read it at https://social.example/messages/123"),
    # a small business site on a builder, no sender anomaly
    make([("From", "Bakery <hello@bakery.example>")] + BASE,
         body="Our new menu is online: https://smallbakery.wixsite.com/menu"),
])
def test_legitimate_counterparts_stay_below_high(raw):
    """Note: these share the lure-like subject line on purpose; it must not be enough on its own."""
    assessment, _ = score(raw)
    assert assessment["risk_band"] in ("low", "medium")


# --------------------------------------------------------------------------------------------- lookups
def _report_for(raw, settings, repo):
    from engine.pipeline import analyze_eml
    return repo.get_by_reference(analyze_eml(raw, "x.eml", settings, repo).reference)


def test_plan_skips_webmail_domains_and_brand_home_pages_but_keeps_real_targets(settings, repo):
    from config.user_config import UserConfig
    from integrations.manager import build_plan
    from integrations.otx import OTX
    from integrations.virustotal import VirusTotal
    report = _report_for(lure(), settings, repo)
    plan = build_plan(report, UserConfig(), {"otx": OTX("k" * 64), "virustotal": VirusTotal("k" * 64)}, send_urls=True)
    sent = {(i.indicator_type, i.indicator) for i in plan.items}
    skipped = {s["indicator"]: s["reason"] for s in plan.skipped}
    assert ("domain", "hotmail.com") not in sent and "free webmail provider" in skipped["hotmail.com"]
    assert ("url", "https://facebook.com/") not in sent
    assert any("home page of a well-known brand" in r for r in skipped.values())
    assert ("url", "https://collabwidgets.unicornplatform.page/") in sent          # the real target is still checked


def test_a_brand_page_deeper_than_the_home_page_is_still_looked_up(settings, repo):
    from config.user_config import UserConfig
    from integrations.manager import build_plan
    from integrations.virustotal import VirusTotal
    report = _report_for(lure(link="https://facebook.com/groups/fake-support/posts/1"), settings, repo)
    plan = build_plan(report, UserConfig(), {"virustotal": VirusTotal("k" * 64)}, send_urls=True)
    assert ("url", "https://facebook.com/groups/fake-support/posts/1") in {(i.indicator_type, i.indicator) for i in plan.items}


@pytest.mark.parametrize("count,verdict", [(0, "unknown"), (1, "unknown"), (2, "suspicious"), (12, "suspicious")])
def test_one_otx_pulse_is_too_few_to_call_a_domain_suspicious(count, verdict):
    from integrations.otx import OTX
    from tests.fakes import http
    h, _ = http(FakeResponse(200, {"indicator": "x", "pulse_info": {"count": count, "pulses": []}}))
    assert OTX("k" * 64, http=h).lookup("domain", "acmelocks.example").verdict == verdict


def test_background_lookups_always_use_the_current_scoring_code():
    """The app reloads changed modules; the worker must look reassess() up per job, not keep the start-up version."""
    import jobs.worker as worker
    assert not hasattr(worker, "reassess")
    assert 'importlib.import_module("engine.enrichment").reassess(' in open(worker.__file__).read()
