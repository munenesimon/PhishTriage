"""Review of report PT-20261220-CE2577 (round 14): reputation results in context, no double counting per site,
auditable caps, filter verdicts shown but not scored, and every score row traceable."""
import pytest

from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.indicator_roles import indicator_classes, role_of, url_class
from engine.risk_scoring import score
from integrations.base import Observation
from integrations.findings import observations_to_findings, site_of
from tests.builders import analyse, load_rules, make
from tests.test_hijacked_sender_lure import lure

BRANDS = {"facebook.com", "linkedin.com"}


def u(url, sources, anchors=(), scheme="https", host=None):
    from urllib.parse import urlsplit
    return {"url": url, "sources": list(sources), "anchor_texts": list(anchors), "scheme": scheme,
            "host": host if host is not None else (urlsplit(url).hostname or "")}


# --------------------------------------------------------------------------------------------- roles
@pytest.mark.parametrize("item,cls", [
    (u("https://pages.example/login", ["html:a"], ["View Message"]), "destination"),
    (u("https://pages.example/login", ["text"]), "destination"),
    (u("https://facebook.com/", ["html:a"], ["Facebook"]), "minor_link"),        # brand home page
    (u("https://shop.example/x", ["html:a"]), "minor_link"),                     # an icon link with no words
    (u("https://video.example/", ["text", "html:a"]), "minor_link"),             # icon in HTML, also in the text copy
    (u("https://cdn.example/logo.png", ["html:img"]), "resource"),
    (u("mailto:a@b.example", ["html:a"], scheme="mailto", host=""), "email"),
])
def test_each_link_gets_a_role(item, cls):
    assert url_class(item, BRANDS) == cls


def _report(settings, repo, raw=None):
    from engine.pipeline import analyze_eml
    res = analyze_eml(raw or lure(), "x.eml", settings, repo)
    return res, repo.get_by_reference(res.reference)


def test_domain_roles_follow_where_the_domain_appears(settings, repo):
    _, report = _report(settings, repo)
    classes = indicator_classes(report, BRANDS)
    assert role_of(classes, "domain", "unicornplatform.page")[0] == "destination"   # the button
    assert role_of(classes, "domain", "unlayer.com")[:3:2] == ("resource", 0.25)    # only images
    assert role_of(classes, "domain", "acmelocks.example")[0] == "sender"
    assert role_of(classes, "domain", "hotmail.com")[0] == "reply_to"
    assert role_of(classes, "domain", "found-in-a-pdf.example")[0] == "other"       # unknown: counted in full


# --------------------------------------------------------------------------------------------- A. one site, one signal
def test_domain_and_url_results_for_the_same_site_share_one_group():
    assert site_of("domain", "unicornplatform.page") == site_of("url", "https://collabwidgets.unicornplatform.page/")
    assert site_of("domain", "a.example") != site_of("domain", "b.example")
    assert site_of("ip", "192.0.2.1") == "ip:192.0.2.1"


def _obs(provider, indicator, itype, verdict, **kw):
    d = Observation(provider, indicator, itype, verdict, **kw).to_dict()
    d.update(checked_at="2026-12-20T09:18:50+00:00", cache_status="live")
    return d


def test_same_site_results_are_not_counted_twice_in_full(settings, repo):
    _, report = _report(settings, repo)
    roles = indicator_classes(report, BRANDS)
    found = observations_to_findings([
        _obs("virustotal", "unicornplatform.page", "domain", "malicious", detections=5),
        _obs("virustotal", "https://collabwidgets.unicornplatform.page/", "url", "suspicious", detections=1)], roles)
    rows = {c["rule_id"]: c for c in score(found, load_rules())["contributions"]}
    assert rows["TI-001"]["counted_points"] == 25
    assert rows["TI-002"]["counted_points"] == 2.5 and "secondary signal in group" in rows["TI-002"]["note"]


# --------------------------------------------------------------------------------------------- B. context
def test_reputation_of_an_image_host_weighs_a_quarter_and_says_why(settings, repo):
    _, report = _report(settings, repo)
    roles = indicator_classes(report, BRANDS)
    f = observations_to_findings([_obs("otx", "unlayer.com", "domain", "suspicious", detections=12)], roles)[0]
    assert f.evidence["role_class"] == "resource" and "image or other resource only" in f.rationale
    row = score([f], load_rules())["contributions"][0]
    assert row["counted_points"] == pytest.approx(10 * 0.6 * 0.25)
    assert "in this message: image or other resource only x0.25" in row["note"]


# --------------------------------------------------------------------------------------------- C. caps per row
def test_caps_are_shared_over_the_rows_and_the_rows_add_up_to_the_score():
    rules = load_rules()
    findings = [Finding("TI-001", Category.PROVIDER, Severity.HIGH, "t", "r", f"domain:d{i}.example", EvidenceStatus.VERIFIED,
                        {"provider": "virustotal"}, signal_group=f"ti:site:d{i}.example") for i in range(3)]
    out = score(findings, rules)
    assert out["score"] == 40 and any("provider capped at 40" in c for c in out["caps_applied"])
    assert sum(c["after_caps"] for c in out["contributions"]) == pytest.approx(40, abs=0.05)
    assert all(c["counted_points"] == 25 and "cap -11.67" in c["note"] for c in out["contributions"])


def test_without_caps_after_caps_equals_counted():
    out = score([Finding("SND-001", Category.SENDER, Severity.MEDIUM, "t", "r", "header:Reply-To",
                         EvidenceStatus.VERIFIED, {})], load_rules())
    c = out["contributions"][0]
    assert c["after_caps"] == c["counted_points"] == 15 and "cap" not in c["note"]


# --------------------------------------------------------------------------------------------- 4.1 filter verdicts
def test_receiving_filter_verdicts_are_shown_but_never_scored():
    from engine.correlation import assess
    raw = make([("X-MS-Exchange-Organization-SCL", "5"),
                ("X-Microsoft-Antispam-Mailbox-Delivery", "ucf:0;jmr:0;ex:0;auth:1;dest:J;RF:JunkEmail;"),
                ("X-Microsoft-Antispam", "BCL:7;ARA:1444111002"),
                ("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "Hi")], body="hello")
    parsed, out, rules = analyse(raw)
    f = next(x for x in out.findings if x.rule_id == "FLT-001")
    assert f.evidence["verdicts"] == ["Microsoft spam confidence level (SCL) 5: spam",
                                      "Microsoft delivered it to the Junk Email folder",
                                      "Microsoft bulk complaint level (BCL) 7"]
    assert f.evidence_status.value == "unverified" and f.evidence["context_only"]
    assessment, _ = assess(parsed, out.findings, rules, out.authentication)
    assert not any(c["rule_id"] == "FLT-001" and c["counted_points"] for c in assessment["contributions"])
    assert not any(r.startswith("-1: some evidence is present but unverified") for r in assessment["confidence_reasons"])


@pytest.mark.parametrize("headers,expected", [
    ([("X-Spam-Flag", "YES"), ("X-Spam-Status", "Yes, score=7.3 required=5.0")], "SpamAssassin-style filter marked it as spam (score 7.3)"),
    ([("X-Forefront-Antispam-Report", "CIP:192.0.2.1;CTRY:;SFV:SPM;CAT:PHSH;")], "Microsoft filter category: phishing"),
    ([("X-MS-Exchange-Organization-SCL", "1")], "SCL) 1: not spam"),
    ([("X-MS-Exchange-Organization-SCL", "-1")], "skipped filtering (trusted sender)"),
])
def test_other_filter_formats(headers, expected):
    from engine.header_analyzer import filter_verdicts
    assert any(expected in line for line in filter_verdicts(headers))


def test_no_filter_headers_no_finding():
    _, out, _ = analyse(make([("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "Hi")], body="hello"))
    assert "FLT-001" not in {f.rule_id for f in out.findings}


# --------------------------------------------------------------------------------------------- 4.2/4.3 in the report
def test_pdf_traces_every_row_and_shows_roles_and_filter_verdicts(settings, repo, tmp_path):
    from pypdf import PdfReader
    from engine.enrichment import reassess
    from reports.pdf_report import build_pdf
    raw = lure().replace(b"MIME-Version", b"X-MS-Exchange-Organization-SCL: 5\r\nMIME-Version", 1)
    res, _ = _report(settings, repo, raw)
    repo.save_observations(res.investigation_id, [
        _obs("virustotal", "unicornplatform.page", "domain", "malicious", detections=5),
        _obs("otx", "unlayer.com", "domain", "suspicious", detections=12)])
    reassess(repo, settings, res.investigation_id)
    report = repo.get_by_reference(res.reference)
    text = " ".join(" ".join(p.extract_text().split()) for p in PdfReader(str(build_pdf(report, tmp_path / "r.pdf"))).pages)
    for needle in ("After caps", "How it was counted", "VirusTotal rates this domain as malicious",
                   "Role in the message", "link the reader is asked to follow ('View Message')",
                   "image or other resource only", "Receiving filter (untrusted)", "(SCL) 5: spam",
                   "a hijacked account passes too"):
        assert needle in text, needle
    assert "hxxps://collabwidgets[.]unicornplatform[.]page" in text and "https://collabwidgets.unicornplatform" not in text
    links = text[text.index("Extracted indicators"):]
    assert links.index("('View Message')") < links.index("image or other resource only")    # sorted by role
