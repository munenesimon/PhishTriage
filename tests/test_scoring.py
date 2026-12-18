import copy

import pytest

from engine.context import load_rules
from engine.correlation import assess, correlation_findings, provider_conflicts
from engine.email_parser import parse_eml
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.risk_scoring import band_for, score
from tests import samples

RULES = load_rules()


def F(rule, cat, sev, group=None, status=EvidenceStatus.VERIFIED, ref="x", **ev):
    return Finding(rule, cat, sev, rule, "why", ref, status, ev, signal_group=group)


def contrib(result, rule):
    return [c for c in result["contributions"] if c["rule_id"] == rule]


def test_same_signal_group_counts_once_plus_small_secondary():
    r = score([F("URL-001", Category.URL, Severity.HIGH, "url:1"), F("URL-002", Category.URL, Severity.MEDIUM, "url:1")], RULES)
    assert contrib(r, "URL-001")[0]["counted_points"] == 25          # full value
    assert contrib(r, "URL-002")[0]["counted_points"] == 3.5         # 14 x 0.25
    assert "secondary signal" in contrib(r, "URL-002")[0]["note"]


def test_independent_groups_add_fully():
    r = score([F("URL-001", Category.URL, Severity.HIGH, "url:1"), F("URL-001", Category.URL, Severity.HIGH, "url:2")], RULES)
    assert r["score"] == 45                                           # 2 x 25, below the url cap of 45


def test_evidence_quality_scales_points():
    v = score([F("AUTH-003", Category.AUTHENTICATION, Severity.MEDIUM)], RULES)["score"]
    u = score([F("AUTH-003", Category.AUTHENTICATION, Severity.MEDIUM, status=EvidenceStatus.UNVERIFIED)], RULES)["score"]
    a = score([F("AUTH-003", Category.AUTHENTICATION, Severity.MEDIUM, status=EvidenceStatus.UNAVAILABLE)], RULES)["score"]
    assert (v, u, a) == (12, 6, 0)


def test_missing_evidence_never_adds_risk():
    r = score([F("AUTH-002", Category.AUTHENTICATION, Severity.INFO, status=EvidenceStatus.UNAVAILABLE)], RULES)
    assert r["score"] == 0


def test_category_and_total_caps():
    many = [F(f"CNT-00{i}", Category.CONTENT, Severity.MEDIUM, f"g{i}") for i in (1, 2, 5, 6)]   # 14+14+14+12 = 54
    r = score(many, RULES)
    assert r["category_scores"]["content"] == {"raw": 54, "capped": 25}
    assert any("content capped at 25" in c for c in r["caps_applied"])
    huge = [F("URL-001", Category.URL, Severity.HIGH, f"u{i}") for i in range(10)] + \
           [F("ATT-001", Category.ATTACHMENT, Severity.HIGH, f"a{i}") for i in range(10)] + \
           [F("LKD-002", Category.DOMAIN, Severity.HIGH, f"d{i}") for i in range(10)]
    assert score(huge, RULES)["score"] == 100


@pytest.mark.parametrize("pts,band", [(0, "low"), (14, "low"), (15, "medium"), (39, "medium"), (40, "high"), (100, "high")])
def test_band_thresholds(pts, band):
    assert band_for(pts, RULES) == band


def test_provider_quality_and_staleness_scale_points():
    fresh = F("TI-001", Category.PROVIDER, Severity.HIGH, provider="abuseipdb")
    weak = F("TI-001", Category.PROVIDER, Severity.HIGH, provider="otx")
    stale = F("TI-001", Category.PROVIDER, Severity.HIGH, provider="abuseipdb", stale=True)
    assert score([fresh], RULES)["score"] == 25
    assert score([weak], RULES)["score"] == 15          # source quality 0.6
    assert score([stale], RULES)["score"] == 12 or score([stale], RULES)["score"] == 13


def test_every_point_is_explained():
    p = parse_eml(samples.html_phish())
    fs = [F("URL-001", Category.URL, Severity.HIGH, "url:1"), F("SND-001", Category.SENDER, Severity.MEDIUM, "s")]
    a, _ = assess(p, fs, RULES)
    total_by_cat = {}
    for c in a["contributions"]:
        assert c["rule_id"] and "counted_points" in c and "weight" in c
        total_by_cat[c["category"]] = total_by_cat.get(c["category"], 0) + c["counted_points"]
    for cat, v in a["category_scores"].items():
        assert round(total_by_cat[cat], 2) == v["raw"]


# --------------------------------------------------------------- correlation
def test_correlation_bonus_requires_verified_evidence():
    req = F("CNT-002", Category.CONTENT, Severity.MEDIUM)
    anomaly = F("SND-001", Category.SENDER, Severity.MEDIUM)
    assert [f.rule_id for f in correlation_findings([req, anomaly], RULES)] == ["COR-001"]
    forged = F("SND-001", Category.SENDER, Severity.MEDIUM, status=EvidenceStatus.UNVERIFIED)
    assert correlation_findings([req, forged], RULES) == []
    assert correlation_findings([req], RULES) == []


def test_correlation_findings_are_not_duplicated_on_reassessment():
    p = parse_eml(samples.html_phish())
    fs = [F("CNT-002", Category.CONTENT, Severity.MEDIUM), F("SND-001", Category.SENDER, Severity.MEDIUM)]
    a1, out1 = assess(p, fs, RULES)
    a2, out2 = assess(p, out1, RULES)
    assert a1["risk_score"] == a2["risk_score"]
    assert [f.rule_id for f in out2].count("COR-001") == 1


def test_provider_conflicts_are_preserved_and_lower_confidence():
    obs = [{"provider": "a", "indicator": "198.51.100.9", "indicator_type": "ip", "verdict": "malicious"},
           {"provider": "b", "indicator": "198.51.100.9", "indicator_type": "ip", "verdict": "clean"}]
    assert [f.rule_id for f in provider_conflicts(obs)] == ["TI-003"]
    p = parse_eml(samples.html_phish())
    _, fs = assess(p, [F("URL-001", Category.URL, Severity.HIGH, "u")], RULES)
    with_c, _ = assess(p, fs, RULES, observations=obs)
    without, _ = assess(p, fs, RULES, observations=obs[:1])
    assert any("conflicting" in r for r in with_c["confidence_reasons"])
    order = {"low": 0, "medium": 1, "high": 2}
    assert order[with_c["confidence"]] <= order[without["confidence"]]


# ------------------------------------------------------ inconclusive / safety
def test_incomplete_parse_with_low_score_is_inconclusive_never_low():
    from config.settings import Limits
    p = parse_eml(samples.many_attachments(8), Limits(max_attachments=3))
    a, _ = assess(p, [], RULES)
    assert p.incomplete and a["risk_band"] == "inconclusive" and a["confidence"] == "low"
    assert any("unknown" in x.lower() for x in a["recommended_actions"])


def test_clean_looking_message_is_low_risk_but_never_called_safe():
    p = parse_eml(samples.simple_plain())
    a, _ = assess(p, [], RULES)
    assert a["risk_band"] == "low"
    text = (a["rationale"] + " ".join(a["recommended_actions"])).lower()
    assert "neither is proof that the message is malicious or safe" in text and "not evidence that a message is safe" in text


def test_rules_file_is_complete_and_valid():
    for rule, w in RULES["weights"].items():
        assert isinstance(w, (int, dict)), rule
    assert set(RULES["scoring"]["bands"]) == {"medium", "high"}
    assert RULES["scoring"]["bands"]["medium"] < RULES["scoring"]["bands"]["high"]
    for cat in ("sender", "authentication", "content", "url", "attachment", "domain", "provider", "correlation"):
        assert cat in RULES["scoring"]["category_caps"]


def _f(rule, cat=Category.CONTENT):
    return Finding(rule, cat, Severity.MEDIUM, "t", "r", "body", EvidenceStatus.VERIFIED)


def test_extortion_gets_specific_advice_and_only_extortion_does():
    from engine.correlation import recommended_actions
    ext = " ".join(recommended_actions("high", [_f("CNT-009")], False))
    assert "do not pay, reply or engage" in ext and "evidence" in ext and "multi-factor" in ext
    assert "do not pay, reply" not in " ".join(recommended_actions("high", [_f("CNT-002")], False))


def test_app_version_is_not_older_than_the_rules_line():
    import json
    from pathlib import Path
    from config.settings import APP_VERSION
    rules = json.loads((Path(__file__).resolve().parent.parent / "config" / "scoring_rules.json").read_text())["version"]
    major_minor = lambda v: tuple(int(x) for x in v.split("-")[0].split(".")[:2])
    assert major_minor(APP_VERSION) >= major_minor(rules)
