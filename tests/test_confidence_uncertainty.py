"""Confidence must reflect uncertainty: unverified high-severity evidence and weak threat intelligence."""
from engine.correlation import _confidence
from engine.findings import Category, EvidenceStatus, Finding, Severity


class _P:
    incomplete = False


def f(rule, sev, status, cat=Category.SENDER):
    return Finding(rule, cat, sev, "t", "r", "ref", status)


def c(rule, cat, pts, status="verified"):
    return {"rule_id": rule, "category": cat, "counted_points": pts, "weight": pts, "evidence_status": status}


VERIFIED_CONTENT = [c("ATT-002", "attachment", 20), c("CNT-009", "content", 14), c("SND-001", "sender", 15)]


def run(findings, contribs, observations=(), auth=None, rules=None):
    return _confidence(_P(), list(findings), {"contributions": contribs}, "high", auth or {}, list(observations), False, rules)


def test_unverified_high_severity_finding_costs_two_and_is_named():
    level, reasons = run([f("SND-009", Severity.HIGH, EvidenceStatus.UNVERIFIED)],
                         VERIFIED_CONTENT + [c("SND-009", "sender", 10, "unverified")])
    line = next(r for r in reasons if r.startswith("-2"))
    assert "SND-009" in line and "forged" in line and level == "medium"


def test_unverified_note_that_adds_no_points_costs_one():
    _, reasons = run([f("AUTH-001", Severity.INFO, EvidenceStatus.UNVERIFIED, Category.AUTHENTICATION)], VERIFIED_CONTENT)
    assert any(r.startswith("-1: some evidence is present but unverified") for r in reasons)
    assert not any(r.startswith("-2") for r in reasons)


def test_unverified_high_severity_that_scores_nothing_is_only_minus_one():
    _, reasons = run([f("SND-009", Severity.HIGH, EvidenceStatus.UNVERIFIED)], VERIFIED_CONTENT)
    assert not any(r.startswith("-2") for r in reasons)


def obs(verdict, conf):
    return {"provider": "abuseipdb", "indicator": "198.51.100.1", "verdict": verdict, "confidence": conf}


def test_weak_intelligence_is_shown_but_does_not_raise_confidence():
    _, reasons = run([], VERIFIED_CONTENT, [obs("suspicious", 29)])
    assert any(r.startswith("0: external intelligence was weak (best provider confidence 29/100") for r in reasons)
    assert not any(r.startswith("+1: external") for r in reasons)


def test_strong_intelligence_raises_confidence():
    for o in (obs("malicious", None), obs("suspicious", 80), obs("clean", 95)):
        _, reasons = run([], VERIFIED_CONTENT, [o])
        assert any(r.startswith("+1: external intelligence returned a strong verdict") for r in reasons), o


def test_intelligence_threshold_comes_from_the_rules_file():
    _, reasons = run([], VERIFIED_CONTENT, [obs("suspicious", 29)], rules={"confidence": {"min_provider_confidence": 20}})
    assert any(r.startswith("+1: external") for r in reasons)


def test_the_lab_case_reaches_medium_not_high():
    """Mirrors the reported case: verified content from three sources, SND-009 unverified, weak AbuseIPDB result."""
    level, _ = run([f("SND-009", Severity.HIGH, EvidenceStatus.UNVERIFIED),
                    f("AUTH-001", Severity.INFO, EvidenceStatus.UNVERIFIED, Category.AUTHENTICATION)],
                   VERIFIED_CONTENT + [c("SND-009", "sender", 10, "unverified")], [obs("suspicious", 29)])
    assert level == "medium"


def test_verified_delivery_path_restores_high():
    level, _ = run([f("SND-009", Severity.HIGH, EvidenceStatus.VERIFIED)],
                   VERIFIED_CONTENT + [c("SND-009", "sender", 20)], auth={"spf": {"status": "verified"}})
    assert level == "high"


def test_strong_intelligence_does_not_outweigh_a_forgeable_high_severity_finding():
    level, _ = run([f("SND-009", Severity.HIGH, EvidenceStatus.UNVERIFIED)],
                   VERIFIED_CONTENT + [c("SND-009", "sender", 10, "unverified")], [obs("malicious", 90)])
    assert level == "medium"               # +1 +2 +1 -2 = 2; a -1 penalty would wrongly give high
