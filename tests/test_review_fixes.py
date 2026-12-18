"""Fixes from the external review: saturated scores, independent corroboration, provider freshness."""
from datetime import datetime, timezone

from engine.correlation import _confidence, EVIDENCE_FAMILY
from engine.risk_scoring import score_text
from integrations.findings import freshness_summary, result_age


def test_saturated_score_shows_the_uncapped_total():
    assert score_text({"risk_score": 100, "uncapped_score": 131.5}) == "Score 100/100 (capped; 131.5 points before caps)"
    assert score_text({"risk_score": 40, "uncapped_score": 40.2}) == "Score 40/100"
    assert score_text({"risk_score": 55}) == "Score 55/100"          # reports saved before this change


class _P:
    incomplete = False


def _conf(contribs):
    scored = {"contributions": contribs}
    return _confidence(_P(), [], scored, "high", {}, [], False)


def c(cat, status="verified", pts=12):
    return {"category": cat, "counted_points": pts, "weight": pts, "evidence_status": status}


def test_sender_and_authentication_count_as_one_source():
    _, reasons = _conf([c("sender"), c("authentication")])
    assert not any("corroborated" in r for r in reasons)


def test_three_independent_sources_are_needed_for_the_top_bonus():
    _, reasons = _conf([c("sender"), c("authentication"), c("content"), c("attachment")])
    line = next(r for r in reasons if "corroborated" in r)
    assert line.startswith("+2") and "3 independent" in line


def test_unverified_evidence_never_counts_as_corroboration():
    _, reasons = _conf([c("sender", "unverified"), c("content", "unverified"), c("attachment", "unverified")])
    assert not any("corroborated" in r for r in reasons)
    assert not any("directly observed, verified" in r for r in reasons)


def test_every_category_has_an_evidence_family():
    from engine.findings import Category
    assert {x.value for x in Category} - {"correlation"} <= set(EVIDENCE_FAMILY)


def test_result_age_and_freshness_summary():
    now = datetime(2026, 12, 18, 16, 15, tzinfo=timezone.utc)
    assert result_age("2026-12-18T09:01:00+00:00", now) == "7h 14m"
    assert result_age("garbage", now) == ""
    res = [{"cache_status": "cache", "checked_at": "2026-12-18T09:01:00+00:00"},
           {"cache_status": "live", "checked_at": "2026-12-18T16:14:00+00:00"}]
    assert freshness_summary(res, now) == "1 live, 1 from cache (oldest checked 7h 14m earlier)"
    assert freshness_summary(res, "2026-12-18T16:15:00+00:00").endswith("7h 14m earlier)")
