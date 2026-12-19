import json
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from config.settings import Settings
from config.user_config import UserConfig, save_user_config
from database.repository import Repository
from engine.enrichment import reassess
from engine.pipeline import analyze_eml
from integrations.base import (
    InvalidKeyError, Observation, ProviderServerError, ProviderTimeout, RateLimitedError, RejectedIndicator,
)
from integrations.manager import EnrichmentManager, EnrichmentPlan, PlanItem, build_plan
from jobs.worker import EnrichmentWorker, get_worker
from tests.builders import make
from tests.fakes import ScriptedProvider

HASH = None


def make_inv(settings, repo, extra_body="", attachments=True):
    raw = make([("From", "Billing <a@evil.example>"), ("To", "victim@corp.example"), ("Reply-To", "r@other.example"),
                ("Subject", "Invoice"),
                ("Received", "from x (x [8.8.4.4]) by mx.corp.example; Mon, 30 Nov 2026 09:00:00 +0000"),
                ("Received", "from y (y [10.0.0.5]) by x; Mon, 30 Nov 2026 08:59:00 +0000")],
               body="See https://login.evil.example/a?token=SECRET and https://www.paypal.com/x " + extra_body,
               attachments=[(b"MZ\x90payload", "application", "octet-stream", "inv.exe")] if attachments else ())
    return analyze_eml(raw, "x.eml", settings, repo)


def report(repo, res):
    return repo.get_by_reference(res.reference)


@pytest.fixture()
def inv(settings, repo):
    return make_inv(settings, repo)


# ------------------------------------------------------------------- plan
def test_plan_contains_only_what_policy_allows(settings, repo, inv):
    prov = {"scripted": ScriptedProvider()}
    plan = build_plan(report(repo, inv), UserConfig(own_domains=["other.example"]), prov)
    sent = {(i.indicator_type, i.indicator) for i in plan.items}
    assert ("ip", "8.8.4.4") in sent
    assert ("domain", "evil.example") in sent                      # registrable domain, NOT login.evil.example
    assert ("file_hash", inv.parsed.attachments[0].sha256) in sent
    assert not any(t == "url" for t, _ in sent)                    # URLs are off by default
    assert not any("corp.example" in v for _, v in sent)           # recipient/receiver org never sent
    assert ("domain", "other.example") not in sent                 # user's own domain never sent
    assert ("ip", "10.0.0.5") not in sent
    reasons = {(s["indicator"], s["reason"]) for s in plan.skipped}
    assert ("10.0.0.5", "non-public address (never sent)") in reasons
    assert ("other.example", "your own domain (never sent)") in reasons
    assert ("paypal.com", "well-known brand domain (a lookup would not help)") in reasons
    assert any(s["type"] == "url" and "not approved" in s["reason"] for s in plan.skipped)


def test_urls_only_with_explicit_approval(settings, repo, inv):
    plan = build_plan(report(repo, inv), UserConfig(), {"s": ScriptedProvider(name="s")}, send_urls=True)
    urls = {i.indicator for i in plan.items if i.indicator_type == "url"}
    assert "https://login.evil.example/a?token=SECRET" in urls and plan.send_urls


def test_providers_only_receive_types_they_support(settings, repo, inv):
    ip_only = ScriptedProvider(name="ipsvc", types={"ip"})
    plan = build_plan(report(repo, inv), UserConfig(), {"ipsvc": ip_only})
    assert {i.indicator_type for i in plan.items} == {"ip"}
    assert any("no enabled provider handles domain" in s["reason"] for s in plan.skipped)


def test_empty_attachments_and_item_cap_and_disclosure(settings, repo, inv):
    plan = build_plan(report(repo, inv), UserConfig(), {"s": ScriptedProvider(name="s")}, max_items=2)
    assert len(plan.items) == 2 and any("limit of 2" in s["reason"] for s in plan.skipped)
    d = build_plan(report(repo, inv), UserConfig(), {"s": ScriptedProvider(name="s")}).disclosure()
    assert set(d) == {"s"} and ("ip", "8.8.4.4") in d["s"]
    assert EnrichmentPlan.from_dict(plan.to_dict()).items == plan.items


def test_no_providers_means_nothing_planned(settings, repo, inv):
    plan = build_plan(report(repo, inv), UserConfig(), {})
    assert plan.items == [] and plan.skipped


# ----------------------------------------------------------------- manager
def items(*pairs, provider="scripted"):
    return [PlanItem(provider, t, v) for t, v in pairs]


def run(repo, providers, its, **kw):
    return EnrichmentManager(repo, providers, {"ip": 12, "domain": 24, "url": 24, "file_hash": 168}).run(its, **kw)


def test_cache_is_used_within_ttl_and_keeps_original_timestamp(repo):
    p = ScriptedProvider({"8.8.4.4": "malicious"})
    first = run(repo, {"scripted": p}, items(("ip", "8.8.4.4")))
    second = run(repo, {"scripted": p}, items(("ip", "8.8.4.4")))
    assert len(p.calls) == 1
    a, b = first.observations[0], second.observations[0]
    assert (a["cache_status"], b["cache_status"]) == ("live", "cache") and a["checked_at"] == b["checked_at"]
    assert second.summary["cache_hits"] == 1 and first.summary["live"] == 1


def test_stale_cache_is_refreshed(repo):
    p = ScriptedProvider({"8.8.4.4": "malicious"})
    old = Observation("scripted", "8.8.4.4", "ip", "clean").to_dict()
    repo.cache_put("scripted", "ip", "8.8.4.4", old, checked_at=datetime.now(timezone.utc) - timedelta(hours=13))   # ip TTL 12h
    out = run(repo, {"scripted": p}, items(("ip", "8.8.4.4")))
    assert p.calls and out.observations[0]["verdict"] == "malicious"
    fresh = repo.cache_get("scripted", "ip", "8.8.4.4", 12)
    assert fresh["verdict"] == "malicious"


def test_errors_are_never_cached_but_unknown_is(repo):
    p = ScriptedProvider({"a.example": ProviderTimeout("slow"), "b.example": "unknown"})
    run(repo, {"scripted": p}, items(("domain", "a.example"), ("domain", "b.example")))
    assert repo.cache_get("scripted", "domain", "a.example", 24) is None
    assert repo.cache_get("scripted", "domain", "b.example", 24)["verdict"] == "unknown"


def test_rate_limit_halts_only_that_provider_for_the_job(repo):
    a = ScriptedProvider({"1.1.1.1": RateLimitedError("slow", 60)}, name="a", default="unknown")
    b = ScriptedProvider(name="b", default="suspicious")
    its = [PlanItem("a", "ip", "1.1.1.1"), PlanItem("a", "ip", "8.8.8.8"), PlanItem("b", "ip", "1.1.1.1"), PlanItem("b", "ip", "8.8.8.8")]
    out = run(repo, {"a": a, "b": b}, its)
    assert a.calls == [("ip", "1.1.1.1")]                         # second lookup never attempted
    assert len(b.calls) == 2                                       # unaffected provider kept going
    obs = out.observations
    assert obs[0]["error"]["code"] == "rate_limited" and "Skipped" in obs[1]["error"]["message"]
    assert out.summary["halted"] == {"a": "rate limited"}


def test_invalid_key_halts_provider(repo):
    p = ScriptedProvider(default=InvalidKeyError("bad"))
    out = run(repo, {"scripted": p}, items(("ip", "1.1.1.1"), ("ip", "8.8.8.8")))
    assert len(p.calls) == 1 and out.summary["halted"] == {"scripted": "API key rejected"}


def test_repeated_failures_trip_the_breaker_and_success_resets_it(repo):
    boom = ProviderServerError("500")
    p = ScriptedProvider({"1": boom, "2": boom, "3": "unknown", "4": boom, "5": boom, "6": boom, "7": "unknown"})
    out = run(repo, {"scripted": p}, items(*[("domain", str(i)) for i in range(1, 8)]))
    assert [c[1] for c in p.calls] == ["1", "2", "3", "4", "5", "6"]      # 3 in a row after the reset -> halted before 7
    assert out.summary["halted"] == {"scripted": "repeated failures"}


def test_rejected_indicator_does_not_halt(repo):
    p = ScriptedProvider({"x": RejectedIndicator("no")}, default="unknown")
    out = run(repo, {"scripted": p}, items(("ip", "x"), ("ip", "1.1.1.1"), ("ip", "8.8.8.8")))
    assert len(p.calls) == 3 and not out.summary["halted"]


def test_unexpected_provider_bug_is_contained_and_not_leaked(repo):
    p = ScriptedProvider({"1.1.1.1": RuntimeError("apikey=SUPERSECRET exploded")}, default="unknown")
    out = run(repo, {"scripted": p}, items(("ip", "1.1.1.1"), ("ip", "8.8.8.8")))
    assert out.observations[0]["verdict"] == "error" and "SUPERSECRET" not in json.dumps(out.observations)
    assert len(p.calls) == 2


def test_cancel_and_progress(repo):
    p = ScriptedProvider(default="unknown")
    seen, flag = [], {"n": 0}

    def cancelled():
        flag["n"] += 1
        return flag["n"] > 2
    out = run(repo, {"scripted": p}, items(*[("ip", f"8.8.8.{i}") for i in range(1, 6)]),
              progress=lambda d, t: seen.append((d, t)), cancelled=cancelled)
    assert len(p.calls) == 2 and out.summary["cancelled"] and seen == [(1, 5), (2, 5)]


def test_unknown_provider_in_plan_is_an_error_not_a_crash(repo):
    out = run(repo, {}, items(("ip", "8.8.8.8"), provider="ghost"))
    assert out.observations[0]["verdict"] == "error"


# -------------------------------------------------- re-scoring with results
def enrich(settings, repo, inv_res, observations):
    repo.save_observations(inv_res.investigation_id, [o if isinstance(o, dict) else o.to_dict() for o in observations])
    return reassess(repo, settings, inv_res.investigation_id)


def ob(provider, itype, ind, verdict, **kw):
    return Observation(provider, ind, itype, verdict, **kw)


def test_malicious_result_raises_score_and_is_explained(settings, repo, inv):
    before = report(repo, inv)["assessment"]
    a = enrich(settings, repo, inv, [ob("abuseipdb", "ip", "8.8.4.4", "malicious", detections=40, confidence=100.0)])
    assert a["risk_score"] > before["risk_score"] and a["risk_band"] == "high"
    r = report(repo, inv)
    ti = [f for f in r["findings"] if f["rule_id"] == "TI-001"]
    assert len(ti) == 1 and ti[0]["evidence"]["provider"] == "abuseipdb" and "100/100" in ti[0]["rationale"]
    assert r["provider_results"][0]["verdict"] == "malicious"
    assert any(c["rule_id"] == "TI-001" for c in a["contributions"])
    assert any("strong verdict" in x for x in a["confidence_reasons"])
    on_disk = json.loads(inv.json_report_path.read_text())
    assert on_disk["assessment"]["risk_score"] == a["risk_score"]           # JSON file kept in sync


def test_unknown_clean_and_error_results_never_change_the_score(settings, repo, inv):
    before = report(repo, inv)["assessment"]["risk_score"]
    obs = [ob("abuseipdb", "ip", "8.8.4.4", "unknown"), ob("otx", "domain", "evil.example", "clean"),
           Observation.error_for("otx", "x", "domain", ProviderTimeout("t"))]
    a = enrich(settings, repo, inv, obs)
    assert a["risk_score"] == before
    assert len(report(repo, inv)["provider_results"]) == 3                  # but all are shown to the analyst


def test_same_indicator_from_two_providers_is_not_double_counted(settings, repo, inv):
    one = enrich(settings, repo, inv, [ob("abuseipdb", "ip", "8.8.4.4", "malicious", confidence=90.0)])
    two = enrich(settings, repo, inv, [ob("abuseipdb", "ip", "8.8.4.4", "malicious", confidence=90.0),
                                        ob("otx", "ip", "8.8.4.4", "suspicious", detections=3)])
    ti = [c for c in two["contributions"] if c["rule_id"].startswith("TI-")]
    assert sum(c["counted_points"] for c in ti) < 25 + 10               # far less than the naive sum
    assert two["risk_score"] - one["risk_score"] <= 3


def test_provider_quality_weighting(settings, repo, inv):
    a = enrich(settings, repo, inv, [ob("otx", "domain", "evil.example", "suspicious", detections=2)])
    c = [x for x in a["contributions"] if x["rule_id"] == "TI-002"][0]
    assert c["counted_points"] == 6.0 and "otx" in c["note"]              # 10 x 0.6


def test_conflicting_providers_stay_visible_and_lower_confidence(settings, repo, inv):
    a = enrich(settings, repo, inv, [ob("abuseipdb", "ip", "8.8.4.4", "malicious", confidence=90.0),
                                      ob("otx", "ip", "8.8.4.4", "clean")])
    r = report(repo, inv)
    assert any(f["rule_id"] == "TI-003" for f in r["findings"])
    assert any("conflicting" in x for x in a["confidence_reasons"])
    assert {o["verdict"] for o in r["provider_results"]} == {"malicious", "clean"}   # nothing averaged away


def test_rerun_replaces_old_results_without_duplicates(settings, repo, inv):
    enrich(settings, repo, inv, [ob("otx", "domain", "evil.example", "suspicious", detections=1)])
    a = enrich(settings, repo, inv, [ob("otx", "domain", "evil.example", "unknown")])
    r = report(repo, inv)
    assert not [f for f in r["findings"] if f["rule_id"].startswith("TI-")]
    assert len(r["provider_results"]) == 1 and r["provider_results"][0]["verdict"] == "unknown"
    base = analyze_eml(make([("From", "Billing <a@evil.example>")], body="x"), "b.eml", settings, repo)   # sanity: other investigations unaffected
    assert repo.get_observations(base.investigation_id) == []
    with repo.sessions() as s:
        from database.models import Finding
        n = s.query(Finding).filter(Finding.investigation_id == inv.investigation_id, Finding.rule_id.like("TI-%")).count()
    assert n == 0


def test_local_findings_survive_reassessment(settings, repo, inv):
    local_before = sorted(f["rule_id"] for f in report(repo, inv)["findings"] if not f["rule_id"].startswith(("COR-",)))
    enrich(settings, repo, inv, [ob("abuseipdb", "ip", "8.8.4.4", "malicious", confidence=90.0)])
    after = sorted(f["rule_id"] for f in report(repo, inv)["findings"] if not f["rule_id"].startswith(("COR-", "TI-")))
    assert after == [r for r in local_before if not r.startswith("TI-")]


def test_total_provider_outage_leaves_the_local_assessment_untouched(settings, repo, inv):
    before = report(repo, inv)["assessment"]
    down = ScriptedProvider(default=ProviderServerError("down"))
    out = run(repo, {"scripted": down}, items(("ip", "8.8.4.4"), ("domain", "evil.example")))
    a = enrich(settings, repo, inv, out.observations)
    assert (a["risk_score"], a["risk_band"]) == (before["risk_score"], before["risk_band"])
    assert all(o["verdict"] == "error" for o in report(repo, inv)["provider_results"])


# ----------------------------------------------------------------- jobs repo
def plan_dict(*pairs):
    return {"items": [{"provider": "scripted", "indicator_type": t, "indicator": v} for t, v in pairs], "skipped": [], "send_urls": False}


def test_job_lifecycle_and_single_active_job(repo, inv):
    jid = repo.create_job(inv.investigation_id, plan_dict(("ip", "8.8.4.4")))
    with pytest.raises(ValueError, match="already"):
        repo.create_job(inv.investigation_id, plan_dict(("ip", "8.8.4.4")))
    job = repo.claim_next_job()
    assert job["id"] == jid and job["attempts"] == 1 and repo.get_job(jid)["status"] == "running"
    assert repo.claim_next_job() is None
    repo.update_progress(jid, 1, 1)
    repo.finish_job(jid, "completed", {"x": 1})
    j = repo.latest_job(inv.investigation_id)
    assert j["status"] == "completed" and j["progress_done"] == 1 and j["summary"] == {"x": 1} and j["finished_at"]
    repo.create_job(inv.investigation_id, plan_dict())           # a new job is allowed once the last one finished
    with pytest.raises(KeyError):
        repo.create_job(99999, plan_dict())


def test_claim_is_atomic_under_concurrency(settings, repo):
    ids = [analyze_eml(make([("From", f"a{i}@example.com")], body="x"), f"{i}.eml", settings, repo).investigation_id for i in range(8)]
    for i in ids:
        repo.create_job(i, plan_dict())
    claimed, lock = [], threading.Lock()

    def grab():
        while (j := repo.claim_next_job()) is not None:
            with lock:
                claimed.append(j["id"])
    threads = [threading.Thread(target=grab) for _ in range(6)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert sorted(claimed) == sorted(set(claimed)) and len(claimed) == 8          # each job exactly once


def test_interrupted_jobs_are_requeued_then_failed_after_retries(repo, inv):
    jid = repo.create_job(inv.investigation_id, plan_dict(("ip", "8.8.4.4")))
    repo.claim_next_job()
    assert repo.recover_interrupted_jobs() == (1, 0) and repo.get_job(jid)["status"] == "pending"
    repo.claim_next_job(); repo.recover_interrupted_jobs()
    repo.claim_next_job()                                         # third attempt
    assert repo.recover_interrupted_jobs() == (0, 1)
    j = repo.get_job(jid)
    assert j["status"] == "failed" and "Interrupted" in j["error"]


def test_cancel_pending_and_running(repo, settings, inv):
    jid = repo.create_job(inv.investigation_id, plan_dict())
    repo.request_cancel(jid)
    assert repo.get_job(jid)["status"] == "cancelled"
    jid2 = repo.create_job(inv.investigation_id, plan_dict())
    repo.claim_next_job(); repo.request_cancel(jid2)
    assert repo.is_cancel_requested(jid2) and repo.get_job(jid2)["status"] == "running"


def test_deleting_an_investigation_removes_its_jobs_and_observations(repo, settings, inv):
    repo.create_job(inv.investigation_id, plan_dict())
    repo.save_observations(inv.investigation_id, [ob("otx", "ip", "8.8.4.4", "unknown").to_dict()])
    repo.cache_put("otx", "ip", "8.8.4.4", {"x": 1})
    repo.delete([inv.reference])
    assert repo.latest_job(inv.investigation_id) is None and repo.get_observations(inv.investigation_id) == []
    assert repo.cache_get("otx", "ip", "8.8.4.4", 24) == {"x": 1}          # cache is shared; cleared separately
    repo.delete_all()
    assert repo.cache_get("otx", "ip", "8.8.4.4", 24) is None              # delete-all also clears the cache


def test_url_cache_keys_are_hashed(repo):
    repo.cache_put("otx", "url", "http://x.example/?t=SECRETTOKEN", {"v": 1})
    with repo.sessions() as s:
        from database.models import ProviderCache
        key = s.query(ProviderCache).one().indicator_key
    assert "SECRETTOKEN" not in key and len(key) == 64


# -------------------------------------------------------------------- worker
def factory_for(providers):
    return lambda user: (providers, {})


def test_worker_runs_a_job_end_to_end(settings, repo, inv):
    p = ScriptedProvider({"8.8.4.4": Observation("scripted", "8.8.4.4", "ip", "malicious", detections=9, confidence=95.0)}, default="unknown")
    plan = build_plan(report(repo, inv), UserConfig(), {"scripted": p})
    jid = repo.create_job(inv.investigation_id, plan.to_dict())
    w = EnrichmentWorker(settings, repo, factory_for({"scripted": p}))
    assert w.process_one() is True and w.process_one() is False
    j = repo.get_job(jid)
    assert j["status"] == "completed" and j["progress_done"] == j["progress_total"] == len(plan.items)
    r = report(repo, inv)
    assert r["assessment"]["risk_band"] == "high" and any(f["rule_id"] == "TI-001" for f in r["findings"])
    assert j["summary"]["verdicts"]["malicious"] == 1


@pytest.mark.parametrize("behaviour,status", [
    (lambda: ProviderServerError("x"), "failed"),
    (None, "completed"),
])
def test_worker_job_status(settings, repo, inv, behaviour, status):
    p = ScriptedProvider(default=behaviour() if behaviour else "unknown")
    plan = build_plan(report(repo, inv), UserConfig(), {"scripted": p})
    jid = repo.create_job(inv.investigation_id, plan.to_dict())
    EnrichmentWorker(settings, repo, factory_for({"scripted": p})).process_one()
    assert repo.get_job(jid)["status"] == status


def test_partial_status_when_some_lookups_fail(settings, repo, inv):
    p = ScriptedProvider({"8.8.4.4": ProviderTimeout("t")}, default="unknown")
    plan = build_plan(report(repo, inv), UserConfig(), {"scripted": p})
    jid = repo.create_job(inv.investigation_id, plan.to_dict())
    EnrichmentWorker(settings, repo, factory_for({"scripted": p})).process_one()
    assert repo.get_job(jid)["status"] == "partial"


def test_factory_crash_fails_the_job_without_leaking(settings, repo, inv):
    jid = repo.create_job(inv.investigation_id, plan_dict(("ip", "8.8.4.4")))

    def bad_factory(user):
        raise RuntimeError("keyring exploded apikey=TOPSECRET99")
    w = EnrichmentWorker(settings, repo, bad_factory)
    assert w.process_one() is True
    j = repo.get_job(jid)
    assert j["status"] == "failed" and "TOPSECRET99" not in j["error"]
    assert report(repo, inv)["assessment"]["status"] == "assessed"          # local analysis intact


def test_investigation_deleted_while_job_runs_does_not_crash_the_worker(settings, repo, inv):
    p = ScriptedProvider(default=lambda: (repo.delete([inv.reference]), "malicious")[1])
    jid = repo.create_job(inv.investigation_id, plan_dict(("ip", "8.8.4.4")))
    w = EnrichmentWorker(settings, repo, factory_for({"scripted": p}))
    assert w.process_one() is True and w.process_one() is False


def test_cancelled_job_keeps_partial_results(settings, repo, inv):
    p = ScriptedProvider(default="suspicious")
    plan = build_plan(report(repo, inv), UserConfig(), {"scripted": p})
    jid = repo.create_job(inv.investigation_id, plan.to_dict())
    orig = repo.is_cancel_requested
    calls = {"n": 0}

    def cancel_after_first(job_id):
        calls["n"] += 1
        return calls["n"] > 1
    repo.is_cancel_requested = cancel_after_first
    EnrichmentWorker(settings, repo, factory_for({"scripted": p})).process_one()
    repo.is_cancel_requested = orig
    assert repo.get_job(jid)["status"] == "cancelled" and len(repo.get_observations(inv.investigation_id)) == 1


def wait_for(fn, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False


def test_background_thread_processes_jobs_and_survives_restart(settings, repo, inv):
    p = ScriptedProvider(default="suspicious")
    plan = build_plan(report(repo, inv), UserConfig(), {"scripted": p})
    jid = repo.create_job(inv.investigation_id, plan.to_dict())
    repo.claim_next_job()                                       # simulate a crash mid-job: left 'running'
    w = EnrichmentWorker(settings, repo, factory_for({"scripted": p}), poll_seconds=0.05)
    w.start()
    try:
        assert wait_for(lambda: repo.get_job(jid)["status"] == "completed")
    finally:
        w.stop()
    assert repo.get_job(jid)["attempts"] == 2 and not w.alive


def test_get_worker_is_a_singleton_per_repository(settings, repo):
    f = factory_for({})
    a = get_worker(settings, repo, f, poll_seconds=0.05)
    b = get_worker(settings, repo, f, poll_seconds=0.05)
    try:
        assert a is b and sum(t.name == "phishtriage-enrichment" for t in threading.enumerate()) >= 1
    finally:
        a.stop()
