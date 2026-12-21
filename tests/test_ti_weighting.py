"""Threat-intelligence weighting (off by default): consensus, IP attribution, age. Factors only ever lower weight."""
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from engine.context import load_rules
from engine.findings import Finding
from engine.risk_scoring import score
from integrations.findings import observations_to_findings
from integrations.ti_weighting import age, attribution, consensus, trusted_relay_ips, weigh

NOW = datetime(2026, 12, 21, 6, 0, tzinfo=timezone.utc)
CFG = load_rules()["scoring"]["ti_weighting"] | {"enabled": True}


def vt(mal, sus, engines=92, itype="ip", value="93.99.104.210", hours=0):
    return {"provider": "virustotal", "indicator": value, "indicator_type": itype,
            "verdict": "malicious" if mal >= 2 else "suspicious", "detections": mal, "confidence": None,
            "checked_at": (NOW - timedelta(hours=hours)).isoformat(), "cache_status": "live", "reference": "",
            "details": {"malicious": mal, "suspicious": sus, "engines": engines}}


def abuse(conf, value="93.99.104.210"):
    return {"provider": "abuseipdb", "indicator": value, "indicator_type": "ip", "verdict": "suspicious",
            "detections": 18, "confidence": conf, "checked_at": NOW.isoformat(), "cache_status": "live", "reference": "",
            "details": {}}


def test_switched_off_changes_nothing():
    off = load_rules()["scoring"]["ti_weighting"] | {"enabled": False}
    assert load_rules()["scoring"]["ti_weighting"]["enabled"] is True          # on from rules rc14 (round 26)
    assert weigh(vt(1, 1), "relay", off, set(), NOW) == (1.0, "")


@pytest.mark.parametrize("mal,sus,expect", [(12, 3, 1.0), (5, 0, 1.0), (3, 1, 0.8), (1, 1, 0.5), (0, 2, 0.5)])
def test_virustotal_counts_by_engine_consensus(mal, sus, expect):
    f, note = consensus(vt(mal, sus), CFG)
    assert f == expect and f"{mal} malicious, {sus} suspicious of 92 engines" in note


@pytest.mark.parametrize("conf,expect", [(100, 1.0), (75, 1.0), (60, 0.6), (28, 0.3), (10, 0.0)])
def test_abuseipdb_counts_by_its_own_score(conf, expect):
    assert consensus(abuse(conf), CFG)[0] == expect


def test_ip_only_claimed_by_untrusted_received_headers_counts_half():
    assert attribution(abuse(90), "relay", set(), CFG)[0] == 0.5
    assert attribution(abuse(90), "relay", {"93.99.104.210"}, CFG)[0] == 1.0       # written by your trusted server
    assert attribution(vt(9, 0, itype="domain", value="x.com"), "reply_to", set(), CFG)[0] == 1.0


@pytest.mark.parametrize("hours,expect", [(0, 1.0), (21, 1.0), (69, 0.75), (24 * 20, 0.5), (24 * 60, 0.25)])
def test_older_cached_answers_count_less(hours, expect):
    assert age((NOW - timedelta(hours=hours)).isoformat(), NOW, CFG)[0] == expect


def test_trusted_relay_ips_follow_the_trusted_receiving_system():
    report = {"message": {"messages": [{"headers": [
        {"name": "Received", "value": "from mail-x.google.com (mail-x.google.com [209.85.1.1]) by mx.google.com with ESMTPS"},
        {"name": "Received", "value": "from evil (unknown [93.99.104.210]) by relay.evil.example"}]}],
        "relays": [{"hop": 1, "ip": "209.85.1.1"}, {"hop": 2, "ip": "93.99.104.210"}]}}
    assert trusted_relay_ips(report, ["mx.google.com"]) == {"209.85.1.1"}
    assert trusted_relay_ips(report, []) == set()


def test_the_cocanda_case_adds_far_less_under_the_proposed_weighting():
    """The reviewed investigation: VT pashter.com 0+2 suspicious (21 h old), IP: AbuseIPDB 28/100 and VT 1+1, from
    an untrusted Received hop. Unweighted (before rc14) they added 10 + 10 + 2.5 points; weighted, about 5 + 2.5 + 0.4."""
    on = load_rules()
    rules = copy.deepcopy(on)
    rules["scoring"]["ti_weighting"]["enabled"] = False
    obs = [vt(0, 2, itype="domain", value="pashter.com", hours=21), abuse(28), vt(1, 1)]
    roles = {("domain", "pashter.com"): "reply_to", ("ip", "93.99.104.210"): "relay"}

    def ti_points(r):
        found = observations_to_findings(obs, roles, {"cfg": r["scoring"]["ti_weighting"], "trusted_ips": set(), "at": NOW})
        return sum(c["counted_points"] for c in score(found, r)["contributions"])
    today, proposed = ti_points(rules), ti_points(on)
    assert today == pytest.approx(22.5) and 7 < proposed < 9
    f = observations_to_findings(obs[2:], roles, {"cfg": on["scoring"]["ti_weighting"], "trusted_ips": set(), "at": NOW})[0]
    assert f.evidence["engines_total"] == 92 and f.evidence["engines_malicious"] == 1
    note = score([f], on)["contributions"][0]["note"]
    assert "1 malicious, 1 suspicious of 92 engines" in note and "only claimed by Received headers" in note


def test_saved_run_is_compared_offline(monkeypatch, tmp_path, capsys):
    import tools.enrich_eval as ev
    import tools.ti_compare as tc
    from tests.fakes import ScriptedProvider
    from tests.test_enrich_eval import MISSED
    d = tmp_path / "s"
    d.mkdir()
    (d / "a.eml").write_bytes(MISSED)
    monkeypatch.setattr(ev, "build_providers", lambda user, store: ({"vt": ScriptedProvider(default="malicious", name="vt",
                                                                                                 types={"domain"})}, {}))
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert ev.main([str(d), "--data-dir", str(tmp_path / "ud"), "--save", str(tmp_path / "run.json"), "--all"]) == 0
    saved = json.loads((tmp_path / "run.json").read_text())
    assert saved["messages"] and saved["messages"][0]["observations"]
    capsys.readouterr()
    assert tc.main([str(tmp_path / "run.json"), "--data-dir", str(tmp_path / "ud"), "--csv", str(tmp_path / "c.csv")]) == 0
    out = capsys.readouterr().out
    assert "flagged by provider: vt 1" in out and "lookups unweighted" in out and "lookups weighted" in out
    assert "new evidence:" in out
