"""Compare threat-intelligence weightings offline on saved lookup runs (no new lookups are made).

    python -m tools.ti_compare RUN.json [RUN2.json ...] [--csv out.csv]

RUN.json files come from  python -m tools.enrich_eval <folder> --save RUN.json  (add --all to include messages the
local analysis already flags). For every message it shows the score from local evidence only, with lookups as
scored without weighting, and with the weighting in the rules file (scoring.ti_weighting: consensus, IP attribution,
age; switched on whatever the file says, so a changed weighting can be tried by editing the file). It also counts,
per provider, how often it flagged something, how often several providers agreed, and whether a hit was NEW evidence
(nothing local mentioned that indicator) or CONFIRMED something the local analysis had already found.
"""
from __future__ import annotations

import argparse
import copy
import csv
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from config.user_config import load_user_config
from engine.context import load_rules
from engine.correlation import assess
from engine.enrichment import facts_from_report
from engine.findings import Finding
from engine.watchlist import build_watchlist
from tools.enrich_eval import rescore

FLAG = ("malicious", "suspicious")
MEDIUM_UP = ("medium", "high")


def local_only(report: dict, rules: dict) -> dict:
    local = [Finding.from_dict(f) for f in report["findings"] if not f["rule_id"].startswith(("TI-", "COR-"))]
    return assess(facts_from_report(report), local, rules, report.get("authentication"), [])[0]


def confirms(report: dict, indicator: str) -> bool:
    """Did a local (non-informational) finding already point at this indicator?"""
    needle = indicator.lower()
    for f in report["findings"]:
        if f["rule_id"].startswith(("TI-", "COR-")) or f["severity"] == "info":
            continue
        if needle in (f.get("evidence_ref") or "").lower() or needle in json.dumps(f.get("evidence") or {}).lower():
            return True
    return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--data-dir", type=Path, default=Path("user_data"), help="for your trusted receiving systems")
    ap.add_argument("--csv", type=Path)
    a = ap.parse_args(argv)

    user = load_user_config(a.data_dir)
    brands = {w.domain for w in build_watchlist(user) if w.kind == "brand"}
    current = load_rules()
    current["scoring"].setdefault("ti_weighting", {})["enabled"] = False
    proposed = copy.deepcopy(current)
    proposed["scoring"]["ti_weighting"]["enabled"] = True

    rows = []
    for run_file in a.runs:
        run = json.loads(run_file.read_text(encoding="utf-8"))
        label, at = run.get("label", "?"), datetime.fromisoformat(run["run_at"])
        stats = Counter()
        prov_flag, new_vs_conf = Counter(), Counter()
        alone, without = Counter(), Counter()
        run_providers = sorted({o["provider"] for m in run["messages"] for o in m["observations"]})
        for m in run["messages"]:
            report, obs = m["report"], m["observations"]
            loc = local_only(report, current)
            cur, _ = rescore(report, obs, current, brands, user.trusted_authserv_ids, at)
            new, findings = rescore(report, obs, proposed, brands, user.trusted_authserv_ids, at)
            answered = [o for o in obs if o.get("verdict") != "error"]
            flagged = [o for o in obs if o.get("verdict") in FLAG]
            providers = {o["provider"] for o in flagged}
            stats["messages"] += 1
            stats["with_answer"] += bool(answered)
            stats["flagged_by_any"] += bool(providers)
            stats["flagged_by_several"] += len(providers) >= 2
            for p in providers:
                prov_flag[p] += 1
            for o in flagged:
                new_vs_conf["confirming" if confirms(report, o["indicator"]) else "new"] += 1
            for p in run_providers:    # each provider on its own, and all providers but that one (weighted)
                only, _ = rescore(report, [o for o in obs if o["provider"] == p], proposed, brands,
                                  user.trusted_authserv_ids, at)
                rest, _ = rescore(report, [o for o in obs if o["provider"] != p], proposed, brands,
                                  user.trusted_authserv_ids, at)
                alone[p] += only["risk_band"] in MEDIUM_UP
                without[p] += rest["risk_band"] in MEDIUM_UP
            for name, res in (("local", loc), ("current", cur), ("proposed", new)):
                stats[f"{name}_medium_up"] += res["risk_band"] in MEDIUM_UP
            ti_rows = [c for c in new["contributions"] if c["rule_id"].startswith("TI-")]
            rows.append({"run": run_file.name, "label": label, "message": m["name"],
                         "local": f"{loc['risk_band']} {loc['risk_score']}", "current": f"{cur['risk_band']} {cur['risk_score']}",
                         "proposed": f"{new['risk_band']} {new['risk_score']}",
                         "flagged_by": " ".join(sorted(providers)),
                         "ti_points_current": round(sum(c.get("after_caps", c["counted_points"]) for c in cur["contributions"]
                                                        if c["rule_id"].startswith("TI-")), 1),
                         "ti_points_proposed": round(sum(c.get("after_caps", c["counted_points"]) for c in ti_rows), 1)})
        n = stats["messages"] or 1
        good = "false alarms" if label == "benign" else "caught"
        print(f"\n== {run_file.name} ({label}, {stats['messages']} messages, looked up {at:%Y-%m-%d %H:%M} UTC)")
        print(f"  with at least one provider answer: {stats['with_answer']}")
        print(f"  flagged by any provider: {stats['flagged_by_any']}; by two or more: {stats['flagged_by_several']}; "
              f"by none: {stats['messages'] - stats['flagged_by_any']}")
        print("  flagged by provider: " + (", ".join(f"{p} {c}" for p, c in prov_flag.most_common()) or "none"))
        print(f"  provider hits that were new evidence: {new_vs_conf['new']}; confirmed a local finding: "
              f"{new_vs_conf['confirming']}")
        print(f"  Medium or High ({good}):  local only {stats['local_medium_up']}  |  lookups unweighted "
              f"{stats['current_medium_up']}  |  lookups weighted {stats['proposed_medium_up']}   (of {n})")
        for p in run_providers:
            print(f"    {p:11} alone: {alone[p]:3}  |  all providers except {p}: {without[p]:3}   (local only "
                  f"{stats['local_medium_up']}, all providers {stats['proposed_medium_up']})")
        changed = [r for r in rows if r["run"] == run_file.name and r["current"].split()[0] != r["proposed"].split()[0]]
        for r in changed:
            print(f"    band changes: {r['message']}: {r['current']} -> {r['proposed']} (flagged by {r['flagged_by'] or '-'})")
    if a.csv and rows:
        with a.csv.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"\nPer-message results written to {a.csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
