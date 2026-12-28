"""Measure what external intelligence adds on phishing that local analysis missed.

    python -m tools.enrich_eval <folder> [--label phish|benign] [--max-messages 20] [--sample]
                                [--max-lookups 4] [--urls] [--csv out.csv] [--yes]

--label phish   (default) the folder holds phishing: how many messages scored Low are caught after lookups
--label benign  the folder holds legitimate mail: how many messages scored Low are pushed to Medium or High by
                lookups (false alarms caused by external intelligence)
--sample        pick the messages at random (fixed seed, repeatable) instead of the first ones found
--all           also check messages the local analysis already flags (to see what lookups do to them)
--save FILE     keep every provider answer and report for tools/ti_compare.py (re-scoring offline, no new lookups).
                The file holds the analysed messages' reports, so keep it on this computer like the samples.

What it does
  1. Analyses every .eml/.msg/.emlx/.mbox in <folder> locally, exactly as the app does.
  2. Keeps the messages scored Low (missed), up to --max-messages.
  3. Builds the app's normal lookup plan for each (public IPs, registrable domains, attachment hashes; full URLs only
     with --urls), capped at --max-lookups per message, and prints everything that would be sent, to which provider.
  4. Asks for confirmation (or --yes), runs the lookups with the providers switched on in Settings, using the keys in
     your credential store and each provider's own rate limits (VirusTotal free: 4 a minute, 500 a day).
  5. Re-scores with the results and prints before -> after for each message, plus a summary.

What it does not do
  * It never writes to your investigation history: everything goes to a temporary database that is deleted at the end
    (its lookup cache included).
  * It never opens attachments, fetches links or uploads files; providers receive only the indicators listed in step 3.
  * It prints rule IDs and counts, not message content. The CSV adds file names; keep it with the samples.

Only point it at messages you are allowed to send indicators from. VirusTotal's free API is for non-commercial use.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
from datetime import datetime, timezone
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

from config.secrets import SecretStore
from config.settings import Settings
from config.user_config import load_user_config
from database.repository import Repository
from engine.context import load_rules
from engine.correlation import assess
from engine.email_parser import IngestError
from engine.enrichment import facts_from_report
from engine.findings import Finding
from engine.indicator_roles import indicator_classes
from engine.pipeline import analyze_upload
from engine.watchlist import build_watchlist
from integrations.findings import observations_to_findings
from integrations.manager import EnrichmentManager, build_plan
from integrations.registry import build_providers

SUFFIXES = {".eml", ".msg", ".emlx", ".mbox"}


def rescore(report: dict, observations: list[dict], rules: dict, brands: set[str], trusted_ids: list[str] | None = None,
            at: datetime | None = None) -> tuple[dict, list[Finding]]:
    """The same re-scoring the app does after a lookup job (engine.enrichment.reassess), without a stored report."""
    from integrations.ti_weighting import trusted_relay_ips
    local = [Finding.from_dict(f) for f in report["findings"] if not f["rule_id"].startswith(("TI-", "COR-"))]
    roles = indicator_classes(report, brands)
    weighting = {"cfg": rules["scoring"].get("ti_weighting", {}), "at": at or datetime.now(timezone.utc),
                 "trusted_ips": trusted_relay_ips(report, trusted_ids or [])}
    return assess(facts_from_report(report), local + observations_to_findings(observations, roles, weighting), rules,
                  report.get("authentication"), observations)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("folder", type=Path)
    ap.add_argument("--data-dir", type=Path,
                    default=Path(os.environ.get("PHISHTRIAGE_DATA_DIR", "user_data")).expanduser(),
                    help="your PhishTriage data folder, for Settings and keys (default: the app's)")
    ap.add_argument("--label", choices=("phish", "benign"), default="phish")
    ap.add_argument("--max-messages", type=int, default=20)
    ap.add_argument("--sample", action="store_true", help="choose messages at random (seed 1, repeatable)")
    ap.add_argument("--all", action="store_true", help="also check messages already scored Medium or High")
    ap.add_argument("--save", type=Path, help="keep reports and provider answers for tools/ti_compare.py")
    ap.add_argument("--max-lookups", type=int, default=4, help="lookups per message (default 4)")
    ap.add_argument("--urls", action="store_true", help="also send full URLs (they can contain private tokens)")
    ap.add_argument("--csv", type=Path)
    ap.add_argument("--yes", action="store_true", help="do not ask before sending")
    a = ap.parse_args(argv)

    user = load_user_config(a.data_dir)
    store = SecretStore(a.data_dir, use_default_keyring=os.environ.get("PHISHTRIAGE_SECRETS_BACKEND") != "file")
    providers, unavailable = build_providers(user, store)
    for name, why in unavailable.items():
        print(f"  {name}: not used ({why})")
    if not providers:
        print("No lookup provider is switched on with a key. Set one up in Settings first.")
        return 2
    print("Providers: " + ", ".join(sorted(providers)))

    rules = load_rules()
    brands = {w.domain for w in build_watchlist(user) if w.kind == "brand"}
    tmp = Path(tempfile.mkdtemp(prefix="phishtriage-enrich-eval-"))
    repo = None
    try:
        settings = Settings(data_dir=tmp)
        repo = Repository(settings)
        missed, total = [], 0
        for path in sorted(p for p in a.folder.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES):
            try:
                batch = analyze_upload(path.read_bytes(), path.name, settings, repo, user_config=user, rules=rules)
            except IngestError as exc:
                print(f"  skipped {path.name}: {exc}")
                continue
            except Exception as exc:                  # one bad sample must not end the whole measurement
                print(f"  skipped {path.name}: analysis failed ({type(exc).__name__})")
                continue
            for i, r in enumerate(batch.results, 1):
                total += 1
                name = path.name if len(batch.results) == 1 else f"{path.name} #{i}"
                if a.all or r.report["assessment"]["risk_band"] in ("low", "inconclusive"):
                    missed.append((name, r.report))
        if a.sample:
            random.Random(1).shuffle(missed)
        missed = missed[:a.max_messages]
        print(f"{total} messages analysed locally; {len(missed)} " + ("will be checked." if a.all else
                                                                      "scored Low and will be checked."))
        if not missed:
            return 0

        plans = [(name, report, build_plan(report, user, providers, send_urls=a.urls, max_items=a.max_lookups))
                 for name, report in missed]
        sent = Counter()
        print("\nThese indicators would be sent:")
        for name, _, plan in plans:
            for provider, items in plan.disclosure().items():
                for itype, value in items:
                    sent[provider] += 1
                    print(f"  {provider:10} {itype:9} {value}")
        n = sum(sent.values())
        vt = sent.get("virustotal", 0)
        print(f"\n{n} lookups in total" + (f"; VirusTotal's limit of 4 a minute makes this about {vt // 4 + 1} minutes"
                                             if vt else "") + ".")
        if not a.yes and input("Send them? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing sent.")
            return 1

        manager = EnrichmentManager(repo, providers, user.cache_ttl_hours)
        rows, moved, errors, saved = [], Counter(), 0, []
        run_at = datetime.now(timezone.utc)
        for k, (name, report, plan) in enumerate(plans, 1):
            result = manager.run(plan.items)
            errors += result.summary["errors"]
            before = report["assessment"]
            after, findings = rescore(report, result.observations, rules, brands, user.trusted_authserv_ids, run_at)
            saved.append({"name": name, "report": report, "observations": result.observations})
            ti = sorted({f.rule_id for f in findings if f.rule_id.startswith(("TI-", "COR-"))})
            verdicts = dict(result.summary.get("verdicts", {}))
            moved[(before["risk_band"], after["risk_band"])] += 1
            print(f"[{k}/{len(plans)}] {before['risk_band']} {before['risk_score']} -> {after['risk_band']} "
                  f"{after['risk_score']}  lookups {len(plan.items)} {verdicts}  {' '.join(ti)}")
            rows.append({"file": name, "before_band": before["risk_band"], "before_score": before["risk_score"],
                         "after_band": after["risk_band"], "after_score": after["risk_score"],
                         "lookups": len(plan.items), "verdicts": verdicts, "rules_added": " ".join(ti)})
            if result.summary.get("halted"):
                print(f"  provider stopped: {result.summary['halted']}")

        caught = sum(1 for r in rows if r["after_band"] in ("medium", "high"))
        if a.label == "benign":
            low_before = [r for r in rows if r["before_band"] not in ("medium", "high")]
            pushed = sum(1 for r in low_before if r["after_band"] in ("medium", "high"))
            print(f"\nLegitimate messages checked: {len(rows)}; already Medium or High from local analysis: "
                  f"{len(rows) - len(low_before)}. Of the {len(low_before)} scored Low, pushed to Medium or High by "
                  f"lookups (new false alarms): {pushed} ({100 * pushed / max(len(low_before), 1):.0f}%). "
                  f"Lookup errors: {errors}.")
        else:
            print(f"\n{'Checked' if a.all else 'Missed by local analysis'}: {len(rows)}. "
                  f"{'Medium or High after lookups' if a.all else 'Caught after lookups (Medium or High)'}: {caught} "
                  f"({100 * caught / len(rows):.0f}%). Lookup errors: {errors}.")
        for (b, af), c in sorted(moved.items()):
            print(f"  {b} -> {af}: {c}")
        print("A clean or unknown result never lowers a score, so 'still Low' means no provider knew the indicators.")
        if a.save:
            a.save.write_text(json.dumps({"label": a.label, "run_at": run_at.isoformat(), "messages": saved},
                                         ensure_ascii=False), encoding="utf-8")
            print(f"Reports and provider answers saved to {a.save} (keep it private; compare with tools.ti_compare)")
        if a.csv:
            with a.csv.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=list(rows[0]))
                w.writeheader()
                w.writerows(rows)
            print(f"Per-message results written to {a.csv}")
        return 0
    finally:
        if repo is not None:
            repo.engine.dispose()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
