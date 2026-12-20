"""Run every .eml/.msg/.emlx/.mbox file in a folder through the local analysis and summarise the results.

Offline only: nothing is fetched, nothing is stored in the PhishTriage database, attachments are never opened or
written to disk. Use it to measure detection on a labelled set of messages.

    python -m tools.batch_eval <folder> [--label phish|benign|unwanted] [--csv results.csv] [--show-low 20]

--label says what the folder contains, so the summary can say what counts as a miss:
  phish     everything should be medium or high; low counts as a miss
  benign    everything should be low; medium or high counts as a false alarm
  unwanted  spam, scams and phishing mixed (e.g. a junk folder); shows the distribution, no pass/fail

The CSV holds one row per message: file, band, score, confidence, the rules that counted and the subject. It contains
message subjects, so keep it with the samples and out of any shared repository.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import IngestError, Limits, parse_eml
from engine.ingest import unpack

SUFFIXES = {".eml", ".msg", ".emlx", ".mbox", ".txt"}


def analyse_bytes(raw: bytes, name: str, rules: dict, user: UserConfig) -> list[dict]:
    out = []
    unpacked = unpack(raw, name)
    for i, item in enumerate(unpacked.messages, 1):
        parsed = parse_eml(item.raw, Limits())
        parsed.source = item.source or parsed.source
        local = run_local_analysis(AnalysisContext.build(parsed, user, rules, None))
        assessment, findings = assess(parsed, local.findings, rules, local.authentication)
        counted = [c for c in assessment["contributions"] if c["counted_points"] > 0]
        out.append({"file": name + (f" #{i}" if len(unpacked.messages) > 1 else ""),
                    "band": assessment["risk_band"], "score": assessment["risk_score"],
                    "confidence": assessment["confidence"],
                    "rules": " ".join(c["rule_id"] for c in counted),
                    "subject": (parsed.top.subject or "")[:120]})
    return out


def main(argv: list[str]) -> int:
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    folder = Path(argv[0])
    label = argv[argv.index("--label") + 1] if "--label" in argv else "unwanted"
    csv_path = Path(argv[argv.index("--csv") + 1]) if "--csv" in argv else None
    show_low = int(argv[argv.index("--show-low") + 1]) if "--show-low" in argv else 15
    rules, user = load_rules(), UserConfig()
    rows, errors = [], []
    for path in sorted(p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES):
        try:
            rows.extend(analyse_bytes(path.read_bytes(), path.name, rules, user))
        except (IngestError, ValueError) as exc:
            errors.append((path.name, str(exc)[:120]))
    if not rows:
        print("No messages analysed.")
        return 1
    bands = Counter(r["band"] for r in rows)
    n = len(rows)
    print(f"{n} messages analysed from {folder} (rules {rules.get('version')}); {len(errors)} could not be read")
    for b in ("high", "medium", "low", "inconclusive"):
        print(f"  {b:12} {bands.get(b, 0):5}  {100 * bands.get(b, 0) / n:5.1f}%")
    if label == "phish":
        missed = bands.get("low", 0) + bands.get("inconclusive", 0)
        print(f"Missed (low or inconclusive): {missed} of {n} = {100 * missed / n:.1f}%")
    elif label == "benign":
        alarms = bands.get("medium", 0) + bands.get("high", 0)
        print(f"False alarms (medium or high): {alarms} of {n} = {100 * alarms / n:.1f}%")
    rule_counts = Counter(r for row in rows for r in row["rules"].split())
    print("Rules that counted most often:", ", ".join(f"{k} {v}" for k, v in rule_counts.most_common(15)))
    low = sorted((r for r in rows if r["band"] in ("low", "inconclusive")), key=lambda r: r["score"])
    if low and label != "benign":
        print(f"\nLowest-scored ({min(show_low, len(low))} of {len(low)} low/inconclusive):")
        for r in low[:show_low]:
            print(f"  {r['score']:3}  {r['rules'] or '-':30.30}  {r['subject'][:70]}")
    if errors:
        print("\nCould not be read:", "; ".join(f"{a}: {b}" for a, b in errors[:10]))
    if csv_path:
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"\nPer-message results written to {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
