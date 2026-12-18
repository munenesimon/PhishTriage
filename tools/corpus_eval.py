"""Evaluate the labelled corpus against the current rules.

    python -m tools.corpus_eval                 # table + false positive/negative summary
    python -m tools.corpus_eval --update-baseline   # accept current scores as the new drift baseline

Exit status is non-zero if any expectation fails or any score drifts materially from the baseline.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from config.settings import Limits
from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import parse_eml
from engine.findings import Category, EvidenceStatus, Finding, Severity

CORPUS = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "labelled_corpus"
BASELINE = CORPUS / "baseline_scores.json"
DRIFT_TOLERANCE = 5        # points; larger changes count as material drift
BAD_LABELS = {"phishing", "malicious"}


def run_sample(entry: dict[str, Any], rules: dict[str, Any]) -> tuple[dict[str, Any], list[Finding]]:
    raw = (CORPUS / f"{entry['id']}.eml").read_bytes()
    parsed = parse_eml(raw, Limits())
    user = UserConfig.from_dict(entry.get("user_config", {}))
    out = run_local_analysis(AnalysisContext.build(parsed, user, rules))
    base = [Finding("PARSE-001", Category.PARSING, Severity.INFO, "Parsing limitation", w, "parser",
                    EvidenceStatus.INCONCLUSIVE) for w in parsed.warnings]
    return assess(parsed, base + out.findings, rules, out.authentication)


def evaluate(rules: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    rules = rules or load_rules()
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    rows = []
    for entry in json.loads((CORPUS / "manifest.json").read_text()):
        assessment, findings = run_sample(entry, rules)
        got = {f.rule_id for f in findings}
        problems = []
        if assessment["risk_band"] not in entry["bands"]:
            problems.append(f"band {assessment['risk_band']} not in {entry['bands']}")
        problems += [f"missing {r}" for r in entry["must_have"] if r not in got]
        problems += [f"unexpected {r}" for r in entry["must_not_have"] if r in got]
        drift = None
        if entry["id"] in baseline:
            drift = assessment["risk_score"] - baseline[entry["id"]]
            if abs(drift) > DRIFT_TOLERANCE:
                problems.append(f"score drift {drift:+d} vs baseline {baseline[entry['id']]}")
        rows.append({"id": entry["id"], "label": entry["label"], "expected": entry["bands"],
                     "band": assessment["risk_band"], "score": assessment["risk_score"],
                     "confidence": assessment["confidence"], "drift": drift, "problems": problems})
    return rows


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    fp = [r["id"] for r in rows if r["label"] == "benign" and r["band"] in ("medium", "high") and r["band"] not in r["expected"]]
    fn = [r["id"] for r in rows if r["label"] in BAD_LABELS and r["band"] in ("low", "inconclusive")]
    return {"false_positives": fp, "false_negatives": fn, "failures": [r["id"] for r in rows if r["problems"]]}


def main(argv: list[str]) -> int:
    rows = evaluate()
    if "--update-baseline" in argv:
        BASELINE.write_text(json.dumps({r["id"]: r["score"] for r in rows}, indent=2) + "\n")
        print(f"baseline written for {len(rows)} samples")
        return 0
    w = max(len(r["id"]) for r in rows)
    print(f"{'sample':<{w}}  {'label':<12} {'expected':<16} {'actual':<13} score  conf    result")
    for r in rows:
        status = "ok" if not r["problems"] else "FAIL: " + "; ".join(r["problems"])
        print(f"{r['id']:<{w}}  {r['label']:<12} {'/'.join(r['expected']):<16} {r['band']:<13} {r['score']:>4}   {r['confidence']:<7} {status}")
    s = summarise(rows)
    print(f"\nfalse positives: {s['false_positives'] or 'none'}\nfalse negatives: {s['false_negatives'] or 'none'}"
          f"\nrules version: {load_rules().get('version')}")
    return 1 if s["failures"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
