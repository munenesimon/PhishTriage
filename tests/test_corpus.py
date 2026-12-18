"""Regression tests over the labelled corpus. Run on every rule or weight change."""
import json

import pytest

from tools import build_corpus
from tools.corpus_eval import CORPUS, evaluate, summarise


def test_corpus_expectations_hold():
    rows = evaluate()
    failures = {r["id"]: r["problems"] for r in rows if r["problems"]}
    assert not failures, failures


def test_no_false_positives_or_negatives():
    s = summarise(evaluate())
    assert s["false_positives"] == [] and s["false_negatives"] == []


def test_corpus_has_all_labels_and_enough_samples():
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    labels = {m["label"] for m in manifest}
    assert {"benign", "phishing", "malicious", "inconclusive"} <= labels
    assert sum(m["label"] == "benign" for m in manifest) >= 10


def test_committed_fixtures_match_the_generator():
    for s in build_corpus.SAMPLES:
        assert (CORPUS / f"{s['id']}.eml").read_bytes() == s["raw"], f"{s['id']} is stale: run python -m tools.build_corpus"


def test_every_fixture_is_listed_and_synthetic():
    listed = {m["id"] for m in json.loads((CORPUS / "manifest.json").read_text())}
    on_disk = {p.stem for p in CORPUS.glob("*.eml")}
    assert listed == on_disk
    for p in CORPUS.glob("*.eml"):
        blob = p.read_bytes().lower()
        for forbidden in (b"@gmail.com", b"@outlook.com", b"@yahoo.com", b"@hotmail.com"):
            assert forbidden not in blob, f"{p.name} contains a real mailbox domain"


def test_weight_changes_are_visible_as_drift_or_band_failures():
    rules = json.loads(json.dumps(__import__("engine.context", fromlist=["load_rules"]).load_rules()))
    rules["weights"]["ATT-001"] = 5
    rules["weights"]["ATT-003"] = 2
    rules["weights"]["ATT-002"] = 2
    rules["weights"]["ATT-004"] = 2
    rows = evaluate(rules)
    assert any(r["problems"] for r in rows)
    assert any("drift" in p for r in rows for p in r["problems"])
