"""Transparent scoring. Every point is traceable to a finding; nothing is hidden in a model.

Safeguards implemented here
* Points per rule come from scoring_rules.json (version recorded in every report).
* Evidence quality scales points (verified > unverified/inconclusive > unavailable = 0).
* Findings that share a signal_group count once at full value (the largest) plus a small
  secondary factor, so one underlying signal is not counted repeatedly.
* Each category is capped, and the total is capped.
* Risk (severity of what was observed) and confidence (quality of the evidence) are separate.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from engine.findings import EvidenceStatus, Finding


def weight_for(rules: dict[str, Any], f: Finding) -> float:
    scoring = rules["scoring"]
    w = rules.get("weights", {}).get(f.rule_id)
    if isinstance(w, dict):
        return float(w.get(f.severity.value, scoring["default_points_by_severity"][f.severity.value]))
    if w is None:
        return float(scoring["default_points_by_severity"][f.severity.value])
    return float(w)


def finding_points(rules: dict[str, Any], f: Finding) -> tuple[float, float, str]:
    """Return (raw_weight, counted_points_before_grouping, explanation)."""
    s = rules["scoring"]
    raw = weight_for(rules, f)
    mult = s["evidence_multiplier"][f.evidence_status.value]
    notes = []
    if f.evidence_status != EvidenceStatus.VERIFIED:
        notes.append(f"evidence {f.evidence_status.value} x{mult}")
    provider = f.evidence.get("provider")
    if provider:
        q = s.get("provider_quality", {}).get(provider, 1.0)
        mult *= q
        notes.append(f"source quality {provider} x{q}")
    factor = f.evidence.get("role_factor")
    if isinstance(factor, (int, float)):
        mult *= factor
        notes.append(f"in this message: {f.evidence.get('role', '?')} x{factor:g}")
    tif = f.evidence.get("ti_factor")
    if isinstance(tif, (int, float)):
        mult *= tif
        notes.append(f"strength of this result: {f.evidence.get('ti_factor_note') or 'x' + format(tif, 'g')}")
    if f.evidence.get("stale"):
        mult *= s.get("stale_multiplier", 0.5)
        notes.append(f"stale result x{s.get('stale_multiplier', 0.5)}")
    return raw, raw * mult, "; ".join(notes)


def score(findings: Iterable[Finding], rules: dict[str, Any]) -> dict[str, Any]:
    s = rules["scoring"]
    secondary = s["group_secondary_factor"]
    groups: dict[str, list[tuple[Finding, float, float, str]]] = defaultdict(list)
    for i, f in enumerate(findings):
        raw, pts, note = finding_points(rules, f)
        groups[f.signal_group or f"_solo{i}"].append((f, raw, pts, note))

    contributions: list[dict[str, Any]] = []
    cat_raw: dict[str, float] = defaultdict(float)
    for key, items in groups.items():
        items.sort(key=lambda t: t[2], reverse=True)
        for rank, (f, raw, pts, note) in enumerate(items):
            counted = pts if rank == 0 else pts * secondary
            reason = note
            if rank > 0:
                reason = (reason + "; " if reason else "") + f"secondary signal in group x{secondary}"
            if counted > 0 or raw > 0:
                contributions.append({
                    "rule_id": f.rule_id, "evidence_ref": f.evidence_ref, "category": f.category.value,
                    "weight": raw, "counted_points": round(counted, 2), "group": key if not key.startswith("_solo") else None,
                    "note": reason, "evidence_status": f.evidence_status.value,
                    "title": f.title,      # its own title: two findings can share rule and evidence (two providers)
                })
            cat_raw[f.category.value] += counted

    caps = s["category_caps"]
    caps_applied: list[str] = []
    cat_scores: dict[str, dict[str, float]] = {}
    cat_factor: dict[str, float] = {}
    total = 0.0
    uncapped = sum(cat_raw.values())          # before category and total caps, so saturation is never hidden
    for cat, raw in cat_raw.items():
        cap = caps.get(cat, 100)
        capped = min(raw, cap)
        cat_factor[cat] = capped / raw if raw > 0 else 1.0
        if raw > cap:
            caps_applied.append(f"{cat} capped at {cap} (was {round(raw, 1)}): each {cat} row x{capped / raw:.2f}")
        cat_scores[cat] = {"raw": round(raw, 2), "capped": round(capped, 2)}
        total += capped
    total_factor = 1.0
    if total > s["total_cap"]:
        total_factor = s["total_cap"] / total
        caps_applied.append(f"total capped at {s['total_cap']} (was {round(total, 1)}): every row x{total_factor:.2f}")
        total = s["total_cap"]
    # Caps are shared out over the rows they cut, in proportion, so each row shows what it finally adds and the rows
    # add up to the score. 'counted_points' stays the value before caps (used for confidence and the summary).
    for c in contributions:
        f = cat_factor.get(c["category"], 1.0) * total_factor
        c["after_caps"] = round(c["counted_points"] * f, 2)
        if f < 0.9999 and c["counted_points"] > 0:
            c["note"] = (c["note"] + "; " if c["note"] else "") + \
                f"cap -{round(c['counted_points'] - c['after_caps'], 2):g}"
    contributions.sort(key=lambda c: c["counted_points"], reverse=True)
    return {"score": int(round(total)), "uncapped_score": round(uncapped, 1), "category_scores": cat_scores,
            "contributions": contributions, "caps_applied": caps_applied}


def score_text(a: dict[str, Any]) -> str:
    """'Score 100/100 (capped; 131.5 points before caps)' so a saturated score never hides how far it went."""
    base = f"Score {a['risk_score']}/100"
    unc = a.get("uncapped_score")
    if unc is not None and unc > a["risk_score"] + 0.5:
        base += f" (capped; {unc:g} points before caps)"
    return base


def band_for(points: int, rules: dict[str, Any]) -> str:
    b = rules["scoring"]["bands"]
    return "high" if points >= b["high"] else "medium" if points >= b["medium"] else "low"
