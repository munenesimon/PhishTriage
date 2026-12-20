"""Combine local and provider evidence into an explainable assessment (risk, confidence, rationale)."""
from __future__ import annotations

from typing import Any, Iterable

from engine.email_parser import ParsedMessage
from engine.findings import Category, EvidenceStatus, Finding, Severity
from engine.risk_scoring import band_for, score, score_text

BAD = {"malicious", "suspicious"}


def provider_conflicts(observations: Iterable[dict[str, Any]]) -> list[Finding]:
    """Preserve disagreements between providers about the same indicator; never average them away."""
    by_ind: dict[tuple[str, str], dict[str, str]] = {}
    for o in observations:
        if o.get("verdict") in ("malicious", "suspicious", "clean"):
            by_ind.setdefault((o["indicator_type"], o["indicator"]), {})[o["provider"]] = o["verdict"]
    out = []
    for (itype, ind), verdicts in by_ind.items():
        kinds = {("bad" if v in BAD else "clean") for v in verdicts.values()}
        if len(kinds) > 1:
            out.append(Finding("TI-003", Category.PROVIDER, Severity.INFO, "Providers disagree about an indicator",
                               "Threat-intelligence providers returned conflicting verdicts for the same indicator. "
                               "Both are preserved; the disagreement lowers confidence.",
                               f"{itype}:{ind}", EvidenceStatus.INCONCLUSIVE, {"verdicts": verdicts, "indicator": ind},
                               signal_group=f"ti-conflict:{ind}"))
    return out


def correlation_findings(findings: list[Finding], rules: dict[str, Any]) -> list[Finding]:
    """Explicit, explainable bonuses where independent kinds of evidence point the same way.

    Only VERIFIED findings take part, so an unverified (forgeable) claim can never trigger a bonus.
    """
    cfg = rules.get("correlation")
    if not cfg:
        return []
    present = {f.rule_id: f for f in findings if f.evidence_status == EvidenceStatus.VERIFIED}
    out = []
    for combo in cfg["combinations"]:
        hits = {}
        for gname in combo["needs"]:
            found = [rid for rid in cfg["groups"][gname] if rid in present]
            if not found:
                break
            hits[gname] = found
        else:
            out.append(Finding(combo["id"], Category.CORRELATION, Severity.MEDIUM, combo["title"],
                               "Independent kinds of evidence agree: " + "; ".join(f"{g}: {', '.join(r)}" for g, r in hits.items())
                               + ". Agreement between unrelated signals is stronger than either alone.",
                               "correlation", EvidenceStatus.VERIFIED, {"matched": hits}))
    return out


def recommended_actions(band: str, findings: list[Finding], inconclusive: bool) -> list[str]:
    rules = {f.rule_id for f in findings}
    cats = {f.category for f in findings if f.severity != Severity.INFO}
    actions = ["Do not click links, open attachments or reply until the message is verified."]
    if inconclusive:
        actions.append("Analysis was incomplete: treat the result as unknown and review the original message manually.")
    if band in ("medium", "high"):
        actions.append("Confirm the request with the apparent sender using a contact method you already trust (not one from this email).")
        actions.append("Report the message to your security team or mail administrator.")
    if band == "high":
        actions.append("Consider quarantining similar messages and blocking the sender and destination domains after review.")
    if Category.URL in cats or Category.DOMAIN in cats:
        actions.append("Review the defanged URLs and domains in a safe, isolated environment before any lookup; check proxy/DNS logs for visits.")
    if Category.ATTACHMENT in cats:
        actions.append("Do not open the attachment. Submit its SHA-256 to your antivirus/EDR vendor or a hash-lookup service.")
    if rules & {"CNT-001", "CNT-005"}:
        actions.append("If anyone entered credentials or shared a code: reset the password, revoke active sessions and review mailbox rules.")
    if rules & {"CNT-002"}:
        actions.append("Do not change payment details or pay the invoice until confirmed by phone with a known contact.")
    if "CNT-009" in rules:
        actions.append("Extortion: do not pay, reply or engage. These messages usually bluff, often with a forged sender or a "
                       "password from an old data breach. Keep the original message as evidence and report it to your security "
                       "team (and, if you choose, to the police or your national cybercrime reporting channel). If it quotes a "
                       "real password, change that password everywhere it is used and turn on multi-factor authentication.")
    if rules & {"AUTH-005", "AUTH-003", "AUTH-004"}:
        actions.append("Check the sending domain's SPF/DKIM/DMARC policy and your mail gateway's handling of failures.")
    actions.append("Missing or unknown results are not evidence that a message is safe.")
    return actions


# Corroboration counts independent SOURCES of evidence, not finding categories. Sender and authentication findings
# both come from the delivery path (e.g. a fake-mailer relay is also why SPF fails), so they count once; URL and
# domain findings describe the same links; attachment findings (incl. inspection) describe the same files.
EVIDENCE_FAMILY = {
    "sender": "sender and authentication headers", "authentication": "sender and authentication headers",
    "content": "message text", "url": "links and domains", "domain": "links and domains",
    "attachment": "attachments", "parsing": "message structure", "provider": "external intelligence",
}


FAMILY_PART = {"sender": "sender headers", "authentication": "authentication results"}


def _family_label(family: str, items: list[dict[str, Any]]) -> str:
    """'sender headers (SND-001)' rather than the family's generic name."""
    cats = {c["category"] for c in items}
    if cats <= set(FAMILY_PART):
        family = " and ".join(FAMILY_PART[k] for k in ("sender", "authentication") if k in cats)
    ids = sorted({c.get("rule_id") for c in items if c.get("rule_id")})
    return f"{family} ({', '.join(ids)})" if ids else family


def _strong_intel(o: dict[str, Any], min_conf: float) -> bool:
    """A provider verdict worth trusting: malicious, or any verdict the provider itself is reasonably sure of."""
    verdict, conf = o.get("verdict"), o.get("confidence")
    if verdict == "malicious":
        return True
    return verdict in ("suspicious", "clean") and isinstance(conf, (int, float)) and conf >= min_conf


def _confidence(parsed: ParsedMessage, findings: list[Finding], scored: dict[str, Any], band: str,
                authentication: dict[str, Any], observations: list[dict[str, Any]], conflicts: bool,
                rules: dict[str, Any] | None = None) -> tuple[str, list[str]]:
    """Confidence = how complete and trustworthy the evidence is (not how bad the message looks)."""
    cfg = (rules or {}).get("confidence", {})
    min_intel = float(cfg.get("min_provider_confidence", 50))
    pts, reasons = 0, []
    contribs = [c for c in scored["contributions"] if c["category"] != "correlation"]
    direct = [c for c in contribs if c["counted_points"] >= 8]
    verified_direct = [c for c in direct if c.get("evidence_status", "verified") == "verified"]
    if parsed.incomplete:
        pts -= 2
        reasons.append("-2: parsing was incomplete (a limit was reached), so evidence may be missing")
    elif verified_direct:
        pts += 1
        reasons.append("+1: the assessment rests on directly observed, verified facts in the message")
    else:
        reasons.append("0: few observable indicators, so little evidence either way")
    auth_verified = any(authentication.get(m, {}).get("status") == "verified" for m in ("spf", "dkim", "dmarc")) \
        or authentication.get("dkim_local", {}).get("status") == "verified"
    if auth_verified:
        pts += 1
        reasons.append("+1: at least one authentication result is verified (trusted receiver or local DKIM)")
    else:
        reasons.append("0: no verified authentication evidence")
    unverified = [f for f in findings if f.evidence_status == EvidenceStatus.UNVERIFIED
                  and not f.evidence.get("context_only")]           # e.g. a filter's verdict, shown but never weighed
    counted = {c.get("rule_id") for c in contribs if c["counted_points"] > 0}
    serious = sorted({f.rule_id for f in unverified if f.severity == Severity.HIGH and f.rule_id in counted})
    if serious:
        # A high-severity point rests on evidence the sender could have written (e.g. a forged Received header).
        pts -= 2
        reasons.append(f"-2: high-severity evidence is unverified and could have been forged by the sender ({', '.join(serious)}); "
                       "it counts half in the score, and its truth is unknown")
    elif unverified:
        pts -= 1
        reasons.append("-1: some evidence is present but unverified (e.g. an Authentication-Results header that cannot be trusted)")
    # Sender and authentication headers count as ONE source (they are correlated), but the explanation names what
    # actually contributed and the rule IDs, so 'authentication' is never implied when only a sender header was seen.
    by_family: dict[str, list[dict[str, Any]]] = {}
    for c in direct:
        if c.get("evidence_status", "verified") == "verified" and c["category"] != "provider":   # intel has its own +1
            by_family.setdefault(EVIDENCE_FAMILY.get(c["category"], c["category"]), []).append(c)
    families = sorted(_family_label(fam, items) for fam, items in by_family.items())
    if len(families) >= 3:
        pts += 2
        reasons.append(f"+2: corroborated by {len(families)} independent kinds of verified evidence: {'; '.join(families)}")
    elif len(families) == 2:
        pts += 1
        reasons.append(f"+1: corroborated by 2 independent kinds of verified evidence: {'; '.join(families)}")
    elif band in ("medium", "high") and (not contribs or max(c["weight"] for c in contribs) < 15):
        pts -= 1
        reasons.append("-1: the risk is built from weak signals in a single category")
    useful = [o for o in observations if o.get("verdict") in ("malicious", "suspicious", "clean")]
    strong = [o for o in useful if _strong_intel(o, min_intel)]
    if strong:
        pts += 1
        reasons.append(f"+1: external intelligence returned a strong verdict ({len(strong)} result(s): malicious, or provider "
                       f"confidence {min_intel:g}/100 or more)")
    elif useful:
        best = max((o.get("confidence") or 0 for o in useful), default=0)
        reasons.append(f"0: external intelligence was weak (best provider confidence {best:g}/100, below {min_intel:g}); "
                       "it is shown but does not raise confidence")
    if conflicts:
        pts -= 1
        reasons.append("-1: providers returned conflicting verdicts")
    level = "high" if pts >= 3 else "medium" if pts >= 1 else "low"
    return level, reasons


def assess(parsed: ParsedMessage, findings: list[Finding], rules: dict[str, Any],
           authentication: dict[str, Any] | None = None,
           observations: list[dict[str, Any]] | None = None) -> tuple[dict[str, Any], list[Finding]]:
    """Return (assessment, findings_including_correlation_findings)."""
    authentication = authentication or {}
    observations = observations or []
    findings = [f for f in findings if f.rule_id != "TI-003"]
    conflict_findings = provider_conflicts(observations)
    findings = [f for f in findings if f.category != Category.CORRELATION]
    all_findings = findings + conflict_findings
    all_findings += correlation_findings(all_findings, rules)

    scored = score(all_findings, rules)
    band = band_for(scored["score"], rules)

    top = parsed.top
    nothing_to_assess = not (top.text_body or top.html_source or parsed.urls or parsed.attachments) and not top.from_
    inconclusive_reason = ""
    if parsed.incomplete and band == "low":
        inconclusive_reason = "Parsing was incomplete and nothing alarming was found in the part that was analysed."
    elif nothing_to_assess:
        inconclusive_reason = "The message had no analysable sender, body, links or attachments."
    if inconclusive_reason:
        band = "inconclusive"

    confidence, reasons = _confidence(parsed, all_findings, scored, band, authentication, observations, bool(conflict_findings),
                                      rules)
    if band == "inconclusive":
        confidence = "low"

    counted = [c for c in scored["contributions"] if c["counted_points"] > 0]
    titles = {f.rule_id + "|" + f.evidence_ref: f.title for f in all_findings}
    parts = [f"{c['rule_id']} (+{c['counted_points']:g}): {titles.get(c['rule_id'] + '|' + c['evidence_ref'], '')}"
             for c in counted[:3]]
    rest = [f"{c['rule_id']} (+{c['counted_points']:g})" for c in counted[3:]]
    if parts:      # every contributor is named, so the summary always matches the contributions table
        contributors = (f"Main contributors ({len(parts)} of {len(counted)}): " if rest else "Contributors: ") + "; ".join(parts) + \
            (f". Also counted: {', '.join(rest)}." if rest else ".")
    else:
        contributors = "No scored indicators were found."
    rationale = (score_text({"risk_score": scored["score"], "uncapped_score": scored["uncapped_score"]}) +
                 f" gives risk band '{band}'. " + contributors +
                 (f" {inconclusive_reason}" if inconclusive_reason else "") +
                 " Risk reflects the severity of what was observed; confidence (" + confidence + ") reflects how complete and "
                 "trustworthy the evidence is. Neither is proof that the message is malicious or safe.")
    assessment = {
        "status": "assessed", "risk_band": band, "risk_score": scored["score"],
        "uncapped_score": scored["uncapped_score"], "confidence": confidence,
        "confidence_reasons": reasons, "rationale": rationale, "inconclusive_reason": inconclusive_reason,
        "category_scores": scored["category_scores"], "contributions": scored["contributions"],
        "caps_applied": scored["caps_applied"], "thresholds": rules["scoring"]["bands"],
        "rules_version": rules.get("version", "unknown"),
        "recommended_actions": recommended_actions(band, all_findings, bool(inconclusive_reason)),
    }
    return assessment, all_findings
