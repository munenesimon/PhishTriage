"""Lookalike and internationalised-domain checks against a brand/own-domain watchlist.

Edit-distance and skeleton matches are LEADS for the analyst, not proof: many unrelated
organisations legitimately have similar names. Thresholds are configurable in scoring_rules.json.
"""
from __future__ import annotations

import re

from engine.context import AnalysisContext
from engine.domains import (
    edit_distance, is_idn, registrable_domain, scripts_in, skeleton, split_domain, to_unicode,
)
from engine.findings import Category, EvidenceStatus, Finding, Severity
import ipaddress

CAVEAT = " This is a lead to review, not proof; unrelated organisations can have similar names."


def _candidates(ctx: AnalysisContext) -> dict[str, list[str]]:
    hosts: dict[str, list[str]] = {}

    def add(host: str, ref: str) -> None:
        host = host.strip().lower().strip(".")
        if not host:
            return
        try:
            ipaddress.ip_address(host.strip("[]"))
            return
        except ValueError:
            pass
        hosts.setdefault(host, [])
        if ref not in hosts[host]:
            hosts[host].append(ref)

    for rec in ctx.parsed.messages:
        at = f"@{rec.path}" if rec.path != "0" else ""
        for label, group in (("From", rec.from_), ("Reply-To", rec.reply_to), ("Return-Path", rec.return_path), ("Sender", rec.sender)):
            for a in group:
                add(a.domain, f"header:{label}{at}")
    for u in ctx.parsed.urls:
        add(u.host, f"url:{u.index}")
    return hosts


def analyze_domains(ctx: AnalysisContext) -> list[Finding]:
    min_label = ctx.det("domain", "min_label_length", 5)
    edit_min = ctx.det("domain", "edit_distance_min_label_length", 6)
    max_d = ctx.det("domain", "max_edit_distance", 1)
    long_len = ctx.det("domain", "long_label_min_length", 9)
    long_d = ctx.det("domain", "long_label_edit_distance", 2)
    watch_regs = {w.domain for w in ctx.watch}
    # Domains a watched brand itself operates (tenant, file-sharing and mail-delivery domains). They are not
    # lookalikes; abuse of them (e.g. free Microsoft 365 tenants) is covered by sender and URL rules instead.
    owned = {registrable_domain(d) for d in ctx.det("domain", "brand_owned_domains", [])}
    out: list[Finding] = []

    for host, refs in _candidates(ctx).items():
        reg = registrable_domain(host)
        sub, label, suffix = split_domain(host)
        grp = f"domain:{reg}"
        ref = ",".join(refs[:4])
        uni = to_unicode(host)
        label_uni = to_unicode(label)

        if is_idn(host):
            scripts = scripts_in(label_uni)
            if len(scripts) > 1:
                out.append(Finding("LKD-001", Category.DOMAIN, Severity.HIGH, "Domain mixes writing scripts",
                                   f"The domain {uni} mixes characters from different scripts ({', '.join(sorted(scripts))}), "
                                   "a hallmark of homograph spoofing." + CAVEAT, ref, EvidenceStatus.VERIFIED,
                                   {"host": host, "unicode": uni, "scripts": sorted(scripts)}, signal_group=grp))
            else:
                out.append(Finding("LKD-001", Category.DOMAIN, Severity.LOW, "Internationalised domain name",
                                   f"The domain {uni} uses non-ASCII characters (punycode). Many are legitimate; "
                                   "it is flagged so the analyst can check it visually.", ref, EvidenceStatus.VERIFIED,
                                   {"host": host, "unicode": uni}, signal_group=grp))

        if reg in watch_regs or reg in owned:
            continue  # the genuine domain (or a subdomain of it), or one the brand itself operates

        sk = skeleton(label_uni)
        tokens = {t for t in re.split(r"[.\-_]", (sub + "." + label_uni).casefold()) if t}
        token_sk = {t: skeleton(t) for t in tokens}
        for w in ctx.watch:
            if w.domain == reg:
                continue
            hi = Severity.HIGH if w.kind == "own" else Severity.MEDIUM
            who = "your own domain" if w.kind == "own" else f"{w.domain}"
            wl_sk = skeleton(w.label)
            if len(label_uni) >= min_label and sk == wl_sk and label_uni.casefold() != w.label:
                out.append(Finding("LKD-002", Category.DOMAIN, Severity.HIGH, f"Domain imitates {w.label} using look-alike characters",
                                   f"{uni} looks like {who} once visually similar characters are normalised." + CAVEAT,
                                   ref, EvidenceStatus.VERIFIED, {"host": host, "imitates": w.domain, "watch_kind": w.kind},
                                   signal_group=grp))
                break
            if label_uni.casefold() == w.label:
                out.append(Finding("LKD-005", Category.DOMAIN, Severity.LOW, f"Same name as {w.label} under a different suffix",
                                   f"{host} uses the name {w.label!r} but is not {who}. The real organisation may own other "
                                   "suffixes, so this is weak evidence.", ref, EvidenceStatus.VERIFIED,
                                   {"host": host, "brand_domain": w.domain}, signal_group=grp))
                break
            fake = [t for t, k in token_sk.items() if len(t) >= 4 and k == wl_sk and t != w.label]
            if fake and len(w.label) >= 4:
                out.append(Finding("LKD-002", Category.DOMAIN, Severity.HIGH, f"Domain imitates {w.label} using look-alike characters",
                                   f"{uni} contains {fake[0]!r}, which looks like {who} once visually similar characters are "
                                   "normalised." + CAVEAT, ref, EvidenceStatus.VERIFIED,
                                   {"host": host, "imitates": w.domain, "token": fake[0], "watch_kind": w.kind}, signal_group=grp))
                break
            if len(w.label) >= 4 and w.label in tokens:
                out.append(Finding("LKD-004", Category.DOMAIN, hi, f"'{w.label}' appears inside an unrelated domain",
                                   f"{host} contains the name {w.label!r} but is registered under {reg}, not {who}. "
                                   "Attackers often embed a trusted name in a longer address." + CAVEAT,
                                   ref, EvidenceStatus.VERIFIED, {"host": host, "registered": reg, "brand_domain": w.domain,
                                                                   "watch_kind": w.kind}, signal_group=grp))
                break
            if len(label_uni) >= edit_min and len(w.label) >= edit_min:
                dist = edit_distance(label_uni.casefold(), w.label)
                limit = long_d if len(w.label) >= long_len else max_d
                if 0 < dist <= limit:
                    out.append(Finding("LKD-003", Category.DOMAIN, hi, f"Domain is {dist} edit(s) from {w.label}",
                                       f"{reg} differs from {who} by {dist} character edit(s) (typosquatting pattern)." + CAVEAT,
                                       ref, EvidenceStatus.VERIFIED, {"host": host, "similar_to": w.domain, "edit_distance": dist,
                                                                       "watch_kind": w.kind}, signal_group=grp))
                    break
    return out
