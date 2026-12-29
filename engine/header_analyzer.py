"""Sender and identity checks (From / Reply-To / Return-Path / display name)."""
from __future__ import annotations

import re
import unicodedata

from engine.context import AnalysisContext
from engine.domains import has_public_suffix, registrable_domain, skeleton, split_domain
from engine.email_parser import Address, MessageRecord
from engine.findings import Category, EvidenceStatus, Finding, Severity

_EMAIL_IN_TEXT = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)


def _reg(addrs: list[Address]) -> set[str]:
    return {registrable_domain(a.domain) for a in addrs if a.domain}


def _tenant_findings(ctx: AnalysisContext) -> list[Finding]:
    """The sender uses a free cloud-tenant or app-platform address (name.onmicrosoft.com, project.firebaseapp.com)
    rather than an organisation's own domain. Matched by suffix: several of these are public suffixes, so each
    project is its own 'registrable domain'."""
    platforms = [d.lower().lstrip(".") for d in ctx.det("domain", "free_tenant_domains", [])]
    top = ctx.parsed.top
    for label, group in (("From", top.from_), ("Return-Path", top.return_path), ("Reply-To", top.reply_to)):
        for a in group:
            dom = (a.domain or "").lower().rstrip(".")
            hit = next((p for p in platforms if dom == p or dom.endswith("." + p)), None)
            if hit:
                return [Finding("SND-010", Category.SENDER, Severity.LOW,
                                "Sender uses a default cloud-tenant or app-platform address",
                                f"{dom} is a free address on {hit} (a default cloud tenant or app-hosting project). Anyone "
                                "can create one in minutes, so phishing campaigns often send from them; established "
                                "organisations usually send from their own domain. Trials, tests, small organisations and "
                                "apps' own account emails use them too.",
                                f"header:{label}", EvidenceStatus.VERIFIED, {"domain": dom, "platform": hit},
                                signal_group="sender-infra")]
    return []


def filter_verdicts(headers: list[tuple[str, str]]) -> list[str]:
    """Spam-filter verdicts that receiving systems write into headers (Microsoft 365, SpamAssassin). Plain-language
    lines; empty when there are none. These are untrusted: a sender can write the same headers."""
    h = {}
    for n, v in headers:
        h.setdefault(n.lower(), " ".join(str(v).split()))
    out = []
    scl = re.search(r"-?\d+", h.get("x-ms-exchange-organization-scl", ""))
    if scl:
        n = int(scl.group(0))
        meaning = ("skipped filtering (trusted sender)" if n == -1 else "not spam" if n <= 1 else
                   "spam" if n in (5, 6) else "high-confidence spam" if n >= 7 else "unsure")
        out.append(f"Microsoft spam confidence level (SCL) {n}: {meaning}")
    delivery = h.get("x-microsoft-antispam-mailbox-delivery", "")
    if re.search(r"(?i)\bdest:J\b|RF:JunkEmail", delivery):
        out.append("Microsoft delivered it to the Junk Email folder")
    report = h.get("x-forefront-antispam-report", "")
    cat = re.search(r"(?i)\bCAT:([A-Z]+)", report)
    if cat and cat.group(1).upper() not in ("NONE",):
        names = {"PHSH": "phishing", "HPHSH": "high-confidence phishing", "SPM": "spam", "HSPM": "high-confidence spam",
                 "MALW": "malware", "BULK": "bulk mail", "SPOOF": "spoofing", "DIMP": "domain impersonation",
                 "UIMP": "user impersonation", "GIMP": "mailbox-intelligence impersonation"}
        out.append(f"Microsoft filter category: {names.get(cat.group(1).upper(), cat.group(1))}")
    bcl = re.search(r"\bBCL:(\d+)", h.get("x-microsoft-antispam", ""))
    if bcl and int(bcl.group(1)) >= 4:
        out.append(f"Microsoft bulk complaint level (BCL) {bcl.group(1)}")
    if h.get("x-spam-flag", "").upper().startswith("YES") or h.get("x-spam-status", "").lower().startswith("yes"):
        score = re.search(r"score=(-?[\d.]+)", h.get("x-spam-status", ""))
        out.append("A SpamAssassin-style filter marked it as spam" + (f" (score {score.group(1)})" if score else ""))
    return out


def _filter_findings(ctx: AnalysisContext) -> list[Finding]:
    lines = filter_verdicts(list(ctx.parsed.top.headers))
    if not lines:
        return []
    return [Finding("FLT-001", Category.PARSING, Severity.INFO, "A receiving mail filter's own verdict is in the headers",
                    "; ".join(lines) + ". Shown for context only and never scored: these headers are written by the "
                    "receiving system but cannot be checked here, and a sender can add look-alike headers. A filter's "
                    "verdict is an opinion, not proof either way.",
                    "headers", EvidenceStatus.UNVERIFIED, {"verdicts": lines, "context_only": True},
                    signal_group="filter-verdict")]


def analyze_headers(ctx: AnalysisContext) -> list[Finding]:
    out: list[Finding] = _relay_findings(ctx) + _tenant_findings(ctx) + _filter_findings(ctx)
    for rec in ctx.parsed.messages:
        out.extend(_analyze_message(ctx, rec))
    return out


_MAILTO_OR_ADDR = re.compile(r"<?\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*>?")
_MAILTO = re.compile(r"(?i)<?\s*mailto:([^>?\s,]+)")


_MAIL_SUFFIX = re.compile(r"^-?(e?mails?|mailer|mailing|news|newsletters?|info|notifications?|noreply|updates|marketing)$")


def _same_brand(domain_a: str, domain_b: str) -> bool:
    la, lb = split_domain(domain_a)[1], split_domain(domain_b)[1]
    if not la or not lb or len(la) < 3:
        return False
    if la == lb:
        return True
    short, long_ = sorted((la, lb), key=len)
    return long_.startswith(short) and bool(_MAIL_SUFFIX.match(long_[len(short):]))


def mailing_list(rec: MessageRecord) -> dict[str, str] | None:
    """The list a message was distributed by, from its own List-Post / List-Id headers (RFC 2369/2919).
    {'post': posting address or '', 'domain': registrable domain of the list, 'id': List-Id}, or None."""
    h: dict[str, str] = {}
    for n, v in rec.headers:
        h.setdefault(n.lower(), " ".join(str(v).split()))
    post_m = _MAILTO.search(h.get("list-post", ""))
    post = post_m.group(1).lower() if post_m else ""
    if not post and h.get("precedence", "").lower() in ("bulk", "list") and not h.get("list-id"):
        # Lists from before RFC 2369 headers: 'Precedence: bulk' and a Sender that is also the Reply-To address.
        snd, rto = _MAILTO_OR_ADDR.search(h.get("sender", "")), _MAILTO_OR_ADDR.search(h.get("reply-to", ""))
        if snd and rto and snd.group(1).lower() == rto.group(1).lower():
            post = snd.group(1).lower()
    if not post:      # older lists (Yahoo Groups/eGroups, ezmlm): "Mailing-List: list name@example.com; contact ..."
        legacy = re.search(r"(?i)\blist\s+([^\s;<>]+@[^\s;<>]+)", h.get("mailing-list", "") or h.get("x-mailing-list", ""))
        post = legacy.group(1).lower().rstrip(".") if legacy else ""
    list_id = h.get("list-id", "")
    id_host = (re.search(r"<([^>]+)>", list_id) or re.search(r"(\S+)$", list_id))
    unsub = _MAILTO.search(h.get("list-unsubscribe", ""))
    domain = registrable_domain(post.rsplit("@", 1)[-1]) if post else \
        (registrable_domain(id_host.group(1)) if id_host else
         registrable_domain(unsub.group(1).rsplit("@", 1)[-1]) if unsub and (list_id or h.get("precedence") in ("list", "bulk"))
         else "")
    if not domain:
        return None
    return {"post": post, "domain": domain, "id": list_id[:120]}


def _analyze_message(ctx: AnalysisContext, rec: MessageRecord) -> list[Finding]:
    out: list[Finding] = []
    at = f"@{rec.path}" if rec.path != "0" else ""

    if not rec.from_ or not any(a.address for a in rec.from_):
        out.append(Finding("SND-006", Category.SENDER, Severity.LOW, "No usable From address",
                           "The message has no parseable From address, so sender relationships cannot be assessed.",
                           f"header:From{at}", EvidenceStatus.INCONCLUSIVE, signal_group=f"sender{at}"))
        return out

    from_count = sum(1 for n, _ in rec.headers if n.lower() == "from")
    # A broken From line skipped before the real headers (header injection) is a second From that some programs show.
    skipped_from = rec is ctx.parsed.top and bool(ctx.parsed.skipped_lines) \
        and re.match(r"(?i)\s*from\b", ctx.parsed.skipped_lines[0]) is not None
    from_count += int(skipped_from)
    if from_count > 1 or len(rec.from_) > 1:
        out.append(Finding("SND-005", Category.SENDER, Severity.MEDIUM, "Multiple From headers or addresses",
                           "A single message should have one From header with one author address (or a Sender header). "
                           "Multiple values can be used to confuse mail clients.",
                           f"header:From{at}", EvidenceStatus.VERIFIED,
                           {"from_headers": from_count, "addresses": [a.address for a in rec.from_],
                            **({"broken_from_line_before_headers": True} if skipped_from else {})},
                           signal_group=f"sender-from{at}"))

    frm = rec.from_[0]
    from_reg = registrable_domain(frm.domain)

    reply = _reg(rec.reply_to)
    webmail = {registrable_domain(d) for d in ctx.det("domain", "free_webmail_domains", [])}
    lst = mailing_list(rec)
    reply_addrs = {(a.address or "").lower() for a in rec.reply_to if a.address}
    # A mailing list sets Reply-To to its posting address and the envelope sender to its bounce address. That is only
    # accepted when the message's own list headers agree (Reply-To IS the List-Post address, or on the List-Id
    # domain), and never for a reply to free webmail. List headers can be forged, so the fact stays visible (LST-001).
    list_reply = bool(lst and reply_addrs and not (reply & webmail) and reply <= {lst["domain"]})
    list_bounce = bool(lst and rec.return_path and
                       {registrable_domain(a.domain) for a in rec.return_path if a.domain} <= {lst["domain"]})
    if lst and (list_reply or list_bounce) and from_reg and from_reg != lst["domain"]:
        out.append(Finding("LST-001", Category.SENDER, Severity.INFO,
                           "Mailing-list message: replies and bounces go to the list",
                           f"The message was distributed by the list {lst['id'] or lst['domain']}; "
                           + ("replies go to the list's posting address" if list_reply else "")
                           + (" and " if list_reply and list_bounce else "")
                           + ("bounces go to the list" if list_bounce else "")
                           + ". That is normal for mailing lists, so it is not counted as a sender mismatch. List "
                           "headers can be forged: if you are not on this list, treat the message with care.",
                           f"header:List-Id{at}", EvidenceStatus.VERIFIED,
                           {"list": lst, "reply_to": sorted(reply_addrs), "from_domain": from_reg},
                           signal_group=f"sender-list{at}"))
    mismatch = bool(reply and from_reg and from_reg not in reply and not list_reply)
    if mismatch and (reply & webmail) and from_reg not in webmail:
        # Stronger form of SND-001, raised INSTEAD of it (same fact, not counted twice): an organisation's mail whose
        # replies go to a personal webmail box is typical of a hijacked account or business-email compromise.
        out.append(Finding("SND-012", Category.SENDER, Severity.HIGH, "Replies go to a free webmail address",
                           f"The message comes from {from_reg}, but replies would go to a personal webmail address "
                           f"({', '.join(sorted(reply & webmail))}). Organisations rarely ask for replies to a free mailbox; "
                           "this is typical of a hijacked account or business-email compromise.",
                           f"header:Reply-To{at}", EvidenceStatus.VERIFIED,
                           {"from_domain": from_reg, "reply_to_domains": sorted(reply)},
                           signal_group=f"sender-reply{at}"))
    elif mismatch:
        out.append(Finding("SND-001", Category.SENDER, Severity.MEDIUM, "Reply-To domain differs from From domain",
                           "Replies would go to a different organisation than the visible sender. This is a common "
                           "business-email-compromise and credential-phishing pattern, though some legitimate services "
                           "also do it.",
                           f"header:Reply-To{at}", EvidenceStatus.VERIFIED,
                           {"from_domain": from_reg, "reply_to_domains": sorted(reply)},
                           signal_group=f"sender-reply{at}"))

    rp = {registrable_domain(a.domain) for a in rec.return_path if a.domain}
    if rp and from_reg and from_reg not in rp and not list_bounce:
        out.append(Finding("SND-002", Category.SENDER, Severity.LOW, "Return-Path domain differs from From domain",
                           "The envelope sender belongs to a different domain. Bulk mail and email service providers do this "
                           "legitimately, so it is weak evidence on its own.",
                           f"header:Return-Path{at}", EvidenceStatus.VERIFIED,
                           {"from_domain": from_reg, "return_path_domains": sorted(rp)},
                           signal_group=f"sender-rp{at}"))

    snd = _reg(rec.sender)
    list_sender = bool(lst and snd and snd <= {lst["domain"]})     # lists set Sender to their own address (RFC 5322)
    if snd and from_reg and from_reg not in snd and not list_sender:
        out.append(Finding("SND-007", Category.SENDER, Severity.LOW, "Sender header domain differs from From domain",
                           "The Sender header names a different domain than the From address.",
                           f"header:Sender{at}", EvidenceStatus.VERIFIED,
                           {"from_domain": from_reg, "sender_domains": sorted(snd)}, signal_group=f"sender-s{at}"))

    name = frm.display_name or ""
    # Lists that rewrite From to their own address (for DMARC) show the author as 'author@example via listname'.
    list_rewrite = bool(lst and from_reg == lst["domain"] and re.search(r"\s+via\s+\S+\s*$", name))
    if name and not list_rewrite:
        embedded = {registrable_domain(m) for m in _EMAIL_IN_TEXT.findall(name)}
        # 'Craig R.Hughes' is a name, not a domain: only text ending in a real public suffix counts.
        # A one-letter label is an initial ('Craig R.Hughes'), even where the ending is a real brand TLD (.hughes).
        embedded |= {registrable_domain(m) for m in _DOMAIN_IN_TEXT.findall(name)
                     if has_public_suffix(m) and len(split_domain(m)[1]) > 1}
        embedded.discard("")
        # The brand's own mailing domain is not a different domain: 'Academia.edu' from academia-mail.com,
        # 'MQL5.community' from mql5.com. Only the same name, or the name plus a mailing suffix, counts as the same
        # brand: 'paypal-security-alert' does not (lookalike rules judge that).
        embedded = {e for e in embedded if not _same_brand(e, from_reg)}
        if embedded and from_reg and from_reg not in embedded:
            out.append(Finding("SND-003", Category.SENDER, Severity.MEDIUM,
                               "Display name contains a different address or domain",
                               "The visible display name shows an address/domain that differs from the real sending domain, "
                               "which can make the sender look trustworthy in mail clients that hide the address.",
                               f"header:From{at}", EvidenceStatus.VERIFIED,
                               {"display_name": name, "embedded": sorted(embedded), "actual_domain": from_reg},
                               signal_group=f"sender-dn{at}"))
        else:
            tokens = set(re.findall(r"[a-z0-9]+", name.casefold()))
            # Look-alike spellings too: hidden characters removed, then letters folded to the shapes they imitate
            # ('PayPaI', 'Pаypal' with a Cyrillic а, 'Pay\u200bPal'). Same rule, same points (round 32).
            shapes = {skeleton(t) for t in re.findall(r"\w+", _visible_name(name))}
            for w in ctx.watch:
                if len(w.label) < 3 or from_reg == w.domain or split_domain(from_reg)[1] == w.label:
                    continue
                plain = w.label in tokens
                if plain or skeleton(w.label) in shapes:
                    out.append(Finding("SND-004", Category.SENDER, Severity.MEDIUM,
                                       f"Display name uses '{w.label}' but the domain is unrelated",
                                       f"The display name mentions {w.label!r}"
                                       f"{'' if plain else ' (spelled with look-alike or hidden characters)'} while the "
                                       f"message was sent from {from_reg}, which is not a known domain for that name. "
                                       "Display names are not verified by mail systems.",
                                       f"header:From{at}", EvidenceStatus.VERIFIED,
                                       {"display_name": name, "brand_domain": w.domain, "actual_domain": from_reg,
                                        "watch_kind": w.kind, "lookalike_spelling": not plain},
                                       signal_group=f"sender-dn{at}"))
                    break
            else:
                found = _brand_from_own_images(ctx, rec.path, name, tokens, from_reg, at)
                out.extend(found or _brand_from_text_claims(ctx, rec, name, from_reg, at))
        out.extend(_disguised_display_name(name, at))
    return out


# Formatting characters that show nothing: zero-width space/joiners, word joiner, invisible operators, BOM, soft
# hyphen, Arabic letter mark, Mongolian vowel separator, and the bidirectional controls that reorder text.
_HIDDEN_CHARS = re.compile("[\u00ad\u061c\u180e\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_ZWJ = "\u200d"
# Alphabets with letters that look like Latin ones. A word mixing Latin with these is a disguise; Chinese, Japanese,
# Korean, Arabic, Hebrew, Indic and Thai text are left out (real names mix them with Latin).
_LOOKALIKE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC", "TAI", "LISU", "VAI", "OSAGE", "GOTHIC")


def _is_emoji(ch: str) -> bool:
    return unicodedata.category(ch) == "So" or 0x1F000 <= ord(ch) <= 0x1FAFF or ch == "\ufe0f"


def _hidden_in_name(name: str) -> list[str]:
    found = [f"U+{ord(c):04X}" for c in _HIDDEN_CHARS.findall(name)]
    for i, ch in enumerate(name):                         # a zero-width joiner inside an emoji sequence is normal
        if ch == _ZWJ and not ((i and _is_emoji(name[i - 1])) or (i + 1 < len(name) and _is_emoji(name[i + 1]))):
            found.append("U+200D")
    return sorted(set(found))


def _visible_name(name: str) -> str:
    return _HIDDEN_CHARS.sub("", name).replace(_ZWJ, "")


def _mixed_script_words(name: str) -> list[str]:
    out = []
    for word in re.findall(r"\w+", _visible_name(name)):
        scripts = set()
        for ch in word:
            if ch.isalpha():
                try:
                    scripts.add(unicodedata.name(ch).split()[0])
                except ValueError:
                    pass
        if "LATIN" in scripts and any(s in scripts for s in _LOOKALIKE_SCRIPTS):
            out.append(word)
    return out


def _disguised_display_name(name: str, at: str) -> list[Finding]:
    hidden, mixed = _hidden_in_name(name), _mixed_script_words(name)
    if not (hidden or mixed):
        return []
    how = " and ".join(x for x in (("invisible characters" if hidden else ""),
                                   ("words mixing Latin with look-alike letters" if mixed else "")) if x)
    return [Finding("SND-014", Category.SENDER, Severity.MEDIUM, "Display name is disguised",
                    f"The sender's display name contains {how}. They make a name look like a known one, or slip it "
                    "past filters, while reading differently to a computer; genuine senders have no reason to use them.",
                    f"header:From{at}", EvidenceStatus.VERIFIED,
                    {"display_name": name, "hidden_characters": hidden, "mixed_script_words": mixed[:5]},
                    signal_group=f"sender-dn{at}")]


GENERIC_LABELS = {"www", "mail", "email", "cdn", "img", "images", "static", "assets", "media", "news", "info", "team",
                  "support", "service", "noreply", "app", "web", "online", "the", "and", "bank", "group"}


# "Copyright 2024 by Grab SG", "(c) Acme Ltd", "Team Grab", "The Acme Team", "Thanks, Acme Support"
_CLAIM = [re.compile(r"(?:[Cc]opyright|COPYRIGHT|\u00a9|\([cC]\))\s*(?:\u00a9\s*)?(?:\d{4}(?:\s*[-\u2013]\s*\d{4})?\s*)?"
                     r"(?:[Bb]y\s+)?([A-Z][A-Za-z0-9&]{2,})"),
          re.compile(r"\b[Tt]eam\s+([A-Z][A-Za-z0-9]{2,})\b"),
          re.compile(r"\b[Tt]he\s+([A-Z][A-Za-z0-9]{2,})\s+[Tt]eam\b")]
CLAIM_STOP = {"all", "rights", "the", "our", "your", "this", "copyright", "support", "customer", "service", "inc", "ltd",
              "llc", "company", "team", "members", "member", "leader", "lead", "building", "player", "work",
              # generic words that are not organisation names ('Copyright 2002 Media' from 'Media Unspun')
              "media", "news", "digital", "global", "online", "group", "network", "services", "solutions", "systems",
              "technologies", "international", "marketing", "newsletter", "editor", "editors", "staff", "admin",
              "web", "mail", "info", "community", "press", "publishing", "communications", "management"}


def _brand_from_text_claims(ctx: AnalysisContext, rec: MessageRecord, name: str, from_reg: str, at: str) -> list[Finding]:
    """The display name and the message's own sign-off or copyright line name the same organisation, but the
    sender's domain is unrelated ('GrabRewards' + 'Team Grab' + 'Copyright by Grab SG', sent from fillinghome.org).
    Two independent places in the message must agree on the name, so one stray word does not trigger it. Weaker
    than SND-011 (a logo hotlinked from the brand's own site) and in the same signal group, so they never stack."""
    if not from_reg or not name:
        return []
    owned = {registrable_domain(d) for d in ctx.det("domain", "brand_owned_domains", [])}
    if from_reg in owned:
        return []
    from_label = split_domain(from_reg)[1]
    text = "\n".join(p for p in (rec.text_body, rec.html_visible_text) if p)[:200_000]
    display = name.casefold()
    for pat in _CLAIM:
        for m in pat.finditer(text):
            claimed = m.group(1).casefold()
            if claimed in CLAIM_STOP or claimed not in display or claimed in from_label or from_label in claimed:
                continue
            return [Finding("SND-013", Category.SENDER, Severity.MEDIUM,
                            f"Message claims to be from '{m.group(1)}', but the sender is unrelated",
                            f"The display name ({name!r}) and the message's own text ({' '.join(m.group(0).split())!r}) "
                            f"both name {m.group(1)}, yet it was sent from {from_reg}. Hijacked or throwaway accounts "
                            "are often used to send mail in a well-known company's name. Organisations sometimes send "
                            "through partners, so confirm through a channel you already trust.",
                            f"header:From{at}", EvidenceStatus.VERIFIED,
                            {"display_name": name, "claimed": m.group(1), "claim_text": " ".join(m.group(0).split()),
                             "actual_domain": from_reg},
                            signal_group=f"sender-dn{at}")]
    return []


def _brand_from_own_images(ctx: AnalysisContext, path: str, name: str, tokens: set[str], from_reg: str,
                           at: str) -> list[Finding]:
    """The display name names an organisation whose own domain serves the message's images (its logo), but the message
    comes from elsewhere: the message itself shows which brand it imitates, so no brand list is needed.
    Not raised when the sender's own name is in the display name ('Microsoft Azure' from microsoft.com with images on
    azure.net is one company using several domains), when the sending domain carries the same name (acme-mail.com for
    Acme), or for a known brand-owned domain. Only images of this message count, not those of forwarded messages."""
    if not from_reg:
        return []
    owned = {registrable_domain(d) for d in ctx.det("domain", "brand_owned_domains", [])}
    from_label = split_domain(from_reg)[1]
    if from_label in tokens:
        return []
    for u in ctx.parsed.urls:
        if "html:img" not in u.sources or not u.host or path not in u.message_paths:
            continue
        reg = registrable_domain(u.host)
        label = split_domain(reg)[1] if reg else ""
        if (len(label) < 3 or label in GENERIC_LABELS or label not in tokens or reg == from_reg or reg in owned
                or label in from_label):
            continue
        return [Finding("SND-011", Category.SENDER, Severity.MEDIUM,
                        f"Display name and images claim '{label}', but the sender is unrelated",
                        f"The display name says {name!r} and the message loads its images from {reg}, the site of that "
                        f"name, yet it was sent from {from_reg}. Phishing kits often hotlink the real brand's logo. "
                        "Organisations sometimes send through other domains, so confirm before trusting either way.",
                        f"header:From{at}", EvidenceStatus.VERIFIED,
                        {"display_name": name, "image_domain": reg, "actual_domain": from_reg},
                        signal_group=f"sender-dn{at}")]
    return []


def _relay_findings(ctx: AnalysisContext) -> list[Finding]:
    """The message passed through a service whose purpose is sending mail with a forged sender.

    Received headers are untrusted input: anyone can prepend fake ones. The finding is 'verified' only when the
    fake-mailer name is the reverse-DNS name recorded by a trusted receiving system (see AUTH_PROVENANCE.md).
    A match in a hop the sender could have written, or in the self-declared HELO name, stays 'unverified'."""
    from engine.auth_analyzer import trusted_received_hops
    known = {registrable_domain(d) for d in ctx.rules.get("detection", {}).get("relays", {}).get("known_fake_mailers", [])}
    if not known:
        return []
    trusted, why_not = trusted_received_hops(list(ctx.parsed.messages[0].received[:50]), ctx.user.trusted_authserv_ids)
    out: list[Finding] = []
    for r in ctx.parsed.relays:
        for field_name, host in (("rdns", r["rdns"]), ("helo", r["from_host"])):
            if not (host and registrable_domain(host) in known):
                continue
            verified = r["hop"] in trusted and field_name == "rdns"
            if verified:
                basis = "recorded by a trusted receiving system (reverse-DNS name of the connecting server)"
            elif r["hop"] in trusted:
                basis = "only the name the sending server announced for itself (HELO), which it can choose freely"
            else:
                basis = f"in a Received header that could have been written by the sender ({why_not or 'hop not added by a trusted system'})"
            out.append(Finding("SND-009", Category.SENDER, Severity.HIGH, "Message was relayed by a fake-mailer service",
                               f"The Received chain names {registrable_domain(host)}, a service built to send email with a "
                               f"forged sender. Basis: {basis}.",
                               f"header:Received#{r['hop']}",
                               EvidenceStatus.VERIFIED if verified else EvidenceStatus.UNVERIFIED,
                               {"hop": r["hop"], "host": host, "ip": r["ip"], "matched_field": field_name,
                                "trusted_hop": r["hop"] in trusted}, signal_group="sender-relay"))
    # One finding is enough; keep the best-evidenced match (verified beats unverified, then topmost hop).
    out.sort(key=lambda f: (f.evidence_status != EvidenceStatus.VERIFIED, f.evidence["hop"]))
    return out[:1]
