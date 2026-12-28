"""URL checks. URLs are analysed as strings; nothing is ever fetched or opened."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit

from engine.context import AnalysisContext
from engine.domains import registrable_domain, split_domain
from engine.email_parser import ParsedUrl
from engine.findings import Category, EvidenceStatus, Finding, Severity

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "lnkd.in", "s.id", "v.gd", "bl.ink", "short.io",
}
UNCOMMON_TLDS = {"zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "icu", "cyou", "rest", "country", "kim"}
# Corporate link-protection services wrap the real link inside their own address, so a domain in their path is the
# destination being protected, not a disguise.
LINK_REWRITERS = ("urldefense.com", "urldefense.proofpoint.com", "safelinks.protection.outlook.com", "mimecast.com",
                  "mimecastprotect.com", "linkprotect.cudasvc.com", "scanner.topsec.com", "protection.sophos.com",
                  "secure-web.cisco.com", "clicktime.symantec.com", "tmase.trendmicro.com")


def _is_rewriter(host: str) -> bool:
    host = (host or "").lower()
    return any(host == r or host.endswith("." + r) for r in LINK_REWRITERS)
DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
# Images, stylesheets, scripts and fonts are resources, not pages: a word like "account" in their path is not a
# sign-in link (mail clients list image addresses in the plain-text body, so they also appear as text).
SOCIAL_PROFILE_SITES = {"facebook.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "tiktok.com",
                        "youtube.com", "pinterest.com", "threads.net", "t.me", "wa.me"}
STATIC_RESOURCE = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|tiff?|css|js|woff2?|ttf|eot|otf|mp4|webm|mp3)$", re.IGNORECASE)
LOGIN_WORDS = re.compile(r"(log-?in|sign-?in|verify|secure|account|update|password|webmail|auth)", re.IGNORECASE)
ANCHOR_URLISH = re.compile(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?(?:[/?#]\S*)?$", re.IGNORECASE)
PCT = re.compile(r"%[0-9a-fA-F]{2}")


def _ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


_PATH_DOMAIN = re.compile(r"(?i)^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|gov|edu|co|io|app|info|biz|online|site|"
                          r"me|us|uk|sg|ke|in|au|ca|de)$")


def _domain_in_path(path: str, host_reg: str) -> str:
    """'/grab.app.com/', '/paypal.com/signin/' or '/paypal.com' -> the domain-like segment; '' for file names
    ('/report.pdf', '/readme.md': those endings are not in the list) or the link's own domain. First 3 segments."""
    segments = [s for s in path.split("/")[1:] if s]
    for seg in segments[:3]:
        if "." in seg and _PATH_DOMAIN.match(seg) and registrable_domain(seg) != host_reg:
            return seg[:80]
    return ""


def _names_the_sender(shown_reg: str, actual_reg: str, from_regs: set[str]) -> bool:
    """The link text names the sender's own domain, or the same name with another ending as the link (zoom.com /
    zoom.us). Only then is a text/destination mismatch treated as ordinary click tracking."""
    if not shown_reg:
        return False
    if shown_reg in from_regs:
        return True
    label = split_domain(shown_reg)[1]
    return bool(label) and len(label) >= 3 and label == split_domain(actual_reg)[1]


def _anchor_host(text: str) -> str:
    m = ANCHOR_URLISH.match(text.strip())
    return m.group(1).lower() if m else ""


def analyze_urls(ctx: AnalysisContext) -> list[Finding]:
    out: list[Finding] = []
    top = ctx.parsed.top
    from_regs = {registrable_domain(a.domain) for a in top.from_ if a.domain}
    sender_regs = {registrable_domain(a.domain) for g in (top.from_, top.reply_to, top.return_path) for a in g if a.domain}
    watch_regs = {w.domain for w in ctx.watch}
    hosting = [d.lower() for d in ctx.det("url", "free_hosting_domains", [])]
    remote_refs: list[str] = []

    for u in ctx.parsed.urls:
        # Findings about the same site form one signal: many links to one site count once in full, then x0.25.
        site = (registrable_domain(u.host) if u.host else "") or u.host or str(u.index)
        ref, grp = f"url:{u.index}", f"url-site:{site}"
        active = [s for s in u.sources if s in ("html:a", "html:area", "html:form", "html:iframe")]
        try:
            parts = urlsplit(u.url)
            port = parts.port
        except ValueError:
            out.append(Finding("URL-015", Category.URL, Severity.LOW, "Malformed URL",
                               "The URL could not be parsed cleanly; malformed URLs are sometimes used to evade filters.",
                               ref, EvidenceStatus.INCONCLUSIVE, {"url": u.url}, signal_group=grp))
            continue
        host = u.host
        reg = registrable_domain(host) if host else ""

        # Anchor text that names a different site than the real destination
        if host:
            for text in u.anchor_texts:
                shown = _anchor_host(text)
                ordinary = not (_ip(host) or reg in SHORTENERS or split_domain(reg)[2] in UNCOMMON_TLDS
                                or any(host == p or host.endswith("." + p) for p in hosting))
                if (shown and registrable_domain(shown) != reg and ordinary
                        and _names_the_sender(registrable_domain(shown), reg, from_regs)):
                    # Measured: in real marketing mail the link text names the sender's own site and the link goes
                    # through its tracking or partner domain ('samsung.com' -> global-cdm.net). In ~250 phishing
                    # and spam mismatches this pattern was 5. Still shown, weighted low (CALIBRATION round 23). Only for
                    # an ordinary destination: a raw IP, shortener, free host or abuse-prone TLD stays URL-001 (high).
                    out.append(Finding("URL-019", Category.URL, Severity.LOW,
                                       "Link text names the sender's own site, but the link goes elsewhere",
                                       "The visible text names the sender's own website while the link goes through "
                                       "another domain. Marketing mail does this for click tracking, so it is weak "
                                       "evidence on its own; hover or check the destination before clicking.",
                                       ref, EvidenceStatus.VERIFIED,
                                       {"shown": text, "shown_domain": registrable_domain(shown), "actual_url": u.url,
                                        "actual_domain": reg}, signal_group=grp))
                    break
                if shown and registrable_domain(shown) != reg:
                    out.append(Finding("URL-001", Category.URL, Severity.HIGH, "Link text shows a different site than the link goes to",
                                       "The visible link text names one site while the link actually points to another. "
                                       "This is a classic way to disguise a malicious destination.",
                                       ref, EvidenceStatus.VERIFIED,
                                       {"shown": text, "shown_domain": registrable_domain(shown), "actual_url": u.url,
                                        "actual_domain": reg}, signal_group=grp))
                    break

        if u.scheme in DANGEROUS_SCHEMES and active:
            out.append(Finding("URL-004", Category.URL, Severity.HIGH, f"Link uses the '{u.scheme}:' scheme",
                               "Links using script, data or file schemes can execute content or hide the real target instead of "
                               "navigating to a web page.", ref, EvidenceStatus.VERIFIED, {"url": u.url[:200]}, signal_group=grp))
            continue
        if u.scheme not in ("http", "https", "ftp") or not host:
            continue

        if _ip(host):
            out.append(Finding("URL-002", Category.URL, Severity.MEDIUM, "Link points to a raw IP address",
                               "Legitimate services rarely ask users to sign in at a bare IP address.", ref,
                               EvidenceStatus.VERIFIED, {"url": u.url, "ip": host}, signal_group=grp))
        if reg in SHORTENERS:
            out.append(Finding("URL-003", Category.URL, Severity.LOW, "URL shortener hides the destination",
                               "The final destination cannot be seen without following the link, which this tool never does.",
                               ref, EvidenceStatus.VERIFIED, {"url": u.url, "shortener": reg},
                               signal_group="url-shorteners"))       # many shortened links are one repeated signal
        if parts.username is not None:
            sev = Severity.HIGH if "." in unquote(parts.username) else Severity.LOW
            out.append(Finding("URL-006", Category.URL, sev, "URL contains embedded credentials or a decoy before '@'",
                               "Text before '@' is ignored when choosing the destination but can look like a trusted domain.",
                               ref, EvidenceStatus.VERIFIED, {"userinfo": unquote(parts.username), "actual_host": host},
                               signal_group=grp))
        min_len = ctx.det("url", "min_length_for_encoding_check", 40)
        if len(u.url) >= min_len and len(PCT.findall(u.url)) * 3 / len(u.url) > ctx.det("url", "max_percent_encoded_ratio", 0.25):
            out.append(Finding("URL-007", Category.URL, Severity.LOW, "URL is heavily percent-encoded",
                               "Heavy encoding can be used to obscure the real path or evade pattern matching.", ref,
                               EvidenceStatus.VERIFIED, {"url": u.url[:200]}, signal_group=grp))
        if port not in (None, 80, 443):
            out.append(Finding("URL-008", Category.URL, Severity.LOW, f"Non-standard port {port}",
                               "Web links to unusual ports are uncommon for legitimate mail.", ref, EvidenceStatus.VERIFIED,
                               {"url": u.url, "port": port}, signal_group=grp))
        tld = split_domain(host)[2].rsplit(".", 1)[-1]
        if tld in UNCOMMON_TLDS:
            out.append(Finding("URL-009", Category.URL, Severity.LOW, f"Uncommon top-level domain '.{tld}'",
                               "Some TLDs are over-represented in abuse, but many legitimate sites use them. Weak evidence.",
                               ref, EvidenceStatus.VERIFIED, {"host": host}, signal_group=grp))
        if (reg and reg not in sender_regs and reg not in watch_regs and not _ip(host)
                and not STATIC_RESOURCE.search(parts.path or "")
                and LOGIN_WORDS.search((parts.path or "") + " " + host) and u.sources and "text" in u.sources + active):
            out.append(Finding("URL-011", Category.URL, Severity.LOW, "Sign-in style link on a domain unrelated to the sender",
                               "The link path or host suggests an account or sign-in page on a domain that is not the sender's.",
                               ref, EvidenceStatus.VERIFIED, {"url": u.url[:200], "domain": reg}, signal_group=grp))
        platform = next((p for p in hosting if host and (host == p or host.endswith("." + p))), None)
        if platform and (active or "text" in u.sources) and reg not in sender_regs:
            out.append(Finding("URL-017", Category.URL, Severity.MEDIUM, "Link goes to a free website-builder or hosting page",
                               f"{host} is a page on {platform}, where anyone can publish a site in minutes. Phishing "
                               "pages are often hosted this way because they cost nothing and take the platform's good "
                               "reputation; small organisations use such sites legitimately too.",
                               ref, EvidenceStatus.VERIFIED,
                               {"url": u.url[:200], "host": host, "platform": platform,
                                "link_text": (u.anchor_texts or [""])[0][:80]}, signal_group=grp))
        # Not on social-media profiles (facebook.com/shop.co is a user name) or static files (an S3 bucket named after
        # the company holding its logo): a disguise needs a page someone is meant to open.
        disguise = "" if (_is_rewriter(host) or reg in SOCIAL_PROFILE_SITES or STATIC_RESOURCE.search(parts.path or "")) \
            else _domain_in_path(parts.path or "", reg)
        if disguise and (active or "text" in u.sources):
            out.append(Finding("URL-018", Category.URL, Severity.MEDIUM, "Link path is dressed up as a different domain",
                               f"The link goes to {host}, but its path starts with '{disguise}', which reads like a web "
                               "address. Putting a familiar name in the path makes a link look like it belongs to that "
                               "site when glanced at.", ref, EvidenceStatus.VERIFIED,
                               {"url": u.url[:200], "host": host, "lookalike": disguise}, signal_group=grp))
        if "html:form" in u.sources:
            out.append(Finding("URL-013", Category.URL, Severity.MEDIUM, "Email contains a form that submits to an external URL",
                               "Forms inside email can collect credentials directly; legitimate services link to a web page instead.",
                               ref, EvidenceStatus.VERIFIED, {"action": u.url[:200]}, signal_group=grp))
        elif any(s in u.sources for s in ("html:script", "html:iframe", "html:embed")):
            out.append(Finding("URL-013", Category.URL, Severity.LOW, "Email references active content",
                               "The HTML references a script, frame or embed. Nothing is loaded by this tool.", ref,
                               EvidenceStatus.VERIFIED, {"url": u.url[:200], "sources": u.sources}, signal_group=grp))
        if any(s in u.sources for s in ("html:img", "html:link", "html:source")):
            remote_refs.append(ref)

    if remote_refs:
        out.append(Finding("URL-014", Category.URL, Severity.INFO, "Remote content references (not fetched)",
                           "The HTML references remote images or resources, which can act as tracking beacons. This tool "
                           "never loads them.", "html", EvidenceStatus.VERIFIED, {"refs": remote_refs[:20], "count": len(remote_refs)}))
    defanged = [f"url:{u.index}" for u in ctx.parsed.urls if "defanged in source" in u.sources]
    if defanged:
        out.append(Finding("URL-016", Category.URL, Severity.INFO, "Links were already defanged in this sample",
                           f"{len(defanged)} link(s) were written as hxxp:// or with [.] before the message reached PhishTriage, "
                           "so this copy was edited after delivery (typical of shared samples). They were analysed as the "
                           "links they stand for; nothing was fetched. Signatures over the body (DKIM) will not verify on "
                           "an edited copy.", "body", EvidenceStatus.VERIFIED, {"refs": defanged[:20], "count": len(defanged)}))
    return out
