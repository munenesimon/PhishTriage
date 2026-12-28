"""Detect text a reader cannot see, and decode encoded text, in the email itself.

Hidden text is a common filter-evasion technique: harmless words are hidden to dilute a classifier, or the real lure,
link or instructions are hidden from a quick human glance. Invisible Unicode characters split words ("pass\u200bword")
so keyword filters miss them. Both are LEADS: newsletters legitimately hide a short "preheader" line.

Nothing is rendered or fetched. HTML is tokenised only; CSS is read from inline style attributes (the usual place for
these tricks in email) and from <style> blocks for simple class/id selectors.
"""
from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser
from typing import Any

from engine import office_content as oc
from engine.office_content import printable_preview

SNIPPET = 300
MAX_ITEMS = 30
VOID = {"br", "img", "hr", "meta", "link", "input", "col", "area", "base", "wbr", "source", "track", "embed", "param"}
INVISIBLE = {"\u200b": "zero-width space", "\u200c": "zero-width non-joiner", "\u200d": "zero-width joiner",
             "\u2060": "word joiner", "\ufeff": "zero-width no-break space", "\u00ad": "soft hyphen",
             "\u180e": "Mongolian vowel separator", "\u2061": "function application", "\u2062": "invisible times",
             "\u2063": "invisible separator", "\u2064": "invisible plus", "\u034f": "combining grapheme joiner"}
WHITE = {"#fff", "#ffffff", "white", "rgb(255,255,255)", "#fefefe", "#fdfdfd", "rgba(255,255,255,1)"}
NAMED = {"white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "green": (0, 128, 0), "blue": (0, 0, 255),
         "navy": (0, 0, 128), "gray": (128, 128, 128), "grey": (128, 128, 128), "silver": (192, 192, 192),
         "whitesmoke": (245, 245, 245), "snow": (255, 250, 250), "ivory": (255, 255, 240), "transparent": None}
_COLOR = re.compile(r"(?i)#[0-9a-f]{3,8}\b|rgba?\([^)]*\)|\b(" + "|".join(NAMED) + r")\b")


def _rgb(token: str) -> tuple[int, int, int] | None:
    t = token.lower()
    if t in NAMED:
        return NAMED[t]
    if t.startswith("#"):
        h = t[1:]
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h[:3])
        try:
            return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
        except ValueError:
            return None
    nums = re.findall(r"[\d.]+", t)
    if len(nums) >= 3:
        if len(nums) >= 4 and float(nums[3]) == 0:
            return None                                              # fully transparent: no background of its own
        try:
            return tuple(min(255, int(float(n))) for n in nums[:3])   # type: ignore[return-value]
        except ValueError:
            return None
    return None


def own_background(style: dict[str, str]) -> bool | None:
    """The element's own background: True = coloured (any real colour, an image or a gradient, so white text shows),
    False = white or near-white (white text is invisible), None = it sets none and the parent's applies."""
    if "url(" in style.get("background-image", ""):
        return True                                            # a picture behind the text: treat as visible
    for key in ("background-color", "background"):
        value = style.get(key, "")
        if not value or value in ("none", "inherit", "initial", "transparent"):
            continue
        if "url(" in value or "gradient" in value:
            return True
        m = _COLOR.search(value)
        rgb = _rgb(m.group(0)) if m else None
        if rgb is not None:
            r, g, b = rgb
            return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 < 0.85    # relative brightness; white is 1.0
    return None


def background_is_set_and_not_light(style: dict[str, str]) -> bool:
    return own_background(style) is True


# Readable characters. Measured: legitimate preview lines reach ~350; 95% of spam that hides text hides 560+
# (typically ~12,000 characters of filter-evasion padding). See CALIBRATION round 19.
LONG_HIDDEN = 600
AI_INSTRUCTION = re.compile(r"(?i)\b(ignore|disregard|forget) (all |any )?(previous|prior|above|earlier) "
                            r"(instructions|prompts?|rules)\b|\b(as an|you are an?) (ai|assistant|language model)\b|"
                            r"\b(system prompt|summari[sz]e this (email|message) as)\b")


def snippet(text: str, n: int = SNIPPET) -> str:
    t = " ".join(text.split())
    return t if len(t) <= n else t[:n] + "..."


def _style_map(style: str) -> dict[str, str]:
    out = {}
    for part in (style or "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().lower()] = v.strip().lower().replace(" !important", "").replace("!important", "")
    return out


def _px(value: str) -> float | None:
    """CSS length in pixels. Viewport units assume a small (400 px) phone screen and character units an 8 px glyph,
    so a size only counts as tiny when it is tiny everywhere. Unknown units give None (not judged)."""
    m = re.match(r"^\s*(-?[\d.]+)\s*([a-z%]*)", (value or "").lower())
    if not m:
        return None
    try:
        n = float(m.group(1))
    except ValueError:
        return None
    factor = {"": 1, "px": 1, "pt": 1.33, "em": 16, "rem": 16, "%": 0.16, "vw": 4, "vh": 4, "vmin": 4, "vmax": 4,
              "ch": 8, "ex": 8}.get(m.group(2))
    return None if factor is None else n * factor


def hiding_technique(style: dict[str, str], attrs: dict[str, str]) -> str:
    """The reason an element's text is invisible, or '' if it is visible."""
    if "hidden" in attrs:
        return "hidden attribute"
    if style.get("display") == "none":
        return "display:none"
    if style.get("visibility") in ("hidden", "collapse"):
        return "visibility:hidden"
    if style.get("mso-hide") == "all":
        return "mso-hide:all"
    if style.get("opacity") not in (None, "") and (_px(style["opacity"]) or 0) == 0:
        return "opacity:0"
    fs = style.get("font-size")
    if fs is not None and (_px(fs) is not None) and _px(fs) <= 1.5:
        return f"font-size:{fs}"
    for dim in ("max-height", "height", "max-width", "width", "line-height"):
        if dim in style and _px(style[dim]) == 0 and style.get("overflow", "") in ("hidden", "") and dim != "line-height":
            return f"{dim}:0"
    for side in ("left", "top", "text-indent", "margin-left"):
        v = _px(style.get(side, ""))
        if v is not None and v <= -999:
            return f"{side} far off-screen"
    color = style.get("color", "").replace(" ", "")
    if color in WHITE and not background_is_set_and_not_light(style):
        return "white text"
    return ""


class _HiddenFinder(HTMLParser):
    def __init__(self, class_rules: dict[str, dict[str, str]]) -> None:
        super().__init__(convert_charrefs=True)
        # (tag, technique, coloured background in effect, text colour set here: 'white' / 'other' / '')
        self.stack: list[tuple[str, str, bool, str]] = []
        self.items: list[dict[str, Any]] = []
        self.buf: dict[str, list[str]] = {}
        self.class_rules = class_rules
        self.skip = 0

    def handle_starttag(self, tag: str, attrs_l: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "title", "head"):
            self.skip += 1
            return
        if tag in VOID:
            return
        attrs = {k.lower(): (v or "") for k, v in attrs_l}
        style: dict[str, str] = {}
        for cls in attrs.get("class", "").split():
            style.update(self.class_rules.get("." + cls.lower(), {}))
        if attrs.get("id"):
            style.update(self.class_rules.get("#" + attrs["id"].lower(), {}))
        style.update(_style_map(attrs.get("style", "")))
        if attrs.get("bgcolor"):
            bg = attrs["bgcolor"].strip().lower()
            # Email clients accept the legacy form without '#' (bgcolor="5caad2").
            style.setdefault("background-color", "#" + bg if re.fullmatch(r"[0-9a-f]{3}|[0-9a-f]{6}", bg) else bg)
        if attrs.get("background") and tag in ("td", "th", "table", "body", "div"):
            style.setdefault("background-image", f"url({attrs['background'][:200]})")
        if tag == "font" and attrs.get("color"):
            style.setdefault("color", attrs["color"].lower())
        parent_coloured = bool(self.stack) and self.stack[-1][2]          # the nearest background wins
        own = own_background(style)
        coloured = parent_coloured if own is None else own
        tech = hiding_technique(style, attrs)
        if tech == "white text" and parent_coloured and own is None:   # white on a coloured button/banner is visible
            tech = ""
        colour = style.get("color", "").replace(" ", "")
        self.stack.append((tag, tech, coloured, "white" if colour in WHITE else "other" if colour else ""))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in ("script", "style", "title", "head"):
            self.skip = max(0, self.skip - 1)
            return
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data: str) -> None:
        if self.skip or not data.strip():
            return
        # Structural hiding (display:none, opacity:0, tiny fonts...) on any ancestor hides the text.
        tech = next((t for _, t, _, _ in reversed(self.stack) if t and t != "white text"), "")
        if not tech and self.stack:
            # White text is judged on the NEAREST colour and the NEAREST background: a wrapper with white default
            # text does not hide a section that sets its own colour or sits on a dark or coloured background.
            colour = next((c for _, _, _, c in reversed(self.stack) if c), "")
            if colour == "white" and not self.stack[-1][2]:
                tech = "white text"
        if tech:
            self.buf.setdefault(tech, []).append(data)

    def handle_comment(self, data: str) -> None:
        if len(data.strip()) >= 20 and not data.strip().lower().startswith(("[if", "<![endif", "[endif")):
            self.buf.setdefault("HTML comment", []).append(data)


_CSS_RULE = re.compile(r"([.#][A-Za-z0-9_-]+)\s*\{([^}]*)\}")


def html_hidden_text(html: str) -> list[dict[str, Any]]:
    rules = {sel.lower(): _style_map(body) for sel, body in _CSS_RULE.findall(
        " ".join(re.findall(r"(?is)<style[^>]*>(.*?)</style>", html[:500_000])))}
    p = _HiddenFinder(rules)
    try:
        p.feed(html[:2_000_000])
        p.close()
    except Exception:
        pass
    out = []
    for tech, parts in p.buf.items():
        text = " ".join(" ".join(x.split()) for x in parts).strip()
        if text and readable_length(text):                       # spacer-only blocks hide nothing
            out.append({"where": "HTML body", "technique": tech, "chars": readable_length(text), "text": snippet(text)})
    return out[:MAX_ITEMS]


def readable_length(text: str) -> int:
    """Characters a reader could read: whitespace and invisible formatting characters are not counted. Preview lines
    are often followed by dozens of zero-width 'spacer' characters that stop inboxes showing the body; those are
    padding, not hidden content."""
    return sum(1 for ch in text if not ch.isspace() and ch not in INVISIBLE and unicodedata.category(ch) != "Cf")


def invisible_characters(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ch in text:
        if ch in INVISIBLE or (unicodedata.category(ch) == "Cf" and ch not in "\u200e\u200f"):
            name = INVISIBLE.get(ch) or unicodedata.name(ch, f"U+{ord(ch):04X}").lower()
            counts[name] = counts.get(name, 0) + 1
    return counts


def decoded_texts(text: str, where: str, max_items: int = 10) -> list[dict[str, Any]]:
    """Base64 runs in readable text, decoded in memory. Returns type, size and (for text) a bounded preview."""
    from engine.attachment_inspector import SCRIPT_MARKERS, extract_iocs
    import hashlib
    out = []
    for blob in oc.candidate_blobs(text):
        raw = oc.decode_blob(blob)
        if not raw or len(raw) < 16:
            continue
        kind, meaningful = oc.classify_decoded(raw)
        if not meaningful or kind.split()[0] in ("png", "jpeg", "gif"):
            continue
        rec = {"where": where, "type": kind, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
               "script_markers": [], "text": ""}
        if kind == "text" or kind.split()[0] in ("html", "script", "rtf"):
            inner = raw[:200_000].decode("utf-8", errors="replace")
            rec["text"] = printable_preview(inner)
            rec["script_markers"] = [n for n, rx in SCRIPT_MARKERS.items() if rx.search(inner)]
            rec["iocs"] = extract_iocs(inner, set())
        out.append(rec)
        if len(out) >= max_items:
            break
    return out



# A hidden web address is scored; an e-mail address is not a link (preview lines often name the account).
URLISH = re.compile(r"(?i)\b(https?://|www\.)")
WORD_SPLIT = re.compile("[A-Za-z0-9][" + "".join(INVISIBLE) + "]+[A-Za-z0-9]")


def analyze_hidden(ctx: Any) -> tuple[list[Any], dict[str, Any]]:
    """Findings plus a summary (stored in the report) for hidden text, invisible characters and encoded text."""
    from engine.findings import Category, EvidenceStatus, Finding, Severity
    summary: dict[str, Any] = {"hidden_text": [], "invisible_chars": [], "decoded": []}
    findings: list[Finding] = []
    per_message: dict[str, int] = {}          # hidden characters per message, so attached newsletters don't add up
    for rec in ctx.parsed.messages:
        at = "" if rec.path == "0" else f" (nested message {rec.path})"
        if rec.html_source:
            seen: set[str] = set()            # templates often write the same preview line twice, hidden two ways
            for item in html_hidden_text(rec.html_source):
                summary["hidden_text"].append({**item, "where": item["where"] + at})
                key = " ".join(item["text"].split()).lower()
                if item["technique"] != "HTML comment" and key not in seen:
                    seen.add(key)
                    per_message[rec.path] = per_message.get(rec.path, 0) + item["chars"]
        for label, text in (("subject", rec.subject), ("plain-text body", rec.text_body), ("HTML body", rec.html_visible_text)):
            counts = invisible_characters(text or "")
            if counts:
                summary["invisible_chars"].append({"where": label + at, "counts": counts,
                                                   "splits_words": len(WORD_SPLIT.findall(text or ""))})
        for label, text in (("plain-text body", rec.text_body), ("HTML body", rec.html_visible_text)):
            if len(summary["decoded"]) < 10 and text:
                summary["decoded"] += decoded_texts(text, label + at, 10 - len(summary["decoded"]))

    hidden = summary["hidden_text"]
    if hidden:
        real = [h for h in hidden if h["technique"] != "HTML comment"]
        total = sum(h["chars"] for h in real)
        linky = any(URLISH.search(h["text"]) for h in real)
        instructions = any(AI_INSTRUCTION.search(h["text"]) for h in real)
        # A short hidden preview line (newsletters show it as the inbox snippet; every template measured has one) is
        # reported but not scored. Long hidden text (filter-evasion padding), hidden links, or hidden instructions
        # aimed at AI assistants (short by nature) are scored. A preview line in each attached newsletter is still
        # a preview line, so the threshold is per message.
        long_ = max(per_message.values(), default=0) >= LONG_HIDDEN
        sev = Severity.MEDIUM if (long_ or linky or instructions) else Severity.INFO
        why = ("Hidden text is used to mislead filters or to hide instructions, for example to an AI assistant that "
               "summarises the email. It is an indicator, not proof of malicious intent."
               if sev == Severity.MEDIUM else
               "This is short and contains no link, which is typical of the hidden preview line newsletters use as the "
               "inbox snippet, so it is shown for review but not scored.")
        findings.append(Finding("CNT-010", Category.CONTENT, sev, "Hidden text in the email body"
                                + ("" if sev == Severity.MEDIUM else " (short, like a preview line)"),
                                f"{total} characters of text are present but would not be visible to the reader ("
                                + ", ".join(sorted({h['technique'] for h in hidden})) + "). " + why,
                                "body:html", EvidenceStatus.VERIFIED,
                                {"items": [{k: h[k] for k in ("where", "technique", "chars")} for h in hidden[:10]]},
                                signal_group="content-hidden"))
    inv = summary["invisible_chars"]
    if inv:
        splits = sum(i["splits_words"] for i in inv)
        n = sum(sum(i["counts"].values()) for i in inv)
        # Invisible characters that split words defeat keyword filters; ones that sit between words are spacing
        # (newsletter preview padding uses dozens of them), so those are shown but not scored.
        findings.append(Finding("CNT-011", Category.CONTENT,
                                Severity.MEDIUM if splits >= 3 else Severity.LOW if splits else Severity.INFO,
                                "Invisible characters in the text",
                                f"{n} invisible character(s) found" + (f", {splits} of them splitting words" if splits else "")
                                + ". Characters such as zero-width spaces break up words so keyword filters miss them.",
                                "body:text", EvidenceStatus.VERIFIED, {"where": inv[:5]}, signal_group="content-invisible"))
    active = [d for d in summary["decoded"] if d["script_markers"] or any(d.get("iocs", {}).get(k) for k in ("urls", "domains", "ips"))
              or d["type"].split()[0] in ("windows-executable", "elf-executable", "script", "html", "zip")]
    if active:
        exe = any(d["type"].split()[0] in ("windows-executable", "elf-executable") for d in active)
        findings.append(Finding("CNT-012", Category.CONTENT, Severity.HIGH if exe else Severity.MEDIUM,
                                "Encoded content in the email body",
                                "Base64 text in the message decodes to " + "; ".join(
                                    f"{d['type']} ({d['size']} bytes" + (", markers: " + ", ".join(d['script_markers']) if d['script_markers'] else "") + ")"
                                    for d in active[:5]) + ". Encoding hides links and instructions from filters.",
                                "body", EvidenceStatus.VERIFIED, {"decoded": [{k: d[k] for k in ("where", "type", "size", "sha256")} for d in active[:5]]},
                                signal_group="content-encoded"))
    for d in summary["decoded"]:                   # keep counts, not the indicator lists, in the stored summary
        d["indicators"] = sum(len(v) for v in d.pop("iocs", {}).values())
    return findings, summary
