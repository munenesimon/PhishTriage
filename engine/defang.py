"""Defanging helpers so reports and the UI never present live, clickable indicators."""
from __future__ import annotations

import re
import string

_SCHEME = re.compile(r"^(h)(tt)(ps?)(://)", re.IGNORECASE)
_FTP = re.compile(r"^(f)(tp)(://)", re.IGNORECASE)


_DOT = re.compile(r"(?<!\[)\.(?!\])")
_AT = re.compile(r"(?<!\[)@(?!\])")


def _dots(text: str) -> str:
    """Defang '.' and '@' that are not already defanged, so applying defang twice changes nothing."""
    return _AT.sub("[@]", _DOT.sub("[.]", text))


def defang(indicator: str) -> str:
    """hxxps://example[.]com/path ; user[@]example[.]com ; 192[.]0[.]2[.]1"""
    if not indicator:
        return indicator
    out = indicator
    out = _SCHEME.sub(lambda m: "hxx" + m.group(3) + m.group(4), out)
    out = _FTP.sub(lambda m: "fxp" + m.group(3), out)
    # Defang dots only in the authority part of URLs; for bare domains/IPs defang all dots.
    m = re.match(r"^((?:hxxps?|fxp)://)([^/?#]*)(.*)$", out, re.IGNORECASE | re.DOTALL)
    if m:
        scheme, authority, rest = m.groups()
        return scheme + _dots(authority) + rest
    return _dots(out)


def refang(indicator: str) -> str:
    return (
        indicator.replace("[.]", ".")
        .replace("[@]", "@")
        .replace("hxxp", "http")
        .replace("fxp://", "ftp://")
    )


_URL_T = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']+")
_EMAIL_T = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
_IP_T = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_WWW_T = re.compile(r"(?i)\bwww\.[a-z0-9.-]+\.[a-z]{2,}\b")


def defang_text(text: str) -> str:
    """Defang every URL, email address, www-host and IPv4 address inside free text (for displaying decoded/hidden text)."""
    out = _URL_T.sub(lambda m: defang(m.group(0)), text or "")
    out = _EMAIL_T.sub(lambda m: defang(m.group(0)), out)
    out = _WWW_T.sub(lambda m: defang(m.group(0)), out)
    return _IP_T.sub(lambda m: defang(m.group(0)), out)


_MD_SPECIAL = set(string.punctuation)          # every ASCII punctuation char can carry Markdown meaning


def md_escape(value) -> str:
    """Make a value render literally inside st.table, whose cells are interpreted as Markdown.

    Every ASCII punctuation character is backslash-escaped (valid CommonMark), so no emphasis, headings, links, colour
    directives can form, whatever the email contained. URL-, www- and email-like text is also defanged first, because the
    table renderer turns such text into links after Markdown is parsed. The reader sees plain, unclickable text."""
    if value is None:
        return ""
    text = defang_text(str(value))          # the renderer links URL-, www- and email-like text even when escaped
    return "".join("\\" + ch if ch in _MD_SPECIAL else ch for ch in text)
