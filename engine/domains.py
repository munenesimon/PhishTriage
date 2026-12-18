"""Domain helpers: registrable domains, IDN handling, confusable skeletons, edit distance.

Public-suffix data comes from tldextract's bundled snapshot (no network access). Private
suffixes are included so a.github.io and b.github.io are different owners.

The confusables table here is a curated subset (common Cyrillic/Greek/Latin-extended
lookalikes plus digit/letter swaps). It is deliberately conservative; replace
CONFUSABLES with data derived from Unicode's confusables.txt to widen coverage.
"""
from __future__ import annotations

import ipaddress
import unicodedata

import tldextract

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalise_host(host: str) -> str:
    return host.strip().strip(".").lower()


def registrable_domain(host: str) -> str:
    host = normalise_host(host)
    if not host or _is_ip(host):
        return host
    r = _EXTRACT(host)
    if r.top_domain_under_public_suffix:
        return r.top_domain_under_public_suffix
    # Suffix not in the public suffix list (.local, .corp, .internal, .test ...): use the last two labels
    # so sibling hosts of an internal domain still compare as the same site.
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def split_domain(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registrable label, public suffix)."""
    host = normalise_host(host)
    if not host or _is_ip(host):
        return "", host, ""
    r = _EXTRACT(host)
    if not r.suffix and "." in host:
        labels = host.split(".")
        return ".".join(labels[:-2]), labels[-2], labels[-1]
    return r.subdomain, r.domain, r.suffix


def to_unicode(host: str) -> str:
    out = []
    for label in normalise_host(host).split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        out.append(label)
    return ".".join(out)


def is_idn(host: str) -> bool:
    return any(l.startswith("xn--") for l in normalise_host(host).split(".")) or not host.isascii()


def scripts_in(label: str) -> set[str]:
    scripts = set()
    for ch in label:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                scripts.add("UNKNOWN")
    return scripts


CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ԛ": "q", "ԝ": "w", "ь": "b", "к": "k", "м": "m",
    "н": "h", "т": "t", "в": "b",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "ι": "i", "κ": "k", "χ": "x", "υ": "u", "β": "b",
    # Latin extended / dotless / misc
    "ı": "i", "ɩ": "i", "ℓ": "l", "ǀ": "l", "ο": "o", "ӏ": "l",
}

# After script folding, treat these as the same shape. Applied to BOTH sides of a comparison.
_SHAPE = str.maketrans({"0": "o", "1": "l", "i": "l", "|": "l", "5": "s", "3": "e"})


def skeleton(label: str) -> str:
    s = unicodedata.normalize("NFKC", label).casefold()
    s = "".join(CONFUSABLES.get(ch, ch) for ch in s)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.translate(_SHAPE).replace("rn", "m").replace("vv", "w")
    return s.replace("-", "")


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (insert, delete, substitute, transpose)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def has_public_suffix(host: str) -> bool:
    """True if the host ends in a known public suffix (so 'evil.example.com' yes, 'report.pdf' no)."""
    host = normalise_host(host)
    if not host or _is_ip(host) or "." not in host:
        return False
    r = _EXTRACT(host)
    return bool(r.suffix) and bool(r.domain)


def is_public_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """A public UNICAST address. Python's is_global also reports multicast addresses as global, which no lookup,
    indicator or provider submission should ever treat as a public host."""
    return bool(ip.is_global and not (ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_loopback
                                      or ip.is_link_local))
