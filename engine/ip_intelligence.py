"""Privacy-preserving IP classification and optional OFFLINE MaxMind GeoLite2 lookup.

* Never touches the network: databases are local files the user obtained under MaxMind's own terms. They are not
  bundled or redistributed with PhishTriage.
* Only PUBLIC addresses are ever looked up. Private, loopback, link-local, shared (CGNAT), multicast and reserved
  addresses are classified and nothing more.
* Results are approximate and describe network infrastructure (often a hosting provider, VPN or proxy), not a person
  or an exact device. They are context for the analyst and are NEVER used for scoring.
* By default the output has no coordinates or postal code (they look far more precise than they are).
"""
from __future__ import annotations

import ipaddress
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from engine.domains import is_public_address

STALE_DAYS = 30
_SHARED = ipaddress.ip_network("100.64.0.0/10")
_DOT_FORMS = (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("(dot)", "."))


def normalise_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Accept what analysts actually paste: spaces, defanged dots, [bracketed] IPv6, IPv4-mapped IPv6."""
    t = (text or "").strip()
    for old, new in _DOT_FORMS:
        t = t.replace(old, new)
    if t.startswith("[") and t.endswith("]"):
        t = t[1:-1]
    try:
        ip = ipaddress.ip_address(t.strip())
    except ValueError:
        raise ValueError("Enter a valid IPv4 or IPv6 address (defanged forms like 8[.]8[.]8[.]8 are fine).") from None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped                         # ::ffff:8.8.8.8 is really 8.8.8.8
    return ip


def classify_ip(value: str) -> dict[str, Any]:
    ip = normalise_ip(value)
    if ip.is_loopback:
        scope = "loopback"
    elif ip.is_link_local:
        scope = "link-local"
    elif ip.is_multicast:
        scope = "multicast"
    elif ip.version == 4 and ip in _SHARED:
        scope = "shared address space (carrier-grade NAT)"
    elif ip.is_private:
        scope = "private or documentation range"
    elif ip.is_reserved or ip.is_unspecified:
        scope = "reserved"
    else:
        scope = "public" if is_public_address(ip) else "non-public"
    return {"ip": str(ip), "version": ip.version, "scope": scope, "is_global": is_public_address(ip),
            "is_private": ip.is_private, "is_loopback": ip.is_loopback, "is_link_local": ip.is_link_local,
            "is_multicast": ip.is_multicast, "is_reserved": ip.is_reserved}


def _env(name: str) -> str:
    return os.environ.get(name, "").strip()


def file_name(path: str) -> str:
    """Last path component for BOTH Windows and POSIX separators, so messages never reveal a directory."""
    return re.split(r"[\\/]", path.strip())[-1]


def clean_path(value: str | None) -> str:
    return (value or "").strip().strip('"').strip("'").strip()


class GeoIP:
    """Opens each configured database at most once; use as a context manager or call close()."""

    def __init__(self, city_db: str | None = None, asn_db: str | None = None, *,
                 reader_factory: Callable[[str], Any] | None = None, now: Callable[[], datetime] | None = None) -> None:
        self.paths = {"city": clean_path(city_db) or _env("PHISHTRIAGE_GEOIP_CITY_DB"),
                      "asn": clean_path(asn_db) or _env("PHISHTRIAGE_GEOIP_ASN_DB")}
        self._factory = reader_factory
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._readers: dict[str, Any] = {}
        self._errors: dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def configured(self) -> bool:
        return any(self.paths.values())

    def __enter__(self) -> "GeoIP":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            for r in self._readers.values():
                try:
                    r.close()
                except Exception:
                    pass
            self._readers.clear()

    # ------------------------------------------------------------ readers
    def _open(self, kind: str) -> Any | None:
        """Return a reader, or None with the reason stored in self._errors[kind]."""
        label = kind.upper() if kind == "asn" else kind.capitalize()
        path = self.paths[kind]
        with self._lock:
            if kind in self._readers:
                return self._readers[kind]
            if kind in self._errors:
                return None
            if not path:
                return None
            name = file_name(path)
            if self._factory is None:
                # Check the PATH first: a wrong path must be reported as a wrong path whether or not the optional
                # geoip2 package happens to be installed.
                if not Path(path).is_file():
                    self._errors[kind] = f"{label} database file not found: {name}. Check the path."
                    return None
                try:
                    import geoip2.database  # type: ignore
                except ImportError:
                    self._errors[kind] = ("The optional geoip2 package is not installed, so local databases cannot be read. "
                                          "Install it with: pip install geoip2")
                    return None
                factory = geoip2.database.Reader
            else:
                factory = self._factory
            try:
                self._readers[kind] = factory(path)
            except FileNotFoundError:
                self._errors[kind] = f"{label} database file not found: {name}. Check the path."
                return None
            except Exception as exc:
                self._errors[kind] = f"{label} database {name} could not be opened as a MaxMind database ({type(exc).__name__})."
                return None
            return self._readers[kind]

    def _build_info(self, kind: str) -> dict[str, Any] | None:
        reader = self._readers.get(kind)
        try:
            epoch = reader.metadata().build_epoch  # type: ignore[union-attr]
            built = datetime.fromtimestamp(epoch, timezone.utc)
        except Exception:
            return None
        age = (self._now() - built).days
        return {"built": built.date().isoformat(), "age_days": age, "stale": age > STALE_DAYS}

    def status(self) -> dict[str, dict[str, Any]]:
        """Per database: configured?, readable?, build date, a message. Used by Settings to confirm a path."""
        out: dict[str, dict[str, Any]] = {}
        for kind in ("city", "asn"):
            entry: dict[str, Any] = {"configured": bool(self.paths[kind]), "file": file_name(self.paths[kind]) if self.paths[kind] else ""}
            if self.paths[kind]:
                reader = self._open(kind)
                entry["ok"] = reader is not None
                entry["message"] = self._errors.get(kind, "")
                if reader is not None:
                    entry.update(self._build_info(kind) or {})
            out[kind] = entry
        return out

    # ------------------------------------------------------------- lookup
    def lookup(self, value: str, precise: bool = False) -> dict[str, Any]:
        result = classify_ip(value)
        result.update(geolocation=None, asn=None, database={}, notes=[], message="")
        if not result["is_global"]:
            result["message"] = (f"This address is not public ({result['scope']}), so no geolocation applies. "
                                 "Nothing was looked up.")
            return result
        if not self.configured:
            result["message"] = "No local GeoIP database is configured. No network lookup was made."
            return result

        notes: list[str] = result["notes"]
        found = False
        city = self._open("city") if self.paths["city"] else None
        if self.paths["city"] and city is None:
            notes.append(self._errors.get("city", "The city database could not be opened."))
        elif city is not None:
            try:
                r = city.city(result["ip"])
                geo: dict[str, Any] = {
                    "country": getattr(r.country, "name", None), "country_code": getattr(r.country, "iso_code", None),
                    "region": getattr(r.subdivisions.most_specific, "name", None), "city": getattr(r.city, "name", None),
                    "accuracy_radius_km": getattr(r.location, "accuracy_radius", None),
                    "time_zone": getattr(r.location, "time_zone", None)}
                if precise:
                    geo["precise"] = {"latitude": getattr(r.location, "latitude", None),
                                      "longitude": getattr(r.location, "longitude", None),
                                      "postal_code": getattr(r.postal, "code", None)}
                result["geolocation"], found = geo, True
            except Exception as exc:
                notes.append("The address is not in the local city database (no record)." if type(exc).__name__ == "AddressNotFoundError"
                             else f"The city database could not answer this query ({type(exc).__name__}); is it a GeoLite2 City file?")
            result["database"]["city"] = self._build_info("city")
        asn = self._open("asn") if self.paths["asn"] else None
        if self.paths["asn"] and asn is None:
            notes.append(self._errors.get("asn", "The ASN database could not be opened."))
        elif asn is not None:
            try:
                r = asn.asn(result["ip"])
                result["asn"], found = {"number": r.autonomous_system_number, "organization": r.autonomous_system_organization}, True
            except Exception as exc:
                notes.append("The address is not in the local ASN database (no record)." if type(exc).__name__ == "AddressNotFoundError"
                             else f"The ASN database could not answer this query ({type(exc).__name__}); is it a GeoLite2 ASN file?")
            result["database"]["asn"] = self._build_info("asn")
        for kind, info in result["database"].items():
            if info and info["stale"]:
                notes.append(f"The {kind} database was built {info['age_days']} days ago ({info['built']}). Locations change over "
                             "time; check your MaxMind licence terms about keeping it updated.")
        head = ("Offline database result. It is approximate and describes network infrastructure (often a hosting provider, "
                "VPN or proxy), not a person or an exact device." if found else "No result from the local database.")
        result["message"] = " ".join([head] + notes)
        return result


def geoip_from_settings(city_db: str | None, asn_db: str | None, reader_factory: Callable[[str], Any] | None = None) -> GeoIP | None:
    g = GeoIP(city_db, asn_db, reader_factory=reader_factory)
    return g if g.configured else None


def lookup_offline(value: str, city_db: str | None = None, asn_db: str | None = None, precise: bool = False,
                   reader_factory: Callable[[str], Any] | None = None) -> dict[str, Any]:
    with GeoIP(city_db, asn_db, reader_factory=reader_factory) as g:
        return g.lookup(value, precise=precise)


def geo_summary(result: dict[str, Any]) -> dict[str, Any] | None:
    """The short, informational form stored in reports: country and autonomous system only."""
    out: dict[str, Any] = {}
    geo = result.get("geolocation") or {}
    if geo.get("country_code") or geo.get("country"):
        out["country"] = geo.get("country_code") or geo.get("country")
        out["country_name"] = geo.get("country")
    asn = result.get("asn") or {}
    if asn.get("number") is not None:
        out["asn"], out["org"] = asn["number"], asn.get("organization")
    return out or None


def annotate_report(report: dict[str, Any], geo: GeoIP) -> int:
    """Add an informational 'geo' note (country, AS) to public IPs and relay hops. Never used for scoring."""
    msg = report["message"]
    cache: dict[str, dict[str, Any] | None] = {}

    def info(ip: str) -> dict[str, Any] | None:
        if ip not in cache:
            try:
                cache[ip] = geo_summary(geo.lookup(ip))
            except ValueError:
                cache[ip] = None
        return cache[ip]

    n = 0
    for entry in list(msg.get("ips", [])) + list(msg.get("relays", [])):
        if entry.get("ip") and (g := info(entry["ip"])):
            entry["geo"] = g
            n += 1
    return n


def geo_text(g: dict[str, Any] | None) -> str:
    if not g:
        return ""
    bits = [g.get("country") or ""]
    if g.get("asn") is not None:
        bits.append(f"AS{g['asn']} {g.get('org') or ''}".strip())
    return " / ".join(b for b in bits if b)


# ------------------------------------------------------- every IP in an investigation
def collect_report_ips(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Every IP address an investigation extracted (headers, links, relay hops, attachment contents), with where it was seen.

    Masked values from redacted reports (e.g. "[private-ip]") are skipped."""
    found: dict[str, list[str]] = {}
    attachments = {f"attachment:{a.get('index', i + 1)}": a.get("filename", "")
                   for i, a in enumerate((report.get("message") or {}).get("attachments", []))}

    def add(value: str, where: str) -> None:
        try:
            ip = str(normalise_ip(value))
        except ValueError:
            return
        places = found.setdefault(ip, [])
        if where not in places:
            places.append(where)

    msg = report.get("message") or {}
    for entry in msg.get("ips", []):
        for src in entry.get("sources") or ["message"]:
            add(entry.get("ip", ""), src)
    for hop in msg.get("relays", []):
        if hop.get("ip"):
            add(hop["ip"], f"relay hop {hop.get('hop', '?')}")
    for ref, res in (((report.get("inspection") or {}).get("results")) or {}).items():
        name = res.get("filename") or attachments.get(ref, "")
        for ip in (res.get("iocs") or {}).get("ips", []):
            add(ip, f"inside {ref}" + (f" ({name})" if name else ""))
    return [{"ip": ip, "found_in": places} for ip, places in found.items()]


def locate_all(report: dict[str, Any], geo: GeoIP | None) -> tuple[list[dict[str, Any]], list[str]]:
    """Classify every extracted IP and, for public ones, add offline country/region/city and AS.

    Results already stored at analysis time are reused; otherwise the local databases are queried now (offline).
    Never returns coordinates. Returns (rows, notes) where notes describe database problems once, not per row."""
    stored: dict[str, dict[str, Any]] = {}
    msg = report.get("message") or {}
    for entry in list(msg.get("ips", [])) + list(msg.get("relays", [])):
        if entry.get("ip") and entry.get("geo"):
            stored.setdefault(entry["ip"], entry["geo"])
    rows: list[dict[str, Any]] = []
    notes: list[str] = []
    for item in collect_report_ips(report):
        c = classify_ip(item["ip"])
        row: dict[str, Any] = {"ip": c["ip"], "scope": c["scope"], "public": c["is_global"], "found_in": item["found_in"],
                               "country": "", "region": "", "city": "", "asn": None, "org": "", "note": ""}
        if not c["is_global"]:
            row["note"] = "not looked up (not a public address)"
        elif geo is not None:
            res = geo.lookup(c["ip"])
            g, a = res.get("geolocation") or {}, res.get("asn") or {}
            row.update(country=g.get("country_code") or g.get("country") or "", region=g.get("region") or "",
                       city=g.get("city") or "", asn=a.get("number"), org=a.get("organization") or "")
            if not g and not a:
                row["note"] = "no record in the local database" if "(no record)" in res["message"] else "lookup unavailable"
            for n in res.get("notes", []):
                if "(no record)" not in n and n not in notes:
                    notes.append(n)
        elif c["ip"] in stored:
            s = stored[c["ip"]]
            row.update(country=s.get("country") or "", asn=s.get("asn"), org=s.get("org") or "", note="from analysis time")
        else:
            row["note"] = "no local GeoIP database configured"
        if geo is not None and not row["country"] and not row["asn"] and c["ip"] in stored:
            s = stored[c["ip"]]
            row.update(country=s.get("country") or "", asn=s.get("asn"), org=s.get("org") or "", note="from analysis time")
        rows.append(row)
    rows.sort(key=lambda r: (not r["public"], r["ip"]))
    return rows, notes


def row_network(row: dict[str, Any]) -> str:
    return geo_text({"country": row.get("country"), "asn": row.get("asn"), "org": row.get("org")})


def row_place(row: dict[str, Any]) -> str:
    return ", ".join(x for x in (row.get("city"), row.get("region")) if x)
