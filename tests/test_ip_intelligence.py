import json
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

from config.user_config import UserConfig
from engine.ip_intelligence import (
    GeoIP, annotate_report, classify_ip, clean_path, geo_summary, geo_text, lookup_offline, normalise_ip,
)


class AddressNotFoundError(Exception):          # same class name the real geoip2 raises
    pass


class FakeReader:
    def __init__(self, path, kind, *, error=None, build_days_ago=3):
        self.path, self.kind, self.error, self.closed, self.queries = path, kind, error, False, []
        self.built = datetime.now(timezone.utc) - timedelta(days=build_days_ago)

    def city(self, ip):
        self.queries.append(ip)
        if self.error:
            raise self.error
        return NS(country=NS(name="Germany", iso_code="DE"), subdivisions=NS(most_specific=NS(name="Hesse")),
                  city=NS(name="Frankfurt"), postal=NS(code="60311"),
                  location=NS(latitude=50.11, longitude=8.68, accuracy_radius=100, time_zone="Europe/Berlin"))

    def asn(self, ip):
        self.queries.append(ip)
        if self.error:
            raise self.error
        return NS(autonomous_system_number=64500, autonomous_system_organization="Example Hosting Ltd")

    def metadata(self):
        return NS(build_epoch=int(self.built.timestamp()))

    def close(self):
        self.closed = True


class Factory:
    def __init__(self, **kw):
        self.kw, self.opened, self.readers = kw, [], []

    def __call__(self, path):
        self.opened.append(path)
        r = FakeReader(path, "asn" if "asn" in path.lower() else "city", **self.kw)
        self.readers.append(r)
        return r


CITY, ASN = "C:/dbs/GeoLite2-City.mmdb", "C:/dbs/GeoLite2-ASN.mmdb"


# ------------------------------------------------------------ classification
@pytest.mark.parametrize("value,scope", [
    ("8.8.8.8", "public"), ("2001:4860:4860::8888", "public"), ("10.1.2.3", "private or documentation range"),
    ("192.0.2.5", "private or documentation range"), ("127.0.0.1", "loopback"), ("::1", "loopback"),
    ("169.254.1.1", "link-local"), ("fe80::1", "link-local"), ("224.0.0.1", "multicast"),
    ("100.64.0.1", "shared address space (carrier-grade NAT)")])
def test_scope_classification(value, scope):
    assert classify_ip(value)["scope"] == scope


@pytest.mark.parametrize("value,expected", [
    ("8[.]8[.]8[.]8", "8.8.8.8"), ("8(.)8(.)8(.)8", "8.8.8.8"), ("8[dot]8[dot]8[dot]8", "8.8.8.8"),
    ("[2001:4860:4860::8888]", "2001:4860:4860::8888"), ("  8.8.4.4 \n", "8.8.4.4"), ("::ffff:8.8.8.8", "8.8.8.8")])
def test_input_is_normalised_the_way_analysts_paste_it(value, expected):
    assert str(normalise_ip(value)) == expected


@pytest.mark.parametrize("bad", ["", "   ", "999.1.1.1", "evil.example", "8.8.8", "http://8.8.8.8/", "8.8.8.8/24", "<script>"])
def test_invalid_input_gets_a_safe_message(bad):
    with pytest.raises(ValueError) as e:
        classify_ip(bad)
    assert bad.strip() not in str(e.value) or not bad.strip()           # the message never echoes the input


# ------------------------------------------------------------- never look up non-public
@pytest.mark.parametrize("value", ["10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "192.0.2.1", "::1", "fe80::1", "224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1", "0.0.0.0", "255.255.255.255"])
def test_non_public_addresses_never_reach_a_database(value):
    f = Factory()
    r = lookup_offline(value, CITY, ASN, reader_factory=f)
    assert f.opened == [] and r["geolocation"] is None and r["asn"] is None
    assert "not public" in r["message"] and "Nothing was looked up" in r["message"]


# ------------------------------------------------------------ configuration states
def test_no_database_configured_says_so():
    r = lookup_offline("8.8.8.8")
    assert r["message"] == "No local GeoIP database is configured. No network lookup was made."


def test_configured_but_missing_file_is_reported_accurately_without_leaking_the_directory(tmp_path):
    missing = tmp_path / "secret-dir" / "GeoLite2-City.mmdb"
    r = lookup_offline("8.8.8.8", str(missing))
    assert "City database file not found: GeoLite2-City.mmdb" in r["message"]
    assert "non-global" not in r["message"] and "not public" not in r["message"]      # the confusing old message
    assert "secret-dir" not in r["message"]


def test_missing_geoip2_package_is_explained(monkeypatch, tmp_path):
    db = tmp_path / "GeoLite2-City.mmdb"
    db.write_bytes(b"x")
    monkeypatch.setitem(sys.modules, "geoip2", None)
    monkeypatch.setitem(sys.modules, "geoip2.database", None)
    assert "optional geoip2 package is not installed" in lookup_offline("8.8.8.8", str(db))["message"]


@pytest.mark.parametrize("package_installed", [True, False])
def test_a_wrong_path_is_reported_as_a_wrong_path_whether_or_not_geoip2_is_installed(monkeypatch, tmp_path, package_installed):
    """The optional package may or may not be present on the user's machine; the answer about the path must not depend on it."""
    if not package_installed:
        monkeypatch.setitem(sys.modules, "geoip2", None)
        monkeypatch.setitem(sys.modules, "geoip2.database", None)
    r = lookup_offline("8.8.8.8", str(tmp_path / "GeoLite2-City.mmdb"))
    assert "City database file not found: GeoLite2-City.mmdb" in r["message"] and "geoip2" not in r["message"]


def test_existing_file_with_geoip2_missing_points_at_the_package(monkeypatch, tmp_path):
    db = tmp_path / "GeoLite2-City.mmdb"
    db.write_bytes(b"x")
    monkeypatch.setitem(sys.modules, "geoip2", None)
    monkeypatch.setitem(sys.modules, "geoip2.database", None)
    st = GeoIP(str(db)).status()
    assert st["city"]["ok"] is False and "geoip2 package is not installed" in st["city"]["message"]


def test_a_file_that_is_not_a_database_is_reported(tmp_path):
    pytest.importorskip("geoip2")
    bad = tmp_path / "GeoLite2-City.mmdb"
    bad.write_bytes(b"this is not a maxmind database" * 50)
    assert "could not be opened as a MaxMind database" in lookup_offline("8.8.8.8", str(bad))["message"]


def test_paths_from_environment_and_precedence(monkeypatch):
    monkeypatch.setenv("PHISHTRIAGE_GEOIP_CITY_DB", "C:/env/GeoLite2-City.mmdb")
    assert GeoIP().paths["city"] == "C:/env/GeoLite2-City.mmdb" and GeoIP().configured
    assert GeoIP("C:/explicit/City.mmdb").paths["city"] == "C:/explicit/City.mmdb"       # settings win over the environment


@pytest.mark.parametrize("path,name", [("C:\\secret\\dir\\GeoLite2-City.mmdb", "GeoLite2-City.mmdb"), ("/home/u/secret/GeoLite2-ASN.mmdb", "GeoLite2-ASN.mmdb"),
                                        ("GeoLite2-City.mmdb", "GeoLite2-City.mmdb")])
def test_messages_show_only_the_file_name_for_windows_and_posix_paths(path, name):
    from engine.ip_intelligence import file_name
    assert file_name(path) == name
    msg = lookup_offline("8.8.8.8", path)["message"]
    assert "secret" not in msg and "home" not in msg


def test_clean_path_strips_pasted_quotes():
    assert clean_path('  "C:\\dbs\\GeoLite2-City.mmdb"  ') == "C:\\dbs\\GeoLite2-City.mmdb" and clean_path(None) == ""


# --------------------------------------------------------------------- results
def test_successful_lookup_without_precise_details_by_default():
    f = Factory()
    r = lookup_offline("8.8.8.8", CITY, ASN, reader_factory=f)
    g = r["geolocation"]
    assert (g["country"], g["country_code"], g["region"], g["city"], g["accuracy_radius_km"]) == ("Germany", "DE", "Hesse", "Frankfurt", 100)
    assert r["asn"] == {"number": 64500, "organization": "Example Hosting Ltd"}
    assert "precise" not in g and "latitude" not in json.dumps(r) and "60311" not in json.dumps(r)
    assert r["message"].startswith("Offline database result.") and "not a person" in r["message"]


def test_precise_details_only_when_explicitly_requested():
    r = lookup_offline("8.8.8.8", CITY, ASN, precise=True, reader_factory=Factory())
    assert r["geolocation"]["precise"] == {"latitude": 50.11, "longitude": 8.68, "postal_code": "60311"}


def test_address_absent_from_the_database_is_not_an_error():
    r = lookup_offline("8.8.8.8", CITY, ASN, reader_factory=Factory(error=AddressNotFoundError("x")))
    assert r["geolocation"] is None and r["asn"] is None
    assert r["message"].startswith("No result from the local database.") and "(no record)" in r["message"]
    assert "unavailable" not in r["message"]


def test_wrong_database_type_is_explained():
    r = lookup_offline("8.8.8.8", CITY, reader_factory=Factory(error=TypeError("invalid method")))
    assert "could not answer this query (TypeError)" in r["message"]


def test_one_database_failing_does_not_hide_the_other():
    def factory(path):
        if "City" in path:
            raise RuntimeError("corrupt")
        return FakeReader(path, "asn")
    r = lookup_offline("8.8.8.8", CITY, ASN, reader_factory=factory)
    assert r["asn"]["number"] == 64500 and r["geolocation"] is None
    assert "City database" in r["message"] and "could not be opened" in r["message"]


def test_stale_database_is_called_out_and_fresh_is_not():
    old = lookup_offline("8.8.8.8", CITY, reader_factory=Factory(build_days_ago=90))
    assert "90 days ago" in old["message"] and "licence terms" in old["message"]
    assert "days ago" not in lookup_offline("8.8.8.8", CITY, reader_factory=Factory(build_days_ago=5))["message"]


def test_status_reports_ok_missing_and_invalid(tmp_path):
    with GeoIP(CITY, ASN, reader_factory=Factory()) as g:
        st = g.status()
    assert st["city"]["ok"] and st["city"]["file"] == "GeoLite2-City.mmdb" and st["city"]["age_days"] in (2, 3)
    with GeoIP(str(tmp_path / "nope.mmdb")) as g:
        st = g.status()
    assert st["city"]["ok"] is False and "not found" in st["city"]["message"] and st["asn"]["configured"] is False


def test_readers_are_opened_once_and_closed():
    f = Factory()
    with GeoIP(CITY, ASN, reader_factory=f) as g:
        for ip in ("8.8.8.8", "8.8.4.4", "1.1.1.1"):
            g.lookup(ip)
        assert f.opened == [CITY, ASN]                              # not reopened per lookup
    assert all(r.closed for r in f.readers)


# ------------------------------------------------------- reports: informational only
def test_geo_summary_keeps_country_and_as_only():
    full = lookup_offline("8.8.8.8", CITY, ASN, precise=True, reader_factory=Factory())
    s = geo_summary(full)
    assert s == {"country": "DE", "country_name": "Germany", "asn": 64500, "org": "Example Hosting Ltd"}
    assert geo_text(s) == "DE / AS64500 Example Hosting Ltd" and geo_text(None) == ""


def test_annotate_report_adds_notes_to_public_ips_and_relays_only():
    report = {"message": {"ips": [{"ip": "8.8.8.8", "is_public": True}, {"ip": "10.0.0.5", "is_public": False}],
                          "relays": [{"hop": 1, "ip": "8.8.4.4"}, {"hop": 2, "ip": ""}, {"hop": 3, "ip": "10.0.0.5"}]}}
    with GeoIP(CITY, ASN, reader_factory=Factory()) as g:
        n = annotate_report(report, g)
    m = report["message"]
    assert n == 2 and m["ips"][0]["geo"]["country"] == "DE" and "geo" not in m["ips"][1]
    assert m["relays"][0]["geo"]["asn"] == 64500 and "geo" not in m["relays"][1] and "geo" not in m["relays"][2]


def investigation(settings, repo, factory=None, geo_config=True):
    from engine.pipeline import analyze_eml
    from tests.builders import make
    raw = make([("From", "Ops <ops@sender.example>"), ("To", "me@corp.example"), ("Subject", "x"),
                ("Received", "from mail.sender.example (mail.sender.example. [8.8.4.4]) by mx.corp.example; Mon, 25 Jan 2021 02:00:02 -0800"),
                ("Received", "from internal (internal [10.9.8.7]) by mail.sender.example; Mon, 25 Jan 2021 02:00:01 -0800")],
               body="Click https://login.sender.example/x now. Verify your password.")
    user = UserConfig(geoip_city_db=CITY, geoip_asn_db=ASN) if geo_config else UserConfig()
    return analyze_eml(raw, "g.eml", settings, repo, user_config=user, geoip_factory=factory)


def test_pipeline_annotates_public_addresses_and_stores_no_coordinates(settings, repo):
    res = investigation(settings, repo, Factory())
    msg = res.report["message"]
    pub = next(i for i in msg["ips"] if i["ip"] == "8.8.4.4")
    assert pub["geo"] == {"country": "DE", "country_name": "Germany", "asn": 64500, "org": "Example Hosting Ltd"}
    assert not any("geo" in i for i in msg["ips"] if not i["is_public"])
    assert next(r for r in msg["relays"] if r["ip"] == "8.8.4.4")["geo"]["country"] == "DE"
    on_disk = (settings.json_reports_dir / f"{res.reference}.json").read_text()
    assert "50.11" not in on_disk and "60311" not in on_disk and "latitude" not in on_disk


def test_geolocation_never_changes_the_assessment(settings, repo):
    with_geo = investigation(settings, repo, Factory()).report
    without = investigation(settings, repo, None, geo_config=False).report
    a, b = with_geo["assessment"], without["assessment"]
    assert (a["risk_score"], a["risk_band"], a["confidence"]) == (b["risk_score"], b["risk_band"], b["confidence"])
    assert sorted(f["rule_id"] for f in with_geo["findings"]) == sorted(f["rule_id"] for f in without["findings"])


def test_a_broken_geoip_setup_cannot_break_an_investigation(settings, repo):
    def boom(path):
        raise RuntimeError("corrupt database")
    res = investigation(settings, repo, boom)
    assert res.report["assessment"]["status"] == "assessed"
    assert not any("geo" in i for i in res.report["message"]["ips"])


def test_exports_show_country_and_as_for_public_hops(settings, repo):
    from pypdf import PdfReader
    from reports.exports import export_pdf
    from engine.redaction import redact_report
    res = investigation(settings, repo, Factory())
    text = "".join("".join(p.extract_text().split()) for p in PdfReader(str(export_pdf(repo, settings, res.reference))).pages)
    assert "AS64500" in text and "DE/AS64500" in text
    red = redact_report(repo.get_by_reference(res.reference))
    assert any(i.get("geo") for i in red["message"]["ips"])             # public-address notes survive redaction


def test_user_config_round_trip_and_sanitising(tmp_path):
    cfg = UserConfig.from_dict({"geoip_city_db": '  "C:\\dbs\\GeoLite2-City.mmdb" ', "geoip_asn_db": 12345})
    assert cfg.geoip_city_db == "C:\\dbs\\GeoLite2-City.mmdb" and cfg.geoip_asn_db == ""
    assert UserConfig.from_dict({"geoip_city_db": "x" * 900}).geoip_city_db == "x" * 500
    assert UserConfig().geoip_city_db == "" and UserConfig().to_dict()["geoip_asn_db"] == ""


# ------------------------------- multicast is not a public host, anywhere in the project
MULTICAST = ["224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1"]


def test_parser_does_not_call_multicast_addresses_public():
    from engine.email_parser import parse_eml
    from tests.builders import make
    hops = [("Received", f"from x (x [{ip}]) by mx.example.net; Mon, 25 Jan 2021 02:00:0{i} -0800") for i, ip in enumerate(["224.0.0.1", "8.8.8.8"])]
    parsed = parse_eml(make(hops + [("From", "a@example.org"), ("Subject", "x")]))
    flags = {i.ip: i.is_public for i in parsed.ips}
    assert flags["224.0.0.1"] is False and flags["8.8.8.8"] is True


@pytest.mark.parametrize("ip", MULTICAST)
def test_abuseipdb_adapter_refuses_multicast_before_any_request(ip):
    from integrations.abuseipdb import AbuseIPDB
    from integrations.base import RejectedIndicator
    from tests.fakes import http
    client, session = http()
    with pytest.raises(RejectedIndicator):
        AbuseIPDB("K" * 16, http=client).lookup("ip", ip)
    assert session.calls == []


@pytest.mark.parametrize("ip", MULTICAST)
def test_redaction_masks_multicast_like_any_other_non_public_address(ip):
    from engine.redaction import redact_text
    assert ip not in redact_text(f"seen {ip} here") if ":" not in ip else True       # IPv4 text is masked
    from engine.redaction import _private_ip
    assert _private_ip(ip) is True


def test_attachment_inspector_does_not_report_multicast_as_an_indicator():
    from engine.attachment_inspector import extract_iocs
    assert extract_iocs("beacon to 224.0.0.1 and 8.8.8.8 and http://239.255.255.250/x", set())["ips"] == ["8.8.8.8"]


# -------------------------------------------- every extracted IP, located automatically
def _report():
    return {"message": {"ips": [{"ip": "8.8.4.4", "sources": ["header:Received"]}, {"ip": "10.0.0.5", "sources": ["header:Received"]},
                                {"ip": "224.0.0.1", "sources": ["text"]}],
                        "relays": [{"hop": 1, "ip": "8.8.4.4"}, {"hop": 2, "ip": "[private-ip]"}, {"hop": 3, "ip": ""}],
                        "attachments": [{"index": 1, "filename": "book.xlsx"}]},
            "inspection": {"results": {"attachment:1": {"filename": "book.xlsx", "iocs": {"ips": ["1.1.1.1", "8.8.4.4"]}}}}}


def test_collect_finds_ips_in_headers_relays_and_attachment_contents():
    from engine.ip_intelligence import collect_report_ips
    got = {x["ip"]: x["found_in"] for x in collect_report_ips(_report())}
    assert got["8.8.4.4"] == ["header:Received", "relay hop 1", "inside attachment:1 (book.xlsx)"]
    assert got["1.1.1.1"] == ["inside attachment:1 (book.xlsx)"]
    assert "[private-ip]" not in got and "" not in got and set(got) == {"8.8.4.4", "10.0.0.5", "224.0.0.1", "1.1.1.1"}


def test_locate_all_looks_up_only_public_addresses_and_never_returns_coordinates():
    from engine.ip_intelligence import locate_all
    f = Factory()
    with GeoIP(CITY, ASN, reader_factory=f) as g:
        rows, notes = locate_all(_report(), g)
    by = {r["ip"]: r for r in rows}
    assert by["8.8.4.4"]["country"] == "DE" and by["8.8.4.4"]["asn"] == 64500 and by["8.8.4.4"]["city"] == "Frankfurt"
    assert by["1.1.1.1"]["org"] == "Example Hosting Ltd"
    for ip in ("10.0.0.5", "224.0.0.1"):
        assert by[ip]["country"] == "" and "not a public address" in by[ip]["note"]
    queried = [q for r in f.readers for q in r.queries]
    assert set(queried) == {"8.8.4.4", "1.1.1.1"}                       # only public addresses reach the database
    assert "latitude" not in str(rows) and "60311" not in str(rows) and notes == []
    assert [r["public"] for r in rows] == [True, True, False, False]   # public first


def test_locate_all_without_a_database_uses_values_stored_at_analysis_time():
    from engine.ip_intelligence import locate_all
    rep = _report()
    rep["message"]["ips"][0]["geo"] = {"country": "NL", "asn": 1136, "org": "Stored Org"}
    rows, _ = locate_all(rep, None)
    by = {r["ip"]: r for r in rows}
    assert (by["8.8.4.4"]["country"], by["8.8.4.4"]["note"]) == ("NL", "from analysis time")
    assert by["1.1.1.1"]["note"] == "no local GeoIP database configured"


def test_locate_all_reports_a_database_problem_once_not_per_row():
    from engine.ip_intelligence import locate_all
    def broken(path):
        raise RuntimeError("corrupt")
    with GeoIP(CITY, reader_factory=broken) as g:
        rows, notes = locate_all(_report(), g)
    assert len(notes) == 1 and "could not be opened" in notes[0]
    assert all(r["note"] in ("lookup unavailable", "not looked up (not a public address)") for r in rows)


def test_no_record_is_labelled_as_such():
    from engine.ip_intelligence import locate_all
    with GeoIP(CITY, ASN, reader_factory=Factory(error=AddressNotFoundError("x"))) as g:
        rows, notes = locate_all(_report(), g)
    assert {r["note"] for r in rows if r["public"]} == {"no record in the local database"} and notes == []
