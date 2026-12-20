"""Phase 7: VirusTotal and URLScan lookups, local ClamAV and YARA scanning."""
import hashlib
import importlib.util
import shutil
import subprocess
import sys

import pytest

from config.secrets import SecretStore
from config.user_config import UserConfig
from engine.scanners import ClamAV, ScannerError, ScanTarget, load_yara_rules, run_scanners, scan_message
from integrations.base import InvalidKeyError, MalformedResponse, ProviderError, RateLimitedError, RejectedIndicator
from integrations.manager import build_plan
from integrations.registry import build_providers
from integrations.urlscan import URLScan
from integrations.virustotal import VirusTotal, url_id
from tests.fakes import FakeResponse, http
from tests.builders import make

SHA = "a" * 64
needs_yara = pytest.mark.skipif(importlib.util.find_spec("yara") is None, reason="yara-python is not installed")


def vt(*responses):
    h, s = http(*responses)
    return VirusTotal("VTKEY" * 4, http=h), s


def stats(mal=0, sus=0, und=60, harm=10):
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": mal, "suspicious": sus, "undetected": und,
                                                            "harmless": harm, "timeout": 0},
                                    "last_analysis_date": 1797600000, "reputation": -5,
                                    "type_description": "Win32 EXE", "meaningful_name": "invoice.exe\u202e"}}}


# --------------------------------------------------------------------------------------------- VirusTotal
def test_virustotal_reads_reports_only_with_the_key_in_a_header():
    p, s = vt(FakeResponse(200, stats(mal=5)))
    o = p.lookup("file_hash", SHA)
    call = s.calls[0]
    assert call["method"] == "GET" and call["url"] == f"https://www.virustotal.com/api/v3/files/{SHA}"
    assert call["headers"]["x-apikey"] == "VTKEY" * 4 and call["allow_redirects"] is False
    assert "VTKEY" not in call["url"] and not call["params"]
    assert o.verdict == "malicious" and o.detections == 5 and o.confidence is None
    assert o.details["name"] == "invoice.exe" and o.details["engines"] == 75


@pytest.mark.parametrize("mal,sus,verdict", [(3, 0, "malicious"), (1, 0, "suspicious"), (0, 2, "suspicious"), (0, 1, "unknown"),
                                             (0, 0, "unknown")])
def test_virustotal_verdicts_never_claim_clean(mal, sus, verdict):
    p, _ = vt(FakeResponse(200, stats(mal=mal, sus=sus)))
    assert p.lookup("file_hash", SHA).verdict == verdict


def test_virustotal_no_record_is_unknown():
    p, _ = vt(FakeResponse(404, {"error": {"code": "NotFoundError"}}))
    o = p.lookup("domain", "never-seen.example")
    assert o.verdict == "unknown" and "no record" in o.details["note"]


def test_virustotal_paths_for_each_indicator_type():
    url = "https://evil.example/login?id=1"
    for itype, value, path in (("ip", "203.0.113.9", None), ("ip", "8.8.8.8", "ip_addresses/8.8.8.8"),
                               ("domain", "Evil.Example", "domains/evil.example"), ("url", url, f"urls/{url_id(url)}")):
        p, s = vt(FakeResponse(200, stats()))
        if path is None:
            with pytest.raises(RejectedIndicator):                 # documentation range is not public
                p.lookup(itype, value)
            continue
        p.lookup(itype, value)
        assert s.calls[0]["url"].endswith(path)
    assert "=" not in url_id("https://a.example/?x=1")


@pytest.mark.parametrize("itype,value", [("file_hash", "abc"), ("file_hash", "g" * 64), ("ip", "10.0.0.1"),
                                         ("url", "ftp://x.example/a"), ("email", "a@b.example")])
def test_virustotal_rejects_what_it_must_not_send(itype, value):
    p, s = vt(FakeResponse(200, stats()))
    with pytest.raises(RejectedIndicator):
        p.lookup(itype, value)
    assert s.calls == []


def test_virustotal_errors():
    for resp, exc in ((FakeResponse(429, {}, {"Retry-After": "60"}), RateLimitedError), (FakeResponse(401, {}), InvalidKeyError),
                      (FakeResponse(200, {"data": {"attributes": {}}}), MalformedResponse)):
        p, _ = vt(resp)
        with pytest.raises(exc):
            p.lookup("file_hash", SHA)


def test_virustotal_needs_terms_acknowledged(tmp_path):
    store = SecretStore(tmp_path, use_default_keyring=False)
    store.set("virustotal", "K" * 64)
    user = UserConfig(providers_enabled={"virustotal": True})
    usable, why = build_providers(user, store)
    assert "virustotal" not in usable and "terms" in why["virustotal"]
    user.virustotal_terms_acknowledged = True
    assert "virustotal" in build_providers(user, store)[0]


# --------------------------------------------------------------------------------------------- URLScan
URL = "https://login.evil.example/session?t=abc"
RESULT = {"verdicts": {"overall": {"score": 100, "malicious": True, "categories": ["phishing"], "brands": ["microsoft"]}},
          "page": {"domain": "login.evil.example", "ip": "203.0.113.5"}}


def us(*responses, **kw):
    h, s = http(*responses)
    sleeps = []
    return URLScan("USKEY" * 4, http=h, sleep=sleeps.append, **kw), s, sleeps


def test_urlscan_reuses_an_existing_scan_without_submitting():
    p, s, sleeps = us(FakeResponse(200, {"results": [{"_id": "0e37e828-a9d9-45c0-ac50-1ca579b86c72"}]}), FakeResponse(200, RESULT))
    o = p.lookup("url", URL)
    assert [c["method"] for c in s.calls] == ["GET", "GET"] and sleeps == []
    assert 'page.url:"https://login.evil.example/session?t=abc"' in s.calls[0]["params"]["q"]
    assert o.verdict == "malicious" and o.details["categories"] == ["phishing"] and o.details["scan"] == "existing"
    assert all(c["headers"]["API-Key"] == "USKEY" * 4 for c in s.calls)


def test_urlscan_submits_privately_then_polls_until_ready():
    p, s, sleeps = us(FakeResponse(200, {"results": []}), FakeResponse(200, {"uuid": "abc-123"}),
                      FakeResponse(404, {}), FakeResponse(404, {}), FakeResponse(200, RESULT))
    o = p.lookup("url", URL)
    post = [c for c in s.calls if c["method"] == "POST"]
    assert len(post) == 1 and post[0]["json"] == {"url": URL, "visibility": "private"}
    assert sleeps == [15.0, 5.0, 5.0] and o.verdict == "malicious" and o.details["scan"] == "new (private)"


def test_urlscan_gives_up_politely_when_the_scan_is_slow():
    p, s, sleeps = us(FakeResponse(200, {"results": []}), FakeResponse(200, {"uuid": "abc-123"}), FakeResponse(404, {}),
                      max_wait=25.0)
    o = p.lookup("url", URL)
    assert o.verdict == "unknown" and "had not finished" in o.details["note"] and sum(sleeps) <= 25.0


def test_urlscan_verdict_rules_and_deleted_results():
    low = {"verdicts": {"overall": {"score": 10, "malicious": False}}}
    p, _, _ = us(FakeResponse(200, {"results": [{"_id": "0e37e828-a9d9-45c0-ac50-1ca579b86c72"}]}), FakeResponse(200, low))
    assert p.lookup("url", URL).verdict == "unknown"                       # never 'clean'
    p, _, _ = us(FakeResponse(200, {"results": [{"_id": "0e37e828-a9d9-45c0-ac50-1ca579b86c72"}]}), FakeResponse(410, {}))
    with pytest.raises(ProviderError, match="deleted"):
        p.lookup("url", URL)


def test_urlscan_only_takes_web_addresses_and_uses_the_chosen_visibility(tmp_path):
    p, s, _ = us(FakeResponse(200, {}))
    for itype, value in (("domain", "evil.example"), ("ip", "8.8.8.8"), ("url", "javascript:alert(1)")):
        with pytest.raises(RejectedIndicator):
            p.lookup(itype, value)
    assert s.calls == []
    store = SecretStore(tmp_path, use_default_keyring=False)
    store.set("urlscan", "K" * 36)
    prov = build_providers(UserConfig(providers_enabled={"urlscan": True}, urlscan_visibility="unlisted"), store)[0]["urlscan"]
    assert prov.visibility == "unlisted"


def test_urls_reach_urlscan_only_when_approved():
    from engine.pipeline import analyze_eml  # noqa: F401  (imports the report shape)
    report = {"message": {"messages": [{"from": [], "reply_to": [], "return_path": [], "sender": []}],
                          "ips": [], "urls": [{"url": URL, "host": "login.evil.example", "scheme": "https",
                                               "defanged": "hxxps://login[.]evil[.]example/session?t=abc"}],
                          "attachments": []}, "inspection": {}}
    providers = {"urlscan": URLScan("K" * 20)}
    assert build_plan(report, UserConfig(), providers).items == []
    items = build_plan(report, UserConfig(), providers, send_urls=True).items
    assert [(i.provider, i.indicator_type, i.indicator) for i in items] == [("urlscan", "url", URL)]


# --------------------------------------------------------------------------------------------- ClamAV
class Runner:
    def __init__(self, code=0, out=b"", err=b"", exc=None):
        self.code, self.out, self.err, self.exc, self.calls = code, out, err, exc, []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))
        if self.exc:
            raise self.exc
        return subprocess.CompletedProcess(cmd, self.code, self.out, self.err)


def test_clamav_reads_from_stdin_and_parses_results():
    r = Runner(1, b"stdin: Win.Trojan.Agent-123 FOUND\n")
    out = ClamAV(["clamdscan"], runner=r).scan(b"MZ payload")
    cmd, kw = r.calls[0]
    assert cmd == ["clamdscan", "--no-summary", "-"] and kw["input"] == b"MZ payload" and "shell" not in kw
    assert out == {"status": "infected", "signatures": ["Win.Trojan.Agent-123"], "note": ""}
    assert ClamAV(["c"], runner=Runner(0, b"stdin: OK\n")).scan(b"x")["status"] == "clean"


@pytest.mark.parametrize("runner", [Runner(2, b"", b"ERROR: Can't open database"), Runner(exc=subprocess.TimeoutExpired("c", 1)),
                                    Runner(exc=FileNotFoundError())])
def test_clamav_failures_are_unavailable_not_clean(runner):
    assert ClamAV(["c"], runner=runner).scan(b"x")["status"] == "unavailable"


@pytest.mark.skipif(shutil.which("clamscan") is None, reason="ClamAV is not installed")
def test_real_clamav_with_a_custom_eicar_signature(tmp_path):
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    db = tmp_path / "test.hdb"
    db.write_text(f"{hashlib.md5(eicar).hexdigest()}:{len(eicar)}:PhishTriage.Test.EICAR\n")
    clam = ClamAV([shutil.which("clamscan"), "-d", str(db)])
    assert clam.scan(eicar)["signatures"] == ["PhishTriage.Test.EICAR.UNOFFICIAL"]
    assert clam.scan(b"harmless")["status"] == "clean"


# --------------------------------------------------------------------------------------------- YARA
RULES = '''
rule Invoice_Lure { meta: severity = "high" description = "invoice lure wording"
  strings: $a = "overdue invoice" nocase condition: $a }
rule Macro_Marker { strings: $b = "AutoOpen" condition: $b }
'''


@needs_yara
def test_yara_rules_match_attachments_and_the_message(tmp_path):
    (tmp_path / "rules.yar").write_text(RULES)
    rules, n = load_yara_rules(str(tmp_path))
    found, section = run_scanners([ScanTarget("attachment:1", "doc.bin", b"Sub AutoOpen()"),
                                   ScanTarget("message", "the message source", b"Subject: OVERDUE INVOICE")],
                                  clamav=None, clamav_wanted=False, yara_rules=rules, yara_wanted=True)
    by = {(f.evidence_ref, f.evidence["rule"]): f for f in found}
    assert n == 1 and by[("message", "Invoice_Lure")].severity.value == "high"
    assert by[("attachment:1", "Macro_Marker")].severity.value == "medium"
    assert "invoice lure wording" in by[("message", "Invoice_Lure")].rationale


@needs_yara
def test_yara_configuration_errors_are_clear(tmp_path):
    with pytest.raises(ScannerError, match="does not exist"):
        load_yara_rules(str(tmp_path / "missing"))
    with pytest.raises(ScannerError, match="no .yar"):
        load_yara_rules(str(tmp_path))
    (tmp_path / "bad.yar").write_text("rule broken { condition: }")
    with pytest.raises(ScannerError, match="did not compile"):
        load_yara_rules(str(tmp_path))


# --------------------------------------------------------------------------------------------- pipeline and UI
@needs_yara
def test_pipeline_scans_attachments_in_memory_and_reports_missing_scanners(settings, repo, tmp_path):
    from engine.pipeline import analyze_eml
    from engine.redaction import redact_report
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "r.yar").write_text(RULES)
    raw = make([("From", "a@x.example"), ("To", "me@corp.example"), ("Subject", "Overdue invoice")], body="see file",
               attachments=[(b"Sub AutoOpen()\r\n", "application", "octet-stream", "for john.smith@corp.example.bin")])
    user = UserConfig(scanners={"clamav": True, "yara": True}, yara_rules_dir=str(rules_dir),
                      clamav_path=str(tmp_path / "no-such-clamscan"))
    res = analyze_eml(raw, "x.eml", settings, repo, user_config=user)
    rep = repo.get_by_reference(res.reference)
    ids = {f["rule_id"] for f in rep["findings"]}
    assert {"YAR-001", "SCN-001"} <= ids and rep["scanners"]["clamav"]["status"] == "unavailable"
    scn = next(f for f in rep["findings"] if f["rule_id"] == "SCN-001")
    assert "unknown, not clean" in scn["rationale"] and scn["evidence_status"] == "unavailable"
    assert not any(c["rule_id"] == "SCN-001" for c in rep["assessment"]["contributions"])      # never scored
    assert "john.smith@corp.example" in str(rep["scanners"]) and "john.smith@corp.example" not in str(redact_report(rep)["scanners"])
    assert not any(settings.evidence_dir.iterdir()) if settings.evidence_dir.exists() else True


def test_scanners_off_means_no_scanning_and_no_section(settings, repo):
    from engine.pipeline import analyze_eml
    res = analyze_eml(make([("From", "a@x.example"), ("To", "b@y.example"), ("Subject", "s")], body="x"), "x.eml", settings, repo)
    assert "scanners" not in repo.get_by_reference(res.reference)


def test_scan_message_uses_clamav_when_found(monkeypatch):
    from engine.email_parser import parse_eml
    parsed = parse_eml(make([("From", "a@x.example"), ("To", "b@y.example"), ("Subject", "s")], body="x",
                            attachments=[(b"MZ", "application", "octet-stream", "a.exe")]), keep_payloads=True)
    fake = ClamAV(["clamdscan"], runner=Runner(1, b"stdin: Test.Sig FOUND\n"))
    monkeypatch.setattr(ClamAV, "locate", classmethod(lambda cls, configured="": fake))
    found, section = scan_message(parsed, UserConfig(scanners={"clamav": True, "yara": False}))
    assert [f.rule_id for f in found] == ["AV-001"] and found[0].severity.value == "high"
    assert section["clamav"]["results"][0]["signatures"] == ["Test.Sig"]


@needs_yara
def test_ui_shows_scanner_results_and_settings(tmp_path, monkeypatch):
    from pathlib import Path
    import streamlit as st
    from streamlit.testing.v1 import AppTest
    from config.settings import Settings
    from database.repository import Repository
    from engine.pipeline import analyze_eml
    st.cache_resource.clear()
    monkeypatch.setenv("PHISHTRIAGE_DATA_DIR", str(tmp_path / "ud"))
    s = Settings(data_dir=tmp_path / "ud")
    repo = Repository(s)
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "r.yar").write_text(RULES)
    raw = make([("From", "a@x.example"), ("To", "me@corp.example"), ("Subject", "Overdue invoice")], body="x",
               attachments=[(b"Sub AutoOpen()", "application", "octet-stream", "m.bin")])
    ref = analyze_eml(raw, "x.eml", s, repo, user_config=UserConfig(scanners={"clamav": False, "yara": True},
                                                                     yara_rules_dir=str(rules_dir))).reference
    repo.close()
    at = AppTest.from_file(str(Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60)
    at.session_state["current"] = ref
    at.run()
    assert not at.exception
    cells = [str(v) for el in at.table for v in el.value.to_numpy().ravel()]
    assert any("Macro\\_Marker" in c or "Macro_Marker" in c for c in cells)
    at.session_state["open_page"] = "settings"                 # scanner settings live on the Settings page
    at.run()
    labels = {c.label for c in at.checkbox}
    assert "I have read VirusTotal's terms and my use is allowed under them" in labels
    assert "Scan attachments with ClamAV" in labels and any(sb.label == "Visibility of new scans" for sb in at.selectbox)
    st.cache_resource.clear()


@needs_yara
def test_scanners_still_see_attachments_when_inspection_is_on(settings, repo, tmp_path):
    """Inspection releases attachment bytes when done; scanners must run first (bug found in the browser check)."""
    from engine.pipeline import analyze_eml
    rules_dir = tmp_path / "yara"
    rules_dir.mkdir()
    (rules_dir / "r.yar").write_text(RULES)
    raw = make([("From", "a@x.example"), ("To", "me@corp.example"), ("Subject", "s")], body="see file",
               attachments=[(b"Sub AutoOpen()\r\n", "application", "octet-stream", "m.bin")])
    user = UserConfig(inspect_attachments=True, scanners={"clamav": False, "yara": True}, yara_rules_dir=str(rules_dir))
    rep = repo.get_by_reference(analyze_eml(raw, "x.eml", settings, repo, user_config=user, isolate_inspection=False).reference)
    assert [r["ref"] for r in rep["scanners"]["yara"]["results"]] == ["attachment:1", "message"]
    assert any(f["rule_id"] == "YAR-001" and f["evidence_ref"] == "attachment:1" for f in rep["findings"])


def test_clamav_is_found_in_the_usual_install_folder_when_not_on_path(tmp_path, monkeypatch):
    import engine.scanners as sc
    exe = tmp_path / "clamscan.exe"
    exe.write_bytes(b"")
    monkeypatch.setattr(sc.shutil, "which", lambda name: None)
    monkeypatch.setattr(sc, "DEFAULT_CLAMAV_DIRS", (str(tmp_path / "missing"), str(tmp_path)))
    assert ClamAV.locate().command == [str(exe)]
    assert ClamAV.locate(str(tmp_path / "nope.exe")) is None           # a typed path that does not exist is not replaced


@needs_yara
def test_an_empty_yara_folder_setting_says_what_to_do():
    with pytest.raises(ScannerError, match="No YARA rules folder is set"):
        load_yara_rules("")


@pytest.mark.parametrize("meta,expected", [({"severity": "critical"}, "high"), ({"severity": "HIGH"}, "high"),
                                           ({"severity": "low", "score": 90}, "low"), ({"score": 80}, "high"),
                                           ({"score": 75}, "medium"), ({"score": "40"}, "low"), ({"score": "x"}, "medium"),
                                           ({}, "medium"), ({"severity": "weird"}, "medium")])
def test_yara_severity_from_labels_and_yara_forge_scores(meta, expected):
    from engine.scanners import yara_severity
    assert yara_severity(meta) == expected


# ---------------------------------------------------------------- review of report PT-20261220-DD2FA4 (lab message)
def test_virustotal_suspicious_votes_only_are_explained_not_shown_as_zero_detections():
    p, _ = vt(FakeResponse(200, stats(mal=0, sus=2)))
    o = p.lookup("domain", "pashter.example").to_dict()
    assert o["verdict"] == "suspicious"
    basis = o["details"]["basis"]
    assert "0 malicious, 2 suspicious, of 72 engines" in basis and "reputation -5 (shown only, not used" in basis
    assert "rests on 'suspicious' votes only" in basis
    from integrations.findings import detection_text, observations_to_findings
    o.update(checked_at="2026-12-20T08:25:35+00:00", cache_status="live")
    text = observations_to_findings([o])[0].rationale
    assert "0 malicious, 2 suspicious" in text and "detection(s)" not in text
    assert detection_text(o) == "0 malicious, 2 suspicious / 72"
    assert detection_text({"detections": 18}) == "18" and detection_text({}) == "-"     # other providers unchanged


def test_a_malicious_virustotal_verdict_does_not_claim_suspicious_votes_only():
    p, _ = vt(FakeResponse(200, stats(mal=4, sus=0)))
    assert "votes only" not in p.lookup("file_hash", SHA).details["basis"]


def test_confidence_names_the_real_evidence_kinds_and_never_implies_authentication():
    from engine.correlation import _family_label
    snd = {"category": "sender", "rule_id": "SND-001"}
    auth = {"category": "authentication", "rule_id": "AUTH-005"}
    assert _family_label("sender and authentication headers", [snd]) == "sender headers (SND-001)"
    assert _family_label("sender and authentication headers", [auth]) == "authentication results (AUTH-005)"
    assert _family_label("sender and authentication headers", [snd, auth]) == \
        "sender headers and authentication results (AUTH-005, SND-001)"
    assert _family_label("attachments", [{"category": "attachment", "rule_id": "ATT-002"},
                                         {"category": "attachment", "rule_id": "INS-016"}]) == "attachments (ATT-002, INS-016)"


def test_confidence_reason_for_a_lab_like_message(settings, repo):
    """Reply-To mismatch + extortion text + disguised attachment, no trusted receiver: +2 for three kinds of verified
    evidence, worded without 'authentication'."""
    from engine.pipeline import analyze_eml
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", "<w:document/>")
    raw = make([("From", "Boss <boss@sender.example>"), ("Reply-To", "x@other.example"), ("To", "me@corp.example"),
                ("Subject", "Pay now")],
               body="You must pay 0.5 bitcoin to my wallet within 48 hours.",
               attachments=[(buf.getvalue(), "application", "pdf", "invoice.pdf")])
    rep = repo.get_by_reference(analyze_eml(raw, "x.eml", settings, repo).reference)
    reasons = rep["assessment"]["confidence_reasons"] if "confidence_reasons" in rep["assessment"] else rep["assessment"]["confidence"]["reasons"]
    corr = next(r for r in reasons if "corroborated" in r)
    assert corr.startswith("+2:") and "sender headers (SND-001)" in corr and "authentication" not in corr
    assert "attachments (ATT-002" in corr and "message text (CNT-009)" in corr


def test_provider_results_are_grouped_one_row_per_indicator():
    from integrations.findings import provider_cell, provider_matrix
    base = {"indicator_type": "ip", "indicator": "93.99.104.210", "checked_at": "2026-12-20T08:25:31+00:00", "cache_status": "cache"}
    obs = [{**base, "provider": "virustotal", "verdict": "suspicious", "detections": 1,
            "details": {"malicious": 1, "suspicious": 1, "engines": 92}},
           {**base, "provider": "abuseipdb", "verdict": "suspicious", "confidence": 28.0, "detections": 18},
           {**base, "provider": "otx", "verdict": "unknown", "detections": 0},
           {**base, "indicator_type": "domain", "indicator": "pashter.example", "provider": "virustotal", "verdict": "error",
            "error": {"message": "rate limited"}}]
    order, rows = provider_matrix(obs)
    assert order == ["abuseipdb", "otx", "virustotal"] and len(rows) == 2
    ip = next(r for r in rows if r["type"] == "ip")["cells"]
    assert ip == {"abuseipdb": "suspicious, 28/100, 18 reports", "otx": "unknown, 0 pulses",
                  "virustotal": "suspicious, 1 malicious, 1 suspicious votes"}
    assert provider_cell(obs[3]) == "error: rate limited"


def test_defanged_indicators_stay_on_one_line_but_raw_domains_are_still_escaped():
    import re
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "app.py").read_text()
    pattern = r"(?:[A-Za-z0-9_:+-]|\[\.\]){1,32}"
    assert f'DEFANGED_TOKEN = re.compile(r"{pattern}")' in src          # the pattern tested is the one in use
    dfg = re.compile(pattern)
    assert dfg.fullmatch("93[.]99[.]104[.]210") and dfg.fullmatch("pashter[.]com")
    assert not dfg.fullmatch("evil.example") and not dfg.fullmatch("a[.]b/c") and not dfg.fullmatch("x`y[.]z")
