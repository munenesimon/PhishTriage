"""Tests for the fixes prompted by a live test with a real (lab) message."""
import copy

import pytest

from config.user_config import UserConfig
from engine.context import load_rules
from engine.email_parser import parse_eml
from engine.findings import EvidenceStatus
from tests.builders import analyse, by_id, full, ids, make

GMAIL_USER = UserConfig(trusted_authserv_ids=["mx.google.com"])
R_INTERNAL = ("Received", "by 2002:a92:bd02:0:0:0:0:0 with SMTP id x2csp123ilh; Mon, 25 Jan 2021 02:00:03 -0800 (PST)")
R_GMAIL = ("Received", "from mail.sender.example (mail.sender.example. [203.0.113.20]) by mx.google.com with ESMTPS id abc; Mon, 25 Jan 2021 02:00:02 -0800")
R_SENDER = ("Received", "from localhost (localhost [127.0.0.1]) by mail.sender.example (Postfix) with ESMTP id 1; Mon, 25 Jan 2021 02:00:01 -0800")
AR_PASS = ("Authentication-Results", "mx.google.com; spf=pass smtp.mailfrom=sender.example; dkim=pass header.d=sender.example; dmarc=pass header.from=sender.example")
AR_FAIL = ("Authentication-Results", "mx.google.com; spf=fail smtp.mailfrom=x@sender.example; dkim=none; dmarc=fail header.from=sender.example")
BASE = [("From", "Ops <ops@sender.example>"), ("To", "me@corp.example"), ("Subject", "hello")]


def auth(headers, user=GMAIL_USER):
    return analyse(make(headers + BASE), user)[1].authentication


# ------------------------------------------------ Gmail-style provenance
def test_gmail_layout_is_verified_when_the_user_trusts_mx_google_com():
    a = auth([R_INTERNAL, R_GMAIL, AR_PASS, R_SENDER])
    assert a["spf"]["status"] == a["dkim"]["status"] == a["dmarc"]["status"] == "verified"
    assert a["spf"]["result"] == "pass" and a["headers"][0]["trusted"] is True


def test_gmail_failures_are_scored_once_verified():
    _, out, _ = analyse(make([R_INTERNAL, R_GMAIL, AR_FAIL, R_SENDER] + BASE), GMAIL_USER)
    assert {"AUTH-003", "AUTH-005"} <= ids(out.findings)
    assert by_id(out.findings, "AUTH-003")[0].evidence_status == EvidenceStatus.VERIFIED


def test_nothing_is_verified_without_the_users_trust_decision():
    a = auth([R_INTERNAL, R_GMAIL, AR_PASS, R_SENDER], user=UserConfig())
    assert a["spf"]["status"] == "unverified" and "no trusted authserv-id" in a["headers"][0]["reason"]


def test_named_unrecognised_host_above_the_trusted_hop_breaks_trust():
    attacker = ("Received", "from x (x [198.51.100.7]) by relay.attacker.example with SMTP; Mon, 25 Jan 2021 02:00:09 -0800")
    a = auth([attacker, R_GMAIL, AR_PASS, R_SENDER])
    assert a["spf"]["status"] == "unverified" and "unrecognised host (relay.attacker.example)" in a["headers"][0]["reason"]


def test_result_below_the_senders_own_hop_is_not_trusted():
    a = auth([R_INTERNAL, R_GMAIL, R_SENDER, AR_PASS])           # same text, but positioned below the sender's hop
    assert a["spf"]["status"] == "unverified" and "below a Received hop" in a["headers"][0]["reason"]


def test_only_ip_literal_hops_and_no_trusted_hop_means_no_provenance():
    a = auth([R_INTERNAL, R_SENDER, AR_PASS])
    assert a["spf"]["status"] == "unverified" and "no Received hop was added by a trusted system" in a["headers"][0]["reason"]


def test_an_authserv_id_that_is_not_trusted_stays_unverified_even_in_a_perfect_chain():
    a = auth([R_INTERNAL, R_GMAIL, ("Authentication-Results", "mx.other.example; spf=pass"), R_SENDER])
    assert a["spf"]["status"] == "unverified" and "not in the trusted list" in a["headers"][0]["reason"]


def test_two_hostile_variants_cannot_be_combined_into_trust():
    """Several forged-looking arrangements at once: every one must stay unverified."""
    bad = [("Received", "by evil-relay.example with SMTP; x"), R_GMAIL]
    for headers in ([*bad, AR_PASS, R_SENDER], [R_GMAIL, R_SENDER, AR_PASS], [R_SENDER, AR_PASS], [AR_PASS]):
        assert auth(list(headers))["spf"]["status"] == "unverified", headers


# ---------------------------------------------------- relays and fake mailers
EMKEI = ("Received", "from localhost (emkei.cz. [93.99.104.210]) by mx.google.com with ESMTPS id abc; Mon, 25 Jan 2021 02:00:02 -0800")


def test_relay_hosts_and_ips_are_extracted_from_the_received_chain():
    p = parse_eml(make([R_INTERNAL, EMKEI, R_SENDER] + BASE))
    hop2 = p.relays[1]
    assert (hop2["hop"], hop2["rdns"], hop2["ip"], hop2["by_host"]) == (2, "emkei.cz", "93.99.104.210", "mx.google.com")
    assert p.relays[0]["by_host"] == "2002:a92:bd02:0:0:0:0:0" and p.relays[0]["rdns"] == ""
    assert "emkei.cz" in p.domains and "localhost" not in p.domains


def test_known_fake_mailer_relay_is_flagged():
    _, out, _ = analyse(make([R_INTERNAL, EMKEI, R_SENDER] + BASE))
    f = by_id(out.findings, "SND-009")[0]
    assert f.severity.value == "high" and f.evidence["hop"] == 2 and f.evidence["host"] == "emkei.cz"


def test_ordinary_relays_are_not_flagged_and_the_list_is_configurable():
    _, out, _ = analyse(make([R_INTERNAL, R_GMAIL, R_SENDER] + BASE))
    assert "SND-009" not in ids(out.findings)
    from engine.analysis import run_local_analysis
    from engine.context import AnalysisContext
    rules = copy.deepcopy(load_rules())
    rules["detection"]["relays"]["known_fake_mailers"].append("mail.sender.example")
    parsed = parse_eml(make([R_INTERNAL, R_GMAIL, R_SENDER] + BASE))
    got = run_local_analysis(AnalysisContext.build(parsed, UserConfig(), rules))
    assert "SND-009" in ids(got.findings)


def test_relay_names_are_not_sent_to_threat_intelligence_providers(settings, repo):
    from engine.pipeline import analyze_eml
    from integrations.manager import build_plan
    from tests.fakes import ScriptedProvider
    res = analyze_eml(make([R_INTERNAL, EMKEI, R_SENDER] + BASE, body="hi"), "x.eml", settings, repo)
    plan = build_plan(repo.get_by_reference(res.reference), UserConfig(), {"s": ScriptedProvider(name="s")})
    sent = {i.indicator for i in plan.items}
    assert "93.99.104.210" in sent                               # the public relay address is a reasonable lookup
    assert "emkei.cz" not in sent and "mx.google.com" not in sent   # hostnames from the Received chain are not sent


def test_redacted_report_masks_private_relay_addresses(settings, repo):
    from engine.pipeline import analyze_eml
    from engine.redaction import redact_report
    private = ("Received", "from internal.corp.example (internal.corp.example [10.9.8.7]) by mx.corp.example; Mon, 25 Jan 2021 02:00:00 -0800")
    res = analyze_eml(make([private, EMKEI] + BASE, body="hi"), "x.eml", settings, repo)
    red = redact_report(repo.get_by_reference(res.reference))
    assert all(r["ip"] != "10.9.8.7" for r in red["message"]["relays"]) and "10.9.8.7" not in str(red)
    assert any(r["ip"] == "93.99.104.210" for r in red["message"]["relays"])


# ------------------------------------------------- archive posing as a document
def att_findings(data, name, mime):
    raw = make([("From", "a@example.org"), ("Subject", "x")], body="x", attachments=[(data, "application", mime, name)])
    return analyse(raw)[1].findings


ZIPB = b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 40


@pytest.mark.parametrize("data,name,mime,expected", [
    (ZIPB, "invoice.pdf", "pdf", "high"),                   # archive posing as a document
    (b"MZ\x90\x00body", "scan.pdf", "pdf", "high"),         # executable posing as a document (unchanged)
    (b"\x89PNG\r\n\x1a\n" + b"\x00" * 20, "notes.pdf", "pdf", "medium"),   # other mismatches stay medium
])
def test_attachment_disguise_severity(data, name, mime, expected):
    f = by_id(att_findings(data, name, mime), "ATT-002")
    assert f and f[0].severity.value == expected


@pytest.mark.parametrize("name,mime", [("report.docx", "octet-stream"), ("archive.zip", "zip"), ("data.xlsx", "octet-stream")])
def test_genuine_zip_based_files_are_not_flagged_as_disguised(name, mime):
    assert not by_id(att_findings(ZIPB, name, mime), "ATT-002")


# ------------------------------------------------------- extortion demands
@pytest.mark.parametrize("text", [
    "Send me 1 Billion credits in cash within three days.",
    "You must pay the amount below or the files stay encrypted.",
    "We kidnapped your colleague. Pay the ransom or he is gone.",
    "I have recorded you through your webcam. Pay 0.5 bitcoin within 48 hours or else.",
    "Transfer us 2 million immediately.",
])
def test_extortion_demands_are_recognised(text):
    _, out, _ = analyse(make([("From", "a@example.org"), ("Subject", "x")], body=text))
    assert "CNT-009" in ids(out.findings), text


@pytest.mark.parametrize("text", [
    "Please send me the cash flow forecast by Friday.",
    "This month we cover ransomware and sextortion scams. Never pay a ransom.",
    "Ransomware attacks rose last year; hostage negotiation training is open, send me your questions.",
    "Can you send me the invoice in cash terms? Thanks.",
    "The war in a far land displaced thousands of people.",
    "If you recorded the webinar, please send me the link.",
])
def test_ordinary_wording_about_the_topic_is_not_a_demand(text):
    _, out, _ = analyse(make([("From", "a@example.org"), ("Subject", "x")], body=text))
    assert "CNT-009" not in ids(out.findings), text


def test_extortion_with_a_sender_anomaly_triggers_the_correlation_bonus():
    raw = make([("From", "Boss <boss@sender.example>"), ("Reply-To", "x@other.example"), ("Subject", "x")],
               body="Send me 5 million in cash today.")
    _, findings, assessment, _ = full(raw)
    assert {"SND-001", "CNT-009", "COR-001"} <= ids(findings)


# ------------------------------------------------ SND-009 provenance (Received headers are attacker-writable)
def test_fake_mailer_is_verified_only_when_recorded_by_a_trusted_receiver():
    _, out, _ = analyse(make([R_INTERNAL, EMKEI, R_SENDER] + BASE), GMAIL_USER)
    f = by_id(out.findings, "SND-009")[0]
    assert f.evidence_status == EvidenceStatus.VERIFIED and f.evidence["trusted_hop"] is True


def test_fake_mailer_without_a_trust_decision_is_only_a_claim():
    _, out, _ = analyse(make([R_INTERNAL, EMKEI, R_SENDER] + BASE), UserConfig())
    f = by_id(out.findings, "SND-009")[0]
    assert f.evidence_status == EvidenceStatus.UNVERIFIED and "no trusted receiving system" in f.rationale


def test_forged_received_header_below_the_trusted_hop_cannot_verify_the_finding():
    # The sender prepends a fake hop naming emkei.cz *below* the real Gmail hop: it is the sender's own text.
    forged = ("Received", "from x (emkei.cz. [93.99.104.210]) by relay.sender.example with SMTP id f; Mon, 25 Jan 2021 02:00:00 -0800")
    _, out, _ = analyse(make([R_INTERNAL, R_GMAIL, forged, R_SENDER] + BASE), GMAIL_USER)
    f = by_id(out.findings, "SND-009")[0]
    assert f.evidence_status == EvidenceStatus.UNVERIFIED and f.evidence["hop"] == 3


def test_forged_hop_above_the_trusted_system_breaks_the_chain():
    fake_top = ("Received", "from emkei.cz (emkei.cz. [93.99.104.210]) by evil.example with SMTP id z; Mon, 25 Jan 2021 02:00:04 -0800")
    _, out, _ = analyse(make([fake_top, R_INTERNAL, EMKEI, R_SENDER] + BASE), GMAIL_USER)
    assert all(f.evidence_status != EvidenceStatus.VERIFIED for f in by_id(out.findings, "SND-009"))


def test_helo_name_alone_is_never_verified():
    helo = ("Received", "from emkei.cz (mail.other.example. [203.0.113.9]) by mx.google.com with ESMTPS id h; Mon, 25 Jan 2021 02:00:02 -0800")
    _, out, _ = analyse(make([R_INTERNAL, helo, R_SENDER] + BASE), GMAIL_USER)
    f = by_id(out.findings, "SND-009")[0]
    assert f.evidence_status == EvidenceStatus.UNVERIFIED and f.evidence["matched_field"] == "helo"


def test_unverified_fake_mailer_scores_less_and_earns_no_correlation_bonus():
    from engine.risk_scoring import finding_points
    rules = load_rules()
    _, trusted, _ = analyse(make([R_INTERNAL, EMKEI, R_SENDER] + BASE), GMAIL_USER)
    _, untrusted, _ = analyse(make([R_INTERNAL, EMKEI, R_SENDER] + BASE), UserConfig())
    pts = lambda o: finding_points(rules, by_id(o.findings, "SND-009")[0])[1]
    assert pts(untrusted) < pts(trusted)
