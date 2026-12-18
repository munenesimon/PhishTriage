import base64

import pytest

from config.user_config import UserConfig
from engine.auth_analyzer import parse_authentication_results
from engine.findings import EvidenceStatus
from tests.builders import analyse, by_id, ids, make

BASE = {"From": "Alice <alice@example.com>", "To": "bob@example.net", "Subject": "hi",
        "Message-ID": "<1@example.com>"}


def hdr(**extra):
    h = dict(BASE)
    h.update(extra)
    return h


# ------------------------------------------------------------------ sender
def test_reply_to_mismatch_and_same_domain():
    _, out, _ = analyse(make(hdr(**{"Reply-To": "help@example.net"})))
    assert "SND-001" in ids(out.findings)
    _, out, _ = analyse(make(hdr(**{"Reply-To": "sales@mail.example.com"})))   # same registrable domain
    assert "SND-001" not in ids(out.findings)


def test_return_path_is_low_severity_only():
    _, out, _ = analyse(make(hdr(**{"Return-Path": "<bounce@esp.example.org>"})))
    f = by_id(out.findings, "SND-002")[0]
    assert f.severity.value == "low"


def test_display_name_with_other_domain():
    _, out, _ = analyse(make(hdr(From='"support@paypal.com" <x@evil.example>')))
    assert "SND-003" in ids(out.findings)


def test_brand_in_display_name_with_unrelated_domain():
    _, out, _ = analyse(make(hdr(From='"PayPal Support" <x@random.example>')))
    assert "SND-004" in ids(out.findings)
    _, out, _ = analyse(make(hdr(From='"PayPal" <service@paypal.com>')))
    assert "SND-004" not in ids(out.findings)


def test_missing_and_multiple_from():
    _, out, _ = analyse(b"To: b@example.net\r\nSubject: x\r\n\r\nbody")
    assert "SND-006" in ids(out.findings)
    _, out, _ = analyse(make({"From": "a@example.com, b@example.org", "Subject": "x"}))
    assert "SND-005" in ids(out.findings)


# ------------------------------------------------------------ auth parsing
def test_parse_authentication_results_with_comments():
    p = parse_authentication_results(
        "mx.example.net 1; spf=pass (sender ok) smtp.mailfrom=example.com; dkim=fail header.d=example.com; "
        "dmarc=fail (p=REJECT) header.from=example.com")
    assert p["authserv_id"] == "mx.example.net"
    got = {r["method"]: r["result"] for r in p["results"]}
    assert got == {"spf": "pass", "dkim": "fail", "dmarc": "fail"}
    assert p["results"][0]["props"]["smtp.mailfrom"] == "example.com"


# ----------------------------------------------------------- auth provenance
RECV_TRUSTED = "from out.example.com (out.example.com [203.0.113.5]) by mx.example.net with ESMTPS; Mon, 30 Nov 2026 09:00:01 +0000"
RECV_SENDER = "from client ([203.0.113.9]) by out.example.com; Mon, 30 Nov 2026 09:00:00 +0000"
FAILS = "mx.example.net; spf=fail smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=fail header.from=example.com"


def trusted_user():
    return UserConfig(trusted_authserv_ids=["mx.example.net"])


def test_no_auth_headers_is_unavailable_not_failure():
    _, out, _ = analyse(make(hdr()))
    f = by_id(out.findings, "AUTH-002")[0]
    assert f.evidence_status == EvidenceStatus.UNAVAILABLE
    assert not ids(out.findings) & {"AUTH-003", "AUTH-004", "AUTH-005"}
    assert out.authentication["spf"]["status"] == "unavailable"


def test_untrusted_by_default_even_when_claiming_failures():
    raw = make([*hdr().items(), ("Received", RECV_TRUSTED), ("Received", RECV_SENDER), ("Authentication-Results", FAILS)])
    _, out, _ = analyse(raw)          # no trusted authserv-id configured
    assert "AUTH-001" in ids(out.findings)
    assert not ids(out.findings) & {"AUTH-003", "AUTH-005"}
    assert out.authentication["spf"]["status"] == "unverified"
    assert by_id(out.findings, "AUTH-001")[0].evidence_status == EvidenceStatus.UNVERIFIED


def test_trusted_header_with_provenance_is_verified_and_failures_reported():
    raw = make([("Authentication-Results", FAILS), ("Received", RECV_TRUSTED), ("Received", RECV_SENDER), *hdr().items()])
    _, out, _ = analyse(raw, trusted_user())
    assert {"AUTH-003", "AUTH-005"} <= ids(out.findings)
    assert out.authentication["spf"] == {"status": "verified", "result": "fail",
                                         "source": "Authentication-Results (mx.example.net)"}
    assert out.authentication["dkim"]["result"] == "pass"
    assert "AUTH-001" not in ids(out.findings)
    assert by_id(out.findings, "AUTH-003")[0].evidence_status == EvidenceStatus.VERIFIED


def test_spf_pass_is_verified_without_finding():
    raw = make([("Authentication-Results", "mx.example.net; spf=pass smtp.mailfrom=example.com"),
                ("Received", RECV_TRUSTED), *hdr().items()])
    _, out, _ = analyse(raw, trusted_user())
    assert out.authentication["spf"]["status"] == "verified"
    assert "AUTH-003" not in ids(out.findings)


def test_forged_header_when_topmost_received_is_not_trusted():
    attacker_hop = "from x ([198.51.100.7]) by attacker.example; Mon, 30 Nov 2026 09:00:01 +0000"
    raw = make([("Received", attacker_hop), ("Authentication-Results", "mx.example.net; spf=pass; dmarc=pass"), *hdr().items()])
    _, out, _ = analyse(raw, trusted_user())
    assert "AUTH-001" in ids(out.findings)
    assert out.authentication["spf"]["status"] == "unverified"
    assert "no Received hop was added by a trusted system" in out.authentication["headers"][0]["reason"]


def test_forged_header_below_an_untrusted_hop():
    raw = make([("Received", RECV_TRUSTED), ("Received", RECV_SENDER),
                ("Authentication-Results", "mx.example.net; spf=pass; dmarc=pass"), *hdr().items()])
    _, out, _ = analyse(raw, trusted_user())
    assert out.authentication["spf"]["status"] == "unverified"
    assert "below" in out.authentication["headers"][0]["reason"]


def test_foreign_authserv_id_not_trusted():
    raw = make([("Authentication-Results", "other.example.org; spf=pass"), ("Received", RECV_TRUSTED), *hdr().items()])
    _, out, _ = analyse(raw, trusted_user())
    assert out.authentication["spf"]["status"] == "unverified"


def test_conflicting_trusted_results_are_inconclusive():
    raw = make([("Authentication-Results", "mx.example.net; spf=pass"), ("Authentication-Results", "mx.example.net; spf=fail"),
                ("Received", RECV_TRUSTED), *hdr().items()])
    _, out, _ = analyse(raw, trusted_user())
    assert out.authentication["spf"]["status"] == "inconclusive"


# --------------------------------------------------------------- local DKIM
dkim = pytest.importorskip("dkim")
pytest.importorskip("cryptography")


@pytest.fixture(scope="module")
def keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, b"v=DKIM1; k=rsa; p=" + base64.b64encode(pub)


def signed(priv, domain=b"example.com", body="hello\n"):
    raw = make(hdr(), body=body)
    return dkim.sign(raw, b"sel", domain, priv) + raw


def dkim_user():
    return UserConfig(local_dkim_enabled=True, dns_lookups_enabled=True)


def test_dkim_valid_signature_verifies_and_is_aligned(keypair):
    priv, txt = keypair
    queried = []
    _, out, _ = analyse(signed(priv), dkim_user(), dns_txt=lambda n, timeout=5: txt)
    f = by_id(out.findings, "AUTH-011")[0]
    assert f.evidence_status == EvidenceStatus.VERIFIED
    sig = out.authentication["dkim_local"]["signatures"][0]
    assert sig["result"] == "pass" and sig["aligned"] is True and sig["d"] == "example.com"
    assert out.authentication["dkim_local"]["dns_queries"] == ["sel._domainkey.example.com."]


def test_dkim_unaligned_domain_is_reported(keypair):
    priv, txt = keypair
    raw = signed(priv, domain=b"example.org")
    _, out, _ = analyse(raw, dkim_user(), dns_txt=lambda n, timeout=5: txt)
    assert out.authentication["dkim_local"]["signatures"][0]["aligned"] is False


def test_dkim_tampered_body_fails(keypair):
    priv, txt = keypair
    raw = signed(priv).replace(b"hello", b"HELLO")
    _, out, _ = analyse(raw, dkim_user(), dns_txt=lambda n, timeout=5: txt)
    assert "AUTH-010" in ids(out.findings)
    assert out.authentication["dkim_local"]["status"] == "failed"


def test_dkim_key_unavailable_is_inconclusive_not_failure(keypair):
    priv, _ = keypair
    _, out, _ = analyse(signed(priv), dkim_user(), dns_txt=lambda n, timeout=5: None)
    assert "AUTH-010" not in ids(out.findings)
    assert out.authentication["dkim_local"]["status"] == "inconclusive"


def test_dkim_dns_error_is_inconclusive(keypair):
    priv, _ = keypair

    def boom(n, timeout=5):
        raise TimeoutError("dns")
    _, out, _ = analyse(signed(priv), dkim_user(), dns_txt=boom)
    assert out.authentication["dkim_local"]["status"] == "inconclusive"
    assert "AUTH-010" not in ids(out.findings)


def test_dkim_not_run_without_opt_in_and_makes_no_dns_calls(keypair):
    priv, txt = keypair
    calls = []

    def spy(n, timeout=5):
        calls.append(n)
        return txt
    for user in (UserConfig(), UserConfig(local_dkim_enabled=True), UserConfig(dns_lookups_enabled=True)):
        _, out, _ = analyse(signed(priv), user, dns_txt=spy)
        assert out.authentication["dkim_local"]["status"] == "not_run"
        assert "AUTH-012" in ids(out.findings)
    assert calls == []          # DNS egress only happens when BOTH switches are on


def test_dkim_no_signature():
    _, out, _ = analyse(make(hdr()), dkim_user())
    assert "AUTH-013" in ids(out.findings)
