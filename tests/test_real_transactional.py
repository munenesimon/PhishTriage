"""Round 24: synthetic stand-ins for receipts sent through a payment platform (no real mail)."""
from engine.risk_scoring import score
from tests.builders import analyse

RECEIPT = b"""From: Example AI <invoice+statements@mail.example-ai.com>
To: user@example.org
Subject: Your receipt from Example AI #2041
Date: Sun, 20 Dec 2026 10:00:00 +0000
Message-ID: <r1@mail.example-ai.com>
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body><img src="https://stripe-images.s3.amazonaws.com/emails/receipt_assets/card/visa.png">
<img src="https://stripe-images.stripecdn.com/notifications/icons/receipt.png">
<p>Receipt #2041. Amount paid $20.00.</p></body></html>
"""

LINKED = RECEIPT.replace(b'<p>Receipt', b'<p><a href="https://stripe-billing.s3.amazonaws.com/pay">Pay now</a> Receipt')


def ids(out):
    return {f.rule_id: f for f in out.findings}


def test_brand_image_hosts_are_owned():
    _, out, _ = analyse(RECEIPT)
    assert "LKD-004" not in ids(out)


def test_brand_name_in_other_hosts_still_counts():
    for host in (b"google-mail.sytes.net", b"amazon-images.s3.amazonaws.com", b"icloud.example-tor.de"):
        _, out, _ = analyse(RECEIPT.replace(b"stripe-images.s3.amazonaws.com", host))
        assert ids(out)["LKD-004"].severity.value == "medium", host


def test_receipt_stays_low():
    _, out, rules = analyse(RECEIPT)
    assert score(out.findings, rules)["score"] < 15


def test_brand_named_bucket_as_link_keeps_full_weight():
    _, out, _ = analyse(LINKED)
    sev = {f.severity.value for f in out.findings if f.rule_id == "LKD-004"}
    assert "medium" in sev


GENUINE_AMAZON = b"""From: Amazon.com <shipment-tracking@amazon.com>
To: a@example.org
Subject: Your package has shipped
Message-ID: <x@amazon.com>
MIME-Version: 1.0
Content-Type: text/html

<html><body><img src="https://m.media-amazon.com/images/G/01/logo.png"><p>Your order shipped.</p>
<a href="https://www.amazon.com/orders">Track</a></body></html>
"""


def test_genuine_brand_mail_with_its_own_image_server_is_clean():
    _, out, rules = analyse(GENUINE_AMAZON)
    assert "LKD-004" not in ids(out) and score(out.findings, rules)["score"] == 0


def test_brand_image_server_with_brand_display_name_from_elsewhere():
    raw = GENUINE_AMAZON.replace(b"Amazon.com <shipment-tracking@amazon.com>", b"Amazon Prime <billing@prime-renew.example>")
    _, out, _ = analyse(raw)
    assert "SND-004" in ids(out) and "LKD-004" not in ids(out)
