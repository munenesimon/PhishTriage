"""Synthetic .eml builders. No real mail, domains or people: example.* and RFC 5737 ranges only."""
from __future__ import annotations

import base64
from email.message import EmailMessage
from email.policy import SMTP


def simple_plain() -> bytes:
    m = EmailMessage(policy=SMTP)
    m["From"] = "Alice Example <alice@example.com>"
    m["To"] = "bob@example.net"
    m["Subject"] = "Hello"
    m["Date"] = "Mon, 30 Nov 2026 09:00:00 +0000"
    m["Message-ID"] = "<abc123@example.com>"
    m["Received"] = (
        "from mail.example.com (mail.example.com [8.8.8.8]) by mx.example.net "
        "with ESMTPS; Mon, 30 Nov 2026 09:00:01 +0000"
    )
    m["Received"] = "from client ([192.0.2.55]) by mail.example.com; Mon, 30 Nov 2026 08:59:58 +0000"
    m.set_content("Please see https://example.org/docs/page?id=1. Thanks!\nAlso https://example.org/docs/page?id=1")
    return m.as_bytes()


def html_phish() -> bytes:
    m = EmailMessage(policy=SMTP)
    m["From"] = '"Example Bank" <support@example-bank.test>'
    m["Reply-To"] = "helpdesk@example.net"
    m["Return-Path"] = "<bounce@example.org>"
    m["To"] = "victim@example.net"
    m["Subject"] = "Verify your account"
    m["Authentication-Results"] = "mx.example.net; spf=pass smtp.mailfrom=example-bank.test"
    m.set_content("Verify at http://198.51.100.9/login")
    m.add_alternative(
        '<html><body><p>Please <a href="http://198.51.100.9/login">https://www.example-bank.test/secure</a> now</p>'
        '<img src="https://tracker.example.org/p.gif"><script>var u="http://nottracked.example/x"</script></body></html>',
        subtype="html",
    )
    return m.as_bytes()


def with_attachments() -> bytes:
    m = EmailMessage(policy=SMTP)
    m["From"] = "a@example.com"
    m["To"] = "b@example.net"
    m["Subject"] = "Docs"
    m.set_content("see attached")
    m.add_attachment(b"%PDF-1.4\n%fake\n", maintype="application", subtype="pdf", filename="report.pdf")
    m.add_attachment(
        b"MZ\x90\x00fake-exe", maintype="application", subtype="pdf",
        filename="invoice.pdf.exe",
    )
    m.add_attachment(
        b"PK\x03\x04zipdata", maintype="application", subtype="octet-stream",
        filename="evil\u202egnp.exe",
    )
    return m.as_bytes()


def nested(levels: int) -> bytes:
    """A message containing `levels` message/rfc822 attachments, one inside the other."""
    inner = EmailMessage(policy=SMTP)
    inner["From"] = f"level{levels}@example.com"
    inner["Subject"] = f"inner {levels}"
    inner.set_content(f"deepest https://example.org/level{levels}")
    for n in range(levels - 1, -1, -1):
        outer = EmailMessage(policy=SMTP)
        outer["From"] = f"level{n}@example.com"
        outer["Subject"] = f"level {n}"
        outer.set_content(f"body {n}")
        outer.add_attachment(inner)
        inner = outer
    return inner.as_bytes()


def encoded_headers() -> bytes:
    return (
        b"From: =?utf-8?B?" + base64.b64encode("J\u00fcrgen M\u00fcller".encode()) + b"?= <juergen@example.com>\r\n"
        b"To: b@example.net\r\n"
        b"Subject: =?utf-8?Q?Rechnung_f=C3=BCr_Dezember?=\r\n"
        b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        b"Gr=C3=BC=C3=9Fe\r\n"
    )


def many_attachments(n: int) -> bytes:
    m = EmailMessage(policy=SMTP)
    m["From"] = "a@example.com"
    m["Subject"] = "many"
    m.set_content("x")
    for i in range(n):
        m.add_attachment(f"data{i}".encode(), maintype="application", subtype="octet-stream", filename=f"f{i}.bin")
    return m.as_bytes()


def deep_multipart(depth: int) -> bytes:
    head = b"From: a@example.com\r\nSubject: deep\r\nMIME-Version: 1.0\r\n"
    body = b""
    for i in range(depth):
        boundary = f"b{i}".encode()
        body += b'Content-Type: multipart/mixed; boundary="' + boundary + b'"\r\n\r\n--' + boundary + b"\r\n"
    body += b"Content-Type: text/plain\r\n\r\nhi\r\n"
    return head + body


NOT_AN_EMAIL = b"\x00\x01\x02 this is just binary garbage \xff\xfe"
