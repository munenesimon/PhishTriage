"""Generate the synthetic labelled corpus (tests/fixtures/labelled_corpus).

All content is invented: example.* / .test domains, RFC 5737 IP ranges, brand names only where a
lookalike needs a real name to imitate. No real mail, people or live infrastructure.
Expected outcomes reflect what an analyst would conclude, NOT what the code currently outputs.

    python -m tools.build_corpus
"""
from __future__ import annotations

import json
import random
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "labelled_corpus"
RECV_TRUSTED = "from out.example.com (out.example.com [203.0.113.5]) by mx.example.net with ESMTPS; Mon, 30 Nov 2026 09:00:01 +0000"
RECV_SENDER = "from client ([203.0.113.9]) by out.example.com; Mon, 30 Nov 2026 09:00:00 +0000"


def msg(headers, body="", html=None, attachments=(), seed=0) -> bytes:
    random.seed(1000 + seed)          # deterministic MIME boundaries
    m = EmailMessage(policy=SMTP)
    for k, v in headers:
        m[k] = v
    m.set_content(body or "(no text)")
    if html:
        m.add_alternative(html, subtype="html")
    for data, mt, st, name in attachments:
        m.add_attachment(data, maintype=mt, subtype=st, filename=name)
    return m.as_bytes()


def H(frm, to="user@example.net", subject="Hello", **extra):
    items = [("From", frm), ("To", to), ("Subject", subject), ("Date", "Mon, 30 Nov 2026 09:00:00 +0000")]
    items += list(extra.items())
    return items


SAMPLES: list[dict] = []


def add(sid, label, desc, raw, bands, must_have=(), must_not_have=(), user_config=None):
    SAMPLES.append(dict(id=sid, label=label, description=desc, raw=raw, bands=list(bands),
                        must_have=list(must_have), must_not_have=list(must_not_have), user_config=user_config or {}))


# ============================== BENIGN ==============================
add("benign_internal_memo", "benign", "Plain internal memo, no links.",
    msg(H("Carol Smith <carol@example.com>", subject="Notes from Tuesday"),
        "Hi team, notes from Tuesday's planning meeting are in the shared folder. Thanks, Carol"),
    ["low"], must_not_have=["URL-001", "ATT-001", "SND-001"])

add("benign_newsletter_esp", "benign", "Marketing newsletter via an ESP: Return-Path differs, tracking pixel, button links.",
    msg(H("Example Shop <news@shop.example.org>", subject="Our December picks", **{"Return-Path": "<bounce-123@esp.example.net>"}),
        "Our December picks. View in browser: https://shop.example.org/news/dec",
        html='<p><a href="https://click.esp.example.net/r/abc">Read more</a></p><img src="https://pix.esp.example.net/o.gif">'
             '<a href="https://shop.example.org/unsub">Unsubscribe</a>'),
    ["low"], must_have=["SND-002"], must_not_have=["URL-001", "SND-001"])

add("benign_calendar_invite", "benign", "Meeting invite with a PDF agenda.",
    msg(H("Dan <dan@example.com>", subject="Agenda for Thursday"), "Agenda attached. See you at 10.",
        attachments=[(b"%PDF-1.4 agenda", "application", "pdf", "agenda.pdf")]),
    ["low"], must_not_have=["ATT-001", "ATT-002", "ATT-009"])

add("benign_urgent_but_legit", "benign", "Colleague says it is urgent; no other signals.",
    msg(H("Erin <erin@example.com>", subject="Review needed"),
        "Please review the attached budget by end of day, it is urgent because finance closes tonight."),
    ["low"])

add("benign_legit_password_reset", "benign", "Genuine service password-reset mail, links on the sender's own domain.",
    msg(H("Safaricom <noreply@safaricom.co.ke>", subject="Reset your password"),
        "You asked to reset your password. Use this link: https://www.safaricom.co.ke/reset?t=1",
        html='<a href="https://www.safaricom.co.ke/reset?t=1">https://www.safaricom.co.ke/reset</a>'),
    ["low"], must_not_have=["URL-001", "LKD-002", "LKD-003", "LKD-004"])

add("benign_forwarded_report", "benign", "A user forwards a harmless message as an attachment.",
    msg(H("Frank <frank@example.com>", subject="FW: lunch menu"), "Forwarding for your info."),
    ["low"])

add("benign_reply_to_same_org", "benign", "Reply-To is a subdomain of the sender's own domain.",
    msg(H("Support <support@example.com>", subject="Your ticket", **{"Reply-To": "tickets@help.example.com"}),
        "Your ticket was updated."), ["low"], must_not_have=["SND-001"])

add("benign_github_notification", "benign", "Typical developer notification.",
    msg(H("GitHub <noreply@github.com>", subject="[repo] New comment"),
        "Reply to this email directly or view it on GitHub: https://github.com/org/repo/issues/1#c1",
        html='<a href="https://github.com/org/repo/issues/1#c1">view it on GitHub</a>'),
    ["low"], must_not_have=["LKD-002", "LKD-003", "LKD-004", "LKD-005"])

add("benign_zip_report", "benign", "Colleague sends an ordinary (unencrypted) zip.",
    msg(H("Gina <gina@example.com>", subject="Q3 files"), "Zip attached.",
        attachments=[(b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 40, "application", "zip", "q3.zip")]),
    ["low"], must_not_have=["ATT-006"])

add("benign_unicode_name", "benign", "Non-ASCII display name in a normal message.",
    msg(H("J\u00fcrgen M\u00fcller <j.mueller@example.de>", subject="Rechnung"), "Anbei die Unterlagen."),
    ["low"], must_not_have=["LKD-001"])

add("benign_trusted_spf_fail_forwarded", "benign",
    "Legitimate mail forwarded through a list: trusted receiver records an SPF fail. Acceptable to land low or medium.",
    msg([("Authentication-Results", "mx.example.net; spf=fail smtp.mailfrom=example.com; dkim=pass header.d=example.com"),
         ("Received", RECV_TRUSTED), ("Received", RECV_SENDER),
         *H("Hal <hal@example.com>", subject="List digest", **{"Return-Path": "<list@lists.example.org>"})],
        "Weekly digest. Nothing needed from you."),
    ["low", "medium"], must_have=["AUTH-003"], user_config={"trusted_authserv_ids": ["mx.example.net"]})

# ============================== PHISHING / MALICIOUS ==============================
add("phish_credential_harvest", "phishing", "Lookalike Microsoft domain, mismatched link text, password + suspension threat.",
    msg(H("Microsoft 365 Support <no-reply@micros0ft-support.example>", subject="Action required: verify your password"),
        "Your mailbox will be suspended. Verify your password now: https://micros0ft-support.example/verify",
        html='<p>Your account will be <b>suspended</b>. <a href="https://micros0ft-support.example/verify">https://login.microsoft.com/verify</a></p>', seed=1),
    ["high"], must_have=["URL-001", "CNT-001"])

add("phish_credential_forged_auth_pass", "phishing", "Same lure, plus a forged Authentication-Results 'pass'. The forgery must not help the sender.",
    msg([("Authentication-Results", "mx.example.net; spf=pass; dkim=pass; dmarc=pass"),
         *H("Microsoft 365 Support <no-reply@micros0ft-support.example>", subject="Action required: verify your password")],
        "Verify your password now or your account will be suspended: https://micros0ft-support.example/verify"),
    ["high"], must_have=["AUTH-001", "LKD-002"], must_not_have=["AUTH-011"], user_config={"trusted_authserv_ids": ["mx.example.net"]})

add("phish_bec_payment", "phishing", "CEO-impersonation: freemail-style sender, other-domain Reply-To, bank-detail change, wire today.",
    msg(H('"John Mwangi (CEO)" <john.ceo.office@mailbox.example>', subject="Urgent request",
          **{"Reply-To": "j.mwangi.ceo@fastmail-secure.example"}),
        "I need you to update our bank details for the supplier and process a wire transfer today. "
        "Kindly keep this confidential, I am in a meeting and cannot take calls."),
    ["high"], must_have=["SND-001", "CNT-002"])

add("phish_html_attachment_credentials", "phishing", "'Voicemail' with an HTML attachment containing a password form.",
    msg(H("Voicemail <vm@notify.example.org>", subject="You have a new voicemail"),
        "Open the attachment and verify your password to listen to the message.",
        attachments=[(b"<html><form action='https://x.example/p'><input type='password'></form></html>", "text", "html", "voicemail.html")]),
    ["high"], must_have=["ATT-008", "CNT-001"])

add("phish_ip_link_brand_name", "phishing", "Fake courier mail: brand display name, raw-IP destination behind a trusted-looking link text.",
    msg(H('"DHL Express" <info@parcel-mail.example>', subject="Your parcel is held"),
        "Track your parcel: http://203.0.113.7/track",
        html='<a href="http://203.0.113.7/track">https://www.dhl.com/track</a>', seed=2),
    ["high"], must_have=["URL-001", "URL-002", "SND-004"])

add("phish_typosquat_invoice", "phishing", "Digit-swap Amazon sender domain and an unpaid-invoice lure.",
    msg(H("Amazon Billing <orders@amaz0n.example>", subject="Unpaid invoice 4471"),
        "You have an unpaid invoice. Review it here: https://amaz0n.example/invoice/4471"),
    ["high"], must_have=["LKD-002", "CNT-002"])

add("phish_mfa_fatigue", "phishing", "Fake security alert asking to share a verification code.",
    msg(H("Microsoft <alerts@account-microsoft.example>", subject="Security alert: new sign-in"),
        "Someone tried to sign in. Reply with the verification code we sent to confirm it was you, or your account will be locked."),
    ["high"], must_have=["CNT-005"])

add("phish_mixed_script_link", "phishing", "Sign-in lure linking to a Cyrillic/Latin mixed-script lookalike.",
    msg(H("Account Services <service@notices.example.org>", subject="Sign in to review your account"),
        "Please verify your password at https://\u0440\u0430ypal.com/signin to avoid suspension."),
    ["high"], must_have=["LKD-001", "CNT-001"])

add("malicious_disguised_exe", "malicious", "'invoice.pdf.exe' whose content is a Windows executable and whose MIME type says PDF.",
    msg(H("Accounts <accounts@billing-notice.example>", subject="Invoice attached"), "Please see the attached invoice.",
        attachments=[(b"MZ\x90\x00fake-pe-body", "application", "pdf", "invoice.pdf.exe")]),
    ["high"], must_have=["ATT-001", "ATT-004"])

add("suspicious_encrypted_zip_invoice", "phishing", "Password-protected zip with an unpaid-invoice message. Medium or high is acceptable.",
    msg(H("Billing <billing@notice-center.example>", subject="Overdue invoice"),
        "You have an unpaid invoice, the archive password is 4821.",
        attachments=[(b"PK\x03\x04\x14\x00\x01\x00" + b"\x00" * 40, "application", "zip", "invoice.zip")]),
    ["medium", "high"], must_have=["ATT-006", "CNT-002"])

add("suspicious_macro_document", "phishing", "Macro-enabled document that tells the reader to enable content.",
    msg(H("HR Team <hr@staff-portal.example>", subject="Salary review"),
        "Open the document and enable content to see your new salary.",
        attachments=[(b"PK\x03\x04\x14\x00\x00\x00word/vbaProject.bin" + b"\x00" * 20, "application", "octet-stream", "salary.docm")]),
    ["medium", "high"], must_have=["ATT-007"])

# ============================== GMAIL-STYLE CHAINS, FAKE MAILERS, EXTORTION ==============================
# Synthetic lookalikes of what a live test with a real lab message exposed. Expected outcomes were written from an
# analyst's point of view BEFORE the rules were changed.
def gmail_chain(auth_results, forged_below_untrusted_hop=False, extra_after=()):
    """Headers as Gmail stores them: an internal hop addressed by IPv6 literal on top, then the hop that accepted the
    mail from the sending server (by mx.google.com), then Received-SPF and Authentication-Results, then the sender's own hop."""
    hops = [
        ("Received", "by 2002:a92:bd02:0:0:0:0:0 with SMTP id x2csp123ilh; Mon, 25 Jan 2021 02:00:03 -0800 (PST)"),
        ("Received", "from mail.sender.example (mail.sender.example. [203.0.113.20]) by mx.google.com with ESMTPS id abc123; "
                     "Mon, 25 Jan 2021 02:00:02 -0800 (PST)"),
        ("Received-SPF", "pass (google.com: domain of ops@sender.example designates 203.0.113.20 as permitted sender)"),
    ]
    sender_hop = ("Received", "from localhost (localhost [127.0.0.1]) by mail.sender.example (Postfix) with ESMTP id 1; "
                              "Mon, 25 Jan 2021 02:00:01 -0800")
    ar = ("Authentication-Results", auth_results)
    return hops + ([sender_hop, ar] if forged_below_untrusted_hop else [ar, sender_hop]) + list(extra_after)


GOOD_AUTH = "mx.google.com; spf=pass smtp.mailfrom=sender.example; dkim=pass header.d=sender.example; dmarc=pass header.from=sender.example"
BAD_AUTH = "mx.google.com; spf=fail smtp.mailfrom=billjobs@microapple.example; dkim=none; dmarc=fail header.from=microapple.example"
ZIP_AS_PDF = b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 60
EXTORTION = ("Greetings. We have abducted your ambassador and he is safe for now. Send us 5 million credits in cash "
             "within three days or you will not see him again. Do not contact the authorities. Details are in the attached file.")
TRUST_GMAIL = {"trusted_authserv_ids": ["mx.google.com"]}

add("benign_gmail_trusted_pass", "benign", "Genuine mail received by Gmail; the user trusts mx.google.com. Its pass results must be VERIFIED.",
    msg(gmail_chain(GOOD_AUTH) + H("Ops <ops@sender.example>", subject="Rota for next week"), "Rota attached in the shared drive."),
    ["low"], must_not_have=["AUTH-001"], user_config=TRUST_GMAIL)

add("phish_extortion_fake_mailer_zip", "phishing",
    "Spoofed sender via a fake-mailer relay, Gmail records SPF/DMARC failure, ransom demand, ZIP posing as a PDF. User trusts mx.google.com.",
    msg([("Received", "by 2002:a92:bd02:0:0:0:0:0 with SMTP id x2csp123ilh; Mon, 25 Jan 2021 02:00:03 -0800 (PST)"),
         ("Received", "from localhost (fakemailer.example. [203.0.113.99]) by mx.google.com with ESMTPS id abc123; Mon, 25 Jan 2021 02:00:02 -0800 (PST)"),
         ("Received-SPF", "fail (google.com: domain of billjobs@microapple.example does not designate 203.0.113.99 as permitted sender)"),
         ("Authentication-Results", BAD_AUTH),
         ("Received", "by localhost (Postfix, from userid 33) id 1A2B3C; Mon, 25 Jan 2021 02:00:01 -0800"),
         *H("Bill <billjobs@microapple.example>", subject="A hope to the Ambassador", **{"Reply-To": "negeja@throwaway.example"})],
        EXTORTION, attachments=[(ZIP_AS_PDF, "application", "pdf", "PuzzleForTheAmbassador.pdf")], seed=3),
    ["high"], must_have=["ATT-002", "CNT-009", "SND-001", "AUTH-003"], must_not_have=["AUTH-001"], user_config=TRUST_GMAIL)

add("phish_extortion_no_trust_config", "phishing",
    "Same message when the user has not configured a trusted receiver: the auth headers stay unverified, yet the message is still High.",
    msg([("Received", "by 2002:a92:bd02:0:0:0:0:0 with SMTP id x2csp123ilh; Mon, 25 Jan 2021 02:00:03 -0800 (PST)"),
         ("Received", "from localhost (fakemailer.example. [203.0.113.99]) by mx.google.com with ESMTPS id abc123; Mon, 25 Jan 2021 02:00:02 -0800 (PST)"),
         ("Authentication-Results", BAD_AUTH),
         ("Received", "by localhost (Postfix, from userid 33) id 1A2B3C; Mon, 25 Jan 2021 02:00:01 -0800"),
         *H("Bill <billjobs@microapple.example>", subject="A hope to the Ambassador", **{"Reply-To": "negeja@throwaway.example"})],
        EXTORTION, attachments=[(ZIP_AS_PDF, "application", "pdf", "PuzzleForTheAmbassador.pdf")], seed=4),
    ["high"], must_have=["ATT-002", "CNT-009", "AUTH-001"], must_not_have=["AUTH-003"])

add("phish_forged_pass_below_attacker_hop", "phishing",
    "Gmail-style chain, but the 'pass' result sits BELOW the sender's own hop (forged by the sender). Must stay unverified even though mx.google.com is trusted.",
    msg(gmail_chain("mx.google.com; spf=pass; dkim=pass; dmarc=pass", forged_below_untrusted_hop=True)
        + H("Microsoft 365 Support <no-reply@micros0ft-support.example>", subject="Action required: verify your password"),
        "Verify your password now or your account will be suspended: https://micros0ft-support.example/verify"),
    ["high"], must_have=["AUTH-001", "LKD-002"], must_not_have=["AUTH-011"], user_config=TRUST_GMAIL)

add("phish_forged_pass_unknown_host_above", "phishing",
    "An unrecognised named host sits above the trusted hop, so the chain cannot be trusted: results stay unverified.",
    msg([("Received", "from x (x [198.51.100.7]) by relay.attacker.example with SMTP; Mon, 25 Jan 2021 02:00:09 -0800"),
         ("Received", "from mail.sender.example (mail.sender.example. [203.0.113.20]) by mx.google.com with ESMTPS id abc; Mon, 25 Jan 2021 02:00:02 -0800"),
         ("Authentication-Results", "mx.google.com; spf=pass; dkim=pass; dmarc=pass"),
         *H("Microsoft 365 Support <no-reply@micros0ft-support.example>", subject="Action required: verify your password")],
        "Verify your password now or your account will be suspended: https://micros0ft-support.example/verify"),
    ["high"], must_have=["AUTH-001", "LKD-002"], user_config=TRUST_GMAIL)

add("benign_ransomware_awareness", "benign", "Security-awareness newsletter that discusses ransomware and sextortion scams. Wording about the topic is not a demand.",
    msg(H("Security Team <security@example.com>", subject="Awareness: ransomware and sextortion"),
        "This month we cover ransomware and sextortion scams. Never pay a ransom and never send bitcoin to a stranger. "
        "If someone claims to have recorded you, do not reply; report it to the security team."),
    ["low"], must_not_have=["CNT-009"])

add("benign_send_me_cash_flow", "benign", "Colleague asks for the cash flow forecast: 'send me' and 'cash' appear, but it is not a demand for money.",
    msg(H("Finance <fin@example.com>", subject="Forecast"), "Please send me the cash flow forecast by Friday and the budget figures in thousands."),
    ["low"], must_not_have=["CNT-009"])

# ============================== INCONCLUSIVE ==============================
def deep(depth):
    head = b"From: a@example.com\r\nSubject: deep\r\nMIME-Version: 1.0\r\n"
    body = b"".join(b'Content-Type: multipart/mixed; boundary="b%d"\r\n\r\n--b%d\r\n' % (i, i) for i in range(depth))
    return head + body + b"Content-Type: text/plain\r\n\r\nhi\r\n"


add("inconclusive_pathological_nesting", "inconclusive", "MIME nested far beyond the safe limit: unknown, never 'low'.",
    deep(40), ["inconclusive"], must_have=["PARSE-001"])
add("inconclusive_headers_only", "inconclusive", "Headers only: no sender, body, links or attachments to assess.",
    b"Subject: (none)\r\nTo: user@example.net\r\n\r\n", ["inconclusive"])


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = []
    for s in SAMPLES:
        (OUT / f"{s['id']}.eml").write_bytes(s.pop("raw"))
        manifest.append(s)
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"wrote {len(manifest)} samples to {OUT}")


if __name__ == "__main__":
    main()
