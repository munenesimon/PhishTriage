"""Round 17: a real public mailing-list archive (dev@airflow.apache.org, 483 messages) scored 60% Medium.

Mailing lists set Reply-To to the list and the envelope sender to the list's bounce address, and some rewrite From to
the list ('author@example via dev'). Those are accepted only when the message's own list headers agree, never for a
reply to free webmail, and the fact stays visible (LST-001). Addresses below are synthetic.
"""
import pytest

from tests.builders import analyse, make

LIST = [("List-Id", "<dev.project.example.org>"), ("List-Post", "<mailto:dev@project.example.org>"),
        ("Return-Path", "<dev-return-123-x=y@project.example.org>"), ("To", "dev@project.example.org"),
        ("Subject", "Re: [VOTE] Release 1.2")]


def ids(out):
    return {f.rule_id for f in out.findings}


def test_list_reply_and_bounce_are_not_sender_mismatches():
    raw = make([("From", "Ann <ann@gmail.com>"), ("Reply-To", "<dev@project.example.org>")] + LIST, body="+1")
    _, out, _ = analyse(raw)
    assert not {"SND-001", "SND-002", "SND-012"} & ids(out)
    lst = next(f for f in out.findings if f.rule_id == "LST-001")
    assert lst.severity.value == "info" and "replies go to the list's posting address and bounces go to the list" in lst.rationale


@pytest.mark.parametrize("reply_to,rule", [
    ("<payroll@other.example>", "SND-001"),          # list headers present, but Reply-To is not the list
    ("<helpdesk.urgent@gmail.com>", "SND-012"),      # never excused when replies go to free webmail
])
def test_forged_or_inconsistent_list_headers_do_not_hide_a_reply_to_mismatch(reply_to, rule):
    raw = make([("From", "IT <it@corp.example>"), ("Reply-To", reply_to)] + LIST, body="Please confirm.")
    _, out, _ = analyse(raw)
    assert rule in ids(out)


def test_list_from_rewrite_is_not_a_display_name_trick():
    raw = make([("From", '"hello.ann.me via dev" <dev@project.example.org>'), ("Reply-To", "<dev@project.example.org>")]
               + LIST, body="+1")
    _, out, _ = analyse(raw)
    assert "SND-003" not in ids(out)


def test_without_list_headers_the_same_display_name_is_still_flagged():
    raw = make([("From", '"hello.ann.me via dev" <dev@project.example.org>'), ("To", "b@b.example"), ("Subject", "x")],
               body="+1")
    _, out, _ = analyse(raw)
    assert "SND-003" in ids(out)


@pytest.mark.parametrize("link,flagged", [
    ("https://urldefense.com/v3/__https://wiki.example.org/page__;!!abc", False),
    ("https://nam12.safelinks.protection.outlook.com/paypal.com/login", False),
    ("https://evil.example/paypal.com/login", True),
    ("https://outlook.example/paypal.com/login", True),
])
def test_link_protection_wrappers_are_not_domain_disguises(link, flagged):
    _, out, _ = analyse(make([("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "x")], body=f"See {link}"))
    assert ("URL-018" in ids(out)) == flagged


def test_a_forged_list_whose_posting_address_is_webmail_does_not_excuse_the_reply_to():
    """An attacker adds List-Post: <mailto:x@gmail.com> and Reply-To: x@gmail.com to pass as a list."""
    forged = [("List-Id", "<fake.list>"), ("List-Post", "<mailto:helpdesk.urgent@gmail.com>"), ("To", "b@b.example"),
              ("Subject", "Invoice")]
    raw = make([("From", "Accounts <accounts@corp.example>"), ("Reply-To", "<helpdesk.urgent@gmail.com>")] + forged,
               body="Please confirm the payment.")
    _, out, _ = analyse(raw)
    assert "SND-012" in ids(out) and "LST-001" not in ids(out)


# ------------------------------------------------ round 20: SpamAssassin public corpus (via rspamd-test-corpus), 2002 lists
def test_yahoo_groups_style_mailing_list_header():
    raw = make([("From", "Steve <steve@cursor.example>"), ("Reply-To", "forteana@yahoogroups.com"), ("To", "x@y.example"),
                ("Subject", "s"), ("Mailing-List", "list forteana@yahoogroups.com; contact forteana-owner@yahoogroups.com"),
                ("List-Unsubscribe", "<mailto:forteana-unsubscribe@yahoogroups.com>"), ("Precedence", "bulk")], body="hi")
    _, out, _ = analyse(raw)
    assert "LST-001" in ids(out) and "SND-001" not in ids(out)


def test_list_reply_to_another_address_on_the_list_domain():
    raw = make([("From", "Bernard <b@dcu.example>"), ("Reply-To", "iiu@taint.example"), ("Sender", "iiu-admin@taint.example"),
                ("Return-Path", "<iiu-admin@taint.example>"), ("List-Id", "<iiu.iiu.taint.example>"),
                ("List-Post", "<mailto:iiu@iiu.taint.example>"), ("To", "x@y.example"), ("Subject", "s")], body="hi")
    _, out, _ = analyse(raw)
    assert not {"SND-001", "SND-002", "SND-007"} & ids(out)


def test_pre_standard_list_marked_by_precedence_and_matching_sender():
    lst = "DNS-swap@lists.ironclad.example"
    raw = make([("From", "Bob <bob@dbsinfo.example>"), ("Reply-To", lst), ("Sender", lst), ("Return-Path", f"<{lst}>"),
                ("Precedence", "Bulk"), ("To", "x@y.example"), ("Subject", "s")], body="hi")
    _, out, _ = analyse(raw)
    assert "LST-001" in ids(out) and not {"SND-001", "SND-002", "SND-007"} & ids(out)


def test_precedence_bulk_alone_does_not_make_a_list():
    raw = make([("From", "IT <it@corp.example>"), ("Reply-To", "x@other.example"), ("Sender", "y@other.example"),
                ("Precedence", "bulk"), ("To", "a@b.example"), ("Subject", "s")], body="hi")
    _, out, _ = analyse(raw)
    assert "SND-001" in ids(out) and "LST-001" not in ids(out)


@pytest.mark.parametrize("display,flagged", [("Craig R.Hughes", False), ("J.Smith", False),
                                             ("paypal.com Support", True), ("Cloud.Notice.(3)!", False)])
def test_display_names_with_dots(display, flagged):
    _, out, _ = analyse(make([("From", f'"{display}" <a@sender.example>'), ("To", "b@b.example"), ("Subject", "x")], body="hi"))
    assert ("SND-003" in ids(out)) == flagged


def test_a_generic_word_is_not_a_brand_claim():
    raw = make([("From", "Media Unspun <news@imakenews.example>"), ("To", "b@b.example"), ("Subject", "x")],
               body="Today's issue. Copyright 2002 Media Unspun.")
    _, out, _ = analyse(raw)
    assert "SND-013" not in ids(out)


@pytest.mark.parametrize("text,hit", [("you won't get diversity", False), ("You won a free cruise!", True),
                                      ("you have won the lottery", True)])
def test_prize_wording_ignores_wont(text, hit):
    _, out, _ = analyse(make([("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "Hello")], body=text))
    assert ("CNT-007" in ids(out)) == hit


def test_several_shortened_links_are_one_repeated_signal():
    from engine.correlation import assess
    links = " ".join(f"https://tinyurl.com/x{i}" for i in range(6))
    parsed, out, rules = analyse(make([("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "x")], body=links))
    assessment, _ = assess(parsed, out.findings, rules, out.authentication)
    pts = sorted((c["counted_points"] for c in assessment["contributions"] if c["rule_id"] == "URL-003"), reverse=True)
    assert len(pts) == 6 and pts[0] == 6 and all(p == 1.5 for p in pts[1:])
