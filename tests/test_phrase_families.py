"""Round 22: content phrase families, tuned on half of a public phishing set and judged on the other half.

Each family has phishing wording that must match and legitimate wording (seen in real legitimate sets) that must not.
"""
import pytest

from tests.builders import analyse, make

BASE = [("From", "a@a.example"), ("To", "b@b.example"), ("Subject", "Hello")]


def rules_for(text):
    _, out, _ = analyse(make(BASE, body=text))
    return {f.rule_id for f in out.findings}


@pytest.mark.parametrize("text,rule,hit", [
    # CNT-014 account-security alerts
    ("We detected unusual sign-in activity on your Microsoft account.", "CNT-014", True),
    ("Someone just logged into your account from a new device.", "CNT-014", True),
    ("The meeting covered unusual weather patterns this quarter.", "CNT-014", False),
    # CNT-003: blocked accounts, full storage, things about to be deleted
    ("We've blocked your account until you confirm your details.", "CNT-003", True),
    ("Your iCloud storage is full.", "CNT-003", True),
    ("Your photos and videos will be permanently deleted today.", "CNT-003", True),
    ("Today, the Dag access can be limited to only a subset of its resources.", "CNT-003", False),
    ("It got denied saying that quota was exceeded.", "CNT-003", False),
    # CNT-002: billing and membership problems, parcel fees
    ("Your membership has not been renewed. Update your payment details.", "CNT-002", True),
    ("We were unable to process your subscription payment.", "CNT-002", True),
    ("Please pay the re-shipping fee to receive your parcel.", "CNT-002", True),
    ("The board approved the membership fees for next year.", "CNT-002", False),
    # CNT-006: crypto wallets
    ("Enter your 12-word seed phrase to restore access.", "CNT-006", True),
    ("Withdraw your BTC before the offer ends.", "CNT-006", True),
    ("The meeting phrase book is in the shared drive.", "CNT-006", False),
    # CNT-007: gambling bonuses, prizes, refunds
    ("Get 50 free spins and a 300% bonus today!", "CNT-007", True),
    ("Claim your reward now.", "CNT-007", True),
    ("You have been selected to participate in the year-end review.", "CNT-007", False),
    # CNT-015: other languages
    ("Ihr Konto wurde gesperrt. Bitte bestätigen Sie Ihre Daten.", "CNT-015", True),
    ("Sua conta foi bloqueada, confirme seus dados.", "CNT-015", True),
    ("Votre compte est suspendu, veuillez vérifier vos informations.", "CNT-015", True),
    ("Uw pakket is geblokkeerd bij de douane.", "CNT-015", True),
    ("Su cuenta ha sido bloqueada.", "CNT-015", True),
    ("Ihr Paket kommt morgen an.", "CNT-015", False),
])
def test_phrase_families(text, rule, hit):
    assert (rule in rules_for(text)) == hit


@pytest.mark.parametrize("padding,band", [(False, "low"), (True, "medium")])
def test_casino_lures_as_seen_in_the_phishing_set(padding, band):
    """The real ones come from free app platforms with hidden filter-evasion padding (13 points before round 22). The
    bonus wording tips them into Medium; the same offer without padding stays Low."""
    from engine.correlation import assess
    pad = '<div style="display:none">' + "lorem ipsum dolor sit amet " * 40 + "</div>" if padding else ""
    raw = make([("From", "Spins <promo@casino-x.firebaseapp.com>"), ("To", "b@b.example"),
                ("Subject", "Your 50 Free Spins allocation is active")], body="See HTML",
               html=f"{pad}<p>Unlock your 300% welcome bonus and 50 free spins. Claim your bonus today.</p>")
    parsed, out, rules = analyse(raw)
    assessment, _ = assess(parsed, out.findings, rules, out.authentication)
    assert assessment["risk_band"] == band
