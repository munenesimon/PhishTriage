"""Rules 1.6.1 (CALIBRATION.md round 32): disguised display names and call-back scams. Synthetic messages only."""
from email.header import Header

from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.email_parser import parse_eml


def findings(display: str, html: str = "<p>Hello</p>", sender: str = "alerts@unrelated-shop.example"):
    name = Header(display, "utf-8").encode()
    raw = (f"From: {name} <{sender}>\nTo: u@example.net\nSubject: Notice\nMIME-Version: 1.0\n"
           "Content-Type: text/html; charset=utf-8\n\n" + html).encode()
    parsed = parse_eml(raw)
    return {f.rule_id: f for f in run_local_analysis(AnalysisContext.build(parsed, UserConfig(), load_rules(), None)).findings}


def test_brand_spelled_with_lookalike_letters_is_recognised():
    for name in ("PayPaI Service", "Pаypal Billing", "P\u0430yP\u0430l"):           # capital I; Cyrillic а
        f = findings(name)
        assert "SND-004" in f and f["SND-004"].evidence["lookalike_spelling"] is True, name


def test_plain_brand_name_is_reported_as_before():
    f = findings("PayPal Billing")
    assert f["SND-004"].evidence["lookalike_spelling"] is False


def test_hidden_characters_in_a_display_name():
    f = findings("Coi\u200bnb\u200base Security")
    assert "SND-014" in f and "U+200B" in f["SND-014"].evidence["hidden_characters"]
    assert "SND-004" in f                                   # and the brand behind them is still found


def test_word_mixing_latin_with_lookalike_letters():
    f = findings("M\u0435t\u0430M\u0430sk Team")            # Cyrillic е and а inside a Latin word
    assert "SND-014" in f and f["SND-014"].evidence["mixed_script_words"] == ["MеtаMаsk"]


def test_ordinary_names_are_not_disguised():
    for name in ("The Smiths \U0001F468\u200d\U0001F469\u200d\U0001F467", "東京Tokyo Store", "Café Ünal",
                 "Иван Петров", "Ελένη Παπαδοπούλου", "Jean-Luc O'Brien"):
        assert "SND-014" not in findings(name), name


def test_genuine_brand_sender_is_not_flagged():
    assert "SND-004" not in findings("PayPal", sender="service@paypal.com")


CALLBACK = ("<p>Your Norton 360 subscription has been renewed for $399.99 today.</p>"
            "<p>If you did not authorize this charge, please call our billing team at +1 (888) 555-0199 "
            "within 24 hours to cancel and receive a full refund.</p>")


def test_call_back_scam_is_recognised():
    f = findings("Billing Desk", CALLBACK)
    assert "CNT-018" in f and f["CNT-018"].evidence["amount"] == "$399.99"
    assert f["CNT-018"].evidence["phone"].startswith("+1")


def test_a_notice_that_links_to_the_sender_is_not_a_call_back_scam():
    html = CALLBACK + '<p><a href="https://www.unrelated-shop.example/account/orders">View your order</a></p>'
    assert "CNT-018" not in findings("Billing Desk", html)


def test_newsletter_with_a_sales_number_is_not_a_call_back_scam():
    html = ("<p>Subscribe now for $49.95 a year. If you do not want further mailings, reply with REMOVE. "
            "To cancel at any time, write to us. For fastest service call 888-986-2250.</p>")
    assert "CNT-018" not in findings("Restructuring Today", html)
