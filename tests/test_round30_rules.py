"""Rules rc16 (CALIBRATION.md round 30): Spanish wording, per-site link grouping, URL-018 exemptions. Synthetic text."""
import pytest

import engine.content_analyzer as content
from config.user_config import UserConfig
from engine.analysis import run_local_analysis
from engine.context import AnalysisContext, load_rules
from engine.correlation import assess
from engine.email_parser import parse_eml


def hits(text: str) -> set[str]:
    return {rid for rid, _, _, _, pats in content._COMPILED if any(p.search(text) for p in pats)}


@pytest.mark.parametrize("text,rule,expected", [
    ("Tienes (1) paquete esperando ser entregado", "CNT-013", True),
    ("Su paquete ha sido detenido en el centro de distribución", "CNT-013", True),
    ("Entrega del paquete suspendida", "CNT-013", True),
    ("Tu pedido llegará el martes", "CNT-013", False),
    ("No pudimos procesar su pago. Actualice su método de pago", "CNT-002", True),
    ("Pago rechazado para la suscripción a YouTube", "CNT-002", False),
    ("Su suscripción ha caducado y sus fotos serán eliminadas", "CNT-003", True),
    ("Última alerta: actúe en las próximas 24 horas", "CNT-003", True),
    ("Verifica tu cuenta para evitar el cierre", "CNT-001", True),
    ("Inicie sesión para verificar su información", "CNT-001", True),
    ("Para continuar, necesitamos verificar tu identidad", "CNT-001", False),
    ("¡Felicidades! Has sido seleccionado como ganador", "CNT-007", True),
    ("Reclama tu premio hoy", "CNT-007", True),
])
def test_spanish_wording(text, rule, expected):
    assert (rule in hits(text)) is expected


def analyse(raw: bytes):
    parsed = parse_eml(raw)
    rules = load_rules()
    local = run_local_analysis(AnalysisContext.build(parsed, UserConfig(), rules, None))
    assessment, findings = assess(parsed, local.findings, rules, local.authentication)
    return assessment, [f.rule_id for f in findings]


def message(links: str) -> bytes:
    return (b"From: Shop <news@shop.example>\nTo: u@example.com\nSubject: Hello\n"
            b"Content-Type: text/plain; charset=utf-8\n\nSee us online.\n" + links.encode())


def test_social_profile_handles_are_not_disguised_domains():
    _, rules = analyse(message("https://www.facebook.com/somosbold.co\nhttps://www.instagram.com/pagosseguros.co/\n"))
    assert "URL-018" not in rules


def test_static_file_in_domain_named_bucket_is_not_a_disguise():
    _, rules = analyse(message("https://s3-eu-west-1.amazonaws.com/assets.shop.example/logo.png\n"))
    assert "URL-018" not in rules


def test_clickable_page_with_a_domain_in_the_path_is_still_flagged():
    _, rules = analyse(message("https://storage.example-host.com/paypal.com/signin/index.html\n"))
    assert "URL-018" in rules


def test_many_links_to_one_free_hosting_site_count_once_in_full():
    one, _ = analyse(message("https://shop-help.github.io/faq/a\n"))
    four, _ = analyse(message("".join(f"https://shop-help.github.io/faq/{p}\n" for p in "abcd")))
    assert four["risk_score"] < one["risk_score"] * 2
    assert four["risk_band"] != "high"
