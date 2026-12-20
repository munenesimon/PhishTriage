"""Lookup plan: real domains only, shared platforms skipped, sender and link domains before relay IPs."""
from config.user_config import UserConfig
from integrations.manager import build_plan, lookup_domain
from tests.fakes import ScriptedProvider


def report(urls, ips=("52.102.192.23",), from_domain="sender-co.com"):
    def u(url, host, sources=("html:a",), texts=("Open",)):
        return {"url": url, "host": host, "scheme": "https", "defanged": url.replace("http", "hxxp"),
                "sources": list(sources), "anchor_texts": list(texts)}
    return {"message": {"ips": [{"ip": i, "is_public": True} for i in ips],
                        "urls": [u(*x) if isinstance(x, tuple) else u(f"https://{x}/p", x) for x in urls],
                        "attachments": [],
                        "messages": [{"from": [{"domain": from_domain}], "reply_to": [], "return_path": [],
                                      "sender": []}]},
            "inspection": None}


PROV = {"vt": ScriptedProvider(name="vt", types={"ip", "domain"})}


def sent(plan):
    return [(i.indicator_type, i.indicator) for i in plan.items]


def test_junk_hosts_are_never_sent():
    assert lookup_domain("i.imgurcom") is None
    assert lookup_domain("spinmillion.de-41539215167693209720965968580830530269") is None
    assert lookup_domain("\U0001d5f0\U0001d5fd.\U0001d5fb\U0001d5f9") == "cp.nl"       # bold maths letters
    assert lookup_domain("www.Shop-Example.co.uk") == "shop-example.co.uk"
    plan = build_plan(report(["i.imgurcom"]), UserConfig(), PROV)
    assert ("domain", "i.imgurcom") not in sent(plan)
    assert any(s["reason"].startswith("not a valid domain") for s in plan.skipped)


def test_shared_platforms_are_skipped():
    plan = build_plan(report(["bit.ly", "x.onmicrosoft.com", "o1.sendgrid.net", "evil-shop.com"]), UserConfig(), PROV)
    domains = [v for t, v in sent(plan) if t == "domain"]
    assert "evil-shop.com" in domains
    assert not {"bit.ly", "onmicrosoft.com", "sendgrid.net"} & set(domains)


def test_sender_and_link_domains_come_before_relay_ips():
    plan = build_plan(report(["evil-shop.com"], ips=("52.102.192.23", "40.107.44.107")), UserConfig(), PROV, max_items=2)
    assert sent(plan) == [("domain", "evil-shop.com"), ("domain", "sender-co.com")]
    assert any(s["reason"].startswith("lookup limit") for s in plan.skipped)


def test_image_hosts_come_after_link_destinations():
    urls = [("https://img-host-co.com/logo.png", "img-host-co.com", ("html:img",), ()), "evil-shop.com"]
    plan = build_plan(report(urls), UserConfig(), PROV)
    domains = [v for t, v in sent(plan) if t == "domain"]
    assert domains.index("evil-shop.com") < domains.index("img-host-co.com")
