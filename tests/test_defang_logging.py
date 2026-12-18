import logging

from config.logging_setup import redact, setup_logging
from engine.defang import defang, refang


def test_defang_url_domain_ip_email():
    assert defang("https://example.com/a?b=c.d") == "hxxps://example[.]com/a?b=c.d"
    assert defang("http://user@example.com/x") == "hxxp://user[@]example[.]com/x"
    assert defang("192.0.2.1") == "192[.]0[.]2[.]1"
    assert defang("a@example.com") == "a[@]example[.]com"
    assert refang(defang("https://example.com/p")) == "https://example.com/p"


def test_redact_secrets():
    assert "abc123" not in redact("GET https://x.example/api?apikey=abc123&q=1")
    assert "SECRET" not in redact("Authorization: Bearer SECRET")
    assert "SECRET" not in redact("x-apikey: SECRET")
    assert "q=1" in redact("GET https://x.example/api?apikey=abc123&q=1")


def test_log_file_never_contains_key(tmp_path):
    logger = setup_logging(tmp_path / "logs")
    logger.info("calling provider with api_key=%s", "TOPSECRETVALUE")
    for h in logger.handlers:
        h.flush()
    text = (tmp_path / "logs" / "phishtriage.log").read_text()
    assert "TOPSECRETVALUE" not in text and "[REDACTED]" in text


def test_defang_is_idempotent():
    from engine.defang import defang_text
    for v in ("https://a.example/x", "a@b.example", "192.0.2.1", "evil.example"):
        assert defang(defang(v)) == defang(v)
    t = 'WEBSERVICE("http://evil.example/x") mail a@b.example'
    assert defang_text(defang_text(t)) == defang_text(t) == 'WEBSERVICE("hxxp://evil[.]example/x") mail a[@]b[.]example'


def test_md_escape_leaves_no_markdown_or_link_able_text():
    import re
    from engine.defang import md_escape
    hostile = "**bold** [x](javascript:alert(1)) <img src=x> # H :red[c] https://evil.example/a www.evil.example a@b.example `c`"
    out = md_escape(hostile)
    unescaped = re.sub(r"\\[!-/:-@\[-`{-~]", "", out)
    assert not re.search(r"[!-/:-@\[-`{-~]", unescaped)         # every punctuation char is escaped
    plain = re.sub(r"\\(.)", r"\1", out)                         # what the reader sees after rendering
    assert "https://" not in plain and "evil.example" not in plain and "a@b" not in plain
    assert md_escape(None) == "" and md_escape(42) == "42"
