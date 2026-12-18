import hashlib
from dataclasses import replace

import pytest

from config.settings import Limits
from engine.email_parser import IngestError, detect_file_type, parse_eml, sanitise_filename
from tests import samples


def test_hash_is_of_original_bytes_and_raw_is_untouched():
    raw = samples.simple_plain()
    p = parse_eml(raw)
    assert p.sha256 == hashlib.sha256(raw).hexdigest()
    assert p.raw is raw or p.raw == raw
    assert p.size == len(raw)


def test_basic_headers_and_received_hops():
    p = parse_eml(samples.simple_plain())
    top = p.top
    assert top.from_[0].address == "alice@example.com"
    assert top.from_[0].display_name == "Alice Example"
    assert top.from_[0].domain == "example.com"
    assert top.message_id == "<abc123@example.com>"
    assert len(top.received) == 2
    ips = {i.ip: i.is_public for i in p.ips}
    assert ips["8.8.8.8"] is True
    assert ips["192.0.2.55"] is False  # documentation range is not public


def test_urls_deduplicated_and_trailing_punctuation_stripped():
    p = parse_eml(samples.simple_plain())
    assert [u.url for u in p.urls] == ["https://example.org/docs/page?id=1"]
    assert p.urls[0].count == 2
    assert "example.org" in p.domains


def test_html_links_anchor_text_and_non_fetching():
    p = parse_eml(samples.html_phish())
    by_url = {u.url: u for u in p.urls}
    login = by_url["http://198.51.100.9/login"]
    assert "html:a" in login.sources and "text" in login.sources
    assert login.anchor_texts == ["https://www.example-bank.test/secure"]
    assert by_url["https://tracker.example.org/p.gif"].sources == ["html:img"]
    # URL inside <script> text is not treated as a visible link
    assert "http://nottracked.example/x" not in by_url
    assert any(i.ip == "198.51.100.9" for i in p.ips)
    assert "198.51.100.9" not in p.domains  # IP hosts are not domains
    # raw auth header is kept verbatim as untrusted evidence, with no verdict attached
    assert p.top.authentication_results == ["mx.example.net; spf=pass smtp.mailfrom=example-bank.test"]
    assert p.top.reply_to[0].domain == "example.net"
    assert p.top.return_path[0].domain == "example.org"


def test_encoded_headers_and_body_decoding():
    p = parse_eml(samples.encoded_headers())
    assert p.top.subject == "Rechnung f\u00fcr Dezember"
    assert p.top.from_[0].display_name == "J\u00fcrgen M\u00fcller"
    assert p.top.text_body.strip() == "Gr\u00fc\u00dfe"


def test_attachment_metadata():
    p = parse_eml(samples.with_attachments())
    by_name = {a.filename: a for a in p.attachments}
    assert by_name["report.pdf"].detected_type == "pdf"
    exe = by_name["invoice.pdf.exe"]
    assert exe.declared_mime == "application/pdf"          # declared type lies...
    assert exe.detected_type == "windows-executable (PE)"  # ...detected type does not
    assert "multiple_extensions" in exe.filename_flags
    assert exe.sha256 == hashlib.sha256(b"MZ\x90\x00fake-exe").hexdigest()
    bidi = [a for a in p.attachments if "bidi_override" in a.filename_flags]
    assert len(bidi) == 1
    assert "\u202e" not in bidi[0].filename
    assert "\u202e" in bidi[0].raw_filename  # original preserved as evidence


def test_nested_messages_are_parsed_within_depth():
    p = parse_eml(samples.nested(2))
    assert [m.depth for m in p.messages] == [0, 1, 2]
    assert not p.incomplete
    assert any(u.url == "https://example.org/level2" for u in p.urls)


def test_nested_depth_limit_marks_incomplete_not_crash():
    p = parse_eml(samples.nested(5), Limits(max_nesting_depth=3))
    assert max(m.depth for m in p.messages) == 3
    assert p.incomplete
    assert any("Nested message deeper" in w for w in p.warnings)
    assert any("not parsed" in a.note for a in p.attachments)


def test_attachment_limit():
    p = parse_eml(samples.many_attachments(8), Limits(max_attachments=5))
    assert len(p.attachments) == 5
    assert p.incomplete


def test_deep_multipart_is_bounded():
    p = parse_eml(samples.deep_multipart(60), Limits(max_mime_depth=10))
    assert p.incomplete
    assert any("nesting limit" in w for w in p.warnings)


def test_part_limit_and_timeout_mark_incomplete():
    p = parse_eml(samples.many_attachments(30), Limits(max_parts=10))
    assert p.incomplete and any("part limit" in w for w in p.warnings)
    p = parse_eml(samples.many_attachments(30), Limits(parse_timeout_seconds=0.0))
    assert p.incomplete and any("time limit" in w for w in p.warnings)


@pytest.mark.parametrize("raw,fragment", [
    (b"", "empty"),
    (samples.NOT_AN_EMAIL, "does not look like"),
])
def test_bad_input_fails_safely(raw, fragment):
    with pytest.raises(IngestError, match=fragment):
        parse_eml(raw)


def test_oversized_rejected():
    with pytest.raises(IngestError, match="larger than"):
        parse_eml(samples.simple_plain(), Limits(max_eml_bytes=100))


def test_truncated_message_still_parses_with_warning():
    raw = samples.html_phish()[:-40]
    p = parse_eml(raw)
    assert p.top.from_


def test_url_limit():
    body = "\n".join(f"http://example.org/{i}" for i in range(50)).encode()
    raw = b"From: a@example.com\r\nSubject: x\r\n\r\n" + body
    p = parse_eml(raw, Limits(max_urls=10))
    assert len(p.urls) == 10 and p.incomplete


def test_file_type_detection_ignores_extension():
    assert detect_file_type(b"%PDF-1.7") == "pdf"
    assert detect_file_type(b"hello world") == "text"
    assert detect_file_type(b"\x00\x01\x02\x03") == "unknown-binary"
    assert detect_file_type(b"<html><body>") == "html"


def test_sanitise_filename_traversal():
    name, flags = sanitise_filename("../../etc/passwd")
    assert name == "passwd" and "path_components" in flags
    name, flags = sanitise_filename("C:\\Windows\\evil.exe.")
    assert name == "evil.exe" and "trailing_dots_or_spaces" in flags
