"""Headers carrying raw UTF-8 bytes (no RFC 2047 encoding) must be decoded, not crash the save."""
import json
import tempfile
from pathlib import Path

from config.settings import Settings
from database.repository import Repository
from engine.email_parser import Limits, clean_text, parse_eml
from engine.pipeline import analyze_upload
from reports.report_generator import write_json_report

RAW = (b"From: Quotes <a@quote-sender.example>\r\nTo: b@example.org\r\n"
       b"Subject: Get a FREE Quote \xe2\x80\x93 plans for you\r\n"
       b"X-Note: caf\xc3\xa9 \xff broken\r\n"
       b"Message-ID: <q@quote-sender.example>\r\nContent-Type: text/plain\r\n\r\nHello\r\n")


def test_raw_utf8_header_is_decoded():
    p = parse_eml(RAW, Limits())
    blob = json.dumps(p.to_dict(), ensure_ascii=False)
    assert "Quote \u2013 plans" in blob
    assert "caf\u00e9 \ufffd broken" in blob
    blob.encode("utf-8")                                      # no surrogates left


def test_message_with_raw_bytes_is_saved():
    s = Settings(data_dir=Path(tempfile.mkdtemp()))
    batch = analyze_upload(RAW, "raw.eml", s, Repository(s))
    assert batch.results and batch.results[0].json_report_path.exists()


def test_clean_text():
    assert clean_text("plain") == "plain"
    assert clean_text("a \udce2\udc80\udc93 b") == "a \u2013 b"
    assert clean_text("lone \ud83d end") == "lone \ufffd end"


def test_report_writer_safety_net(tmp_path):
    path = write_json_report({"x": "bad \ud800 char"}, tmp_path, "PT-TEST")
    assert "\ufffd" in path.read_text(encoding="utf-8")
