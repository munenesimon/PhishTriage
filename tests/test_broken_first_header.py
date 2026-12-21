"""A broken first header (a known header-injection trick) is analysed with a parsing note, not refused.

Shapes taken from public research samples (EPVME "From header injection"); addresses here are synthetic.
"""
import pytest

from engine.email_parser import IngestError, parse_eml

NAME_ALONE = (b'From\n: "Attacker" <bad@attack.example>\nFrom: "Real" <real@example.com>\nTo: user@example.com\n'
              b"Subject: hello\nDate: Tue, 3 Jul 2007 15:02:39 +0500\n\nbody text\n")
EIGHT_BIT_NAME = ("From\u00ff: \"X\" <x@attack.example>\r\nFrom: real@example.com\r\nTo: u@example.com\r\n"
                  "Subject: s\r\n\r\nbody").encode()
NO_COLON = b"b64(x)@attack.example\nTo: u@example.com\nSubject: s\nDate: Tue, 3 Jul 2007 15:02:39 +0500\n\nbody"
BIDI = "From\u202e: x\nFrom: a@example.com\nSubject: s\n\nb".encode()


@pytest.mark.parametrize("raw,sender", [(NAME_ALONE, "real@example.com"), (EIGHT_BIT_NAME, "real@example.com"),
                                        (NO_COLON, None), (BIDI, "a@example.com")])
def test_broken_first_header_is_analysed_with_a_note(raw, sender):
    parsed = parse_eml(raw)
    rec = parsed.messages[0]
    assert [a.address for a in rec.from_] == ([sender] if sender else [])
    note = parsed.warnings[0]
    assert note.startswith("The header block starts with malformed text")
    assert "skipped" in note
    assert parsed.sha256 and parsed.raw == raw          # evidence hash is of the original bytes


def test_skipped_text_is_shown_escaped():
    note = parse_eml(BIDI).warnings[0]
    assert "\u202e" not in note and "\\u202e" in note
    assert '": \\"Attacker\\"' not in parse_eml(NAME_ALONE).warnings[0]      # quoted plainly, not repr-escaped
    assert '"From"' in parse_eml(NAME_ALONE).warnings[0]


@pytest.mark.parametrize("raw", [
    b"hello there\nthis is not mail\n\nNote: x\n",           # prose
    b"junk\nNote: x\nOther: y\n\nbody",                       # header-like but no known email headers
    b"a\nb\nc\nd\nFrom: a@example.com\nSubject: s\n\nb",      # more than three lines before the headers
    b"x" * 3000 + b"\nFrom: a@example.com\nSubject: s\n\nb",  # too much text before the headers
])
def test_text_that_is_not_mail_is_still_refused(raw):
    with pytest.raises(IngestError):
        parse_eml(raw)


def test_note_counts_no_points():
    import json
    from pathlib import Path
    rules = json.loads(Path("config/scoring_rules.json").read_text(encoding="utf-8"))
    assert json.dumps(rules).count('"PARSE-001": 0') == 1
