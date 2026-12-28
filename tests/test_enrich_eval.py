"""tools.enrich_eval: only missed messages, disclosure before sending, nothing kept, re-scoring like the app."""
from pathlib import Path

import pytest

import tools.enrich_eval as ev
from integrations.base import Observation
from tests.fakes import ScriptedProvider

MISSED = b"""From: Accounts <info@quiet-sender.example>
To: user@example.org
Subject: Statement
Message-ID: <m1@quiet-sender.example>
Date: Sun, 20 Dec 2026 10:00:00 +0000
Content-Type: text/plain

Your statement is ready at https://files.bad-host.example/s/123 .
"""


def _malicious(itype, value):
    return Observation("vt", value, itype, "malicious", detections=9, details={"basis": "test"})


@pytest.fixture
def folder(tmp_path):
    d = tmp_path / "samples"
    d.mkdir()
    (d / "a.eml").write_bytes(MISSED)
    (d / "notes.txt").write_text("ignored")
    return d


def run(monkeypatch, folder, tmp_path, provider, *args, answer="y"):
    monkeypatch.setattr(ev, "build_providers", lambda user, store: ({"vt": provider}, {}))
    monkeypatch.setattr("builtins.input", lambda prompt="": answer)
    seen = []
    real = ev.tempfile.mkdtemp
    monkeypatch.setattr(ev.tempfile, "mkdtemp", lambda **kw: seen.append(real(**kw)) or seen[-1])
    code = ev.main([str(folder), "--data-dir", str(tmp_path / "ud"), *args])
    return code, seen


def test_missed_message_is_enriched_and_rescored(monkeypatch, folder, tmp_path, capsys):
    p = ScriptedProvider(default="malicious", name="vt", types={"domain"})
    code, tmps = run(monkeypatch, folder, tmp_path, p, "--csv", str(tmp_path / "out.csv"))
    out = capsys.readouterr().out
    assert code == 0
    assert "These indicators would be sent" in out and "bad-host.example" in out
    assert ("domain", "bad-host.example") in p.calls
    assert "Caught after lookups (Medium or High): 1" in out
    assert (tmp_path / "out.csv").read_text().count("\n") == 2
    assert all(not Path(t).exists() for t in tmps)            # temporary database removed


def test_urls_are_not_sent_without_flag(monkeypatch, folder, tmp_path):
    p = ScriptedProvider(name="vt", types={"url", "domain"})
    run(monkeypatch, folder, tmp_path, p)
    assert not [c for c in p.calls if c[0] == "url"]


def test_declining_sends_nothing(monkeypatch, folder, tmp_path, capsys):
    p = ScriptedProvider(default="malicious", name="vt")
    code, _ = run(monkeypatch, folder, tmp_path, p, answer="n")
    assert code == 1 and p.calls == [] and "Nothing sent" in capsys.readouterr().out


def test_lookup_cap_per_message(monkeypatch, folder, tmp_path):
    p = ScriptedProvider(name="vt")
    run(monkeypatch, folder, tmp_path, p, "--max-lookups", "1")
    assert len(p.calls) == 1


def test_clean_results_never_lower_or_raise(monkeypatch, folder, tmp_path, capsys):
    p = ScriptedProvider(default="clean", name="vt", types={"domain"})
    run(monkeypatch, folder, tmp_path, p)
    assert "Caught after lookups (Medium or High): 0" in capsys.readouterr().out


def test_no_provider(monkeypatch, folder, tmp_path, capsys):
    monkeypatch.setattr(ev, "build_providers", lambda user, store: ({}, {"virustotal": "enabled but no API key is stored"}))
    assert ev.main([str(folder), "--data-dir", str(tmp_path / "ud")]) == 2


def test_benign_label_reports_false_alarms(monkeypatch, folder, tmp_path, capsys):
    p = ScriptedProvider(default="malicious", name="vt", types={"domain"})
    run(monkeypatch, folder, tmp_path, p, "--label", "benign", "--sample")
    out = capsys.readouterr().out
    assert "pushed to Medium or High by lookups (new false alarms): 1" in out
    assert "already Medium or High from local analysis: 0" in out


def test_benign_summary_does_not_count_messages_already_flagged_locally(monkeypatch, folder, tmp_path, capsys):
    p = ScriptedProvider(default="clean", name="vt", types={"domain"})
    run(monkeypatch, folder, tmp_path, p, "--label", "benign", "--all")
    out = capsys.readouterr().out
    assert "(new false alarms): 0" in out
