"""Process isolation (engine/sandbox.py). The Windows tests run only on Windows: they start a real locked-down
worker and check that writing to your folders, starting programs and over-allocating memory are blocked."""
import ctypes
import os
import sys

import pytest

from engine import sandbox
from engine.msg_reader import MsgError, convert_msg_isolated
from engine.sandbox import confirmed, job_limits, run_worker, worker_python

PY = worker_python()[0]          # on Windows venvs: the real interpreter, not the launcher
from engine.scanners import _yara_result, yara_scan_isolated

WIN = os.name == "nt"


def test_windows_job_structures_have_the_documented_layout():
    if ctypes.sizeof(ctypes.c_void_p) == 8:                     # x64 sizes from the Windows SDK
        assert ctypes.sizeof(sandbox.JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64
        assert ctypes.sizeof(sandbox.JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144
        assert sandbox.JOBOBJECT_EXTENDED_LIMIT_INFORMATION.ProcessMemoryLimit.offset == 112


def test_job_limits():
    info = job_limits(300_000_000, 12.5)
    b = info.BasicLimitInformation
    for flag in (sandbox.JOB_OBJECT_LIMIT_PROCESS_MEMORY, sandbox.JOB_OBJECT_LIMIT_PROCESS_TIME,
                 sandbox.JOB_OBJECT_LIMIT_ACTIVE_PROCESS, sandbox.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                 sandbox.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION):
        assert b.LimitFlags & flag
    assert info.ProcessMemoryLimit == 300_000_000 and b.ActiveProcessLimit == 1
    assert b.PerProcessUserTimeLimit == 125_000_000                 # 100 ns units


@pytest.mark.parametrize("report,ok", [
    ({"platform": "windows", "job": True, "integrity": "low"}, True),
    ({"platform": "windows", "job": False, "integrity": "low"}, False),
    ({"platform": "windows", "job": True, "integrity": "rid 0x2000"}, False),
    ({"platform": "windows", "integrity": "low"}, False),
    ({"platform": "posix", "rlimits": {"RLIMIT_FSIZE": 0, "RLIMIT_CPU": 30}}, True),
    ({"platform": "posix", "rlimits": {}}, False),
    ({}, False), ("nonsense", False)])
def test_isolation_must_be_confirmed(report, ok):
    assert confirmed(report)[0] is ok


def test_worker_reports_its_lockdown_and_refuses_unknown_tasks():
    run = run_worker("nope", {}, b"", timeout=30)
    assert run.status == "ok" or "not confirmed" in run.note        # unknown task: emits no sandbox report
    run = run_worker("inspect", {"filename": "x.zip", "limits": {}}, b"not a zip", timeout=30)
    assert run.status == "ok" and confirmed(run.sandbox)[0]


def test_output_without_an_isolation_report_is_discarded():
    run = run_worker("inspect", {}, b"x", timeout=30, cmd=[PY, "-c", "print('{\"result\": {\"status\": \"inspected\"}}')"])
    assert run.status == "failed" and "not confirmed" in run.note


def test_msg_conversion_runs_isolated_and_failures_are_safe_messages():
    with pytest.raises(MsgError, match="not an Outlook"):
        convert_msg_isolated(b"definitely not ole")
    with pytest.raises(MsgError, match="could not be opened safely"):
        convert_msg_isolated(b"x", cmd=[PY, "-c", "import sys; sys.exit(9)"])


def test_yara_runs_isolated_and_its_answer_is_rebuilt_with_bounds():
    yara = pytest.importorskip("yara")
    from engine.scanners import rules_blob
    rules = yara.compile(source='rule Marker : t1 { meta: score = 85 strings: $a = "EVIL-MARKER" condition: $a }')
    r = yara_scan_isolated(rules_blob(rules), b"xx EVIL-MARKER yy")
    assert r["status"] == "matched" and r["matches"][0]["rule"] == "Marker" and r["matches"][0]["severity"] == "high"
    assert yara_scan_isolated(rules_blob(rules), b"clean")["status"] == "no_match"
    bad = _yara_result({"status": "matched", "matches": [{"rule": "r" * 500, "severity": "apocalyptic", "tags": "x"}] * 99})
    assert len(bad["matches"]) == 20 and len(bad["matches"][0]["rule"]) == 80 and bad["matches"][0]["severity"] == "medium"
    assert _yara_result("junk")["status"] == "unavailable"


# ----------------------------------------------------------------------------------------- real Windows checks
@pytest.mark.skipif(not WIN, reason="Windows isolation is checked on Windows")
def test_windows_worker_is_in_a_job_at_low_integrity_and_blocked(tmp_path):
    run = run_worker("selftest", {"probe_dir": str(tmp_path), "allocate_bytes": 600_000_000}, b"",
                     timeout=30, memory_bytes=300_000_000)
    assert run.status == "ok", run.note                              # requires job + Low integrity confirmed
    assert run.sandbox["job"] is True and run.sandbox["integrity"] == "low"
    assert run.output["write_user_folder"].startswith("blocked"), run.output
    assert run.output["start_program"].startswith("blocked"), run.output
    assert run.output["allocate_over_limit"].startswith("blocked"), run.output
    assert not (tmp_path / "phishtriage-sandbox-probe.txt").exists()


@pytest.mark.skipif(not WIN, reason="Windows isolation is checked on Windows")
def test_windows_job_kills_the_worker_when_closed():
    import subprocess
    import time
    job = sandbox.WindowsJob(200_000_000, 60)
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    job.assign(int(p._handle))
    job.close()
    t = time.time()
    while p.poll() is None and time.time() - t < 10:
        time.sleep(0.1)
    assert p.poll() is not None


@pytest.mark.skipif(WIN, reason="POSIX limits")
def test_posix_worker_cannot_write_files(tmp_path):
    run = run_worker("selftest", {"probe_dir": str(tmp_path), "allocate_bytes": 0}, b"", timeout=30)
    assert run.status == "ok" and run.output["write_user_folder"].startswith("blocked")


def test_worker_python_is_the_real_interpreter_on_windows_venvs(monkeypatch, tmp_path):
    fake = tmp_path / "python.exe"
    fake.write_bytes(b"")
    monkeypatch.setattr(sandbox, "IS_WINDOWS", True)
    monkeypatch.setattr(sys, "_base_executable", str(fake), raising=False)
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "venv"))
    exe, paths = worker_python()
    assert exe == str(fake) and isinstance(paths, list)


def test_pdf_states_how_each_attachment_was_isolated(tmp_path):
    from pypdf import PdfReader
    from config.settings import Settings
    from config.user_config import UserConfig, save_user_config
    from database.repository import Repository
    from engine.pipeline import analyze_eml
    from reports.exports import export_pdf
    from tests.test_inspector import disguised_zip_email
    raw, _ = disguised_zip_email()
    cfg = UserConfig(inspect_attachments=True)
    save_user_config(tmp_path, cfg)
    s = Settings(data_dir=tmp_path)
    repo = Repository(s)
    ref = analyze_eml(raw, "x.eml", s, repo, user_config=cfg).reference
    text = " ".join(p.extract_text() for p in PdfReader(export_pdf(repo, s, ref)).pages)
    assert "Isolation: separate process" in text
