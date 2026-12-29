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


WIN_OK = {"platform": "windows", "job": True, "integrity": "low", "appcontainer": True, "network": "blocked",
          "guard": True}


@pytest.mark.parametrize("report,ok", [
    (WIN_OK, True),
    ({**WIN_OK, "job": False}, False),
    ({**WIN_OK, "integrity": "rid 0x2000"}, False),
    ({k: v for k, v in WIN_OK.items() if k != "job"}, False),
    ({**WIN_OK, "appcontainer": False}, False),
    ({**WIN_OK, "network": "open"}, False),
    ({**WIN_OK, "guard": False}, False),
    ({"platform": "posix", "rlimits": {"RLIMIT_FSIZE": 0, "RLIMIT_CPU": 30}, "guard": True}, True),
    ({"platform": "posix", "rlimits": {"RLIMIT_FSIZE": 0, "RLIMIT_CPU": 30}}, False),
    ({"platform": "posix", "rlimits": {}, "guard": True}, False),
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
    assert run.status == "ok", run.note          # requires job, Low integrity, AppContainer, blocked network, guard
    assert run.sandbox["job"] is True and run.sandbox["integrity"] == "low" and run.sandbox["appcontainer"] is True
    assert run.sandbox["network"] == "blocked" and run.sandbox["guard"] is True, run.sandbox
    assert run.output["network_from_python"].startswith("blocked"), run.output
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


@pytest.mark.skipif(not WIN, reason="Windows isolation is checked on Windows")
def test_windows_worker_cannot_read_your_documents(tmp_path):
    """The AppContainer may read only what it was granted: a file in a folder of yours is out of reach."""
    import json as _json
    secret = tmp_path / "secret.txt"
    secret.write_text("private", encoding="utf-8")
    code = (f"import json,sys; p={str(secret)!r}\n"
            "try:\n open(p).read(); r='ALLOWED'\nexcept OSError as e: r='blocked'\n"
            "print(json.dumps({'result': r}))")
    run = run_worker("x", {}, b"", timeout=30, cmd=[PY, "-I", "-c", code], require_isolation=False)
    assert run.status == "ok" and run.output == "blocked", (run.status, run.note, run.output)
    assert _json.dumps(run.output) == '"blocked"'


@pytest.mark.skipif(WIN, reason="POSIX limits")
def test_posix_worker_cannot_write_files(tmp_path):
    run = run_worker("selftest", {"probe_dir": str(tmp_path), "allocate_bytes": 0}, b"", timeout=30)
    assert run.status == "ok" and run.output["write_user_folder"].startswith("blocked")
    assert run.sandbox["guard"] is True and run.output["start_program"].startswith("blocked")
    assert run.output["network_from_python"].startswith("blocked")
    if run.sandbox.get("netns"):                                     # where unprivileged namespaces are allowed
        assert run.sandbox["network"] == "blocked" and run.sandbox["network_loopback"] == "blocked"


def test_guard_refuses_sockets_and_programs_in_a_fresh_interpreter():
    import subprocess as sp
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from engine.sandbox import install_guard; install_guard()\n"
            "import socket, subprocess, os\n"
            "for f in (lambda: socket.socket(), lambda: socket.getaddrinfo('example.com', 80),"
            " lambda: subprocess.run(['true']), lambda: os.system('true')):\n"
            "    try: f(); print('ALLOWED')\n"
            "    except PermissionError: print('blocked')\n") % str(sandbox.Path(sandbox.__file__).parents[1])
    out = sp.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60).stdout.split()
    assert out == ["blocked"] * 4, out


def test_network_probe_classifies_refusals(monkeypatch):
    import errno
    import socket

    class Fake:
        def __init__(self, exc): self.exc = exc
        def settimeout(self, t): pass
        def connect(self, a): raise self.exc
        def close(self): pass

    for exc, want in ((PermissionError(errno.EACCES, "x"), "blocked"), (OSError(errno.ENETUNREACH, "x"), "blocked"),
                      (socket.timeout(), "open"), (ConnectionRefusedError(), "open"),
                      (OSError(errno.EHOSTUNREACH, "x"), "open")):
        monkeypatch.setattr(socket, "socket", lambda *a, e=exc: Fake(e))
        assert sandbox.probe_network(("192.0.2.1", 9)) == want, exc
    monkeypatch.setattr(socket, "socket", lambda *a: Fake(socket.timeout()))   # Windows drops AppContainer loopback
    assert sandbox.probe_network(("127.0.0.1", 9)) == "blocked"


def test_appcontainer_structures_have_the_documented_layout():
    from engine import appcontainer as ac
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(ac.STARTUPINFOW) == 104 and ctypes.sizeof(ac.STARTUPINFOEXW) == 112
        assert ctypes.sizeof(ac.PROCESS_INFORMATION) == 24 and ctypes.sizeof(ac.SECURITY_CAPABILITIES) == 24
        assert ctypes.sizeof(ac.SECURITY_ATTRIBUTES) == 24


def test_appcontainer_environment_block_is_sorted_and_double_terminated():
    from engine.appcontainer import _env_block
    assert _env_block({"b": "2", "A": "1"})[:].rstrip("\0") + "\0\0" == "A=1\0b=2\0\0"
    assert _env_block({"b": "2", "A": "1"})[:].endswith("\0\0")


def test_appcontainer_grants_only_code_and_interpreter_not_base_packages(tmp_path, monkeypatch):
    from engine import appcontainer as ac
    home = tmp_path / "py"
    (home / "Lib" / "site-packages").mkdir(parents=True)
    (home / "Lib" / "email").mkdir()
    (home / "Lib" / "os.py").write_text("")
    (home / "DLLs").mkdir()
    (home / "python.exe").write_bytes(b"")
    (home / "python313.dll").write_bytes(b"")
    (home / "notes.txt").write_text("")
    venv_site = tmp_path / "venv" / "Lib" / "site-packages"
    venv_site.mkdir(parents=True)
    got = dict(ac.needed_paths(str(home / "python.exe"), [str(venv_site)]))
    assert got[str(ac.ROOT / "engine")] is True and got[str(ac.ROOT / "config")] is True
    assert got[str(ac.ROOT)] is None                                     # names only, nothing inherited below it
    assert got[str(home / "Lib" / "email")] is True and got[str(home / "Lib" / "os.py")] is False
    assert str(home / "Lib" / "site-packages") not in got                 # a venv's base packages: not granted
    assert got[str(home)] is None and got[str(home / "Lib")] is None      # listed (names only) so imports work
    assert got[str(venv_site)] is True and got[str(home / "DLLs")] is True
    assert str(home / "python313.dll") in got and str(home / "notes.txt") not in got
    assert not any("user_data" in p or "eval_samples" in p for p in got)    # never your cases or samples
    # not in a venv: the interpreter's own site-packages is what the app runs from, so it is granted
    got = dict(ac.needed_paths(str(home / "python.exe"), [str(home / "Lib" / "site-packages")]))
    assert got[str(home / "Lib" / "site-packages")] is True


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


def test_container_environment_adds_profile_folders_but_no_secrets(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\x\AppData\Local")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\x")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    env = sandbox.container_env()
    assert env["LOCALAPPDATA"].endswith("Local") and env["USERPROFILE"] == r"C:\Users\x"
    assert "VIRUSTOTAL_API_KEY" not in env and "VIRUSTOTAL_API_KEY" not in sandbox.minimal_env()


@pytest.mark.skipif(not WIN, reason="Windows AppContainer")
def test_appcontainer_diagnosis_runs_python_and_imports_the_worker_code():
    from engine.appcontainer import blocked_dependencies, diagnose
    from engine.sandbox import worker_python
    exe, paths = worker_python()
    res = diagnose(exe, paths)
    assert len(res) >= 4 and all(code == 0 for _, code, _ in res), res
    assert blocked_dependencies(exe) == []
