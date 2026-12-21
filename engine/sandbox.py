"""Process isolation for everything that parses untrusted bytes (attachments, Outlook files, YARA scanning).

The parent starts a worker process, locks it down, and only then sends it the untrusted bytes:

Windows
  * Job Object (created by the parent, the worker is assigned BEFORE any untrusted byte is written to it):
    memory cap, CPU-time cap, one process only (it cannot start programs), no clipboard, desktop, global atoms or
    system settings, killed when PhishTriage closes the job, and no error dialogs.
  * Low integrity: the worker lowers its own token to the Low integrity level before reading its input, so it cannot
    write to your files, the registry outside its own low-integrity areas, or other processes of yours.
  * Minimal environment (no API keys or tokens), its own empty working folder, no console window.
POSIX
  * rlimits: CPU time, address space, file size 0 (it cannot create or grow files), no core dumps.

The worker reports what was applied. On Windows the parent requires the job and Low integrity to be confirmed;
otherwise the output is discarded and the item is reported as not processed (fail closed).

What this does NOT do: block network access or reading files your account can read (that needs an AppContainer
or a separate machine). The worker contains no network code; these limits contain what a parser exploit could do.
"""
from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

IS_WINDOWS = os.name == "nt"
WORKER = Path(__file__).with_name("inspect_worker.py")
_ENV_KEEP = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "TEMP", "TMP", "LANG", "LC_ALL")
MAX_OUTPUT = 40_000_000


def minimal_env() -> dict[str, str]:
    """The child gets only what Python needs to start: no API keys, tokens or user variables."""
    env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def worker_python() -> tuple[str, list[str]]:
    """The interpreter to start, and extra package folders for it.

    On Windows a venv's python.exe is a launcher that starts the real interpreter as a SECOND process, which the
    Job Object's one-process limit (rightly) forbids. So the worker is started with the base interpreter directly and
    given the venv's site-packages explicitly (the worker runs with -I, which ignores PYTHONPATH)."""
    import site
    in_venv = sys.prefix != sys.base_prefix
    exe = getattr(sys, "_base_executable", "") if IS_WINDOWS and in_venv else ""
    if not exe or not Path(exe).is_file():
        return sys.executable, []
    try:
        paths = [p for p in site.getsitepackages() if Path(p).is_dir()]
    except AttributeError:
        paths = []
    return exe, paths


@dataclass
class WorkerRun:
    status: str                         # ok | timeout | failed
    output: dict[str, Any] | None = None
    note: str = ""
    sandbox: dict[str, Any] = field(default_factory=dict)


# ------------------------------------------------------------------------------------------------ Windows job object
JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_UILIMIT_ALL = 0x000000FF          # handles, clipboard read/write, system parameters, display settings,
                                              # global atoms, desktop, exit windows
JobObjectBasicUIRestrictions = 4
JobObjectExtendedLimitInformation = 9


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                    "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32), ("SchedulingClass", ctypes.c_uint32)]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", ctypes.c_uint32)]


def job_limits(memory_bytes: int, cpu_seconds: float) -> JOBOBJECT_EXTENDED_LIMIT_INFORMATION:
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    b = info.BasicLimitInformation
    b.LimitFlags = (JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
    b.PerProcessUserTimeLimit = int(cpu_seconds * 10_000_000)        # 100-nanosecond units
    b.ActiveProcessLimit = 1
    info.ProcessMemoryLimit = int(memory_bytes)
    return info


class WindowsJob:
    """A kill-on-close Job Object with memory, CPU, process-count and UI limits."""

    def __init__(self, memory_bytes: int, cpu_seconds: float) -> None:
        from ctypes import wintypes
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.argtypes, k.CreateJobObjectW.restype = [ctypes.c_void_p, wintypes.LPCWSTR], wintypes.HANDLE
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.SetInformationJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes, k.AssignProcessToJobObject.restype = [wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL
        k.CloseHandle.argtypes, k.CloseHandle.restype = [wintypes.HANDLE], wintypes.BOOL
        self._k = k
        self.handle = k.CreateJobObjectW(None, None)
        if not self.handle:
            raise OSError(ctypes.get_last_error(), "CreateJobObject failed")
        try:
            info = job_limits(memory_bytes, cpu_seconds)
            if not k.SetInformationJobObject(self.handle, JobObjectExtendedLimitInformation, ctypes.byref(info),
                                             ctypes.sizeof(info)):
                raise OSError(ctypes.get_last_error(), "setting job limits failed")
            ui = JOBOBJECT_BASIC_UI_RESTRICTIONS(JOB_OBJECT_UILIMIT_ALL)
            if not k.SetInformationJobObject(self.handle, JobObjectBasicUIRestrictions, ctypes.byref(ui), ctypes.sizeof(ui)):
                raise OSError(ctypes.get_last_error(), "setting job UI restrictions failed")
        except Exception:
            self.close()
            raise

    def assign(self, process_handle: int) -> None:
        if not self._k.AssignProcessToJobObject(self.handle, process_handle):
            raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")

    def close(self) -> None:                       # kills anything still running in the job
        if getattr(self, "handle", None):
            self._k.CloseHandle(self.handle)
            self.handle = None


# ------------------------------------------------------------------------------------------------ worker-side lockdown
SECURITY_MANDATORY_LOW_RID = 0x1000
TokenIntegrityLevel = 25


def _win_token_api():
    from ctypes import wintypes
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    a.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    a.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    a.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.DWORD)]
    a.GetLengthSid.argtypes, a.GetLengthSid.restype = [ctypes.c_void_p], wintypes.DWORD
    a.GetSidSubAuthorityCount.argtypes, a.GetSidSubAuthorityCount.restype = [ctypes.c_void_p], ctypes.POINTER(ctypes.c_ubyte)
    a.GetSidSubAuthority.argtypes, a.GetSidSubAuthority.restype = [ctypes.c_void_p, wintypes.DWORD], ctypes.POINTER(wintypes.DWORD)
    k.GetCurrentProcess.restype = wintypes.HANDLE
    k.LocalFree.argtypes = [ctypes.c_void_p]
    k.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    k.SetErrorMode.argtypes = [wintypes.UINT]
    return a, k, wintypes


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", ctypes.c_uint32)]


class _TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [("Label", _SID_AND_ATTRIBUTES)]


def _integrity_rid(a, k, w, token) -> int:
    need = w.DWORD(0)
    a.GetTokenInformation(token, TokenIntegrityLevel, None, 0, ctypes.byref(need))
    buf = ctypes.create_string_buffer(need.value or 64)
    if not a.GetTokenInformation(token, TokenIntegrityLevel, buf, len(buf), ctypes.byref(need)):
        return -1
    sid = ctypes.cast(buf, ctypes.POINTER(_TOKEN_MANDATORY_LABEL)).contents.Label.Sid
    count = a.GetSidSubAuthorityCount(sid).contents.value
    return int(a.GetSidSubAuthority(sid, count - 1).contents.value)


def lower_integrity_windows() -> dict[str, Any]:
    """Drop this process to Low integrity (a process may always lower its own level) and report the result."""
    a, k, w = _win_token_api()
    k.SetErrorMode(0x0001 | 0x0002)                                # no critical-error or GP-fault dialogs
    token = w.HANDLE()
    if not a.OpenProcessToken(k.GetCurrentProcess(), 0x0080 | 0x0008, ctypes.byref(token)):   # ADJUST_DEFAULT|QUERY
        return {"integrity": "unknown", "error": f"OpenProcessToken {ctypes.get_last_error()}"}
    sid = ctypes.c_void_p()
    try:
        if not a.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(sid)):
            return {"integrity": "unknown", "error": f"ConvertStringSidToSid {ctypes.get_last_error()}"}
        label = _TOKEN_MANDATORY_LABEL(_SID_AND_ATTRIBUTES(sid, 0x20))          # SE_GROUP_INTEGRITY
        size = ctypes.sizeof(label) + a.GetLengthSid(sid)
        ok = a.SetTokenInformation(token, TokenIntegrityLevel, ctypes.byref(label), size)
        rid = _integrity_rid(a, k, w, token)
        out = {"integrity": "low" if rid == SECURITY_MANDATORY_LOW_RID else f"rid 0x{rid:x}" if rid >= 0 else "unknown"}
        if not ok:
            out["error"] = f"SetTokenInformation {ctypes.get_last_error()}"
        return out
    finally:
        if sid:
            k.LocalFree(sid)
        ctypes.WinDLL("kernel32").CloseHandle(token)


def in_job_windows() -> bool:
    a, k, w = _win_token_api()
    res = w.BOOL(False)
    return bool(k.IsProcessInJob(k.GetCurrentProcess(), None, ctypes.byref(res))) and bool(res.value)


def apply_rlimits(cpu_seconds: int, memory_bytes: int) -> dict[str, int]:
    """POSIX limits. Returns what was applied."""
    applied: dict[str, int] = {}
    try:
        import resource
    except ImportError:
        return applied
    for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_FSIZE", 0), ("RLIMIT_CPU", cpu_seconds), ("RLIMIT_AS", memory_bytes)):
        try:
            resource.setrlimit(getattr(resource, name), (value, value))
            applied[name] = value
        except (ValueError, OSError, AttributeError):
            pass
    return applied


def lockdown(cpu_seconds: int, memory_bytes: int) -> dict[str, Any]:
    """Called by the worker before it reads any untrusted byte."""
    if IS_WINDOWS:
        try:
            return {"platform": "windows", **lower_integrity_windows()}
        except Exception as exc:                                         # report, the parent decides
            return {"platform": "windows", "integrity": "unknown", "error": type(exc).__name__}
    return {"platform": "posix", "rlimits": apply_rlimits(cpu_seconds, memory_bytes)}


def confirmed(sandbox: dict[str, Any]) -> tuple[bool, str]:
    """Did the worker run fully locked down? On Windows: in the job AND at Low integrity."""
    if not isinstance(sandbox, dict):
        return False, "the worker did not report its isolation"
    if sandbox.get("platform") == "windows":
        if sandbox.get("job") is not True:
            return False, "the worker was not inside its Job Object"
        if sandbox.get("integrity") != "low":
            return False, f"the worker did not reach Low integrity ({sandbox.get('integrity', 'unknown')})"
        return True, ""
    if sandbox.get("platform") == "posix":
        need = {"RLIMIT_FSIZE", "RLIMIT_CPU"}
        missing = need - set(sandbox.get("rlimits") or {})
        return (not missing), ("" if not missing else f"limits not applied: {', '.join(sorted(missing))}")
    return False, "unknown platform"


# ------------------------------------------------------------------------------------------------ parent side
def run_worker(task: str, request: dict[str, Any], data: bytes, *, timeout: float, memory_bytes: int = 1_500_000_000,
               cmd: list[str] | None = None, require_isolation: bool = True, max_output: int = MAX_OUTPUT) -> WorkerRun:
    """Run one task in a locked-down worker. Never raises. `cmd` replaces the worker command (tests only)."""
    exe, paths = worker_python()
    req = json.dumps({"task": task, "request": request, "memory_bytes": memory_bytes, "cpu_seconds": int(timeout) + 5,
                      "paths": paths})
    argv = cmd or [exe, "-I", "-B", str(WORKER), req]
    job = None
    try:
        with tempfile.TemporaryDirectory(prefix="phishtriage-worker-") as workdir:
            if IS_WINDOWS:
                try:
                    job = WindowsJob(memory_bytes, timeout + 5)
                except OSError as exc:
                    return WorkerRun("failed", note=f"Isolation could not be set up (job object: {exc.args[-1]}), so "
                                                    "the file was not processed.")
            try:
                proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        env=minimal_env(), cwd=workdir,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except OSError as exc:
                return WorkerRun("failed", note=f"The isolated process could not be started ({type(exc).__name__}).")
            if job is not None:
                try:
                    job.assign(int(proc._handle))                      # BEFORE any untrusted byte is sent
                except OSError as exc:
                    proc.kill()
                    proc.communicate()
                    return WorkerRun("failed", note=f"Isolation could not be applied ({exc.args[-1]}), so the file was "
                                                    "not processed.")
            try:
                out, _ = proc.communicate(input=data, timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return WorkerRun("timeout", note=f"Stopped after {timeout:g} seconds.")
            except OSError:                                            # worker died while reading its input
                proc.kill()
                proc.communicate()
                out = b""
            if proc.returncode != 0:
                return WorkerRun("failed", note="The isolated process exceeded its memory or time allowance or exited "
                                                f"abnormally (code {proc.returncode}).")
    finally:
        if job is not None:
            job.close()
    if len(out) > max_output:
        return WorkerRun("failed", note="The isolated process returned too much data.")
    try:
        doc = json.loads(out.decode("utf-8", "replace"))
    except ValueError:
        return WorkerRun("failed", note="The isolated process returned unreadable output.")
    if not isinstance(doc, dict):
        return WorkerRun("failed", note="The isolated process returned an unexpected result.")
    sandbox = doc.get("sandbox") if isinstance(doc.get("sandbox"), dict) else {}
    ok, why = confirmed(sandbox)
    if require_isolation and not ok:
        return WorkerRun("failed", note=f"Isolation was not confirmed ({why}), so the result was discarded.",
                         sandbox=sandbox)
    return WorkerRun("ok", output=doc.get("result"), sandbox=sandbox)


def run_jailed(argv: list[str], *, input: bytes | None = None, capture_output: bool = True, timeout: float = 60,
               check: bool = False, memory_bytes: int = 3_000_000_000) -> subprocess.CompletedProcess:
    """subprocess.run for an external scanner (ClamAV) reading untrusted bytes. On Windows the program runs in a
    kill-on-close Job Object (memory, CPU, one process, no UI) assigned before the bytes are sent; its own integrity
    level is not lowered (it is not our code). Elsewhere it is plain subprocess.run. Same exceptions as subprocess.run."""
    if not IS_WINDOWS:
        return subprocess.run(argv, input=input, capture_output=capture_output, timeout=timeout, check=check,
                              env=minimal_env())
    job = WindowsJob(memory_bytes, timeout + 5)
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=minimal_env(), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            job.assign(int(proc._handle))
        except OSError:
            proc.kill()
            proc.communicate()
            raise
        try:
            out, err = proc.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        return subprocess.CompletedProcess(argv, proc.returncode, out, err)
    finally:
        job.close()
