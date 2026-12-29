"""Process isolation for everything that parses untrusted bytes (attachments, Outlook files, YARA scanning).

The parent starts a worker process, locks it down, and only then sends it the untrusted bytes:

Windows
  * Job Object (created by the parent, the worker is assigned BEFORE any untrusted byte is written to it):
    memory cap, CPU-time cap, one process only (it cannot start programs), no clipboard, desktop, global atoms or
    system settings, killed when PhishTriage closes the job, and no error dialogs.
  * Low integrity: the worker lowers its own token to the Low integrity level before reading its input, so it cannot
    write to your files, the registry outside its own low-integrity areas, or other processes of yours.
  * AppContainer with no capabilities (engine/appcontainer.py): Windows refuses every network connection, and the
    worker can read only what it was granted (its own code and the interpreter), not your documents.
  * Minimal environment (no API keys or tokens), no console window.
Linux
  * A new, empty network namespace where the system allows unprivileged ones (no interfaces: no network at all).
macOS
  * Started under sandbox-exec with a profile that denies all network access.
POSIX
  * rlimits: CPU time, address space, file size 0 (it cannot create or grow files), no core dumps.
Everywhere
  * A Python audit hook, installed before any input is read and impossible to remove, refuses every socket and every
    attempt to start a program. It is a second layer: native code could bypass it, the operating-system layers not.
  * A network probe before the hook: a TCP connection to a reserved test address (192.0.2.1, never routed) and to
    this computer's loopback. "blocked" means the operating system refused it.

The worker reports what was applied. On Windows the parent requires the job, Low integrity, the AppContainer, a
blocked network probe and the guard to be confirmed; elsewhere the limits and the guard (the network block is
reported, and is applied where the system allows it). Otherwise the output is discarded and the item is reported as
not processed (fail closed).

What this does NOT do on Linux and macOS: block reading files your account can read. It is not a virtual machine.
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
IS_MAC = sys.platform == "darwin"
WORKER = Path(__file__).with_name("inspect_worker.py")
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_ENV_KEEP = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "TEMP", "TMP", "LANG", "LC_ALL")
MAX_OUTPUT = 40_000_000


def minimal_env() -> dict[str, str]:
    """The child gets only what Python needs to start: no API keys, tokens or user variables."""
    env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


# Windows rewrites these for an AppContainer process (to its own folder) and refuses to start one without them
# (error 203). They are folder paths and names, not secrets.
_CONTAINER_KEEP = ("USERPROFILE", "LOCALAPPDATA", "APPDATA", "ALLUSERSPROFILE", "PROGRAMDATA", "HOMEDRIVE", "HOMEPATH",
                   "USERNAME", "USERDOMAIN", "PUBLIC", "PROGRAMFILES", "COMMONPROGRAMFILES")


def container_env() -> dict[str, str]:
    env = minimal_env()
    env.update({k: os.environ[k] for k in _CONTAINER_KEEP if k in os.environ})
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


def isolate_network_linux() -> bool:
    """Move this (single-threaded) process into a new user + network namespace: no interfaces, no routes."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.unshare(0x10000000 | 0x40000000) == 0            # CLONE_NEWUSER | CLONE_NEWNET
    except (OSError, AttributeError):
        return False


PROBE_PUBLIC = ("192.0.2.1", 9)                  # TEST-NET-1 (RFC 5737): reserved, never routed on the internet
PROBE_LOOPBACK = ("127.0.0.1", 9)


def probe_network(addr: tuple[str, int], timeout: float = 0.3) -> str:
    """"blocked" if the operating system refused the connection; "open" if it was attempted (it times out, is
    refused by the other end, or connects)."""
    return probe_network_detail(addr, timeout)[0]


def probe_network_detail(addr: tuple[str, int], timeout: float = 0.3) -> tuple[str, str]:
    import errno
    import socket
    blocked = {errno.EACCES, errno.EPERM, errno.ENETUNREACH, 10013, 10051}   # 10013/10051: WSAEACCES/WSAENETUNREACH

    def code(exc: OSError) -> str:
        return f"{type(exc).__name__} {getattr(exc, 'winerror', None) or exc.errno}"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        return ("blocked" if (exc.errno in blocked or getattr(exc, "winerror", None) in blocked) else "unknown"), code(exc)
    try:
        s.settimeout(timeout)
        s.connect(addr)
        return "open", "connected"
    except socket.timeout:
        if addr[0].startswith("127."):           # loopback answers at once (connects or refuses): silence = dropped
            return "blocked", "dropped (timed out)"
        return "open", "timed out"
    except (ConnectionRefusedError, ConnectionResetError) as exc:
        return "open", code(exc)
    except OSError as exc:
        return ("blocked" if (exc.errno in blocked or getattr(exc, "winerror", None) in blocked) else "open"), code(exc)
    finally:
        s.close()


GUARDED_EVENTS = ("socket.__new__", "socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname",
                  "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto", "socket.sendmsg",
                  "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile", "os.fork",
                  "os.forkpty", "_winapi.CreateProcess")
_GUARD_ON = False


def install_guard() -> bool:
    """Refuse sockets and new programs from Python for the rest of this process (audit hooks cannot be removed from
    Python). Native code could get round it; that is what the operating-system layers are for."""
    global _GUARD_ON
    if _GUARD_ON:
        return True
    blocked = frozenset(GUARDED_EVENTS)

    def hook(event: str, args: tuple) -> None:
        if event in blocked:
            raise PermissionError(f"blocked in the isolated worker: {event}")

    sys.addaudithook(hook)
    _GUARD_ON = True
    return True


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


def lockdown(cpu_seconds: int, memory_bytes: int, loopback_port: int = 9, paths: list[str] | None = None) -> dict[str, Any]:
    """Called by the worker before it reads any untrusted byte. Order: OS layers, probe, then the guard."""
    if IS_WINDOWS:
        try:
            out: dict[str, Any] = {"platform": "windows", **lower_integrity_windows()}
        except Exception as exc:                                         # report, the parent decides
            out = {"platform": "windows", "integrity": "unknown", "error": type(exc).__name__}
        try:
            from engine.appcontainer import token_is_appcontainer
            out["appcontainer"] = token_is_appcontainer()
        except Exception:
            out["appcontainer"] = False
        try:
            out["job"] = in_job_windows()              # the parent assigns the job before the worker starts running
        except Exception:
            out["job"] = False
    else:
        from engine.posix_jail import apply_landlock, apply_seccomp
        out = {"platform": "posix", "os": "linux" if sys.platform.startswith("linux") else sys.platform,
               "netns": isolate_network_linux()}
        try:
            out.update(apply_landlock([p for p in (paths or []) if isinstance(p, str)]))
        except Exception:
            out["landlock"] = False
        try:
            out["seccomp"] = apply_seccomp()
        except Exception:
            out["seccomp"] = False
        out["rlimits"] = apply_rlimits(cpu_seconds, memory_bytes)
    out["network"], out["network_detail"] = probe_network_detail(PROBE_PUBLIC)
    port = loopback_port if isinstance(loopback_port, int) and 0 < loopback_port < 65536 else 9
    out["network_loopback"], out["network_loopback_detail"] = probe_network_detail((PROBE_LOOPBACK[0], port))
    out["guard"] = install_guard()
    return out


def confirmed(sandbox: dict[str, Any]) -> tuple[bool, str]:
    """Did the worker run fully locked down? On Windows: in the job AND at Low integrity."""
    if not isinstance(sandbox, dict):
        return False, "the worker did not report its isolation"
    if sandbox.get("guard") is not True:
        return False, "the worker's network and program guard was not installed"
    if sandbox.get("platform") == "windows":
        if sandbox.get("job") is not True:
            return False, "the worker was not inside its Job Object"
        if sandbox.get("integrity") != "low":
            return False, f"the worker did not reach Low integrity ({sandbox.get('integrity', 'unknown')})"
        if sandbox.get("appcontainer") is not True:
            return False, "the worker was not inside its AppContainer"
        if sandbox.get("network") != "blocked":
            return False, f"the worker's network was not blocked ({sandbox.get('network', 'unknown')})"
        return True, ""
    if sandbox.get("platform") == "posix":
        need = {"RLIMIT_FSIZE", "RLIMIT_CPU"}
        missing = need - set(sandbox.get("rlimits") or {})
        if missing:
            return False, f"limits not applied: {', '.join(sorted(missing))}"
        if sandbox.get("os") == "linux" and sandbox.get("seccomp") is not True:
            return False, "the worker's seccomp filter (no sockets, no programs) was not applied"
        if sandbox.get("os") == "darwin" and sandbox.get("network") != "blocked":
            return False, f"the worker's network was not blocked ({sandbox.get('network', 'unknown')})"
        return True, ""
    return False, "unknown platform"


_GRANTED = False


def _prepare_appcontainer(exe: str) -> str:
    """Make sure the container exists and may read what the worker needs (once per app run). Returns a problem or ''."""
    global _GRANTED
    if _GRANTED:
        return ""
    from engine.appcontainer import app_site_paths, grant_read_access
    try:
        res = grant_read_access(exe, app_site_paths())
    except OSError as exc:
        return f"AppContainer: {exc.args[-1]}"
    _GRANTED = not res["failed"]
    return ""                       # failed grants are not fatal: Windows-owned folders are readable anyway


# ------------------------------------------------------------------------------------------------ parent side
def run_worker(task: str, request: dict[str, Any], data: bytes, *, timeout: float, memory_bytes: int = 1_500_000_000,
               cmd: list[str] | None = None, require_isolation: bool = True, max_output: int = MAX_OUTPUT) -> WorkerRun:
    """Run one task in a locked-down worker. Never raises. `cmd` replaces the worker command (tests only)."""
    exe, paths = worker_python()
    req = json.dumps({"task": task, "request": request, "memory_bytes": memory_bytes, "cpu_seconds": int(timeout) + 5,
                      "paths": paths})
    argv = cmd or [exe, "-I", "-B", str(WORKER), req]
    if IS_MAC and Path(SANDBOX_EXEC).is_file():
        from engine.posix_jail import mac_profile
        argv = [SANDBOX_EXEC, "-p", mac_profile(argv[0], paths), *argv]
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
                if IS_WINDOWS:
                    problem = _prepare_appcontainer(argv[0])
                    if problem:
                        return WorkerRun("failed", note=f"Isolation could not be set up ({problem}), so the file was "
                                                        "not processed.")
                    from engine.appcontainer import ROOT as APP_ROOT, ContainedProcess
                    proc = ContainedProcess(argv, container_env(), cwd=str(APP_ROOT / "engine"))  # started suspended
                else:
                    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.DEVNULL, env=minimal_env(), cwd=workdir)
            except OSError as exc:
                return WorkerRun("failed", note=f"The isolated process could not be started ({type(exc).__name__}"
                                                f"{': ' + str(exc.args[-1]) if exc.args else ''}).")
            if job is not None:
                try:
                    job.assign(proc.handle)                            # BEFORE it runs, and before any byte is sent
                except OSError as exc:
                    proc.kill()
                    proc.communicate()
                    return WorkerRun("failed", note=f"Isolation could not be applied ({exc.args[-1]}), so the file was "
                                                    "not processed.")
                proc.resume()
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
