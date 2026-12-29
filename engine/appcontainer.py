"""Windows AppContainer for the isolated worker: no network, no access to your files unless granted.

An AppContainer is the sandbox Windows uses for Store apps and browser renderers. A process started in one gets a
token with a per-container identity and only the capabilities it is given. The worker gets NONE, so Windows refuses
every network connection (internet, local network and this computer's own loopback). It can read only what the
container's identity has been granted, or what is open to "ALL APPLICATION PACKAGES" (most of Windows itself).

What the worker must read is granted once, read-only, to this one container (`grant_read_access`):
  * PhishTriage's `engine` and `config` folders (the worker's own code), not your cases or samples;
  * the interpreter's folder, standard library and DLLs (the standard library only: a venv's base `site-packages` is
    left alone), and the site-packages the app itself runs from.
Grants are recorded so `tools/sandbox_setup.py --undo` can remove them exactly.

Nothing here needs administrator rights: you can change the permissions of folders you own.
"""
from __future__ import annotations

import ctypes
import json
import os
import site
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

NAME = "PhishTriage.Worker"
ROOT = Path(__file__).resolve().parents[1]
GRANTS_VERSION = 2                 # 2: folders granted on every file too (/T), see grant_read_access

EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
STARTF_USESTDHANDLES = 0x00000100
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
HANDLE_FLAG_INHERIT = 0x00000001
WAIT_OBJECT_0, WAIT_TIMEOUT = 0x0, 0x102
E_ALREADY_EXISTS = -2147024713                 # HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) as a signed 32-bit value
TokenIsAppContainer = 29


# ------------------------------------------------------------------------------------------------ structures
class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", ctypes.c_uint32), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", ctypes.c_int)]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32), ("lpReserved", ctypes.c_wchar_p), ("lpDesktop", ctypes.c_wchar_p),
                ("lpTitle", ctypes.c_wchar_p), ("dwX", ctypes.c_uint32), ("dwY", ctypes.c_uint32),
                ("dwXSize", ctypes.c_uint32), ("dwYSize", ctypes.c_uint32), ("dwXCountChars", ctypes.c_uint32),
                ("dwYCountChars", ctypes.c_uint32), ("dwFillAttribute", ctypes.c_uint32), ("dwFlags", ctypes.c_uint32),
                ("wShowWindow", ctypes.c_uint16), ("cbReserved2", ctypes.c_uint16), ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", ctypes.c_void_p), ("hStdOutput", ctypes.c_void_p), ("hStdError", ctypes.c_void_p)]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", ctypes.c_void_p), ("hThread", ctypes.c_void_p), ("dwProcessId", ctypes.c_uint32),
                ("dwThreadId", ctypes.c_uint32)]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.c_void_p),
                ("CapabilityCount", ctypes.c_uint32), ("Reserved", ctypes.c_uint32)]


def _fail(what: str) -> OSError:
    code = ctypes.get_last_error()
    try:
        text = ctypes.FormatError(code).strip()
    except Exception:
        text = ""
    return OSError(code, f"{what} (Windows error {code}{': ' + text if text else ''})")


# ------------------------------------------------------------------------------------------------ API
def _api():
    from ctypes import wintypes as w
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    u = ctypes.WinDLL("userenv", use_last_error=True)
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    sig = [
        (u.CreateAppContainerProfile, [w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, ctypes.c_void_p, w.DWORD, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_long),
        (u.DeriveAppContainerSidFromAppContainerName, [w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)], ctypes.c_long),
        (u.DeleteAppContainerProfile, [w.LPCWSTR], ctypes.c_long),
        (a.FreeSid, [ctypes.c_void_p], ctypes.c_void_p),
        (a.ConvertSidToStringSidW, [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)], w.BOOL),
        (k.LocalFree, [ctypes.c_void_p], ctypes.c_void_p),
        (k.CreatePipe, [ctypes.POINTER(w.HANDLE), ctypes.POINTER(w.HANDLE), ctypes.POINTER(SECURITY_ATTRIBUTES), w.DWORD], w.BOOL),
        (k.SetHandleInformation, [w.HANDLE, w.DWORD, w.DWORD], w.BOOL),
        (k.InitializeProcThreadAttributeList, [ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.POINTER(ctypes.c_size_t)], w.BOOL),
        (k.UpdateProcThreadAttribute, [ctypes.c_void_p, w.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], w.BOOL),
        (k.DeleteProcThreadAttributeList, [ctypes.c_void_p], None),
        (k.CreateProcessW, [w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD, ctypes.c_void_p, w.LPCWSTR, ctypes.POINTER(STARTUPINFOEXW), ctypes.POINTER(PROCESS_INFORMATION)], w.BOOL),
        (k.ResumeThread, [w.HANDLE], w.DWORD),
        (k.WaitForSingleObject, [w.HANDLE, w.DWORD], w.DWORD),
        (k.TerminateProcess, [w.HANDLE, w.UINT], w.BOOL),
        (k.GetExitCodeProcess, [w.HANDLE, ctypes.POINTER(w.DWORD)], w.BOOL),
        (k.CloseHandle, [w.HANDLE], w.BOOL),
    ]
    for fn, args, res in sig:
        fn.argtypes, fn.restype = args, res
    return k, u, a, w


def container_sid() -> tuple[ctypes.c_void_p, str]:
    """Create the container profile if needed; return its SID (caller frees with FreeSid) and its string form."""
    k, u, a, w = _api()
    sid = ctypes.c_void_p()
    hr = u.CreateAppContainerProfile(NAME, "PhishTriage worker", "Isolated parser for PhishTriage (no network)",
                                     None, 0, ctypes.byref(sid))
    if hr == E_ALREADY_EXISTS:
        hr = u.DeriveAppContainerSidFromAppContainerName(NAME, ctypes.byref(sid))
    if hr != 0 or not sid:
        raise OSError(hr & 0xFFFFFFFF, f"AppContainer profile could not be created (0x{hr & 0xFFFFFFFF:08x})")
    text = w.LPWSTR()
    if not a.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        a.FreeSid(sid)
        raise OSError(ctypes.get_last_error(), "ConvertSidToStringSid failed")
    s = text.value
    k.LocalFree(text)
    return sid, s


def token_is_appcontainer() -> bool:
    """Worker side: is this process running in an AppContainer?"""
    from ctypes import wintypes as w
    a = ctypes.WinDLL("advapi32", use_last_error=True)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    a.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    a.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)]
    k.GetCurrentProcess.restype = w.HANDLE
    token = w.HANDLE()
    if not a.OpenProcessToken(k.GetCurrentProcess(), 0x0008, ctypes.byref(token)):          # TOKEN_QUERY
        return False
    try:
        value, need = w.DWORD(0), w.DWORD(0)
        ok = a.GetTokenInformation(token, TokenIsAppContainer, ctypes.byref(value), ctypes.sizeof(value),
                                   ctypes.byref(need))
        return bool(ok) and value.value != 0
    finally:
        k.CloseHandle(token)


# ------------------------------------------------------------------------------------------------ read access
def _grants_file() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    return base / "PhishTriage" / "appcontainer-grants.json"


def needed_paths(exe: str, site_paths: list[str]) -> list[tuple[str, bool | None]]:
    """(path, kind) the worker must read: True = a folder and everything in it; False = one file; None = a folder's
    list of names only (PhishTriage's top folder, so Python can find `engine` in it; nothing below is opened)."""
    out: list[tuple[str, bool | None]] = [(str(ROOT), None), (str(ROOT / "engine"), True), (str(ROOT / "config"), True)]
    home = Path(exe).resolve().parent
    out.append((str(home), None))                    # sys.path holds the interpreter's folder: Python lists it
    for f in sorted(home.iterdir()):
        if f.is_file() and f.suffix.lower() in (".exe", ".dll", ".zip", "._pth"):
            out.append((str(f), False))
    for sub in ("DLLs", os.path.join("Library", "bin")):                   # Library\bin: Anaconda's DLLs
        if (home / sub).is_dir():
            out.append((str(home / sub), True))
    lib = home / "Lib"
    app_sites = {str(Path(p).resolve()).lower() for p in site_paths}
    if lib.is_dir():
        out.append((str(lib), None))                 # Python must list Lib to find the standard library in it
        for child in sorted(lib.iterdir()):
            if child.name.lower() == "site-packages" and str(child.resolve()).lower() not in app_sites:
                continue                                         # a venv's base packages: not needed, not granted
            out.append((str(child), child.is_dir()))
    for p in site_paths:
        if Path(p).is_dir() and not any(str(Path(p).resolve()).lower() == str(Path(x).resolve()).lower() for x, _ in out):
            out.append((str(Path(p)), True))
    return out


def app_site_paths() -> list[str]:
    try:
        return [p for p in site.getsitepackages() if Path(p).is_dir()]
    except AttributeError:
        return []


def grant_read_access(exe: str, site_paths: list[str], *, force: bool = False) -> dict[str, Any]:
    """Grant the container read access to what the worker needs. Idempotent; records what it did."""
    sid_ptr, sid = container_sid()
    _api()[2].FreeSid(sid_ptr)
    want = needed_paths(exe, site_paths)
    rec_path = _grants_file()
    try:
        rec = json.loads(rec_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        rec = {}
    done = set(rec.get("paths", [])) if rec.get("sid") == sid and rec.get("version") == GRANTS_VERSION else set()
    todo = [(p, d) for p, d in want if force or p not in done]
    failed = []
    for p, is_dir in todo:
        perm = "(OI)(CI)(RX)" if is_dir else "(RX)"           # None (folder only) and files: no inheritance
        # /T for folders: also set it on every file below. Files that do not inherit from their folder (conda
        # installs many as hard links to its package cache, which keep their own permissions) are covered too.
        cmd = ["icacls", p, "/grant", f"*{sid}:{perm}", "/Q", "/C"] + (["/T"] if is_dir else [])
        r = subprocess.run(cmd, capture_output=True, creationflags=CREATE_NO_WINDOW)
        if r.returncode == 0:
            done.add(p)
        else:
            failed.append(p)
    rec_path.parent.mkdir(parents=True, exist_ok=True)
    rec_path.write_text(json.dumps({"version": GRANTS_VERSION, "sid": sid, "paths": sorted(done)}, indent=1),
                        encoding="utf-8")
    return {"sid": sid, "granted": len(todo) - len(failed), "already": len(want) - len(todo), "failed": failed}


def remove_access() -> dict[str, Any]:
    """Undo every recorded grant and delete the container profile."""
    rec_path = _grants_file()
    try:
        rec = json.loads(rec_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        rec = {}
    sid, removed, failed = rec.get("sid"), 0, []
    for p in rec.get("paths", []):
        if not Path(p).exists():
            continue
        cmd = ["icacls", p, "/remove:g", f"*{sid}", "/Q", "/C"] + (["/T"] if Path(p).is_dir() else [])
        r = subprocess.run(cmd, capture_output=True, creationflags=CREATE_NO_WINDOW)
        removed += r.returncode == 0
        if r.returncode != 0:
            failed.append(p)
    _api()[1].DeleteAppContainerProfile(NAME)
    if not failed:
        rec_path.unlink(missing_ok=True)
    return {"removed": removed, "failed": failed}


# ------------------------------------------------------------------------------------------------ launching
def _env_block(env: dict[str, str]) -> ctypes.Array:
    items = sorted(env.items(), key=lambda kv: kv[0].upper())
    return ctypes.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in items) + "\0")


class ContainedProcess:
    """A started-suspended AppContainer process with stdin/stdout pipes. Mirrors the parts of Popen we use."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: str | None, capture_stderr: bool = False) -> None:
        import msvcrt
        k, u, a, w = _api()
        self._k = k
        self.returncode: int | None = None
        sid_ptr, _ = container_sid()
        handles: list[int] = []
        try:
            sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, 1)
            in_r, in_w, out_r, out_w = w.HANDLE(), w.HANDLE(), w.HANDLE(), w.HANDLE()
            if not k.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), ctypes.byref(sa), 0) or \
               not k.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), ctypes.byref(sa), 0):
                raise _fail("CreatePipe failed")
            handles += [in_r.value, in_w.value, out_r.value, out_w.value]
            k.SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0)          # our ends stay ours
            k.SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0)
            err_r, err_w = w.HANDLE(), w.HANDLE()
            if capture_stderr:                                             # diagnostics only (tools.sandbox_check)
                if not k.CreatePipe(ctypes.byref(err_r), ctypes.byref(err_w), ctypes.byref(sa), 0):
                    raise _fail("CreatePipe failed")
                handles += [err_r.value, err_w.value]
                k.SetHandleInformation(err_r, HANDLE_FLAG_INHERIT, 0)

            size = ctypes.c_size_t(0)
            k.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
            attrs = ctypes.create_string_buffer(size.value)
            if not k.InitializeProcThreadAttributeList(attrs, 2, 0, ctypes.byref(size)):
                raise _fail("InitializeProcThreadAttributeList failed")
            try:
                caps = SECURITY_CAPABILITIES(sid_ptr, None, 0, 0)                  # no capabilities: no network
                pass_on = [in_r.value, out_w.value] + ([err_w.value] if capture_stderr else [])
                inherit = (ctypes.c_void_p * len(pass_on))(*pass_on)            # inherit these handles only
                if not k.UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                                   ctypes.byref(caps), ctypes.sizeof(caps), None, None) or \
                   not k.UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                                   ctypes.sizeof(inherit), None, None):
                    raise _fail("UpdateProcThreadAttribute failed")
                si = STARTUPINFOEXW()
                si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
                si.StartupInfo.dwFlags = STARTF_USESTDHANDLES
                si.StartupInfo.hStdInput, si.StartupInfo.hStdOutput = in_r.value, out_w.value
                si.StartupInfo.hStdError = err_w.value if capture_stderr else None  # normally discarded
                si.lpAttributeList = ctypes.cast(attrs, ctypes.c_void_p)
                pi = PROCESS_INFORMATION()
                cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
                env_block = _env_block(env)
                if not k.CreateProcessW(argv[0], cmdline, None, None, True,
                                        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW
                                        | CREATE_UNICODE_ENVIRONMENT, env_block, cwd, ctypes.byref(si),
                                        ctypes.byref(pi)):
                    raise _fail("CreateProcess in the AppContainer failed")
            finally:
                k.DeleteProcThreadAttributeList(attrs)
            self._process, self._thread = pi.hProcess, pi.hThread
            k.CloseHandle(in_r)                     # the child's ends: close ours so EOF works
            k.CloseHandle(out_w)
            if capture_stderr:
                k.CloseHandle(err_w)
            handles = [h for h in handles if h not in (in_r.value, out_w.value, err_w.value)]
            self._stderr = open(msvcrt.open_osfhandle(err_r.value, os.O_RDONLY), "rb", buffering=0) \
                if capture_stderr else None
            self._stdin = open(msvcrt.open_osfhandle(in_w.value, 0), "wb", buffering=0)
            self._stdout = open(msvcrt.open_osfhandle(out_r.value, os.O_RDONLY), "rb", buffering=0)
            handles = []
        except Exception:
            for h in handles:
                k.CloseHandle(h)
            raise
        finally:
            _api()[2].FreeSid(sid_ptr)

    @property
    def handle(self) -> int:
        return int(self._process)

    def resume(self) -> None:
        self._k.ResumeThread(self._thread)
        self._k.CloseHandle(self._thread)
        self._thread = None

    def kill(self) -> None:
        if self.returncode is None:
            self._k.TerminateProcess(self._process, 1)
            if self._thread:                            # killed while still suspended
                self._k.CloseHandle(self._thread)
                self._thread = None

    def communicate(self, input: bytes = b"", timeout: float | None = None, max_output: int = 200_000_000):
        if self.returncode is not None:                 # already finished (after a timeout or a kill)
            return b"", b""
        out = bytearray()

        def write() -> None:
            try:
                self._stdin.write(input)
            except OSError:
                pass
            finally:
                try:
                    self._stdin.close()
                except OSError:
                    pass

        def read() -> None:
            try:
                while len(out) <= max_output:
                    chunk = self._stdout.read(1 << 16)
                    if not chunk:
                        break
                    out.extend(chunk)
            except OSError:
                pass

        err = bytearray()

        def read_err() -> None:
            try:
                while self._stderr is not None and len(err) < 20_000:
                    chunk = self._stderr.read(4096)
                    if not chunk:
                        break
                    err.extend(chunk)
            except OSError:
                pass

        tw, tr = threading.Thread(target=write, daemon=True), threading.Thread(target=read, daemon=True)
        te = threading.Thread(target=read_err, daemon=True)
        tw.start()
        tr.start()
        te.start()
        ms = 0xFFFFFFFF if timeout is None else max(0, int(timeout * 1000))
        res = self._k.WaitForSingleObject(self._process, ms)
        if res == WAIT_TIMEOUT:
            self.kill()
            self._k.WaitForSingleObject(self._process, 5000)
            self._finish(tw, tr)
            raise subprocess.TimeoutExpired("worker", timeout or 0)
        self._finish(tw, tr)
        te.join(5)
        if self._stderr is not None:
            try:
                self._stderr.close()
            except OSError:
                pass
        return bytes(out), bytes(err)

    def _finish(self, tw: threading.Thread, tr: threading.Thread) -> None:
        from ctypes import wintypes as w
        tr.join(10)
        tw.join(2)
        code = w.DWORD(0)
        self._k.GetExitCodeProcess(self._process, ctypes.byref(code))
        self.returncode = int(code.value)
        for f in (self._stdout, self._stdin):
            try:
                f.close()
            except OSError:
                pass
        self._k.CloseHandle(self._process)


def diagnose(exe: str, site_paths: list[str]) -> list[tuple[str, int | None, str]]:
    """Start small Python programs in the container (no Job Object) and return (what, exit code, last error lines).
    Used by tools.sandbox_check when the worker fails, to show what Python itself said."""
    from engine.sandbox import container_env
    probes = [("start Python", [exe, "-I", "-B", "-c", "import sys; print(sys.version)"]),
              ("import the standard library", [exe, "-I", "-B", "-c", "import json, email, zipfile"]),
              ("load compiled modules", [exe, "-I", "-B", "-c", "import _ctypes, _socket, _hashlib, _ssl"]),
              ("import PhishTriage's worker code",
               [exe, "-I", "-B", "-c", f"import sys; sys.path[:0] = [{str(ROOT)!r}] + {site_paths!r}; "
                                       "import engine.sandbox, engine.attachment_inspector"])]
    out = []
    for what, argv in probes:
        try:
            proc = ContainedProcess(argv, container_env(), cwd=str(ROOT / "engine"), capture_stderr=True)
            proc.resume()
            _, err = proc.communicate(b"", timeout=30)
            lines = err.decode("utf-8", "replace").strip().splitlines()[-4:]
            out.append((what, proc.returncode, " | ".join(lines)))
        except Exception as exc:                                        # report, never raise from a diagnostic
            out.append((what, None, f"{type(exc).__name__}: {exc}"))
    return out


def pe_imports(path: str) -> list[str]:
    """Names of the DLLs a Windows .dll/.pyd/.exe imports (its import table; delay-loads not included)."""
    import struct
    with open(path, "rb") as f:
        data = f.read(8_000_000)
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return []
    nsec, opt_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd = opt + (112 if magic == 0x20B else 96)
    imp_rva = struct.unpack_from("<I", data, dd + 8)[0]
    secs = [struct.unpack_from("<IIII", data, opt + opt_size + i * 40 + 8) for i in range(nsec)]

    def off(rva: int) -> int | None:
        for vsize, va, rsize, raw in secs:
            if va <= rva < va + max(vsize, rsize):
                return raw + rva - va
        return None
    names, o = [], off(imp_rva) if imp_rva else None
    while o is not None and o + 20 <= len(data):
        name_rva = struct.unpack_from("<I", data, o + 12)[0]
        if name_rva == 0:
            break
        n = off(name_rva)
        if n is not None:
            names.append(data[n:data.index(b"\0", n)].decode("ascii", "replace"))
        o += 20
    return names


def blocked_dependencies(exe: str, modules: tuple[str, ...] = ("_socket", "_ctypes", "_ssl", "_hashlib")) -> list[str]:
    """For compiled modules, find their DLLs where Windows would look and report those the container cannot open."""
    home = Path(exe).resolve().parent
    sysdir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    dirs = [home / "DLLs", home, home / "Library" / "bin", sysdir]
    files: dict[str, str] = {}
    for m in modules:
        pyd = next(iter(sorted((home / "DLLs").glob(f"{m}*.pyd"))), None)
        if pyd is None:
            continue
        files[str(pyd)] = m
        try:
            deps = pe_imports(str(pyd))
        except (OSError, ValueError, IndexError):
            continue
        for dep in deps:
            if dep.lower().startswith(("api-ms-win-", "ext-ms-")):
                continue                                          # API sets: resolved by Windows, not files
            found = next((d / dep for d in dirs if (d / dep).is_file()), None)
            files[str(found) if found else f"(not found) {dep}"] = f"{m} needs {dep}"
    paths = [p for p in files if not p.startswith("(not found)")]
    from engine.sandbox import container_env
    code = ("import json,sys\nres={}\nfor p in json.loads(sys.argv[1]):\n try:\n  open(p,'rb').read(1); res[p]='ok'\n"
            " except OSError as e: res[p]=type(e).__name__\nprint(json.dumps(res))")
    try:
        proc = ContainedProcess([exe, "-I", "-B", "-c", code, json.dumps(paths)], container_env(), cwd=str(ROOT / "engine"),
                                capture_stderr=True)
        proc.resume()
        out, err = proc.communicate(b"", timeout=30)
        res = json.loads(out.decode() or "{}")
    except Exception as exc:
        return [f"could not test: {type(exc).__name__}: {exc}"]
    bad = [f"{files[p]}: {p} -> {r}" for p, r in res.items() if r != "ok"]
    bad += [f"{why}: not found in {', '.join(str(d) for d in dirs)}" for p, why in files.items() if p.startswith("(not found)")]
    return bad
