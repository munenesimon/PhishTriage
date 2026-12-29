"""Linux and macOS confinement for the isolated worker (the Windows counterpart is engine/appcontainer.py).

Linux, applied by the worker to itself before it reads any input (no root needed):
  * seccomp filter: the kernel refuses socket() (every kind, including Unix sockets), io_uring (which can open
    sockets on its own) and execve (starting programs). Available on practically every Linux kernel.
  * Landlock (kernel 5.13+): from then on the worker can read only its own code, the Python interpreter and system
    libraries, and can write nothing. On kernel 6.7+ Landlock also refuses TCP connections and binds, and on 6.12+
    it stops the worker reaching abstract Unix sockets and signalling processes outside itself.
macOS, applied by the parent when it starts the worker:
  * a sandbox-exec profile: no network, no writing files, no starting programs, and no reading inside your home
    folder except the worker's code and the Python it runs on.
Each layer reports whether it was applied; nothing here fails silently.
"""
from __future__ import annotations

import ctypes
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# ------------------------------------------------------------------------------------------------ seccomp
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO = 0x7FFF0000, 0x00050000
EPERM = 1
ARCHES = {  # machine: (AUDIT_ARCH, socket, io_uring_setup, execve, execveat, x32 bit check)
    "x86_64": (0xC000003E, 41, 425, 59, 322, True),
    "aarch64": (0xC00000B7, 198, 425, 221, 281, False),
}


def _bpf(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k)


def seccomp_program(machine: str) -> bytes | None:
    """The filter as raw BPF: a foreign architecture is refused, then the listed calls, and the rest allowed."""
    if machine not in ARCHES:
        return None
    arch, nr_socket, nr_uring, nr_exec, nr_execat, x32 = ARCHES[machine]
    LD, JEQ, JGE, RET = 0x20, 0x15, 0x35, 0x06
    body: list[tuple[int, int, str | None, int]] = [(LD, 4, None, 0), (JEQ, arch, "deny-if-false", 0), (LD, 0, None, 0)]
    if x32:
        body.append((JGE, 0x40000000, "deny-if-true", 0))
    for nr in (nr_socket, nr_uring, nr_exec, nr_execat):
        body.append((JEQ, nr, "deny-if-true", 0))
    total = len(body) + 2                                            # + allow + deny
    deny_at = total - 1
    prog = []
    for i, (code, k, jump, _) in enumerate(body):
        off = deny_at - (i + 1)
        jt, jf = (off, 0) if jump == "deny-if-true" else ((0, off) if jump == "deny-if-false" else (0, 0))
        prog.append(_bpf(code, jt, jf, k))
    prog.append(_bpf(RET, 0, 0, SECCOMP_RET_ALLOW))
    prog.append(_bpf(RET, 0, 0, SECCOMP_RET_ERRNO | EPERM))
    return b"".join(prog)


def apply_seccomp() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    prog = seccomp_program(os.uname().machine)
    if prog is None:
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    buf = ctypes.create_string_buffer(prog, len(prog))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = SockFprog(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return False
    return libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) == 0


# ------------------------------------------------------------------------------------------------ Landlock
SYS_CREATE, SYS_ADD, SYS_RESTRICT = 444, 445, 446                    # same numbers on x86_64 and aarch64
LANDLOCK_CREATE_RULESET_VERSION, LANDLOCK_RULE_PATH_BENEATH = 1, 1
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1, 2, 4, 8
FS_ALL_V1 = (1 << 13) - 1                                            # execute .. make_sym
FS_REFER, FS_TRUNCATE, FS_IOCTL_DEV = 1 << 13, 1 << 14, 1 << 15
NET_BIND_TCP, NET_CONNECT_TCP = 1, 2
SCOPE_ABSTRACT_UNIX, SCOPE_SIGNAL = 1, 2
O_PATH, O_CLOEXEC = 0o10000000, 0o2000000


def landlock_abi() -> int:
    if not sys.platform.startswith("linux") or os.uname().machine not in ARCHES:
        return 0
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    v = libc.syscall(ctypes.c_long(SYS_CREATE), None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    return int(v) if v > 0 else 0


def read_paths(extra: list[str]) -> tuple[list[str], list[str]]:
    """(trees the worker may read, folders it may only list). Never PhishTriage's own data folders."""
    trees = {str(ROOT / "engine"), str(ROOT / "config"), sys.base_prefix, sys.base_exec_prefix, sys.prefix,
             sys.exec_prefix, *extra,
             "/lib", "/lib64", "/lib32", "/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/local/lib",
             "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime", "/usr/share/zoneinfo",
             "/dev/null", "/dev/urandom"}
    root = str(ROOT)
    out = []
    for t in sorted(trees):
        if not t or not os.path.exists(t):
            continue
        rt = os.path.realpath(t)
        if rt == root or root.startswith(rt.rstrip("/") + "/"):     # a tree holding PhishTriage itself: list only
            continue
        out.append(t)
    return out, [root]


def apply_landlock(extra: list[str]) -> dict[str, int | bool]:
    """Read-only access to `read_paths`, nothing else; TCP and outside scopes refused where the kernel supports it."""
    abi = landlock_abi()
    if abi < 1:
        return {"landlock": False}
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    fs = FS_ALL_V1 | (FS_REFER if abi >= 2 else 0) | (FS_TRUNCATE if abi >= 3 else 0) | (FS_IOCTL_DEV if abi >= 5 else 0)
    net = (NET_BIND_TCP | NET_CONNECT_TCP) if abi >= 4 else 0
    scoped = (SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL) if abi >= 6 else 0
    attr = struct.pack("<QQQ", fs, net, scoped)[: 8 if abi < 4 else (16 if abi < 6 else 24)]
    abuf = ctypes.create_string_buffer(attr, len(attr))
    rs = libc.syscall(ctypes.c_long(SYS_CREATE), abuf, ctypes.c_size_t(len(attr)), ctypes.c_uint32(0))
    if rs < 0:
        return {"landlock": False}
    read = FS_READ_FILE | FS_READ_DIR | FS_EXECUTE
    trees, list_only = read_paths(extra)
    try:
        for path, access in [(t, read) for t in trees] + [(d, FS_READ_DIR) for d in list_only]:
            try:
                fd = os.open(path, O_PATH | O_CLOEXEC)
            except OSError:
                continue
            try:
                if not os.path.isdir(path):
                    access &= FS_READ_FILE | FS_EXECUTE                # file rules take file rights only
                rule = struct.pack("<Qi", access, fd)                 # landlock_path_beneath_attr (packed)
                rbuf = ctypes.create_string_buffer(rule, len(rule))
                libc.syscall(ctypes.c_long(SYS_ADD), ctypes.c_int(rs), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                             rbuf, ctypes.c_uint32(0))
            finally:
                os.close(fd)
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return {"landlock": False}
        ok = libc.syscall(ctypes.c_long(SYS_RESTRICT), ctypes.c_int(rs), ctypes.c_uint32(0)) == 0
    finally:
        os.close(rs)
    return {"landlock": ok, "landlock_abi": abi, "landlock_tcp": bool(ok and net), "landlock_scoped": bool(ok and scoped)}


# ------------------------------------------------------------------------------------------------ macOS
def _sb_quote(p: str) -> str:
    return '"' + p.replace("\\", "\\\\").replace('"', '\\"') + '"'


def mac_profile(exe: str, extra: list[str]) -> str:
    """sandbox-exec profile: no network, no writes, no programs; inside the home folder, read only what is needed."""
    home = os.path.realpath(os.path.expanduser("~"))
    allow = {str(ROOT / "engine"), str(ROOT / "config"), sys.base_prefix, sys.prefix, *extra,
             str(Path(exe).resolve().parent.parent)}
    allow_rules = " ".join(f"(subpath {_sb_quote(os.path.realpath(p))})" for p in sorted(allow) if p)
    exe_real = os.path.realpath(exe)
    base = os.path.realpath(sys.base_prefix)
    return ("(version 1)(allow default)"
            "(deny network*)(deny process-fork)"
            f"(deny process-exec*)(allow process-exec (literal {_sb_quote(exe_real)}) (subpath {_sb_quote(base)}))"
            "(deny file-write*)(allow file-write* (literal \"/dev/null\"))"
            f"(deny file-read* (subpath {_sb_quote(home)}))"
            f"(allow file-read* {allow_rules} (literal {_sb_quote(str(ROOT))}))")
