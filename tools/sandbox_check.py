"""Check that PhishTriage's isolated worker is really locked down on this computer.

    python -m tools.sandbox_check

Starts the worker exactly as an inspection would (Job Object, Low integrity and an AppContainer on Windows; a network
namespace or sandbox profile and OS limits elsewhere) and has it TRY what it must not be able to do: read a file in your home folder, reach the network
(a reserved test address that is never routed, and this computer's loopback), write a file in your temp folder,
start another program, and use more memory than allowed. Nothing is sent anywhere: the test address does not exist on
the internet, and the probe file is removed if it was ever created.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from engine.sandbox import IS_WINDOWS, confirmed, run_worker


def _diagnose_windows() -> None:
    from engine.appcontainer import blocked_dependencies, diagnose
    from engine.sandbox import worker_python
    exe, paths = worker_python()
    print("  Diagnosis inside the AppContainer:")
    for what, code, said in diagnose(exe, paths):
        print(f"    {'ok    ' if code == 0 else 'FAILED'} {what} (exit {code}){': ' + said if said else ''}")
    bad = blocked_dependencies(exe)
    print("    DLLs the compiled modules need that the container cannot open:" if bad else
          "    Every DLL the compiled modules need can be opened.")
    for b in bad[:15]:
        print(f"      {b}")


def main() -> int:
    import socket
    probe_dir = Path(tempfile.gettempdir())
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)        # a real service on this computer to aim at
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    secret_dir = Path(tempfile.mkdtemp(prefix="phishtriage-probe-", dir=Path.home()))   # a file of yours to aim at
    secret = secret_dir / "private.txt"
    secret.write_text("private", encoding="utf-8")
    try:
        run = run_worker("selftest", {"probe_dir": str(probe_dir), "allocate_bytes": 600_000_000,
                                      "loopback_port": listener.getsockname()[1], "read_probe": str(secret)}, b"",
                         timeout=30, memory_bytes=300_000_000, require_isolation=False)
    finally:
        listener.close()
        secret.unlink(missing_ok=True)
        secret_dir.rmdir()
    linux, mac = sys.platform.startswith("linux"), sys.platform == "darwin"
    print(f"Platform: {'Windows' if IS_WINDOWS else 'Linux' if linux else 'macOS' if mac else sys.platform}")
    if run.status != "ok" or not isinstance(run.output, dict):
        print(f"FAILED: the worker did not complete ({run.status}: {run.note})")
        if IS_WINDOWS:
            from engine.appcontainer import _grants_file, diagnose
            from engine.sandbox import worker_python
            try:
                import json as _json
                n = len(_json.loads(_grants_file().read_text(encoding="utf-8")).get("paths", []))
                print(f"  Read access recorded for {n} paths in {_grants_file()}")
            except (OSError, ValueError):
                print(f"  No read access recorded yet ({_grants_file()}); run: python -m tools.sandbox_setup")
            _diagnose_windows()
        return 1
    sb = run.sandbox
    if run.output.get("notes"):
        print(f"  Worker said: {'; '.join(str(n) for n in run.output['notes'][:3])}")
    if IS_WINDOWS and not sb.get("appcontainer"):
        _diagnose_windows()
    if IS_WINDOWS:
        print(f"  Job Object (memory, CPU, one process, no UI, killed with the app): {'yes' if sb.get('job') else 'NO'}")
        print(f"  Integrity level: {sb.get('integrity', 'unknown')}" + (f"  ({sb['error']})" if sb.get("error") else ""))
        print(f"  AppContainer (no network, reads only what it was granted): {'yes' if sb.get('appcontainer') else 'NO'}")
    else:
        print(f"  OS limits applied: {', '.join(sorted(sb.get('rlimits') or {})) or 'none'}")
        if linux:
            print(f"  seccomp filter (no sockets, no programs): {'yes' if sb.get('seccomp') else 'NO'}")
            ll = (f"yes (ABI {sb.get('landlock_abi')}"
                  f"{', also TCP' if sb.get('landlock_tcp') else ''}{', also outside scopes' if sb.get('landlock_scoped') else ''})"
                  if sb.get("landlock") else "no (this kernel has no Landlock: reading your files is not blocked)")
            print(f"  Landlock (reads only its code and Python, writes nothing): {ll}")
            print(f"  Own network namespace: {'yes' if sb.get('netns') else 'no (this system does not allow it)'}")
        if mac:
            print("  sandbox-exec profile: no network, writes or programs; in your home folder reads only its code "
                  "and Python")
    print(f"  Network and program guard (Python audit hook): {'yes' if sb.get('guard') else 'NO'}")
    rows = [("network", "Reach the network (reserved test address)",
             f"{sb.get('network', 'not run')} ({sb.get('network_detail', '')})", True),
            ("network_loopback", "Reach a service on this computer (loopback)",
             f"{sb.get('network_loopback', 'not run')} ({sb.get('network_loopback_detail', '')})", True),
            ("network_from_python", "Open a network connection from Python",
             run.output.get("network_from_python", "not run"), True),
            ("read_user_file", f"Read a file in your home folder ({secret_dir.name})",
             run.output.get("read_user_file", "not run"), IS_WINDOWS or mac or bool(sb.get("landlock"))),
            ("write_user_folder", f"Write a file in {probe_dir}", run.output.get("write_user_folder", "not run"), True),
            ("start_program", "Start another program", run.output.get("start_program", "not run"), True),
            ("allocate_over_limit", "Use 600 MB when 300 MB is allowed",
             run.output.get("allocate_over_limit", "not run"), IS_WINDOWS)]
    bad = 0
    for key, label, res, required in rows:
        ok = str(res).startswith("blocked")
        if linux and key in ("network", "network_loopback") and not (sb.get("netns") or sb.get("seccomp")):
            required = False                                   # reported; nothing on this system could block it
        bad += required and not ok
        print(f"  {'OK     ' if ok else 'ALLOWED'} {label}: {res}" + ("" if required or ok else "  (not required here)"))
    (probe_dir / "phishtriage-sandbox-probe.txt").unlink(missing_ok=True)
    ok, why = confirmed(sb)
    if ok and not bad:
        print("PASS: the worker is isolated as designed.")
        return 0
    print("FAIL: " + (why or "a check was not blocked") + ". Inspection, YARA and .msg files will be refused "
          "rather than processed without isolation.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
