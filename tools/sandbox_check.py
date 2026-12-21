"""Check that PhishTriage's isolated worker is really locked down on this computer.

    python -m tools.sandbox_check

Starts the worker exactly as an inspection would (Job Object + Low integrity on Windows, OS limits elsewhere) and
has it TRY three things it must not be able to do: write a file in your temp folder, start another program, and use
more memory than allowed. Nothing is sent anywhere; the probe file is removed if it was ever created.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from engine.sandbox import IS_WINDOWS, confirmed, run_worker


def main() -> int:
    probe_dir = Path(tempfile.gettempdir())
    run = run_worker("selftest", {"probe_dir": str(probe_dir), "allocate_bytes": 600_000_000}, b"",
                     timeout=30, memory_bytes=300_000_000, require_isolation=False)
    print(f"Platform: {'Windows' if IS_WINDOWS else 'POSIX'}")
    if run.status != "ok" or not isinstance(run.output, dict):
        print(f"FAILED: the worker did not complete ({run.status}: {run.note})")
        return 1
    sb = run.sandbox
    if IS_WINDOWS:
        print(f"  Job Object (memory, CPU, one process, no UI, killed with the app): {'yes' if sb.get('job') else 'NO'}")
        print(f"  Integrity level: {sb.get('integrity', 'unknown')}" + (f"  ({sb['error']})" if sb.get("error") else ""))
    else:
        print(f"  OS limits applied: {', '.join(sorted(sb.get('rlimits') or {})) or 'none'}")
    checks = {"write_user_folder": f"Write a file in {probe_dir}", "start_program": "Start another program",
              "allocate_over_limit": "Use 600 MB when 300 MB is allowed"}
    bad = 0
    for key, label in checks.items():
        res = run.output.get(key, "not run")
        ok = str(res).startswith("blocked")
        if IS_WINDOWS or key == "write_user_folder":
            bad += not ok
        print(f"  {'OK     ' if ok else 'ALLOWED'} {label}: {res}")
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
