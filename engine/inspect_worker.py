"""Separate process that inspects ONE attachment held in memory.

Run as:  python -I engine/inspect_worker.py '<json request>'   with the attachment bytes on stdin.
Writes exactly one JSON document to stdout. Where the platform supports it (POSIX) the process is locked
down before any attachment byte is parsed: CPU time, address space and file-size limits (so it cannot create or
grow files). On Windows these OS limits are not available from the standard library; the parent still enforces a
hard timeout, and the inspector enforces its own byte, member, ratio and depth limits.
"""
import json
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_INPUT = 12 * 1024 * 1024


def apply_limits(cpu_seconds: int, memory_bytes: int) -> dict:
    """Best-effort OS limits. Returns what was applied (for tests and diagnostics)."""
    applied = {}
    try:
        import resource
    except ImportError:                                      # Windows
        return applied
    for name, value in (("RLIMIT_CORE", 0), ("RLIMIT_FSIZE", 0), ("RLIMIT_CPU", cpu_seconds), ("RLIMIT_AS", memory_bytes)):
        try:
            res = getattr(resource, name)
            resource.setrlimit(res, (value, value))
            applied[name] = value
        except (ValueError, OSError, AttributeError):
            pass
    return applied


def main() -> int:
    try:
        req = json.loads(sys.argv[1])
        limits_d = req["limits"]
        apply_limits(int(limits_d.get("timeout_seconds", 20)) + 5, int(req.get("memory_bytes", 1_500_000_000)))
        data = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            print(json.dumps({"status": "failed", "notes": ["The attachment is too large to inspect."]}))
            return 0
        sys.path.insert(0, ROOT)
        from engine.attachment_inspector import InspectLimits, inspect_archive
        result = inspect_archive(data, str(req.get("filename", "")), InspectLimits(**limits_d))
        sys.stdout.write(json.dumps(result))
        return 0
    except MemoryError:
        print(json.dumps({"status": "failed", "notes": ["The inspector ran out of its memory allowance."]}))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "failed", "notes": [f"The inspector failed ({type(exc).__name__})."]}))
        return 0


if __name__ == "__main__":
    sys.exit(main())
