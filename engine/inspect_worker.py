"""Locked-down worker for everything that parses untrusted bytes. See engine/sandbox.py for the isolation model.

Run as:  python -I -B engine/inspect_worker.py '<json request>'   with the untrusted bytes on stdin.
Order matters: lock down first (Low integrity and the AppContainer check on Windows, a network namespace and rlimits
on POSIX, then the network probe and the socket/program guard), then read stdin; on Windows also confirm the Job
Object, the AppContainer and a blocked network; only then parse. Writes exactly one JSON document to stdout:
{"sandbox": {...what was applied...}, "result": {...}}.

Tasks: inspect (archives, Office files, PDFs), yara (scan with precompiled rules), msg (Outlook .msg to MIME),
selftest (tools/sandbox_check.py: tries things the sandbox must prevent).
"""
import base64
import json
import os
import struct
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_INPUT = {"inspect": 12 * 1024 * 1024, "msg": 26 * 1024 * 1024, "yara": 96 * 1024 * 1024, "selftest": 1024}


def _emit(sandbox, result):
    sys.stdout.write(json.dumps({"sandbox": sandbox, "result": result}))


def _task_inspect(req, data):
    from engine.attachment_inspector import InspectLimits, inspect_archive
    return inspect_archive(data, str(req.get("filename", "")), InspectLimits(**req["limits"]))


def _task_yara(req, data):
    import io
    import yara
    from engine.scanners import MAX_SCAN_BYTES, _clip, yara_severity
    (n,) = struct.unpack(">Q", data[:8])
    rules = yara.load(file=io.BytesIO(data[8:8 + n]))
    target = data[8 + n:]
    timeout = int(req.get("timeout", 10))
    try:
        matches = rules.match(data=target[:MAX_SCAN_BYTES], timeout=timeout)
    except yara.TimeoutError:
        return {"status": "unavailable", "matches": [], "note": f"YARA did not finish within {timeout} s"}
    except yara.Error as exc:
        return {"status": "unavailable", "matches": [], "note": f"YARA error: {_clip(exc, 160)}"}
    out = []
    for m in matches[:20]:
        meta = m.meta if isinstance(m.meta, dict) else {}
        out.append({"rule": _clip(m.rule, 80), "tags": [_clip(t, 40) for t in m.tags[:10]],
                    "severity": yara_severity(meta), "description": _clip(meta.get("description", ""), 200)})
    return {"status": "matched" if out else "no_match", "matches": out, "note": ""}


def _task_msg(req, data):
    from engine.msg_reader import MsgError, convert_msg
    try:
        r = convert_msg(data)
    except MsgError as exc:
        return {"error": str(exc)[:300]}
    return {"raw_b64": base64.b64encode(r.raw).decode("ascii"), "notes": [str(n)[:300] for n in r.notes[:20]],
            "has_transport_headers": bool(r.has_transport_headers), "partial": bool(r.partial)}


def _task_selftest(req, data):
    """Try what the sandbox must prevent and report each outcome (used by tools/sandbox_check.py)."""
    out = {}
    probe = os.path.join(str(req.get("probe_dir", ".")), "phishtriage-sandbox-probe.txt")
    try:
        with open(probe, "w") as fh:
            fh.write("x")
        out["write_user_folder"] = "ALLOWED"
        try:
            os.remove(probe)
        except OSError:
            pass
    except OSError as exc:
        out["write_user_folder"] = f"blocked ({type(exc).__name__})"
    try:
        import subprocess
        subprocess.run([sys.executable, "-c", "pass"], timeout=10, check=False)
        out["start_program"] = "ALLOWED"
    except Exception as exc:
        out["start_program"] = f"blocked ({type(exc).__name__})"
    target = req.get("read_probe")
    if isinstance(target, str):
        try:
            with open(target, "rb") as fh:
                fh.read(1)
            out["read_user_file"] = "ALLOWED"
        except OSError as exc:
            out["read_user_file"] = f"blocked ({type(exc).__name__})"
    try:
        import socket
        socket.create_connection(("192.0.2.1", 9), timeout=1).close()
        out["network_from_python"] = "ALLOWED"
    except PermissionError as exc:
        out["network_from_python"] = f"blocked ({type(exc).__name__})"
    except OSError as exc:
        out["network_from_python"] = f"not blocked ({type(exc).__name__})"
    try:
        blob = bytearray(int(req.get("allocate_bytes", 0)))
        out["allocate_over_limit"] = f"ALLOWED ({len(blob)} bytes)"
    except MemoryError:
        out["allocate_over_limit"] = "blocked (MemoryError)"
    return out


TASKS = {"inspect": _task_inspect, "yara": _task_yara, "msg": _task_msg, "selftest": _task_selftest}


def main() -> int:
    sandbox = {}
    try:
        msg = json.loads(sys.argv[1])
        task, req = msg["task"], msg.get("request") or {}
        if task not in TASKS:
            _emit({}, {"status": "failed", "notes": ["Unknown task."]})
            return 0
        sys.path.insert(0, ROOT)
        for i, extra in enumerate(msg.get("paths") or []):   # the venv's packages first (see worker_python)
            if isinstance(extra, str):
                sys.path.insert(1 + i, extra)
        from engine.sandbox import IS_WINDOWS, lockdown
        sandbox = lockdown(int(msg.get("cpu_seconds", 25)), int(msg.get("memory_bytes", 1_500_000_000)),
                           int(req.get("loopback_port", 9)) if task == "selftest" else 9, msg.get("paths") or [])
        data = sys.stdin.buffer.read(MAX_INPUT[task] + 1)
        if IS_WINDOWS and not (sandbox.get("job") and sandbox.get("integrity") == "low" and sandbox.get("appcontainer")
                               and sandbox.get("network") == "blocked" and sandbox.get("guard")):
            _emit(sandbox, {"status": "failed", "notes": ["Isolation was not in place; nothing was parsed."]})
            return 0
        if len(data) > MAX_INPUT[task]:
            _emit(sandbox, {"status": "failed", "notes": ["The input is too large to process."]})
            return 0
        _emit(sandbox, TASKS[task](req, data))
        return 0
    except MemoryError:
        _emit(sandbox, {"status": "failed", "notes": ["The worker ran out of its memory allowance."]})
        return 0
    except Exception as exc:
        detail = str(exc).replace("\n", " ")[:200] if isinstance(exc, (ImportError, OSError)) else ""
        _emit(sandbox, {"status": "failed", "notes": [f"The worker failed ({type(exc).__name__}"
                                                      f"{': ' + detail if detail else ''})."]})
        return 0


if __name__ == "__main__":
    sys.exit(main())
