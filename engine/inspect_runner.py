"""Run the inspector in a separate, restricted process and treat its output as untrusted data."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

from engine.attachment_inspector import InspectLimits, inspect_archive

WORKER = Path(__file__).with_name("inspect_worker.py")
STATUSES = {"inspected", "partial", "failed", "timeout", "skipped"}
MAX_OUTPUT = 4_000_000
_ENV_KEEP = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "TEMP", "TMP", "LANG", "LC_ALL")


def minimal_env() -> dict[str, str]:
    """The child gets only what Python needs to start: no API keys, tokens or user variables."""
    env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def failed(status: str, note: str, limits: InspectLimits | None = None) -> dict[str, Any]:
    return {"status": status, "format": "zip", "notes": [note], "archive": {}, "members": [], "members_omitted": 0,
            "iocs": {"urls": [], "ips": [], "domains": [], "emails": []}, "flags": [],
            "limits": asdict(limits) if limits else {}, "office": {}}


def _strs(v: Any, n: int, width: int) -> list[str]:
    return [str(x)[:width] for x in v[:n]] if isinstance(v, list) else []


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _decoded(v: Any) -> list[dict[str, Any]]:
    out = []
    for d in (v if isinstance(v, list) else [])[:10]:
        if isinstance(d, dict):
            out.append({"type": str(d.get("type", ""))[:80], "size": _int(d.get("size")),
                        "sha256": d.get("sha256") if isinstance(d.get("sha256"), str) and len(d["sha256"]) == 64 else None,
                        "depth": _int(d.get("depth")), "script_markers": _strs(d.get("script_markers"), 20, 40),
                        "indicators": _int(d.get("indicators")), "text": str(d.get("text") or "")[:1003]})
    return out


def _pdf(v: Any) -> dict[str, Any] | None:
    if not isinstance(v, dict):
        return None
    emb = []
    for e in (v.get("embedded") if isinstance(v.get("embedded"), list) else [])[:10]:
        if isinstance(e, dict):
            emb.append({"type": str(e.get("type", ""))[:80], "size": _int(e.get("size")),
                        "sha256": e.get("sha256") if isinstance(e.get("sha256"), str) and len(e["sha256"]) == 64 else None})
    pages = v.get("ocr_pages") if isinstance(v.get("ocr_pages"), list) else []
    return {"pages": _int(v.get("pages")), "encrypted": v.get("encrypted") is True,
            "ocr_pages": [p for p in pages[:50] if isinstance(p, int) and not isinstance(p, bool)],
            "unreadable_glyphs": _int(v.get("unreadable_glyphs")), "embedded": emb}


def _office(v: Any) -> dict[str, Any]:
    if not isinstance(v, dict):
        return {}
    md = v.get("metadata") if isinstance(v.get("metadata"), dict) else {}
    keys = ("title", "subject", "creator", "last_modified_by", "description", "keywords", "created", "modified",
            "company", "manager", "application")
    formulas = []
    for f in (v.get("risky_formulas") if isinstance(v.get("risky_formulas"), list) else [])[:50]:
        if isinstance(f, dict):
            formulas.append({"function": str(f.get("function", ""))[:30], "formula": str(f.get("formula", ""))[:300]})
    return {"metadata": {k: str(md[k])[:200] for k in keys if isinstance(md.get(k), str)},
            "hidden_sheets": _strs(v.get("hidden_sheets"), 50, 100), "very_hidden_sheets": _strs(v.get("very_hidden_sheets"), 50, 100),
            "macro_sheets": _strs(v.get("macro_sheets"), 50, 200), "external_links": _strs(v.get("external_links"), 20, 500),
            "risky_formulas": formulas, "hidden_content": [
                {"where": str(h.get("where", ""))[:200], "technique": str(h.get("technique", ""))[:120], "text": str(h.get("text", ""))[:303]}
                for h in (v.get("hidden_content") if isinstance(v.get("hidden_content"), list) else [])[:30] if isinstance(h, dict)]}


def validate_result(raw: Any, limits: InspectLimits) -> dict[str, Any]:
    """Rebuild the result from a whitelist of fields with bounded sizes (the child's output is untrusted)."""
    if not isinstance(raw, dict) or raw.get("status") not in STATUSES:
        return failed("failed", "The inspection process returned an unexpected result.", limits)
    iocs = raw.get("iocs") if isinstance(raw.get("iocs"), dict) else {}
    members = []
    for m in (raw.get("members") if isinstance(raw.get("members"), list) else [])[: limits.max_listed]:
        if not isinstance(m, dict):
            continue
        members.append({
            "path": str(m.get("path", ""))[:300], "size": m.get("size") if isinstance(m.get("size"), int) else 0,
            "compressed": m.get("compressed") if isinstance(m.get("compressed"), int) else 0,
            "ratio": m.get("ratio") if isinstance(m.get("ratio"), (int, float)) else None,
            "crc32": str(m.get("crc32", ""))[:8], "ext": str(m.get("ext", ""))[:20], "read": str(m.get("read", ""))[:40],
            "sha256": m.get("sha256") if isinstance(m.get("sha256"), str) and len(m["sha256"]) == 64 else None,
            "detected_type": str(m.get("detected_type") or "")[:80] or None,
            "flags": _strs(m.get("flags"), 20, 40), "content_flags": _strs(m.get("content_flags"), 20, 40),
            "script_markers": _strs(m.get("script_markers"), 20, 40), "external_targets": _strs(m.get("external_targets"), 10, 500),
            "decoded": _decoded(m.get("decoded")), "pdf": _pdf(m.get("pdf"))})
    archive = raw.get("archive") if isinstance(raw.get("archive"), dict) else {}
    return {
        "status": raw["status"], "format": str(raw.get("format", "zip"))[:20], "notes": _strs(raw.get("notes"), 20, 300),
        "archive": {k: v for k, v in archive.items() if isinstance(v, (int, float)) and isinstance(k, str)},
        "members": members, "members_omitted": raw.get("members_omitted") if isinstance(raw.get("members_omitted"), int) else 0,
        "iocs": {k: _strs(iocs.get(k), limits.max_iocs, 500) for k in ("urls", "ips", "domains", "emails")},
        "flags": _strs(raw.get("flags"), 30, 40), "limits": asdict(limits), "office": _office(raw.get("office"))}


def run_isolated(data: bytes, filename: str, limits: InspectLimits | None = None, *,
                 cmd: list[str] | None = None) -> dict[str, Any]:
    """Inspect in a child process with a hard timeout. Never raises."""
    limits = limits or InspectLimits()
    request = json.dumps({"filename": filename[:200], "limits": asdict(limits), "memory_bytes": 1_500_000_000})
    argv = cmd or [sys.executable, "-I", str(WORKER), request]
    try:
        with tempfile.TemporaryDirectory(prefix="phishtriage-inspect-") as workdir:
            cp = subprocess.run(argv, input=data, capture_output=True, timeout=limits.timeout_seconds, env=minimal_env(),
                                cwd=workdir, check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return failed("timeout", f"The inspection was stopped after {limits.timeout_seconds:g} seconds.", limits)
    except OSError as exc:
        return failed("failed", f"The inspection process could not be started ({type(exc).__name__}).", limits)
    if cp.returncode != 0:
        return failed("failed", f"The inspection process exited abnormally (code {cp.returncode}).", limits)
    if len(cp.stdout) > MAX_OUTPUT:
        return failed("failed", "The inspection process returned too much data.", limits)
    try:
        return validate_result(json.loads(cp.stdout.decode("utf-8", "replace")), limits)
    except ValueError:
        return failed("failed", "The inspection process returned unreadable output.", limits)


def run_in_process(data: bytes, filename: str, limits: InspectLimits | None = None, **_: Any) -> dict[str, Any]:
    """Same contract, no isolation (tests and platforms where a child cannot be started)."""
    limits = limits or InspectLimits()
    return validate_result(inspect_archive(data, filename, limits), limits)
