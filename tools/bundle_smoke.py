"""Check a built Windows download before it is published:  python tools/bundle_smoke.py dist/PhishTriage-X-windows-x64

Uses only what is inside the folder: its Python imports every dependency, analyses a synthetic message, passes the
isolation check, and serves the app on 127.0.0.1. Exit code 0 only if all of that works.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

SAMPLE = (b"From: PayPaI Billing <billing@unrelated-shop.example>\r\nTo: you@example.net\r\nSubject: Renewal\r\n"
          b"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
          b"Your subscription was renewed for $399.99. If you did not authorize this charge, call +1 (888) 555-0199.\r\n")

ANALYSE = (
    "import sys\n"
    "from config.user_config import UserConfig\n"
    "from engine.analysis import run_local_analysis\n"
    "from engine.context import AnalysisContext, load_rules\n"
    "from engine.email_parser import parse_eml\n"
    "r = run_local_analysis(AnalysisContext.build(parse_eml(sys.stdin.buffer.read()), UserConfig(), load_rules(), None))\n"
    "ids = sorted({f.rule_id for f in r.findings})\n"
    "print(r.band if hasattr(r, 'band') else '', ' '.join(ids))\n"
    "assert 'CNT-018' in ids and 'SND-004' in ids, ids\n"
)


def run(py: Path, app: Path, args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run([str(py), *args], cwd=app, capture_output=True, text=True, timeout=600, **kw)


def main(folder: str) -> int:
    root = Path(folder).resolve()
    py, app = root / "python" / "python.exe", root / "app"
    for f in (py, app / "app.py", root / "PhishTriage.cmd", root / "Check isolation.cmd", root / "LICENSE"):
        if not f.exists():
            print(f"FAIL missing {f}")
            return 1
    env = {**os.environ, "PHISHTRIAGE_DATA_DIR": str(root.parent / "smoke-data")}
    steps = [
        ("dependencies import", ["-c", "import streamlit, sqlalchemy, reportlab, yara, olefile, dkim, dns.resolver, geoip2, requests, "
                                       "keyring, tldextract; print('ok')"], None),
        ("analysis of a synthetic message", ["-c", ANALYSE], SAMPLE.decode()),
        ("isolation setup", ["-m", "tools.sandbox_setup"], None),
        ("isolation check", ["-m", "tools.sandbox_check"], None),
    ]
    for label, args, stdin in steps:
        r = run(py, app, args, input=stdin, env=env)
        print(f"{'ok  ' if r.returncode == 0 else 'FAIL'} {label}")
        print("     " + (r.stdout + r.stderr).strip().replace("\n", "\n     ")[-3000:])
        if r.returncode != 0:
            return 1
    proc = subprocess.Popen([str(py), "-m", "streamlit", "run", "app.py", "--server.headless", "true",
                             "--server.port", "8599"], cwd=app, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(90):
            try:
                with urllib.request.urlopen("http://127.0.0.1:8599/_stcore/health", timeout=2) as resp:
                    if resp.read().strip() == b"ok":
                        print("ok   the app serves on 127.0.0.1")
                        return 0
            except OSError:
                time.sleep(1)
        print("FAIL the app did not start within 90 seconds")
        return 1
    finally:
        proc.kill()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
