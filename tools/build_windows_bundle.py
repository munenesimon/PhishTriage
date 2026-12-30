"""Build the portable Windows download: unzip, double-click PhishTriage.cmd, no Python install needed.

    python tools/build_windows_bundle.py [--out dist] [--ref HEAD]

Run on Windows with the Python the bundle should carry (CI uses actions/setup-python, Python 3.13). It makes
    dist/PhishTriage-<version>-windows-x64/      and      dist/PhishTriage-<version>-windows-x64.zip
containing
    python/   a copy of this interpreter (standard library and DLLs; no tests, IDLE, tkinter, docs or headers) with the
              locked, hash-checked dependencies from requirements.lock installed into its site-packages;
    app/      PhishTriage's files at --ref (from git, so nothing untracked such as user data can slip in);
    PhishTriage.cmd, Check isolation.cmd, README-FIRST.txt, LICENSE.
Your data is kept in %LOCALAPPDATA%\\PhishTriage\\data, outside the folder, so a newer download keeps it.
"""
from __future__ import annotations

import argparse
import io
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Parts of a Windows Python install the app never uses (bundle size and attack surface).
SKIP_TOP = {"Doc", "include", "libs", "Scripts", "Tools", "tcl", "share", "NEWS.txt"}
SKIP_LIB = {"site-packages", "test", "idlelib", "tkinter", "turtledemo", "turtle.py", "lib2to3", "ensurepip", "venv",
            "__pycache__"}
SKIP_DLLS = re.compile(r"(?i)^(_tkinter\.pyd|tcl\d+t?\.dll|tk\d+t?\.dll|_test\w*\.pyd|xxlimited\w*\.pyd)$")
# Tracked files that the download does not need.
SKIP_APP = ("tests/", ".github/", "run_tests.ps1", "setup.ps1", "setup.sh", "requirements-dev.lock",
            "requirements-dev.txt", "pytest.ini", "docs/images/")

LAUNCHER = r"""@echo off
rem Starts PhishTriage on http://127.0.0.1:8501 (this computer only) and opens it in your browser.
setlocal
set "HERE=%~dp0"
if not defined PHISHTRIAGE_DATA_DIR set "PHISHTRIAGE_DATA_DIR=%LOCALAPPDATA%\PhishTriage\data"
cd /d "%HERE%app"
echo Preparing the isolated worker (the first start can take a minute)...
"%HERE%python\python.exe" -m tools.sandbox_setup
echo.
echo PhishTriage is starting. Close this window to stop it.
"%HERE%python\python.exe" -m streamlit run app.py --server.headless false
"""

CHECK = r"""@echo off
rem Shows whether the isolated worker is locked down on this computer (no network, no access to your files).
setlocal
set "HERE=%~dp0"
cd /d "%HERE%app"
"%HERE%python\python.exe" -m tools.sandbox_setup
"%HERE%python\python.exe" -m tools.sandbox_check
pause
"""

README = """PhishTriage {version} for Windows (64-bit)
===========================================

Start:  double-click PhishTriage.cmd. Your browser opens http://127.0.0.1:8501 (only this computer can reach it).
Stop:   close the PhishTriage.cmd window.
Check:  double-click "Check isolation.cmd" to see the isolated worker refuse the network, your files and other
        programs. It should end with PASS.

Nothing needs installing: Python {python} and the hash-checked dependencies are in the python folder.
Your investigations are stored in %LOCALAPPDATA%\\PhishTriage\\data, outside this folder, so a newer download keeps them.
To move them, set PHISHTRIAGE_DATA_DIR before starting.

The first start gives the isolated worker read-only access to this folder's Python and to the app's code (nothing
else). To undo that before deleting the folder, run in app\\:  ..\\python\\python.exe -m tools.sandbox_setup --undo

First thing to do in the app: Settings, then list your receiving mail system under "Trusted receiving systems" and your
own domains; otherwise authentication headers are treated as unverified.

Licence: PhishTriage Evaluation Licence v1.0 (LICENSE). Python: PSF licence (python\\LICENSE.txt). Other components:
app\\THIRD_PARTY_LICENSES.md.
Verify the download against SHA256SUMS.txt on the release page:  Get-FileHash <zip> -Algorithm SHA256
"""


def app_version() -> str:
    text = (ROOT / "config" / "settings.py").read_text(encoding="utf-8")
    return re.search(r'APP_VERSION = "([^"]+)"', text)[1]


def keep_app_file(name: str) -> bool:
    return bool(name) and not any(name == p.rstrip("/") or name.startswith(p) for p in SKIP_APP)


def copy_python(dest: Path) -> None:
    src = Path(sys.base_prefix)
    dest.mkdir(parents=True)
    for item in src.iterdir():
        if item.name in SKIP_TOP:
            continue
        if item.name == "Lib":
            (dest / "Lib" / "site-packages").mkdir(parents=True)
            for child in item.iterdir():
                if child.name in SKIP_LIB:
                    continue
                if child.is_dir():
                    shutil.copytree(child, dest / "Lib" / child.name,
                                    ignore=shutil.ignore_patterns("__pycache__", "test", "tests"))
                else:
                    shutil.copy2(child, dest / "Lib" / child.name)
        elif item.name == "DLLs":
            (dest / "DLLs").mkdir()
            for f in item.iterdir():
                if f.is_file() and not SKIP_DLLS.match(f.name):
                    shutil.copy2(f, dest / "DLLs" / f.name)
        elif item.is_file():
            shutil.copy2(item, dest / item.name)


def install_dependencies(site_packages: Path) -> None:
    subprocess.run([sys.executable, "-m", "pip", "install", "--require-hashes", "--no-deps", "--no-compile",
                    "--disable-pip-version-check", "--target", str(site_packages), "-r",
                    str(ROOT / "requirements.lock")], check=True)
    shutil.rmtree(site_packages / "bin", ignore_errors=True)            # console scripts: not used here


def export_app(ref: str, dest: Path) -> int:
    data = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", ref], check=True,
                          capture_output=True).stdout
    n = 0
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar.getmembers():
            if not keep_app_file(m.name) or not (m.isfile() or m.isdir()):
                continue
            target = (dest / m.name).resolve()
            if dest.resolve() not in target.parents and target != dest.resolve():
                raise ValueError(f"unexpected path in archive: {m.name}")
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(tar.extractfile(m).read())
                n += 1
    return n


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dist")
    ap.add_argument("--ref", default="HEAD")
    args = ap.parse_args(argv)
    if sys.platform != "win32":
        print("Build the Windows download on Windows.")
        return 2
    version = app_version()
    name = f"PhishTriage-{version}-windows-x64"
    out = Path(args.out).resolve()
    root = out / name
    if root.exists():
        print(f"{root} already exists; remove it first.")
        return 1
    copy_python(root / "python")
    install_dependencies(root / "python" / "Lib" / "site-packages")
    files = export_app(args.ref, root / "app")
    (root / "PhishTriage.cmd").write_text(LAUNCHER.replace("\n", "\r\n"), encoding="ascii")
    (root / "Check isolation.cmd").write_text(CHECK.replace("\n", "\r\n"), encoding="ascii")
    pyver = ".".join(map(str, sys.version_info[:3]))
    (root / "README-FIRST.txt").write_text(README.format(version=version, python=pyver).replace("\n", "\r\n"),
                                           encoding="utf-8")
    shutil.copy2(ROOT / "LICENSE", root / "LICENSE")
    zip_path = shutil.make_archive(str(out / name), "zip", root_dir=out, base_dir=name)
    size = Path(zip_path).stat().st_size / 1e6
    print(f"Built {zip_path} ({size:.0f} MB): Python {pyver}, {files} app files.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
