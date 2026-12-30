"""The portable Windows download (tools/build_windows_bundle.py). The full build runs in CI on Windows."""
import sys

import pytest

from tools import build_windows_bundle as b


def test_app_files_exclude_tests_ci_and_dev_tooling():
    for keep in ("app.py", "engine/sandbox.py", "tools/sandbox_check.py", "config/scoring_rules.json",
                 ".streamlit/config.toml", "LICENSE", "THIRD_PARTY_LICENSES.md", "requirements.lock", "docs/ISOLATION.md"):
        assert b.keep_app_file(keep), keep
    for drop in ("tests/test_sandbox.py", ".github/workflows/ci.yml", "requirements-dev.lock", "setup.ps1",
                 "docs/images/01-upload.png", ""):
        assert not b.keep_app_file(drop), drop


def test_launchers_keep_data_outside_the_folder_and_serve_locally():
    assert r"%LOCALAPPDATA%\PhishTriage\data" in b.LAUNCHER
    assert "-m tools.sandbox_setup" in b.LAUNCHER and "-m streamlit run app.py" in b.LAUNCHER
    assert "-m tools.sandbox_check" in b.CHECK
    assert "127.0.0.1" in b.README.format(version="x", python="y")


def test_unused_parts_of_python_are_left_out():
    assert {"site-packages", "test", "idlelib", "tkinter"} <= b.SKIP_LIB
    assert b.SKIP_DLLS.match("_tkinter.pyd") and b.SKIP_DLLS.match("tcl86t.dll") and not b.SKIP_DLLS.match("_ssl.pyd")


def test_version_comes_from_the_app():
    from config.settings import APP_VERSION
    assert b.app_version() == APP_VERSION


@pytest.mark.skipif(sys.platform == "win32", reason="the refusal is for other systems")
def test_refuses_to_build_off_windows():
    assert b.main([]) == 2
