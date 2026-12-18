import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import Settings  # noqa: E402
from database.repository import Repository  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_side_effects(monkeypatch):
    """No test may use the real OS credential store, start a background worker or touch the network."""
    monkeypatch.setenv("PHISHTRIAGE_SECRETS_BACKEND", "file")
    monkeypatch.setenv("PHISHTRIAGE_DISABLE_WORKER", "1")
    monkeypatch.delenv("PHISHTRIAGE_GEOIP_CITY_DB", raising=False)
    monkeypatch.delenv("PHISHTRIAGE_GEOIP_ASN_DB", raising=False)


APPTEST_MIN_TIMEOUT = int(os.environ.get("PHISHTRIAGE_TEST_TIMEOUT", "180"))


@pytest.fixture(autouse=True)
def _generous_apptest_timeout(monkeypatch):
    """The first full UI render in a process loads heavy libraries. On a cold Windows machine (fresh files being
    scanned, bytecode being compiled) that took over 30 s once, so UI tests get a generous minimum timeout.
    Override with PHISHTRIAGE_TEST_TIMEOUT (seconds)."""
    try:
        from streamlit.testing.v1 import AppTest
    except Exception:
        return
    original = AppTest.from_file.__func__

    def from_file(cls, script_path, **kwargs):
        kwargs["default_timeout"] = max(kwargs.get("default_timeout", 3), APPTEST_MIN_TIMEOUT)
        return original(cls, script_path, **kwargs)

    monkeypatch.setattr(AppTest, "from_file", classmethod(from_file))


@pytest.fixture()
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "user_data")


@pytest.fixture()
def repo(settings):
    r = Repository(settings)
    yield r
    r.close()
