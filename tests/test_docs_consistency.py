"""Living documents must not state versions that differ from the code (historical notes are exempt)."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVING = ["README.md", "docs/ARCHITECTURE.md"]           # describe the current state; CALIBRATION/ISSUES are history
VERSION = r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)"


def test_living_docs_quote_only_current_versions():
    from config.settings import APP_VERSION
    rules = json.loads((ROOT / "config" / "scoring_rules.json").read_text(encoding="utf-8"))["version"]
    for name in LIVING:
        text = (ROOT / name).read_text(encoding="utf-8")
        for v in re.findall(r"\brules\s+(?:version\s+)?v?" + VERSION, text, re.IGNORECASE):
            assert v == rules, f"{name} says rules {v}, but config/scoring_rules.json is {rules}"
        for v in re.findall(r"\bapp(?:lication)?\s+(?:version\s+)?v?" + VERSION, text, re.IGNORECASE):
            assert v == APP_VERSION, f"{name} says app {v}, but config/settings.py is {APP_VERSION}"
        assert not re.search(r"\b\d{3,}\s+tests\b", text), f"{name} states a test count, which goes stale"
