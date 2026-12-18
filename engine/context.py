"""Shared input to all analyzers."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from config.user_config import UserConfig
from engine.email_parser import ParsedMessage
from engine.watchlist import WatchEntry, build_watchlist

RULES_PATH = Path(__file__).resolve().parent.parent / "config" / "scoring_rules.json"


def load_rules(path: Path = RULES_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class AnalysisContext:
    parsed: ParsedMessage
    user: UserConfig
    rules: dict[str, Any]
    watch: list[WatchEntry] = field(default_factory=list)
    dns_txt: Callable[..., Any] | None = None   # injectable DNS function for DKIM key lookup (tests)

    @classmethod
    def build(cls, parsed: ParsedMessage, user: UserConfig, rules: dict[str, Any] | None = None,
              dns_txt: Callable[..., Any] | None = None) -> "AnalysisContext":
        return cls(parsed, user, rules or load_rules(), build_watchlist(user), dns_txt)

    def det(self, section: str, key: str, default: Any) -> Any:
        return self.rules.get("detection", {}).get(section, {}).get(key, default)
