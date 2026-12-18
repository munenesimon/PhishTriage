"""Application settings.

Values come from defaults, overridden by environment variables (optionally loaded
from a git-ignored .env file by the user's shell). No secrets live here.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

APP_VERSION = "1.3.0-dev1"

SUBDIRS = ("reports/PDF", "reports/JSON", "evidence", "logs", "temp")


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be positive, got {value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Limits:
    """Bounds applied to untrusted input."""

    max_eml_bytes: int = 25 * 1024 * 1024
    max_nesting_depth: int = 3
    max_attachments: int = 50
    max_parts: int = 500
    max_mime_depth: int = 20
    max_headers: int = 1000
    max_body_chars: int = 2_000_000
    parse_timeout_seconds: float = 10.0
    max_urls: int = 2000
    inspect_max_bytes: int = 10 * 1024 * 1024      # largest single attachment kept in memory for inspection
    inspect_max_total: int = 25 * 1024 * 1024      # total kept for inspection
    inspect_max_attachments: int = 5


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=lambda: Path("user_data"))
    limits: Limits = field(default_factory=Limits)
    retain_original_eml: bool = False

    # -- derived paths -------------------------------------------------
    @property
    def db_path(self) -> Path:
        return self.data_dir / "phishtriage.db"

    @property
    def json_reports_dir(self) -> Path:
        return self.data_dir / "reports" / "JSON"

    @property
    def pdf_reports_dir(self) -> Path:
        return self.data_dir / "reports" / "PDF"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def temp_dir(self) -> Path:
        return self.data_dir / "temp"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        for sub in SUBDIRS:
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("PHISHTRIAGE_DATA_DIR", "user_data")).expanduser()
    limits = Limits(
        max_eml_bytes=_env_int("PHISHTRIAGE_MAX_EML_BYTES", Limits.max_eml_bytes),
        max_nesting_depth=_env_int("PHISHTRIAGE_MAX_NESTING_DEPTH", Limits.max_nesting_depth),
        max_attachments=_env_int("PHISHTRIAGE_MAX_ATTACHMENTS", Limits.max_attachments),
        parse_timeout_seconds=float(
            _env_int("PHISHTRIAGE_PARSE_TIMEOUT_SECONDS", int(Limits.parse_timeout_seconds))
        ),
    )
    return Settings(
        data_dir=data_dir,
        limits=limits,
        retain_original_eml=_env_bool("PHISHTRIAGE_RETAIN_ORIGINAL_EML", False),
    )
