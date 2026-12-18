"""Logging with secret redaction.

API keys, bearer tokens and sensitive URL query parameters must never reach logs.
"""
from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

_PATTERNS = [
    # Authorization headers / bearer tokens
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer\s+)?[^\s,;]+"), r"\1[REDACTED]"),
    # key=value style secrets, in query strings or config dumps
    (
        re.compile(
            r"(?i)\b(api[-_]?key|apikey|x-apikey|key|token|access[-_]?token|secret|password|passwd|sig|signature)"
            r"(\s*[=:]\s*)([^\s&\"',;]+)"
        ),
        r"\1\2[REDACTED]",
    ),
]


def redact(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed format args: never let logging crash the app
            message = str(record.msg)
        record.msg = redact(message)
        record.args = ()
        return True


def setup_logging(logs_dir: Path, level: int = logging.INFO) -> logging.Logger:
    """Attach a redacting rotating file handler. Safe to call again: it redirects to the new directory."""
    logger = logging.getLogger("phishtriage")
    logger.setLevel(level)
    logger.propagate = False
    logs_dir.mkdir(parents=True, exist_ok=True)
    target = str((logs_dir / "phishtriage.log").resolve())
    for h in list(logger.handlers):
        if getattr(h, "_phishtriage_file", None) == target:
            return logger
        if hasattr(h, "_phishtriage_file"):
            logger.removeHandler(h)
            h.close()
    handler = RotatingFileHandler(target, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    handler._phishtriage_file = target  # type: ignore[attr-defined]
    logger.addHandler(handler)
    return logger
