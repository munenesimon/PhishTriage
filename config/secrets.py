"""API key storage. Keys never go in the database, reports, logs or settings.json.

Preferred: the operating-system credential store (Windows Credential Manager, macOS Keychain, Secret
Service) via the optional `keyring` package. If no usable keyring exists, a local file with restricted
permissions is used as a clearly labelled, WEAKER fallback (it is not encrypted; on Windows the
permission restriction is limited). A keyring that exists but errors is reported, never silently
downgraded to the file.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

SERVICE = "PhishTriage"
_KEY_OK = re.compile(r"^[\x21-\x7e]{8,256}$")      # printable ASCII, no whitespace


class SecretStoreError(Exception):
    """Safe to display: never contains key material."""


def _default_keyring() -> Any | None:
    try:
        import keyring
        name = type(keyring.get_keyring()).__module__
        if name.startswith(("keyring.backends.fail", "keyring.backends.null")):
            return None
        return keyring
    except Exception:
        return None


class SecretStore:
    def __init__(self, data_dir: Path, backend: Any | None = None, use_default_keyring: bool = True) -> None:
        self._file = Path(data_dir) / "secrets.json"
        self._backend = backend if backend is not None else (_default_keyring() if use_default_keyring else None)

    @property
    def backend_name(self) -> str:
        return "operating-system credential store" if self._backend else "local file (weaker: not encrypted)"

    @property
    def is_secure_backend(self) -> bool:
        return self._backend is not None

    @staticmethod
    def validate(key: str) -> str:
        key = (key or "").strip()
        if not _KEY_OK.match(key):
            raise SecretStoreError("That does not look like an API key (8-256 printable characters, no spaces).")
        return key

    def _user(self, provider: str) -> str:
        return f"{provider}-api-key"

    def get(self, provider: str) -> str | None:
        if self._backend:
            try:
                return self._backend.get_password(SERVICE, self._user(provider)) or None
            except Exception as exc:
                raise SecretStoreError(f"The credential store could not be read ({type(exc).__name__}).") from None
        return self._read_file().get(provider) or None

    def has(self, provider: str) -> bool:
        try:
            return self.get(provider) is not None
        except SecretStoreError:
            return False

    def set(self, provider: str, key: str) -> None:
        key = self.validate(key)
        if self._backend:
            try:
                self._backend.set_password(SERVICE, self._user(provider), key)
            except Exception as exc:
                raise SecretStoreError(f"The credential store rejected the key ({type(exc).__name__}).") from None
            return
        data = self._read_file()
        data[provider] = key
        self._write_file(data)

    def delete(self, provider: str) -> None:
        if self._backend:
            try:
                self._backend.delete_password(SERVICE, self._user(provider))
            except Exception as exc:
                if type(exc).__name__ != "PasswordDeleteError":      # already absent is fine
                    raise SecretStoreError(f"The credential store could not remove the key ({type(exc).__name__}).") from None
            return
        data = self._read_file()
        if data.pop(provider, None) is not None:
            self._write_file(data)

    # -- file fallback -----------------------------------------------------
    def _read_file(self) -> dict[str, str]:
        try:
            raw = json.loads(self._file.read_text(encoding="utf-8"))
            return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}
        except (OSError, ValueError):
            return {}

    def _write_file(self, data: dict[str, str]) -> None:
        self._file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, self._file)
        try:
            os.chmod(self._file, 0o600)
        except OSError:
            pass
