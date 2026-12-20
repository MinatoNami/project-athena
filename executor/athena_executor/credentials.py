from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

FORGE_TOKEN = "forge_token"  # noqa: S105

FILE_VARIABLES: dict[str, str] = {FORGE_TOKEN: "ATHENA_EXECUTOR_FORGE_TOKEN_FILE"}

MAX_CREDENTIAL_BYTES = 8192


class CredentialUnavailable(RuntimeError):
    pass


class CredentialStore(Protocol):
    def load_credential(self, name: str) -> str: ...


class FileCredentialStore:
    def __init__(self, environ: Mapping[str, str] | None = None) -> None:
        self._environ = os.environ if environ is None else environ

    def load_credential(self, name: str) -> str:
        variable = FILE_VARIABLES.get(name)
        if variable is None:
            raise CredentialUnavailable(f"no credential named {name} is defined")
        location = self._environ.get(variable)
        if not location:
            raise CredentialUnavailable(f"{variable} is not set")
        try:
            raw = Path(location).read_bytes()
        except OSError:
            raise CredentialUnavailable(f"the {name} credential file is unreadable") from None
        if len(raw) > MAX_CREDENTIAL_BYTES:
            raise CredentialUnavailable(f"the {name} credential file is too large")
        try:
            value = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise CredentialUnavailable(f"the {name} credential is not text") from None
        if not value or any(ch in value for ch in "\r\n\0 \t"):
            raise CredentialUnavailable(f"the {name} credential is empty or malformed")
        return value


_store: CredentialStore = FileCredentialStore()


def load_credential(name: str) -> str:
    return _store.load_credential(name)


def set_credential_store(store: CredentialStore | None) -> None:
    global _store
    _store = store if store is not None else FileCredentialStore()
