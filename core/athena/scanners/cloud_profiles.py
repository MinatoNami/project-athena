from __future__ import annotations

import json
import pathlib
import re
from typing import Any

from athena.scanners.sandbox import CLOUD_PROFILE, SandboxError

MAX_FILE_BYTES = 64 * 1024
FILE_PREFIX = "cloud"

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_AWS_KEY_ID = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_PRINTABLE = re.compile(r"^[\x21-\x7e]+$")


class ProfileUnavailable(SandboxError):
    pass


def file_name(profile: str) -> str:
    match = CLOUD_PROFILE.fullmatch(profile)
    if match is None:
        raise ProfileUnavailable(f"credential profile {profile!r} is not cloud:<provider>:<name>")
    return f"{FILE_PREFIX}_{match['provider']}_{match['name']}"


def _read(directory: str, profile: str) -> dict[str, Any]:
    path = pathlib.Path(directory) / file_name(profile)
    try:
        if not path.is_file():
            raise ProfileUnavailable(f"credential profile {profile} has no file on the runner")
        raw = path.read_bytes()[: MAX_FILE_BYTES + 1]
    except OSError as exc:
        raise ProfileUnavailable(f"credential profile {profile} is unreadable") from exc
    if not raw.strip():
        raise ProfileUnavailable(f"credential profile {profile} is not configured (empty file)")
    if len(raw) > MAX_FILE_BYTES:
        raise ProfileUnavailable(f"credential profile {profile} is larger than {MAX_FILE_BYTES}")
    try:
        document = json.loads(raw)
    except ValueError:
        raise ProfileUnavailable(f"credential profile {profile} is not a JSON object") from None
    if not isinstance(document, dict):
        raise ProfileUnavailable(f"credential profile {profile} is not a JSON object")
    return document


def _text(raw: dict[str, Any], name: str, profile: str, *, min_length=1, pattern=None) -> str:
    value = raw.get(name)
    if not isinstance(value, str) or len(value.strip()) < min_length:
        raise ProfileUnavailable(f"credential profile {profile} needs {name}")
    value = value.strip()
    if len(value) > 4096 or not _PRINTABLE.fullmatch(value):
        raise ProfileUnavailable(f"credential profile {profile} has a malformed {name}")
    if pattern is not None and not pattern.fullmatch(value):
        raise ProfileUnavailable(f"credential profile {profile} has a malformed {name}")
    return value


ALLOWED = {
    "aws": {"access_key_id", "secret_access_key", "session_token"},
    "azure": {"tenant_id", "client_id", "client_secret"},
}


def environment(profile: str, directory: str) -> dict[str, str]:
    file_name(profile)
    provider = CLOUD_PROFILE.fullmatch(profile)["provider"]
    if provider not in ALLOWED:
        raise ProfileUnavailable(
            f"{provider} credential profiles are not supported through the sandbox runner yet"
        )
    raw = _read(directory, profile)
    unknown = sorted(set(raw) - ALLOWED[provider])
    if unknown:
        raise ProfileUnavailable(f"credential profile {profile} has unexpected fields: {unknown}")
    if provider == "aws":
        env = {
            "AWS_ACCESS_KEY_ID": _text(raw, "access_key_id", profile, pattern=_AWS_KEY_ID),
            "AWS_SECRET_ACCESS_KEY": _text(raw, "secret_access_key", profile, min_length=16),
        }
        if raw.get("session_token"):
            env["AWS_SESSION_TOKEN"] = _text(raw, "session_token", profile, min_length=16)
        return env
    return {
        "AZURE_TENANT_ID": _text(raw, "tenant_id", profile, pattern=_UUID),
        "AZURE_CLIENT_ID": _text(raw, "client_id", profile, pattern=_UUID),
        "AZURE_CLIENT_SECRET": _text(raw, "client_secret", profile, min_length=8),
    }
