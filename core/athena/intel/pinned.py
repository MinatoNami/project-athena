from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from importlib import resources
from typing import Any


class PinnedDataError(RuntimeError):
    pass


@dataclass(frozen=True)
class PinnedFile:
    name: str
    version: str
    source_url: str
    sha256: str


def load_pinned(pin: PinnedFile, raw: bytes | None = None) -> dict[str, Any]:
    if raw is None:
        raw = resources.files("athena.intel").joinpath("data", pin.name).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != pin.sha256:
        raise PinnedDataError(f"{pin.name}: sha256 {digest} does not match the pinned {pin.sha256}")
    try:
        body = json.loads(raw)
    except ValueError as exc:
        raise PinnedDataError(f"{pin.name}: not JSON") from exc
    if not isinstance(body, dict):
        raise PinnedDataError(f"{pin.name}: not a JSON object")
    if str(body.get("version")) != pin.version:
        raise PinnedDataError(
            f"{pin.name}: records version {body.get('version')!r}, pinned {pin.version!r}"
        )
    if body.get("source_url") != pin.source_url:
        raise PinnedDataError(f"{pin.name}: source URL differs from the pin")
    return body
