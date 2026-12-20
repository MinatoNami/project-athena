from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from typing import Any

MAX_TEXT_CHARS = 8192

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_FRACTION = re.compile(r"\.(\d+)")
_OFFSET = re.compile(r"([+-]\d{2})(\d{2})$")


class MalformedRecord(ValueError):
    pass


def require_dict(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise MalformedRecord(f"{what} is not an object")
    return value


def optional_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def text(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        value = str(value)
    if not isinstance(value, str):
        return None
    if not value:
        return None
    return value[:MAX_TEXT_CHARS]


def integer(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,19}", value.strip()):
        return int(value.strip())
    return None


def number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def ip(value: Any) -> str | None:
    candidate = text(value)
    if candidate is None:
        return None
    try:
        return str(ipaddress.ip_address(candidate.strip("[]")))
    except ValueError:
        return None


def port(value: Any) -> int | None:
    parsed = integer(value)
    if parsed is None or not 0 <= parsed <= 65535:
        return None
    return parsed


def endpoint(address: Any, port_value: Any = None, **extra: Any) -> dict[str, Any] | None:
    found = {"ip": ip(address), "port": port(port_value), **extra}
    pruned = {k: v for k, v in found.items() if v is not None}
    return pruned or None


def parse_time(value: Any) -> datetime:
    if isinstance(value, bool) or value is None:
        raise MalformedRecord("event time is missing")
    if isinstance(value, int | float):
        return _from_epoch(float(value) if isinstance(value, float) else value)
    if not isinstance(value, str) or not value.strip():
        raise MalformedRecord("event time is not a timestamp")
    raw = value.strip()
    if re.fullmatch(r"\d{9,19}(\.\d+)?", raw):
        return _from_epoch(float(raw) if "." in raw else int(raw))
    candidate = raw.replace("Z", "+00:00").replace("z", "+00:00")
    candidate = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], candidate, count=1)
    candidate = _OFFSET.sub(r"\1:\2", candidate)
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise MalformedRecord("event time is not ISO 8601") from exc
    if parsed.tzinfo is None:
        raise MalformedRecord("event time has no timezone")
    return parsed.astimezone(UTC)


def _from_epoch(value: int | float) -> datetime:
    if value <= 0:
        raise MalformedRecord("event time is not positive")
    try:
        if isinstance(value, int):
            if value > 10**17:
                micros = value // 1000
            elif value > 10**14:
                micros = value
            elif value > 10**11:
                micros = value * 1000
            else:
                micros = value * 1_000_000
            return _EPOCH + timedelta(microseconds=micros)
        return datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError) as exc:
        raise MalformedRecord("event time is out of range") from exc
