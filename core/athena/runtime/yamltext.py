from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

_PLAIN = re.compile(r"^[A-Za-z_/][A-Za-z0-9_./-]*$")
_RESERVED = frozenset({"true", "false", "yes", "no", "on", "off", "null", "y", "n", "~"})


def _scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise TypeError("floats are never emitted in a policy document")
    if isinstance(value, str):
        if _PLAIN.match(value) and value.lower() not in _RESERVED:
            return value
        return json.dumps(value, ensure_ascii=False)
    raise TypeError(f"cannot emit {type(value).__name__} as YAML")


def _key(key: Any) -> str:
    if not isinstance(key, str):
        raise TypeError("mapping keys must be strings")
    return _scalar(key)


def _emit(value: Any, indent: int, lines: list[str]) -> None:
    pad = "  " * indent
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(item, Mapping) and item:
                lines.append(f"{pad}{_key(key)}:")
                _emit(item, indent + 1, lines)
            elif _is_list(item) and item:
                lines.append(f"{pad}{_key(key)}:")
                _emit(item, indent, lines)
            else:
                lines.append(f"{pad}{_key(key)}: {_inline(item)}")
        return
    if _is_list(value):
        for item in value:
            if isinstance(item, Mapping) and item:
                nested: list[str] = []
                _emit(item, indent + 1, nested)
                first = nested[0][len(pad) + 2 :]
                lines.append(f"{pad}- {first}")
                lines.extend(nested[1:])
            elif _is_list(item) and item:
                nested = []
                _emit(item, indent + 1, nested)
                lines.append(f"{pad}-")
                lines.extend(nested)
            else:
                lines.append(f"{pad}- {_inline(item)}")
        return
    lines.append(f"{pad}{_scalar(value)}")


def _is_list(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, str | bytes)


def _inline(value: Any) -> str:
    if isinstance(value, Mapping):
        return "{}"
    if _is_list(value):
        return "[]"
    return _scalar(value)


def _order(value: Any, rank: Mapping[str, int]) -> Any:
    if isinstance(value, Mapping):
        keys = sorted(value, key=lambda k: (rank.get(k, len(rank)), str(k)))
        return {key: _order(value[key], rank) for key in keys}
    if _is_list(value):
        return [_order(item, rank) for item in value]
    return value


def dump(document: Mapping[str, Any], key_order: Sequence[str] | None = None) -> str:
    if key_order is not None:
        document = _order(document, {key: i for i, key in enumerate(key_order)})
    lines: list[str] = []
    _emit(document, 0, lines)
    return "\n".join(lines) + "\n"
