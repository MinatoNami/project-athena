from __future__ import annotations

import struct
from typing import Any

MAX_DEPTH = 8
MAX_ITEMS = 256


class CBORError(ValueError):
    pass


def decode(data: bytes) -> Any:
    value, end = decode_prefix(data, 0)
    if end != len(data):
        raise CBORError("trailing bytes after the CBOR item")
    return value


def decode_prefix(data: bytes, offset: int) -> tuple[Any, int]:
    return _item(data, offset, 0)


def _need(data: bytes, offset: int, count: int) -> None:
    if count < 0 or offset + count > len(data):
        raise CBORError("truncated CBOR item")


def _argument(data: bytes, offset: int, info: int) -> tuple[int, int]:
    if info < 24:
        return info, offset
    sizes = {24: 1, 25: 2, 26: 4, 27: 8}
    if info not in sizes:
        raise CBORError("indefinite or reserved CBOR lengths are not accepted")
    size = sizes[info]
    _need(data, offset, size)
    return int.from_bytes(data[offset : offset + size], "big"), offset + size


def _item(data: bytes, offset: int, depth: int) -> tuple[Any, int]:
    if depth > MAX_DEPTH:
        raise CBORError("CBOR nesting is too deep")
    _need(data, offset, 1)
    initial = data[offset]
    major, info = initial >> 5, initial & 0x1F
    offset += 1
    if major == 7:
        return _simple(data, offset, info)
    value, offset = _argument(data, offset, info)
    if major == 0:
        return value, offset
    if major == 1:
        return -1 - value, offset
    if major in (2, 3):
        _need(data, offset, value)
        raw = bytes(data[offset : offset + value])
        offset += value
        if major == 2:
            return raw, offset
        try:
            return raw.decode("utf-8"), offset
        except UnicodeDecodeError:
            raise CBORError("CBOR text is not UTF-8") from None
    if major == 4:
        if value > MAX_ITEMS:
            raise CBORError("CBOR array is too long")
        items = []
        for _ in range(value):
            item, offset = _item(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        if value > MAX_ITEMS:
            raise CBORError("CBOR map is too long")
        mapping: dict[Any, Any] = {}
        for _ in range(value):
            key, offset = _item(data, offset, depth + 1)
            if not isinstance(key, int | str):
                raise CBORError("CBOR map keys must be integers or text")
            if key in mapping:
                raise CBORError("duplicate CBOR map key")
            mapping[key], offset = _item(data, offset, depth + 1)
        return mapping, offset
    raise CBORError("CBOR tags are not accepted")


def _simple(data: bytes, offset: int, info: int) -> tuple[Any, int]:
    if info == 20:
        return False, offset
    if info == 21:
        return True, offset
    if info == 22:
        return None, offset
    if info == 25:
        _need(data, offset, 2)
        return struct.unpack(">e", data[offset : offset + 2])[0], offset + 2
    if info == 26:
        _need(data, offset, 4)
        return struct.unpack(">f", data[offset : offset + 4])[0], offset + 4
    if info == 27:
        _need(data, offset, 8)
        return struct.unpack(">d", data[offset : offset + 8])[0], offset + 8
    raise CBORError("unsupported CBOR simple value")


def encode(value: Any) -> bytes:
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, list | tuple):
        return _head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    raise CBORError(f"cannot encode {type(value).__name__}")


def _head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([(major << 5) | info]) + value.to_bytes(size, "big")
    raise CBORError("integer too large for CBOR")
