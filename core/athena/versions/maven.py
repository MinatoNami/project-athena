from __future__ import annotations

from dataclasses import dataclass, field

KNOWN_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
QUALIFIER_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
SHORT_QUALIFIERS = {"a": "alpha", "b": "beta", "m": "milestone"}
RELEASE_RANK = (KNOWN_QUALIFIERS.index(""), "")


class InvalidVersion(ValueError):
    pass


@dataclass
class _Int:
    value: int


@dataclass
class _Str:
    value: str


@dataclass
class _List:
    items: list[_Item] = field(default_factory=list)


_Item = _Int | _Str | _List


def _is_ascii_digit(char: str) -> bool:
    return "0" <= char <= "9"


def _item(is_digit: bool, text: str, followed_by_digit: bool) -> _Item:
    if is_digit:
        return _Int(int(text))
    if followed_by_digit and text in SHORT_QUALIFIERS:
        return _Str(SHORT_QUALIFIERS[text])
    return _Str(QUALIFIER_ALIASES.get(text, text))


def _is_null(item: _Item) -> bool:
    if isinstance(item, _Int):
        return item.value == 0
    if isinstance(item, _Str):
        return item.value == ""
    return not item.items


def _normalize(items: list[_Item]) -> None:
    for index in range(len(items) - 1, -1, -1):
        if _is_null(items[index]):
            del items[index]
        elif not isinstance(items[index], _List):
            break


def _parse(version: str) -> _List:
    text = version.strip().lower()
    if not text:
        raise InvalidVersion("An empty string is not a Maven version")
    root = _List()
    current = root
    stack = [root]
    is_digit = False
    start = 0

    def descend() -> _List:
        child = _List()
        current.items.append(child)
        stack.append(child)
        return child

    def dotted(end: int) -> _Item:
        if end == start:
            return _Int(0)
        item = _item(is_digit, text[start:end], False)
        if (
            isinstance(item, _Str)
            and end == len(text)
            and not is_digit
            and current.items
            and not _is_null(item)
        ):
            return _List([item])
        return item

    for index, char in enumerate(text):
        if char == ".":
            current.items.append(dotted(index))
            start = index + 1
        elif char in "-_":
            current.items.append(
                _Int(0) if index == start else _item(is_digit, text[start:index], False)
            )
            start = index + 1
            current = descend()
        elif _is_ascii_digit(char):
            if not is_digit and index > start:
                current.items.append(_item(False, text[start:index], True))
                start = index
                current = descend()
            is_digit = True
        else:
            if is_digit and index > start:
                current.items.append(_item(True, text[start:index], False))
                start = index
                current = descend()
            is_digit = False
    if len(text) > start:
        current.items.append(dotted(len(text)))
    for node in reversed(stack):
        _normalize(node.items)
    return root


def _qualifier_rank(value: str) -> tuple[int, str]:
    if value in KNOWN_QUALIFIERS:
        return KNOWN_QUALIFIERS.index(value), ""
    return len(KNOWN_QUALIFIERS), value


def _sign(a: object, b: object) -> int:
    return (a > b) - (a < b)


def _compare_items(left: _Item | None, right: _Item | None) -> int:
    if left is None:
        return 0 if right is None else -_compare_items(right, None)
    if isinstance(left, _Int):
        if right is None:
            return 0 if left.value == 0 else 1
        if isinstance(right, _Int):
            return _sign(left.value, right.value)
        return 1
    if isinstance(left, _Str):
        if right is None:
            return _sign(_qualifier_rank(left.value), RELEASE_RANK)
        if isinstance(right, _Str):
            return _sign(_qualifier_rank(left.value), _qualifier_rank(right.value))
        return -1
    if right is None:
        for item in left.items:
            result = _compare_items(item, None)
            if result:
                return result
        return 0
    if isinstance(right, _Int):
        return -1
    if isinstance(right, _Str):
        return 1
    for index in range(max(len(left.items), len(right.items))):
        x = left.items[index] if index < len(left.items) else None
        y = right.items[index] if index < len(right.items) else None
        result = _compare_items(x, y)
        if result:
            return result
    return 0


def compare(a: str, b: str) -> int:
    return _compare_items(_parse(a), _parse(b))
