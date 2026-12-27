from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

ZERO_SHA = "0" * 40
REGULAR_MODES = frozenset({"100644", "100755"})

_HEADER = re.compile(rb"diff --git a/(\S+) b/(\S+)")
_INDEX = re.compile(rb"index ([0-9a-f]{40})\.\.([0-9a-f]{40})(?: ([0-7]{6}))?")
_MODE = re.compile(rb"(new file mode|deleted file mode|old mode|new mode) ([0-7]{6})")
_HUNK = re.compile(rb"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*")
_SEGMENT = re.compile(r"[A-Za-z0-9._@+-]+")
_NO_NEWLINE = b"\\ No newline at end of file"


class PatchError(ValueError):
    pass


@dataclass(frozen=True)
class Hunk:
    old_start: int
    old_count: int
    lines: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True)
class FilePatch:
    path: str
    old_sha: str
    new_sha: str
    old_mode: str | None
    new_mode: str | None
    hunks: tuple[Hunk, ...]

    @property
    def created(self) -> bool:
        return self.old_sha == ZERO_SHA

    @property
    def deleted(self) -> bool:
        return self.new_sha == ZERO_SHA


def git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def safe_path(raw: bytes) -> str:
    try:
        path = raw.decode("ascii")
    except UnicodeDecodeError:
        raise PatchError("a path in the diff is not plain ASCII") from None
    segments = path.split("/")
    for segment in segments:
        if segment in ("", ".", "..") or not _SEGMENT.fullmatch(segment):
            raise PatchError(f"the diff names an unsafe path {path!r}")
        if segment.lower() == ".git":
            raise PatchError("the diff touches the .git directory")
    return path


def _split(data: bytes) -> list[bytes]:
    lines = data.split(b"\n")
    out = [line + b"\n" for line in lines[:-1]]
    if lines[-1]:
        out.append(lines[-1])
    return out


def _hunk(lines: list[bytes], i: int) -> tuple[Hunk, int]:
    header = _HUNK.fullmatch(lines[i])
    if header is None:
        raise PatchError("a hunk header is malformed")
    old_start = int(header[1])
    old_count = int(header[2]) if header[2] is not None else 1
    new_count = int(header[4]) if header[4] is not None else 1
    old_left, new_left = old_count, new_count
    body: list[tuple[str, bytes]] = []
    i += 1
    while old_left > 0 or new_left > 0:
        if i >= len(lines):
            raise PatchError("a hunk ends early")
        line = lines[i]
        tag = line[:1]
        if tag == b"\\" and line == _NO_NEWLINE and body:
            previous_tag, previous = body[-1]
            body[-1] = (previous_tag, previous.removesuffix(b"\n"))
            i += 1
            continue
        if tag == b" ":
            old_left -= 1
            new_left -= 1
        elif tag == b"-":
            old_left -= 1
        elif tag == b"+":
            new_left -= 1
        else:
            raise PatchError("a hunk line has no context, removal or addition marker")
        if old_left < 0 or new_left < 0:
            raise PatchError("a hunk is longer than its header says")
        body.append((tag.decode(), line[1:] + b"\n"))
        i += 1
    if i < len(lines) and lines[i] == _NO_NEWLINE and body:
        previous_tag, previous = body[-1]
        body[-1] = (previous_tag, previous.removesuffix(b"\n"))
        i += 1
    return Hunk(old_start=old_start, old_count=old_count, lines=tuple(body)), i


def parse_diff(text: str) -> tuple[FilePatch, ...]:
    lines = text.encode("utf-8").split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        raise PatchError("the diff is empty")
    patches: list[FilePatch] = []
    seen: set[str] = set()
    i = 0
    while i < len(lines):
        header = _HEADER.fullmatch(lines[i])
        if header is None:
            raise PatchError("the diff has a line outside any file section")
        if header[1] != header[2]:
            raise PatchError("renames and copies are not applied")
        path = safe_path(header[1])
        if path in seen:
            raise PatchError(f"{path} appears twice in the diff")
        seen.add(path)
        i += 1
        old_sha = new_sha = None
        old_mode = new_mode = None
        while i < len(lines) and not lines[i].startswith((b"--- ", b"diff --git ", b"@@ ")):
            line = lines[i]
            mode = _MODE.fullmatch(line)
            index = _INDEX.fullmatch(line)
            if mode is not None:
                kind = mode[1]
                if kind in (b"new file mode", b"new mode"):
                    new_mode = mode[2].decode()
                else:
                    old_mode = mode[2].decode()
            elif index is not None:
                old_sha, new_sha = index[1].decode(), index[2].decode()
                if index[3] is not None:
                    old_mode = old_mode or index[3].decode()
                    new_mode = new_mode or index[3].decode()
            else:
                raise PatchError("the diff has a binary, rename or other unapplied header")
            i += 1
        if old_sha is None or new_sha is None:
            raise PatchError(f"{path} has no full index line")
        if old_sha == ZERO_SHA and new_sha == ZERO_SHA:
            raise PatchError(f"{path} has an empty index line")
        if old_sha != ZERO_SHA and old_mode is None:
            raise PatchError(f"{path} has no mode")
        if new_sha != ZERO_SHA and new_mode is None:
            new_mode = old_mode
        for mode_value in (old_mode, new_mode):
            if mode_value is not None and mode_value not in REGULAR_MODES:
                raise PatchError(f"{path} is not a regular file")
        hunks: list[Hunk] = []
        if i < len(lines) and lines[i].startswith(b"--- "):
            if i + 1 >= len(lines) or not lines[i + 1].startswith(b"+++ "):
                raise PatchError(f"{path} has no +++ line")
            expected_old = b"--- /dev/null" if old_sha == ZERO_SHA else b"--- a/" + header[1]
            expected_new = b"+++ /dev/null" if new_sha == ZERO_SHA else b"+++ b/" + header[2]
            if lines[i] != expected_old or lines[i + 1] != expected_new:
                raise PatchError(f"{path} has file lines that do not match its header")
            i += 2
            while i < len(lines) and lines[i].startswith(b"@@ "):
                hunk, i = _hunk(lines, i)
                hunks.append(hunk)
            if not hunks:
                raise PatchError(f"{path} has file lines but no hunks")
        patches.append(
            FilePatch(
                path=path,
                old_sha=old_sha,
                new_sha=new_sha,
                old_mode=old_mode,
                new_mode=None if new_sha == ZERO_SHA else new_mode,
                hunks=tuple(hunks),
            )
        )
    return tuple(patches)


def apply_patch(original: bytes, patch: FilePatch) -> bytes:
    if git_blob_sha(original) != (git_blob_sha(b"") if patch.created else patch.old_sha):
        raise PatchError(f"{patch.path} is not the file the diff was taken from")
    source = _split(original)
    out: list[bytes] = []
    position = 0
    for hunk in patch.hunks:
        start = hunk.old_start - 1 if hunk.old_count > 0 else hunk.old_start
        if start < position or start > len(source):
            raise PatchError(f"a hunk in {patch.path} is out of order")
        out.extend(source[position:start])
        position = start
        for tag, content in hunk.lines:
            if tag in (" ", "-"):
                if position >= len(source) or source[position] != content:
                    raise PatchError(f"a hunk in {patch.path} does not apply")
                position += 1
            if tag in (" ", "+"):
                out.append(content)
    out.extend(source[position:])
    result = b"".join(out)
    expected = git_blob_sha(b"") if patch.deleted else patch.new_sha
    if git_blob_sha(result) != expected:
        raise PatchError(f"{patch.path} does not reach the content the diff names")
    return result
