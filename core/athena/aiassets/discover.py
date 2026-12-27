from __future__ import annotations

import hashlib
import os
import pathlib
import stat
from dataclasses import dataclass, field

from athena.aiassets.configs import (
    AiAssetEntry,
    ConfigKind,
    classify,
    instructions_entry,
    parse_config,
)

MAX_FILES = 256
MAX_FILE_BYTES = 1 << 20
MAX_DEPTH = 12
MAX_SCAN_CHARS = 64 * 1024
MAX_REPORTED = 20

SKIP_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__", ".tox", ".hg"}
)


@dataclass
class Discovery:
    entries: list[AiAssetEntry] = field(default_factory=list)
    files: list[dict] = field(default_factory=list)
    unread: list[dict] = field(default_factory=list)
    parse_errors: list[dict] = field(default_factory=list)
    truncated: bool = False

    @property
    def complete(self) -> bool:
        return not self.unread and not self.parse_errors and not self.truncated

    def stats(self) -> dict:
        return {
            "files": len(self.files),
            "entries": len(self.entries),
            "unread": self.unread[:MAX_REPORTED],
            "parse_errors": self.parse_errors[:MAX_REPORTED],
            "truncated": self.truncated,
        }


def _read(path: pathlib.Path) -> tuple[bytes | None, str | None]:
    try:
        info = path.lstat()
    except OSError as exc:
        return None, type(exc).__name__
    if not stat.S_ISREG(info.st_mode):
        return None, "not a regular file"
    if info.st_size > MAX_FILE_BYTES:
        return None, "larger than the 1 MiB limit"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except OSError as exc:
        return None, type(exc).__name__
    with os.fdopen(fd, "rb") as handle:
        content = handle.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        return None, "larger than the 1 MiB limit"
    return content, None


def candidates(
    root: pathlib.Path, walk_errors: list[dict] | None = None
) -> tuple[list[tuple[str, tuple]], bool]:
    found: list[tuple[str, tuple]] = []
    root_depth = len(root.parts)

    def failed(error: OSError) -> None:
        if walk_errors is not None:
            filename = pathlib.Path(error.filename) if error.filename else root
            try:
                shown = filename.relative_to(root).as_posix()
            except ValueError:
                shown = "."
            walk_errors.append({"path": shown, "reason": type(error).__name__})

    for current, dirs, files in os.walk(root, followlinks=False, onerror=failed):
        here = pathlib.Path(current)
        depth = len(here.parts) - root_depth
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and depth < MAX_DEPTH)
        for name in sorted(files):
            relpath = (here / name).relative_to(root).as_posix()
            match = classify(relpath)
            if match is None:
                continue
            if len(found) >= MAX_FILES:
                return found, True
            found.append((relpath, match))
    return found, False


def discover(root: pathlib.Path) -> Discovery:
    discovery = Discovery()
    found, discovery.truncated = candidates(root, discovery.unread)
    for relpath, (role, kind) in found:
        content, reason = _read(root / relpath)
        if content is None:
            discovery.unread.append({"path": relpath, "reason": reason})
            continue
        digest = hashlib.sha256(content).hexdigest()
        discovery.files.append({"path": relpath, "sha256": digest, "role": role})
        if role == "instructions":
            discovery.entries.append(
                instructions_entry(
                    content,
                    config_path=relpath,
                    client=str(kind),
                    sha256=digest,
                    max_scan_chars=MAX_SCAN_CHARS,
                )
            )
            continue
        assert isinstance(kind, ConfigKind)
        parsed = parse_config(content, kind, config_path=relpath, sha256=digest)
        if parsed.error:
            discovery.parse_errors.append({"path": relpath, "reason": parsed.error})
        if parsed.servers_capped:
            discovery.truncated = True
        discovery.entries.extend(parsed.entries)
    return discovery
