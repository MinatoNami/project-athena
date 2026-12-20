from __future__ import annotations

import posixpath
import re

FORBIDDEN_ROOTS = ("/proc", "/sys", "/dev", "/home", "/root", "/run/user")


def validate_system_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        raise ValueError(f"{path!r} is not an absolute path")
    if posixpath.normpath(path) != path or path.startswith("//"):
        raise ValueError(f"{path!r} is not in canonical form")
    if path == "/":
        raise ValueError("the filesystem root is too broad to watch")
    for root in FORBIDDEN_ROOTS:
        if path == root or path.startswith(root + "/"):
            raise ValueError(f"{path!r} is outside the collectable system paths")
    return path


MAX_USER_PATHS = 64
MAX_USER_PATH_CHARS = 512
USER_PATH_SUFFIXES = (".json", ".toml")
USER_PATH_PATTERN = r"^/(home/[A-Za-z0-9._-]+|root)(/[A-Za-z0-9._-]+)+$"
_USER_PATH = re.compile(USER_PATH_PATTERN)


def validate_user_path(path: str) -> str:
    if not isinstance(path, str) or len(path) > MAX_USER_PATH_CHARS:
        raise ValueError("a per-user path must be a string of at most 512 characters")
    if not _USER_PATH.match(path) or posixpath.normpath(path) != path:
        raise ValueError(
            f"{path!r} is not a canonical file path under /home/<user> or /root "
            "using only letters, digits, '.', '_' and '-'"
        )
    if not path.endswith(USER_PATH_SUFFIXES):
        raise ValueError(f"{path!r} is not a .json or .toml agent config")
    return path


def validate_user_paths(paths: list[str]) -> list[str]:
    if not isinstance(paths, list):
        raise ValueError("per-user paths must be a list")
    if len(paths) > MAX_USER_PATHS:
        raise ValueError(f"at most {MAX_USER_PATHS} per-user paths may be opted in")
    return sorted({validate_user_path(path) for path in paths})
