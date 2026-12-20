from __future__ import annotations

import posixpath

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
