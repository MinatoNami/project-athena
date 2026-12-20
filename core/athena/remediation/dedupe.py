from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from athena.inventory.purl import normalise_name
from athena.versions.compare import UncomparableVersions, UnknownEcosystem, compare

_TARGET_VERSION = re.compile(r"\bto\s+v?(?P<version>\d[0-9A-Za-z.+-]*?)(?=[\s,;)\]]|$)")


@dataclass(frozen=True)
class OpenPullRequest:
    number: int
    title: str
    head_branch: str
    url: str = ""
    author: str = ""
    diff_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "number": self.number,
            "title": self.title,
            "head_branch": self.head_branch,
            "url": self.url,
            "author": self.author,
        }


class ForgeUnavailable(RuntimeError):
    pass


class ForgeReader(Protocol):
    def open_pull_requests(self, repository: str) -> Sequence[OpenPullRequest]: ...


@dataclass(frozen=True)
class EquivalentPullRequest:
    pull_request: OpenPullRequest
    matched_by: str

    def as_dict(self) -> dict[str, Any]:
        return {**self.pull_request.as_dict(), "matched_by": self.matched_by}


def _mentions(title: str, ecosystem: str, package: str) -> bool:
    wanted = normalise_name(ecosystem, package)
    for token in re.split(r"[\s`'\"()\[\]]+", title):
        if token and normalise_name(ecosystem, token.rstrip(":,")) == wanted:
            return True
    return False


def _fixes(ecosystem: str, proposed: str, fixed: str) -> bool:
    if proposed.lstrip("v") == fixed.lstrip("v"):
        return True
    try:
        return compare(ecosystem, proposed, fixed) >= 0
    except (UncomparableVersions, UnknownEcosystem):
        return False


def title_target(title: str) -> str | None:
    match = _TARGET_VERSION.search(title)
    return match["version"].rstrip(".") if match else None


def find_equivalent(
    pull_requests: Iterable[OpenPullRequest],
    *,
    ecosystem: str,
    package: str,
    fixed_version: str,
    branch: str,
    diff_sha256: str | None = None,
) -> EquivalentPullRequest | None:
    candidates = sorted(pull_requests, key=lambda pr: pr.number)
    for pr in candidates:
        if pr.head_branch == branch:
            return EquivalentPullRequest(pr, "branch")
    if diff_sha256:
        for pr in candidates:
            if pr.diff_sha256 and pr.diff_sha256 == diff_sha256:
                return EquivalentPullRequest(pr, "diff")
    for pr in candidates:
        if not _mentions(pr.title, ecosystem, package):
            continue
        target = title_target(pr.title)
        if target and _fixes(ecosystem, target, fixed_version):
            return EquivalentPullRequest(pr, "title")
    return None
