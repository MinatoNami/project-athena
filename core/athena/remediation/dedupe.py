from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from athena.inventory.purl import normalise_name
from athena.remediation.upgrade import GO_MOD, EditPlan, Upgrade, declared_floors, go_build_problem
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
    base_branch: str = ""
    head_commit: str = ""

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

    def default_branch(self, repository: str) -> str: ...

    def read_file(self, repository: str, commit: str, path: str) -> str | None: ...

    def path_kind(self, repository: str, commit: str, path: str) -> str | None: ...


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


def _delivers(upgrade: Upgrade, version: str) -> bool:
    """An exact pin leaves a bad release, so a later version is no substitute for it."""
    if not upgrade.exact:
        return _fixes(upgrade.ecosystem, version, upgrade.to_version)
    return version.removeprefix("v") == upgrade.to_version.removeprefix("v")


def title_target(title: str) -> str | None:
    match = _TARGET_VERSION.search(title)
    return match["version"].rstrip(".") if match else None


def candidates(
    pull_requests: Iterable[OpenPullRequest], *, upgrade: Upgrade, branch: str, base: str
) -> Iterator[EquivalentPullRequest]:
    """Pull requests into `base` whose branch or title suggests this upgrade.

    A name proves nothing about which project was changed: check `missing_from` before linking.
    """
    ordered = sorted(
        (pr for pr in pull_requests if pr.base_branch == base), key=lambda pr: pr.number
    )
    ours = [pr for pr in ordered if pr.head_branch == branch]
    yield from (EquivalentPullRequest(pr, "branch") for pr in ours)
    for pr in ordered:
        if pr in ours or not _mentions(pr.title, upgrade.ecosystem, upgrade.package):
            continue
        target = title_target(pr.title)
        if target and _delivers(upgrade, target):
            yield EquivalentPullRequest(pr, "title")


def same_diff(
    pull_requests: Iterable[OpenPullRequest], *, diff_sha256: str, base: str
) -> EquivalentPullRequest | None:
    for pr in sorted(pull_requests, key=lambda pr: pr.number):
        if pr.base_branch == base and pr.diff_sha256 == diff_sha256:
            return EquivalentPullRequest(pr, "diff")
    return None


def missing_from(
    plan: EditPlan, read: Callable[[str], str | None], kind: Callable[[str], str | None]
) -> str | None:
    """Why the files `read` returns do not hold the planned upgrade, or None when they do."""
    pinned = {edit.path: edit.after for edit in plan.edits} if plan.upgrade.exact else {}
    for path in plan.version_files:
        text = read(path)
        if text is None:
            return f"{path} is missing"
        if path in pinned and text != pinned[path]:
            return f"{path} is not the planned pin"
        floors = declared_floors(path, text, plan.upgrade)
        if not floors:
            return f"{path} does not pin {plan.upgrade.package}"
        for floor in floors:
            if floor is None or not _delivers(plan.upgrade, floor):
                return (
                    f"{path} does not hold {plan.upgrade.package} to "
                    f"{plan.upgrade.to_version}{'' if plan.upgrade.exact else ' or later'}"
                )
        if path.rsplit("/", 1)[-1] == GO_MOD:
            problem = go_build_problem(path, text, plan.upgrade, read, kind)
            if problem:
                return problem
    return None
