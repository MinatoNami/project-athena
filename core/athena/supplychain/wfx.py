from __future__ import annotations

import hashlib
import pathlib
import re
from dataclasses import dataclass, field
from typing import Any

from athena.codefindings.model import CodeObservation

KIND = "supply-chain"
TOOL = "athena-wfx"
TOOL_VERSION = "1"
CAMPAIGN = "wfx-loot (WFX Phantom)"
SOURCES = (
    "https://www.stepsecurity.io/blog/wfx-phantom-the-github-actions-secret-stealer",
    "OX Security, wfx-loot write-up, 12 November 2026",
)

WORKFLOW_DIR = ".github/workflows"
WORKFLOW_SUFFIXES = (".yml", ".yaml")
PROBE_FILE = "docs/wfx-audit.md"
MAX_WORKFLOWS = 500
MAX_WORKFLOW_BYTES = 1_000_000
MAX_HEADS = 20_000
NAME_LIMIT = 200

RULE_WORKFLOW_CHANGED = "wfx-workflow-changed"
RULE_WORKFLOW_NAME = "wfx-workflow-name"
RULE_PROBE_FILE = "wfx-probe-file"
RULE_BRANCH = "wfx-branch"

_WORKFLOW_NAME = re.compile(r"build-audit-[a-z0-9]{6}\.ya?ml")
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_HEAD_PREFIX = "refs/heads/"


@dataclass(frozen=True)
class BranchRule:
    pattern: re.Pattern[str]
    severity: str
    shape: str


BRANCH_RULES = (
    BranchRule(re.compile(r"wfx-docs"), "high", "wfx-docs"),
    BranchRule(
        re.compile(r"chore/[a-z0-9]{8}"), "medium", "chore/ followed by 8 random characters"
    ),
    BranchRule(re.compile(r"ci-check-[0-9]{4}"), "medium", "ci-check- followed by 4 digits"),
)


@dataclass
class WorkflowSnapshot:
    files: dict[str, str] = field(default_factory=dict)
    unread: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def complete(self) -> bool:
        return not self.unread and not self.truncated


@dataclass
class Heads:
    branches: list[tuple[str, str]] = field(default_factory=list)
    malformed: int = 0
    truncated: bool = False

    @property
    def complete(self) -> bool:
        return not self.malformed and not self.truncated


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256(":".join((KIND, *parts)).encode("utf-8", "replace")).hexdigest()


def _printable(text: str) -> str:
    return text.encode("unicode_escape").decode("ascii")[:NAME_LIMIT]


def _provenance(indicator: str, **extra: Any) -> dict[str, Any]:
    return {"campaign": CAMPAIGN, "indicator": indicator, "sources": list(SOURCES), **extra}


def workflow_snapshot(root: pathlib.Path) -> WorkflowSnapshot:
    snapshot = WorkflowSnapshot()
    directory = root / WORKFLOW_DIR
    if directory.is_symlink():
        snapshot.unread.append(WORKFLOW_DIR)
        return snapshot
    if not directory.is_dir():
        return snapshot
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(WORKFLOW_SUFFIXES):
            continue
        relative = f"{WORKFLOW_DIR}/{path.name}"
        if len(snapshot.files) + len(snapshot.unread) >= MAX_WORKFLOWS:
            snapshot.truncated = True
            break
        try:
            if path.is_symlink() or not path.is_file():
                snapshot.unread.append(relative)
                continue
            with path.open("rb") as handle:
                content = handle.read(MAX_WORKFLOW_BYTES + 1)
        except OSError:
            snapshot.unread.append(relative)
            continue
        if len(content) > MAX_WORKFLOW_BYTES:
            snapshot.unread.append(relative)
            continue
        snapshot.files[relative] = hashlib.sha256(content).hexdigest()
    return snapshot


def workflow_changes(
    current: dict[str, str],
    previous: dict[str, str],
    *,
    commit: str,
    previous_commit: str | None,
) -> list[CodeObservation]:
    out = []
    for path in sorted(set(current) | set(previous)):
        before, after = previous.get(path), current.get(path)
        if before == after:
            continue
        change = "added" if before is None else "removed" if after is None else "modified"
        out.append(
            CodeObservation(
                kind=KIND,
                rule_id=RULE_WORKFLOW_CHANGED,
                title=f"A workflow file was {change} since the last scan",
                severity="medium",
                path=path,
                line=None,
                fingerprint=_fingerprint(RULE_WORKFLOW_CHANGED, path, before or "", after or ""),
                detail=_provenance(
                    "changed workflow file",
                    change=change,
                    previous_sha256=before,
                    sha256=after,
                    previous_commit=previous_commit,
                    commit=commit,
                    observed_via="hashes of the default-branch checkout, compared scan to scan",
                ),
            )
        )
    return out


def workflow_names(current: dict[str, str], *, commit: str) -> list[CodeObservation]:
    out = []
    for path, digest in sorted(current.items()):
        if not _WORKFLOW_NAME.fullmatch(path.rsplit("/", 1)[-1]):
            continue
        out.append(
            CodeObservation(
                kind=KIND,
                rule_id=RULE_WORKFLOW_NAME,
                title="A workflow file is named like the wfx-loot secret stealer's",
                severity="high",
                path=path,
                line=None,
                fingerprint=_fingerprint(RULE_WORKFLOW_NAME, path),
                detail=_provenance(
                    "workflow named build-audit-<6 characters>.yml",
                    sha256=digest,
                    commit=commit,
                    observed_via="default-branch checkout",
                ),
            )
        )
    return out


def probe_file(root: pathlib.Path, *, commit: str) -> list[CodeObservation]:
    path = root / PROBE_FILE
    if not (path.is_file() or path.is_symlink()):
        return []
    return [
        CodeObservation(
            kind=KIND,
            rule_id=RULE_PROBE_FILE,
            title="The wfx-loot probe file docs/wfx-audit.md is in the repository",
            severity="medium",
            path=PROBE_FILE,
            line=None,
            fingerprint=_fingerprint(RULE_PROBE_FILE, PROBE_FILE),
            detail=_provenance(
                "file added by the probe pull request 'docs: dependency audit notes'",
                commit=commit,
                observed_via="default-branch checkout",
            ),
        )
    ]


def parse_heads(stdout: str) -> Heads:
    heads = Heads()
    for raw in stdout.splitlines():
        if not raw.strip():
            continue
        if len(heads.branches) >= MAX_HEADS:
            heads.truncated = True
            break
        sha, _, ref = raw.partition("\t")
        if not _SHA.fullmatch(sha) or not ref.startswith(_HEAD_PREFIX):
            heads.malformed += 1
            continue
        name = ref[len(_HEAD_PREFIX) :]
        if not name:
            heads.malformed += 1
            continue
        heads.branches.append((sha, name))
    return heads


def branch_rule(name: str) -> BranchRule | None:
    return next((rule for rule in BRANCH_RULES if rule.pattern.fullmatch(name)), None)


def branches(heads: Heads) -> list[CodeObservation]:
    out = []
    for sha, name in heads.branches:
        rule = branch_rule(name)
        if rule is None:
            continue
        shown = _printable(name)
        out.append(
            CodeObservation(
                kind=KIND,
                rule_id=RULE_BRANCH,
                title="A branch is named like the wfx-loot campaign's branches",
                severity=rule.severity,
                path=f"{_HEAD_PREFIX}{shown}",
                line=None,
                fingerprint=_fingerprint(RULE_BRANCH, name),
                detail=_provenance(
                    f"branch named {rule.shape}",
                    branch=shown,
                    branch_commit=sha,
                    observed_via="git ls-remote --heads",
                ),
            )
        )
    return out
