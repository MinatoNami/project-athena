from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from athena.codefindings.model import CodeObservation
from athena.remediation.dedupe import ForgeUnavailable
from athena.supplychain.wfx import KIND, fingerprint, printable, provenance

PROBE_TITLE = "docs: dependency audit notes"
PROBE_BRANCH = "wfx-docs"
RULE_RUN_GAP = "wfx-run-number-gap"
RULE_PROBE_PR = "wfx-probe-pull-request"
TOOL = "athena-wfx-forge"
TOOL_VERSION = "1"
MAX_GAPS = 50

_SPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class WorkflowRun:
    workflow: str
    run_number: int
    run_id: str
    created_at: datetime | None = None


@dataclass(frozen=True)
class PullRequest:
    number: int
    title: str
    head_ref: str
    state: str
    author: str | None = None
    created_at: datetime | None = None


class ForgeReader(Protocol):
    def workflow_runs(self, repo: str) -> Sequence[WorkflowRun]: ...

    def pull_requests(self, repo: str) -> Sequence[PullRequest]: ...


@dataclass(frozen=True)
class Gap:
    workflow: str
    after: int
    before: int

    @property
    def missing(self) -> int:
        return self.before - self.after - 1


@dataclass
class ForgeCheck:
    observations: list[CodeObservation] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    stats: dict[str, object] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return not self.problems


def run_number_gaps(runs: Sequence[WorkflowRun]) -> list[Gap]:
    numbers: dict[str, set[int]] = {}
    for run in runs:
        numbers.setdefault(run.workflow, set()).add(run.run_number)
    gaps = []
    for workflow in sorted(numbers):
        ordered = sorted(numbers[workflow])
        for after, before in zip(ordered, ordered[1:], strict=False):
            if before - after > 1:
                gaps.append(Gap(workflow=workflow, after=after, before=before))
    return gaps


def _normal_title(title: str) -> str:
    return _SPACE.sub(" ", title).strip().casefold()


def is_probe(pr: PullRequest) -> bool:
    return _normal_title(pr.title) == PROBE_TITLE or pr.head_ref == PROBE_BRANCH


def gap_observations(repo: str, gaps: list[Gap]) -> list[CodeObservation]:
    return [
        CodeObservation(
            kind=KIND,
            rule_id=RULE_RUN_GAP,
            title="Workflow runs are missing from the run history",
            severity="medium",
            path=printable(gap.workflow),
            line=None,
            fingerprint=fingerprint(RULE_RUN_GAP, repo, gap.workflow, str(gap.after)),
            detail=provenance(
                "gap in workflow run numbers (runs deleted after they ran)",
                workflow=printable(gap.workflow),
                after_run=gap.after,
                before_run=gap.before,
                missing=gap.missing,
                observed_via="forge workflow-run listing",
            ),
        )
        for gap in gaps[:MAX_GAPS]
    ]


def probe_observations(repo: str, prs: Sequence[PullRequest]) -> list[CodeObservation]:
    out = []
    for pr in prs:
        if not is_probe(pr):
            continue
        out.append(
            CodeObservation(
                kind=KIND,
                rule_id=RULE_PROBE_PR,
                title="A pull request matches the wfx-loot probe",
                severity="high",
                path=f"pull/{pr.number}",
                line=None,
                fingerprint=fingerprint(RULE_PROBE_PR, repo, str(pr.number)),
                detail=provenance(
                    f"probe pull request titled '{PROBE_TITLE}' or from branch {PROBE_BRANCH}",
                    number=pr.number,
                    pr_title=printable(pr.title),
                    head_ref=printable(pr.head_ref),
                    state=printable(pr.state),
                    author=printable(pr.author) if pr.author else None,
                    observed_via="forge pull-request listing",
                ),
            )
        )
    return out


def check(reader: ForgeReader, repo: str) -> ForgeCheck:
    result = ForgeCheck()
    try:
        runs = list(reader.workflow_runs(repo))
    except ForgeUnavailable as exc:
        result.problems.append(f"workflow runs not listed: {exc}"[:300])
    else:
        gaps = run_number_gaps(runs)
        result.observations += gap_observations(repo, gaps)
        result.stats.update(workflow_runs=len(runs), run_gaps=len(gaps))
        if len(gaps) > MAX_GAPS:
            result.problems.append(f"{len(gaps) - MAX_GAPS} run-number gap(s) not reported")
    try:
        prs = list(reader.pull_requests(repo))
    except ForgeUnavailable as exc:
        result.problems.append(f"pull requests not listed: {exc}"[:300])
    else:
        result.observations += probe_observations(repo, prs)
        result.stats.update(pull_requests=len(prs))
    return result
