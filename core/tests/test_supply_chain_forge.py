from __future__ import annotations

from collections.abc import Sequence

import pytest

from athena.supplychain import forge
from athena.supplychain.forge import ForgeUnavailable, PullRequest, WorkflowRun


class FakeForge:
    def __init__(self, runs=(), prs=(), fail_runs=False, fail_prs=False):
        self.runs, self.prs = list(runs), list(prs)
        self.fail_runs, self.fail_prs = fail_runs, fail_prs
        self.asked: list[tuple[str, str]] = []

    def workflow_runs(self, repo: str) -> Sequence[WorkflowRun]:
        self.asked.append(("runs", repo))
        if self.fail_runs:
            raise ForgeUnavailable("rate limited")
        return self.runs

    def pull_requests(self, repo: str) -> Sequence[PullRequest]:
        self.asked.append(("prs", repo))
        if self.fail_prs:
            raise ForgeUnavailable("token lacks scope")
        return self.prs


def _runs(workflow: str, *numbers: int) -> list[WorkflowRun]:
    return [WorkflowRun(workflow=workflow, run_number=n, run_id=f"{workflow}-{n}") for n in numbers]


def _pr(number: int, title: str, head: str = "feature/x", state: str = "open") -> PullRequest:
    return PullRequest(number=number, title=title, head_ref=head, state=state, author="someone")


def test_the_fake_satisfies_the_reader_protocol():
    reader: forge.ForgeReader = FakeForge()
    assert forge.check(reader, "acme/api").complete


def test_consecutive_runs_have_no_gap_and_reruns_do_not_count():
    assert forge.run_number_gaps(_runs("ci.yml", 3, 4, 4, 5, 6)) == []


def test_a_missing_run_number_is_a_gap_per_workflow():
    gaps = forge.run_number_gaps(_runs("ci.yml", 1, 2, 5, 6) + _runs("release.yml", 7, 9))
    assert [(g.workflow, g.after, g.before, g.missing) for g in gaps] == [
        ("ci.yml", 2, 5, 2),
        ("release.yml", 7, 9, 1),
    ]


def test_runs_before_the_oldest_listed_are_not_a_gap():
    assert forge.run_number_gaps(_runs("ci.yml", 40, 41, 42)) == []


def test_a_gap_becomes_a_medium_supply_chain_observation():
    result = forge.check(FakeForge(runs=_runs("ci.yml", 1, 4)), "acme/api")
    [obs] = result.observations
    assert obs.kind == "supply-chain" and obs.rule_id == "wfx-run-number-gap"
    assert obs.severity == "medium" and obs.path == "ci.yml"
    assert obs.detail["missing"] == 2 and obs.detail["observed_via"] == "forge workflow-run listing"
    assert result.stats == {"workflow_runs": 2, "run_gaps": 1, "pull_requests": 0}


@pytest.mark.parametrize(
    ("title", "head", "probe"),
    [
        ("docs: dependency audit notes", "feature/x", True),
        ("  Docs:   Dependency Audit\tNotes ", "feature/x", True),
        ("docs: dependency audit notes v2", "feature/x", False),
        ("docs: update readme", "wfx-docs", True),
        ("docs: update readme", "main", False),
    ],
)
def test_probe_pull_requests_match_by_title_or_branch(title, head, probe):
    assert forge.is_probe(_pr(1, title, head)) is probe


def test_a_probe_pull_request_is_high_and_keeps_its_text_as_escaped_data():
    prs = [_pr(7, "docs: dependency audit notes", state="closed"), _pr(8, "fix: typo")]
    [obs] = forge.check(FakeForge(prs=prs), "acme/api").observations
    assert obs.rule_id == "wfx-probe-pull-request" and obs.severity == "high"
    assert obs.path == "pull/7" and obs.detail["state"] == "closed"
    assert obs.detail["pr_title"] == "docs: dependency audit notes"


def test_control_characters_in_forge_text_are_escaped():
    [obs] = forge.probe_observations("r", [_pr(1, "docs: dependency audit notes", head="x\x1b[2J")])
    assert "\x1b" not in obs.detail["head_ref"]


def test_identities_are_stable_and_scoped_to_the_repository():
    a = forge.check(FakeForge(runs=_runs("ci.yml", 1, 3)), "acme/api").observations[0]
    b = forge.check(FakeForge(runs=_runs("ci.yml", 1, 3, 4)), "acme/api").observations[0]
    c = forge.check(FakeForge(runs=_runs("ci.yml", 1, 3)), "acme/web").observations[0]
    assert a.fingerprint == b.fingerprint != c.fingerprint


def test_an_unavailable_forge_is_partial_never_clean():
    result = forge.check(
        FakeForge(fail_runs=True, prs=[_pr(3, "docs: dependency audit notes")]), "r"
    )
    assert not result.complete and "workflow runs not listed" in result.problems[0]
    assert [o.rule_id for o in result.observations] == ["wfx-probe-pull-request"]
    result = forge.check(FakeForge(fail_prs=True), "r")
    assert not result.complete and "pull requests not listed" in result.problems[0]


def test_too_many_gaps_are_capped_and_the_check_is_partial(monkeypatch):
    monkeypatch.setattr(forge, "MAX_GAPS", 1)
    result = forge.check(FakeForge(runs=_runs("ci.yml", 1, 3, 5)), "r")
    assert len(result.observations) == 1 and not result.complete
