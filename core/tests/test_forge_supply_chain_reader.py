from __future__ import annotations

import contextlib
import json
import types
import uuid
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from athena.db.models import Asset, CodeFinding, ScanRun
from athena.notify.transport import Reply
from athena.remediation.dedupe import ForgeUnavailable
from athena.remediation.forge import (
    ForgeClient,
    forge_reader_from_settings,
    parse_forge_hosts,
    repository_on_forge,
)
from athena.supplychain import forge as supply_forge
from athena.supplychain.forge import PullRequest, WorkflowRun

TOKEN = "read-only-token"  # noqa: S105
HOSTS = parse_forge_hosts("github.com=github,gitlab.example.com=gitlab")


class FakeTransport:
    def __init__(self, routes: dict[str, Any], status: int = 200) -> None:
        self.routes = routes
        self.status = status
        self.seen: list[tuple[str, dict[str, str]]] = []

    def exchange(self, *, method, host, url, body, headers) -> Reply:
        parts = urlsplit(url)
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        self.seen.append((parts.path, query))
        assert method == "GET" and headers["Authorization"] == f"Bearer {TOKEN}"
        if self.status != 200 or parts.path not in self.routes:
            return Reply(self.status if self.status != 200 else 404, b"{}")
        payload = self.routes[parts.path]
        page = int(query["page"])
        if isinstance(payload, dict):
            key, items = next(iter(payload.items()))
            chunk: Any = {key: items[(page - 1) * 100 : page * 100], "total_count": len(items)}
        else:
            chunk = payload[(page - 1) * 100 : page * 100]
        return Reply(200, json.dumps(chunk).encode())


def _client(routes: dict[str, Any], **kwargs: Any) -> tuple[ForgeClient, FakeTransport]:
    transport = FakeTransport(routes, **{k: v for k, v in kwargs.items() if k == "status"})
    max_pages = kwargs.get("max_pages", 10)
    return ForgeClient(HOSTS, TOKEN, transport=transport, max_pages=max_pages), transport


def _github_run(number: int, workflow: str = ".github/workflows/ci.yml") -> dict[str, Any]:
    return {
        "id": 9000 + number,
        "run_number": number,
        "path": workflow,
        "workflow_id": 77,
        "created_at": "2026-12-01T10:00:00Z",
    }


def test_github_workflow_runs_are_read_from_the_envelope_across_pages():
    runs = [_github_run(n) for n in range(1, 151) if n != 42]
    runs.append(_github_run(1, ".github/workflows/release.yml"))
    client, transport = _client({"/repos/acme/app/actions/runs": {"workflow_runs": runs}})

    listed = client.workflow_runs("github.com/acme/app")

    assert len(listed) == 150
    assert [q["page"] for _, q in transport.seen] == ["1", "2"]
    assert listed[0] == WorkflowRun(
        workflow=".github/workflows/ci.yml",
        run_number=1,
        run_id="9001",
        created_at=listed[0].created_at,
    )
    assert listed[0].created_at.year == 2026
    check = supply_forge.check(client, "github.com/acme/app")
    assert [o.rule_id for o in check.observations] == [supply_forge.RULE_RUN_GAP]
    assert check.observations[0].detail["after_run"] == 41


@pytest.mark.parametrize("repository", ["github.com/acme/app", "gitlab.example.com/group/app"])
@pytest.mark.parametrize(
    "second", [Reply(500, b"{}"), Reply(200, b"{}"), Reply(200, b'{"workflow_runs": null}')]
)
def test_a_failure_on_a_later_page_lists_nothing(repository, second):
    # Every item is a run with a gap after it, or a probe, so a partial list would be reported.
    item = {
        "id": 1, "iid": 5, "number": 5, "path": "ci.yml", "state": "closed", "head": {"ref": "x"},
        "title": "docs: dependency audit notes", "source_branch": "x",
    }

    class LaterPageFails:
        def __init__(self):
            self.pages = []

        def exchange(self, *, url, **_):
            parts = urlsplit(url)
            page = parse_qs(parts.query)["page"][0]
            self.pages.append(page)
            if page != "1":
                return second
            items = [{**item, "run_number": n * 2, "iid": n * 2} for n in range(1, 101)]
            listed = {"workflow_runs": items} if parts.path.endswith("/runs") else items
            return Reply(200, json.dumps(listed).encode())

    transport = LaterPageFails()
    client = ForgeClient(HOSTS, TOKEN, transport=transport, max_pages=10)
    for read in (client.workflow_runs, client.pull_requests):
        with pytest.raises(ForgeUnavailable):
            read(repository)
    assert transport.pages == ["1", "2", "1", "2"]

    check = supply_forge.check(client, repository)
    assert check.observations == [] and check.stats == {}
    assert len(check.problems) == 2


def test_github_pull_requests_include_closed_ones_and_find_the_probe():
    pulls = [
        {
            "number": 5,
            "title": "docs: dependency audit notes",
            "state": "closed",
            "merged_at": None,
            "user": {"login": "drive-by"},
            "head": {"ref": "wfx-docs"},
            "created_at": "2026-12-02T08:00:00Z",
        },
        {
            "number": 6,
            "title": "feat: thing",
            "state": "closed",
            "merged_at": "2026-12-03T08:00:00Z",
            "user": {"login": "dev"},
            "head": {"ref": "feature/thing"},
        },
    ]
    client, transport = _client({"/repos/acme/app/pulls": pulls})

    listed = client.pull_requests("github.com/acme/app")

    assert transport.seen[0][1]["state"] == "all"
    assert [p.state for p in listed] == ["closed", "merged"]
    assert listed[0] == PullRequest(
        number=5,
        title="docs: dependency audit notes",
        head_ref="wfx-docs",
        state="closed",
        author="drive-by",
        created_at=listed[0].created_at,
    )
    probes = supply_forge.probe_observations("github.com/acme/app", listed)
    assert [o.path for o in probes] == ["pull/5"]


def test_gitlab_pipelines_and_merge_requests_are_read():
    client, transport = _client(
        {
            "/api/v4/projects/group%2Fapp/pipelines": [
                {"id": 501, "iid": 1},
                {"id": 503, "iid": 3},
            ],
            "/api/v4/projects/group%2Fapp/merge_requests": [
                {
                    "iid": 9,
                    "title": "Docs: Dependency  Audit Notes",
                    "source_branch": "docs",
                    "state": "merged",
                    "author": {"username": "x"},
                }
            ],
        }
    )

    check = supply_forge.check(client, "gitlab.example.com/group/app")

    assert check.complete
    assert {o.rule_id for o in check.observations} == {
        supply_forge.RULE_RUN_GAP,
        supply_forge.RULE_PROBE_PR,
    }
    gap = next(o for o in check.observations if o.rule_id == supply_forge.RULE_RUN_GAP)
    assert gap.path == ".gitlab-ci.yml" and gap.detail["missing"] == 1
    merge_requests = next(q for p, q in transport.seen if p.endswith("merge_requests"))
    assert merge_requests["state"] == "all"


@pytest.mark.parametrize(
    "routes",
    [
        {"/repos/acme/app/actions/runs": {"workflow_runs": [{"run_number": 1}]}},
        {"/repos/acme/app/actions/runs": [_github_run(1)]},
    ],
)
def test_a_malformed_run_listing_is_unavailable_and_the_check_partial(routes):
    client, _ = _client({**routes, "/repos/acme/app/pulls": []})
    with pytest.raises(ForgeUnavailable):
        client.workflow_runs("github.com/acme/app")
    check = supply_forge.check(client, "github.com/acme/app")
    assert not check.complete and "workflow runs not listed" in check.problems[0]


def test_a_truncated_run_listing_is_incomplete_not_clean():
    runs = [_github_run(n) for n in range(1, 301)]
    client, _ = _client({"/repos/acme/app/actions/runs": {"workflow_runs": runs}}, max_pages=2)
    with pytest.raises(ForgeUnavailable, match="workflow runs; the list is incomplete"):
        client.workflow_runs("github.com/acme/app")


def test_a_failing_forge_or_unknown_host_is_unavailable():
    client, _ = _client({}, status=403)
    with pytest.raises(ForgeUnavailable, match="403"):
        client.pull_requests("github.com/acme/app")
    with pytest.raises(ForgeUnavailable):
        client.workflow_runs("bitbucket.org/acme/app")


def test_only_repositories_on_a_configured_forge_are_checked():
    settings = types.SimpleNamespace(forge_hosts="github.com=github,gitlab.example.com=gitlab")
    assert repository_on_forge("https://github.com/Acme/App.git", settings) == "github.com/acme/app"
    assert repository_on_forge("git@gitlab.example.com:group/sub/app.git", settings) == (
        "gitlab.example.com/group/sub/app"
    )
    assert repository_on_forge("https://example.com/acme/app.git", settings) is None
    assert repository_on_forge("https://github.com/acme", settings) is None


def test_the_configured_reader_satisfies_the_supply_chain_protocol(tmp_path):
    token = tmp_path / "token"
    token.write_text(TOKEN)
    settings = types.SimpleNamespace(
        forge_read_token_file=str(token),
        forge_hosts="github.com=github",
        forge_timeout_seconds=5.0,
        forge_max_pages=3,
    )
    reader = forge_reader_from_settings(settings)
    assert isinstance(reader, ForgeClient)
    assert callable(reader.workflow_runs) and callable(reader.pull_requests)


class StubReader:
    def __init__(self) -> None:
        self.runs: list[WorkflowRun] = []
        self.prs: list[PullRequest] = []
        self.fail = False
        self.asked: list[str] = []

    def workflow_runs(self, repo: str) -> list[WorkflowRun]:
        self.asked.append(repo)
        if self.fail:
            raise ForgeUnavailable("rate limited")
        return self.runs

    def pull_requests(self, repo: str) -> list[PullRequest]:
        if self.fail:
            raise ForgeUnavailable("rate limited")
        return self.prs


@pytest.fixture
def scanned(tmp_path, session, monkeypatch):
    import athena.workers.repository as repository

    asset = Asset(
        kind="repository",
        identity_key=f"github.com/acme/{uuid.uuid4()}",
        display_name="acme/api",
        tier="production",
        exposure="internal",
    )
    session.add(asset)
    session.flush()

    @contextlib.contextmanager
    def scope():
        yield session
        session.flush()

    reader = StubReader()
    monkeypatch.setattr(repository, "session_scope", scope)
    monkeypatch.setattr(repository, "publish", lambda *_a, **_k: None)
    monkeypatch.setattr(repository, "remote_heads", lambda url: "a" * 40 + "\trefs/heads/main\n")
    monkeypatch.setattr(repository, "forge_reader_from_settings", lambda: reader)
    monkeypatch.setattr(
        repository, "get_settings", lambda: types.SimpleNamespace(work_dir=str(tmp_path))
    )
    (tmp_path / "checkout-0123456789ab").mkdir()

    def scan(url: str = "https://github.com/acme/api.git") -> None:
        repository._scan_supply_chain(
            str(asset.id), "checkout-0123456789ab", url=url, ref="main", commit="1" * 40
        )

    return types.SimpleNamespace(asset=asset, reader=reader, scan=scan)


def _open(session, asset) -> set[str]:
    rows = session.execute(
        select(CodeFinding.rule_id).where(
            CodeFinding.asset_id == asset.id,
            CodeFinding.kind == "supply-chain",
            CodeFinding.resolved_at.is_(None),
        )
    ).scalars()
    return set(rows)


def _forge_run(session, asset) -> ScanRun | None:
    return (
        session.execute(
            select(ScanRun)
            .where(ScanRun.asset_id == asset.id, ScanRun.tool == supply_forge.TOOL)
            .order_by(ScanRun.finished_at.desc())
        )
        .scalars()
        .first()
    )


@pytest.mark.usefixtures("engine")
def test_a_repository_scan_runs_the_forge_checks_and_never_clears_on_failure(session, scanned):
    scanned.reader.runs = [WorkflowRun(".github/workflows/ci.yml", n, str(n)) for n in (1, 2, 5)]
    scanned.reader.prs = [PullRequest(3, "docs: dependency audit notes", "wfx-docs", "closed")]
    scanned.scan()
    assert scanned.reader.asked == ["github.com/acme/api"]
    assert _open(session, scanned.asset) == {"wfx-run-number-gap", "wfx-probe-pull-request"}
    run = _forge_run(session, scanned.asset)
    assert run.status == "succeeded" and run.stats["repository"] == "github.com/acme/api"

    scanned.reader.fail = True
    scanned.scan()
    run = _forge_run(session, scanned.asset)
    assert run.status == "partial" and "rate limited" in run.error
    assert _open(session, scanned.asset) == {"wfx-run-number-gap", "wfx-probe-pull-request"}

    scanned.reader.fail = False
    scanned.reader.runs, scanned.reader.prs = [], []
    scanned.scan()
    assert _open(session, scanned.asset) == set()


@pytest.mark.usefixtures("engine")
def test_a_repository_off_any_configured_forge_records_no_forge_run(session, scanned):
    scanned.scan("https://example.com/acme/api.git")
    assert scanned.reader.asked == []
    assert _forge_run(session, scanned.asset) is None
