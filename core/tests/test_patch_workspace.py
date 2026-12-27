from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
import shutil
import subprocess
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from athena.config import get_settings
from athena.remediation import workspace as ws
from athena.remediation.dedupe import OpenPullRequest
from athena.remediation.upgrade import EditPlan, ManifestEdit, Upgrade
from athena.scanners import git as git_scanner
from athena.scanners.runner_wire import spec_from_wire, spec_to_wire
from athena.scanners.sandbox import (
    NO_NETWORK,
    Mount,
    SandboxResult,
    SandboxSpec,
    run_locally,
)
from tests.forge_support import kind_in

GIT_ENV = {
    "GIT_AUTHOR_NAME": "fixture",
    "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "fixture",
    "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1",
    "HOME": "/nonexistent",
    "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
}

NPM_PACKAGE = {
    "name": "app",
    "version": "1.0.0",
    "scripts": {"test": "node test.js"},
    "dependencies": {"lodash": "^4.17.20", "left-pad": "1.3.0"},
}


def _lock(version: str) -> dict:
    return {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4.17.20"}},
            "node_modules/lodash": {"version": version},
            "node_modules/left-pad": {"version": "1.3.0"},
        },
    }


def _git(*args: str, cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        ["git", "-c", "safe.directory=*", *args],  # noqa: S607
        cwd=cwd,
        env=GIT_ENV,
        capture_output=True,
        text=True,
        check=False,
    )


def make_repo(path: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    path.mkdir(parents=True)
    for name, content in files.items():
        target = path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    assert _git("init", "-q", "-b", "main", cwd=path).returncode == 0
    assert _git("add", "-A", cwd=path).returncode == 0
    assert _git("commit", "-q", "-m", "init", cwd=path).returncode == 0
    return path


Handler = Callable[[SandboxSpec, pathlib.Path | None], SandboxResult]


def ok(stdout: str = "") -> SandboxResult:
    return SandboxResult(exit_code=0, stdout=stdout, stderr="")


class FakeSandbox:
    def __init__(self, work: pathlib.Path, fixture: pathlib.Path):
        self.work = work
        self.fixture = fixture
        self.specs: list[SandboxSpec] = []
        self.handlers: dict[tuple[str, ...], Handler] = {}

    def on(self, *prefix: str, handler: Handler) -> None:
        self.handlers[prefix] = handler

    def _local(self, value: str) -> str:
        return str(self.work) + value[len("/work") :] if value.startswith("/work") else value

    def __call__(self, spec: SandboxSpec) -> SandboxResult:
        settings = get_settings()
        wire = json.loads(json.dumps(spec_to_wire(spec, settings)))
        assert spec_from_wire(wire, settings) == spec, "the deployed sandbox runner takes it as is"
        self.specs.append(spec)
        command = [self._local(c) for c in spec.command]
        workdir = pathlib.Path(self._local(spec.workdir)) if spec.workdir else None
        if spec.image == get_settings().git_image:
            if command[0] == "clone":
                proc = _git("clone", "-q", str(self.fixture), command[-1])
                return SandboxResult(proc.returncode, proc.stdout, proc.stderr)
            proc = _git(*command)
            return SandboxResult(proc.returncode, proc.stdout, proc.stderr)
        if command[:2] == ["rm", "-rf"]:
            for path in command[3:]:
                shutil.rmtree(path, ignore_errors=True)
            return ok()
        for size in range(len(command), 0, -1):
            handler = self.handlers.get(tuple(command[:size]))
            if handler is not None:
                return handler(spec, workdir)
        return ok()

    def steps(self, image: str | None = None) -> list[SandboxSpec]:
        return [s for s in self.specs if image is None or s.image == image]

    def step(self, *prefix: str) -> SandboxSpec:
        found = [s for s in self.specs if tuple(s.command[: len(prefix)]) == prefix]
        assert len(found) == 1, [s.command for s in self.specs]
        return found[0]

    def ran(self, *prefix: str) -> bool:
        return any(tuple(s.command[: len(prefix)]) == prefix for s in self.specs)


@pytest.fixture
def work(tmp_path, monkeypatch):
    directory = tmp_path / "work"
    directory.mkdir()
    monkeypatch.setattr(get_settings(), "work_dir", str(directory))
    return directory


def install(monkeypatch, sandbox: FakeSandbox) -> FakeSandbox:
    monkeypatch.setattr(git_scanner, "run_sandboxed", sandbox)
    monkeypatch.setattr(ws, "run_sandboxed", sandbox)
    return sandbox


def target(upgrade: Upgrade, *, hint: str | None = None) -> ws.PatchTarget:
    return ws.PatchTarget(
        finding_id=uuid.uuid4(),
        asset_id=uuid.uuid4(),
        upgrade=upgrade,
        repository="github.com/acme/app",
        clone_url="https://github.com/acme/app.git",
        base_branch="main",
        manifest_hint=hint,
    )


LODASH = Upgrade("npm", "lodash", "4.17.20", "4.17.21")
REQUESTS = Upgrade("pypi", "requests", "2.31.0", "2.32.4")
XNET = Upgrade("golang", "golang.org/x/net", "0.30.0", "0.33.0")


def npm_lock(version: str = "4.17.21", *, extra: dict[str, str] | None = None) -> Handler:
    def handle(spec, workdir):
        lock = _lock(version)
        lock["packages"][""]["dependencies"]["lodash"] = "^4.17.21"
        (workdir / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n")
        for name, content in (extra or {}).items():
            (workdir / name).write_text(content)
        return ok()

    return handle


@pytest.fixture
def npm_repo(tmp_path):
    return make_repo(
        tmp_path / "fixture-npm",
        {
            "package.json": json.dumps(NPM_PACKAGE, indent=2) + "\n",
            "package-lock.json": json.dumps(_lock("4.17.20"), indent=2) + "\n",
            "test.js": "process.exit(0)\n",
            "README.md": "app\n",
        },
    )


def npm_sandbox(monkeypatch, work, repo, *, test_exit: int = 0, lock: Handler | None = None):
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("npm", "install", handler=lock or npm_lock())
    sandbox.on("npm", "test", handler=lambda s, w: SandboxResult(test_exit, "1 passing", ""))
    return sandbox


def test_npm_upgrade_is_proposed_with_a_scoped_diff_and_passing_tests(monkeypatch, work, npm_repo):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    outcome = ws.prepare_workspace(target(LODASH))

    assert outcome.status == ws.PROPOSED, outcome.reason
    assert outcome.scope.ok
    assert outcome.scope.changed == ("package-lock.json", "package.json")
    assert '-    "lodash": "^4.17.20",\n+    "lodash": "^4.17.21",' in outcome.diff
    assert '"left-pad": "1.3.0"' in outcome.diff
    assert outcome.tests.outcome == ws.PASSED
    assert outcome.branch.startswith("athena/npm/lodash-4.17.21-")
    assert outcome.digest == ws.dry_run_digest(
        repository="github.com/acme/app", branch=outcome.branch, diff_sha256=outcome.diff_sha256
    )
    assert outcome.dry_run["action"] == ws.ACTION
    assert outcome.drafted_by == ws.DETERMINISTIC
    assert not any(work.iterdir())
    assert sandbox.ran("npm", "ci", "--ignore-scripts")


def test_the_fetch_steps_reach_only_the_registry_and_the_test_step_has_no_network(
    monkeypatch, work, npm_repo
):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    ws.prepare_workspace(target(LODASH))

    for prefix in (("npm", "install"), ("npm", "ci")):
        spec = sandbox.step(*prefix)
        assert spec.egress is not None
        assert spec.egress.purpose == ws.FETCH_PURPOSE
        assert [str(d) for d in spec.egress.destinations] == ["registry.npmjs.org:443"]
        assert spec.image == get_settings().node_image

    test = sandbox.step("npm", "test")
    assert test.egress is None
    assert test.network == NO_NETWORK
    assert test.image == get_settings().node_image
    clone = sandbox.step("clone")
    assert [str(d) for d in clone.egress.destinations] == ["github.com:443"]
    for spec in sandbox.steps(get_settings().git_image):
        if spec.command[0] != "clone":
            assert spec.egress is None


def test_the_evidence_records_each_sandbox_step(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    outcome = ws.prepare_workspace(target(LODASH))
    steps = [(e["step"], e["network"]) for e in outcome.evidence]
    assert steps == [
        ("lock", "egress"),
        ("status", "none"),
        ("diff", "none"),
        ("install", "egress"),
        ("test", "none"),
    ]


def test_extra_changes_fail_the_scope_check_and_skip_the_tests(monkeypatch, work, npm_repo):
    sandbox = npm_sandbox(
        monkeypatch, work, npm_repo, lock=npm_lock(extra={"README.md": "pwned\n"})
    )
    outcome = ws.prepare_workspace(target(LODASH))

    assert outcome.status == ws.BLOCKED
    assert not outcome.scope.ok
    assert "README.md changed but is not part of the upgrade" in outcome.scope.problems
    assert outcome.tests.outcome == ws.NOT_RUN
    assert outcome.digest is None
    assert not sandbox.ran("npm", "test")
    assert not sandbox.ran("npm", "ci")


def test_an_untracked_file_fails_the_scope_check(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo, lock=npm_lock(extra={"postinstall.sh": "x\n"}))
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.BLOCKED
    assert "postinstall.sh changed but is not part of the upgrade" in outcome.scope.problems


def test_a_lockfile_that_misses_the_fixed_version_fails_the_scope_check(
    monkeypatch, work, npm_repo
):
    npm_sandbox(monkeypatch, work, npm_repo, lock=npm_lock("4.17.20-patched"))
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.BLOCKED
    assert any("resolves lodash to 4.17.20-patched" in p for p in outcome.scope.problems)


def test_failing_tests_block_the_proposal(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo, test_exit=1)
    outcome = ws.prepare_workspace(target(LODASH))

    assert outcome.status == ws.BLOCKED
    assert outcome.tests.outcome == ws.TESTS_FAILED
    assert outcome.tests.exit_code == 1
    assert outcome.scope.ok
    assert outcome.digest is None
    assert outcome.dry_run is None


def test_timed_out_tests_block_the_proposal(monkeypatch, work, npm_repo):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    sandbox.on("npm", "test", handler=lambda s, w: SandboxResult(-1, "", "", timed_out=True))
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.BLOCKED
    assert outcome.tests.outcome == ws.TIMED_OUT


def test_a_project_without_tests_is_not_proposed(monkeypatch, work, tmp_path):
    package = {**NPM_PACKAGE, "scripts": {"test": 'echo "Error: no test specified" && exit 1'}}
    repo = make_repo(
        tmp_path / "fixture",
        {
            "package.json": json.dumps(package, indent=2) + "\n",
            "package-lock.json": json.dumps(_lock("4.17.20"), indent=2) + "\n",
        },
    )
    sandbox = npm_sandbox(monkeypatch, work, repo)
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.BLOCKED
    assert outcome.tests.outcome == ws.NO_TESTS
    assert not sandbox.ran("npm", "test")


def test_a_failed_dependency_fetch_blocks_the_proposal(monkeypatch, work, npm_repo):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    sandbox.on("npm", "ci", handler=lambda s, w: SandboxResult(1, "", "E404"))
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.BLOCKED
    assert outcome.tests.outcome == ws.NOT_RUN
    assert not sandbox.ran("npm", "test")


def test_python_requirements_pin_is_upgraded_and_tested_offline(monkeypatch, work, tmp_path):
    repo = make_repo(
        tmp_path / "fixture-py",
        {
            "requirements.txt": "flask==3.0.0\nrequests==2.31.0\n",
            "requirements-dev.txt": "pytest==8.3.0\n",
            "tests/test_app.py": "def test_ok():\n    assert True\n",
        },
    )
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("python", "-m", "pytest", handler=lambda s, w: ok("1 passed"))
    outcome = ws.prepare_workspace(target(REQUESTS))

    assert outcome.status == ws.PROPOSED, outcome.reason
    assert outcome.scope.changed == ("requirements.txt",)
    assert "-requests==2.31.0\n+requests==2.32.4" in outcome.diff
    pip = sandbox.step("python", "-m", "pip")
    assert pip.egress is not None
    assert sorted(str(d) for d in pip.egress.destinations) == [
        "files.pythonhosted.org:443",
        "pypi.org:443",
    ]
    assert pip.command[-4:] == ["-r", "requirements.txt", "-r", "requirements-dev.txt"]
    pytest_step = sandbox.step("python", "-m", "pytest")
    assert pytest_step.egress is None
    assert pytest_step.image == get_settings().python_image
    assert pytest_step.env["PYTHONPATH"].endswith("-deps/site:" + pytest_step.workdir)


def test_python_without_collected_tests_is_not_proposed(monkeypatch, work, tmp_path):
    repo = make_repo(tmp_path / "fixture-py", {"requirements.txt": "requests==2.31.0\n"})
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("python", "-m", "pytest", handler=lambda s, w: SandboxResult(5, "", ""))
    outcome = ws.prepare_workspace(target(REQUESTS))
    assert outcome.status == ws.BLOCKED
    assert outcome.tests.outcome == ws.NO_TESTS


GO_MOD = (
    "module example.com/app\n\ngo 1.27\n\nrequire (\n"
    "\tgithub.com/acme/lib v1.2.3\n\tgolang.org/x/net v0.30.0\n)\n"
)
GO_SUM = (
    "github.com/acme/lib v1.2.3 h1:aaa=\n"
    "golang.org/x/net v0.30.0 h1:bbb=\ngolang.org/x/net v0.30.0/go.mod h1:ccc=\n"
)


def go_list(spec, workdir):
    text = (workdir / "go.sum").read_text().replace("v0.30.0", "v0.33.0")
    (workdir / "go.sum").write_text(text)
    return ok()


def test_go_module_requirement_is_upgraded_with_its_checksums(monkeypatch, work, tmp_path):
    repo = make_repo(
        tmp_path / "fixture-go",
        {
            "go.mod": GO_MOD,
            "go.sum": GO_SUM,
            "main_test.go": "package main\n",
        },
    )
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("go", "list", handler=go_list)
    sandbox.on("go", "test", handler=lambda s, w: ok("ok  \texample.com/app\t0.01s\n"))
    outcome = ws.prepare_workspace(target(XNET))

    assert outcome.status == ws.PROPOSED, outcome.reason
    assert outcome.scope.changed == ("go.mod", "go.sum")
    assert "-\tgolang.org/x/net v0.30.0\n+\tgolang.org/x/net v0.33.0" in outcome.diff
    lock = sandbox.step("go", "list")
    assert sorted(str(d) for d in lock.egress.destinations) == [
        "proxy.golang.org:443",
        "sum.golang.org:443",
    ]
    test = sandbox.step("go", "test")
    assert test.egress is None
    assert test.env["GOPROXY"] == "off"
    assert test.image == get_settings().golang_image


def test_a_go_workspace_is_locked_alone_but_tested_as_a_workspace(monkeypatch, work, tmp_path):
    repo = make_repo(
        tmp_path / "fixture-go",
        {"go.work": "go 1.27\n\nuse ./app\n", "app/go.mod": GO_MOD, "app/go.sum": GO_SUM},
    )
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("go", "list", handler=go_list)
    sandbox.on("go", "test", handler=lambda s, w: ok("ok  \texample.com/app\t0.01s\n"))
    outcome = ws.prepare_workspace(target(XNET))

    assert outcome.status == ws.PROPOSED, outcome.reason
    assert sandbox.step("go", "list").env["GOWORK"] == "off"
    assert "GOWORK" not in sandbox.step("go", "test").env


def test_go_tests_with_no_test_files_are_not_proposed(monkeypatch, work, tmp_path):
    repo = make_repo(tmp_path / "fixture-go", {"go.mod": GO_MOD, "go.sum": GO_SUM})
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    sandbox.on("go", "list", handler=go_list)
    sandbox.on("go", "test", handler=lambda s, w: ok("?   \texample.com/app\t[no test files]\n"))
    outcome = ws.prepare_workspace(target(XNET))
    assert outcome.status == ws.BLOCKED
    assert outcome.tests.outcome == ws.NO_TESTS


def test_go_mod_drift_beyond_the_requirement_fails_the_scope_check(monkeypatch, work, tmp_path):
    repo = make_repo(tmp_path / "fixture-go", {"go.mod": GO_MOD, "go.sum": GO_SUM})
    sandbox = install(monkeypatch, FakeSandbox(work, repo))

    def drift(spec, workdir):
        go_list(spec, workdir)
        mod = workdir / "go.mod"
        mod.write_text(mod.read_text().replace("lib v1.2.3", "lib v1.4.0"))
        return ok()

    sandbox.on("go", "list", handler=drift)
    outcome = ws.prepare_workspace(target(XNET))
    assert outcome.status == ws.BLOCKED
    assert "go.mod differs from the planned upgrade of golang.org/x/net" in outcome.scope.problems


def test_digest_is_stable_across_runs_and_bound_to_branch(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    first = ws.prepare_workspace(target(LODASH))
    second = ws.prepare_workspace(target(LODASH))

    assert first.diff == second.diff
    assert first.diff_sha256 == second.diff_sha256
    assert first.digest == second.digest
    assert (
        ws.dry_run_digest(
            repository="github.com/acme/app", branch="other", diff_sha256=first.diff_sha256
        )
        != first.digest
    )
    assert (
        ws.dry_run_digest(
            repository="github.com/acme/other", branch=first.branch, diff_sha256=first.diff_sha256
        )
        != first.digest
    )


def test_digest_matches_the_executor_plan_digest():
    from athena_executor.runner import plan_digest

    plan = ws.dry_run_plan(repository="github.com/acme/app", branch="b", diff_sha256="0" * 64)
    assert ws.dry_run_digest(
        repository="github.com/acme/app", branch="b", diff_sha256="0" * 64
    ) == plan_digest(plan)
    assert set(plan) == {"action", "target", "branch", "diff_sha256"}


HEAD, OTHER_HEAD = "a" * 40, "b" * 40
FIXED_FILES = {
    "package.json": json.dumps({"dependencies": {"lodash": "^4.17.21"}}),
    "package-lock.json": json.dumps(_lock("4.17.21")),
}


class Forge:
    def __init__(self, prs, files: dict[str, dict[str, str]] | None = None, default="main"):
        self.prs = prs
        self.files = files or {}
        self.default = default
        self.asked: list[str] = []

    def open_pull_requests(self, repository):
        self.asked.append(repository)
        return self.prs

    def default_branch(self, repository):
        return self.default

    def read_file(self, repository, commit, path):
        return self.files.get(commit, {}).get(path)

    def path_kind(self, repository, commit, path):
        return kind_in(self.files.get(commit, {}), path)


def _pr(number, title, branch, *, base="main", head=HEAD, **kwargs) -> OpenPullRequest:
    return OpenPullRequest(
        number, title, branch, base_branch=base, head_commit=head, **kwargs
    )


RENOVATE = _pr(
    12,
    "Update dependency lodash to v4.17.21",
    "renovate/lodash-4.x",
    url="https://github.com/acme/app/pull/12",
    author="renovate[bot]",
)


def _toolchain_steps(sandbox: FakeSandbox) -> list[str]:
    return [s.command[0] for s in sandbox.specs if s.image == get_settings().node_image]


def test_an_equivalent_open_pr_is_linked_before_any_repository_code_runs(
    monkeypatch, work, npm_repo
):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    forge = Forge([RENOVATE], {HEAD: FIXED_FILES})
    outcome = ws.prepare_workspace(target(LODASH), forge=forge)

    assert outcome.status == ws.LINKED
    assert outcome.linked["number"] == 12
    assert outcome.linked["matched_by"] == "title"
    assert outcome.dedupe_checked
    assert forge.asked == ["github.com/acme/app"]
    assert _toolchain_steps(sandbox) == ["rm"]
    assert outcome.evidence[-1] == {
        "step": "dedupe",
        "outcome": "equivalent",
        "pull_request": 12,
        "commit": HEAD,
        "matched_by": "title",
        "files": ["package.json", "package-lock.json"],
        "reason": None,
    }


@pytest.mark.parametrize(
    ("files", "reason"),
    [
        ({}, "package.json is missing"),
        (
            {**FIXED_FILES, "package.json": json.dumps(NPM_PACKAGE)},
            "package.json does not hold lodash to 4.17.21 or later",
        ),
        (
            {**FIXED_FILES, "package-lock.json": json.dumps(_lock("4.17.20"))},
            "package-lock.json does not hold lodash to 4.17.21 or later",
        ),
        ({**FIXED_FILES, "package.json": "{}"}, "package.json does not pin lodash"),
        (
            {**FIXED_FILES, "package.json": json.dumps({"dependencies": {"lodash": "*"}})},
            "package.json does not hold lodash to 4.17.21 or later",
        ),
    ],
)
def test_a_pr_that_only_claims_the_fix_is_not_linked(monkeypatch, work, npm_repo, files, reason):
    npm_sandbox(monkeypatch, work, npm_repo)
    outcome = ws.prepare_workspace(target(LODASH), forge=Forge([RENOVATE], {HEAD: files}))

    assert outcome.status == ws.PROPOSED
    [checked] = [e for e in outcome.evidence if e.get("pull_request") == 12]
    assert (checked["outcome"], checked["reason"]) == ("different", reason)


def test_a_fix_for_another_base_branch_is_not_linked(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    backport = _pr(12, RENOVATE.title, RENOVATE.head_branch, base="release-1")
    forge = Forge([backport], {HEAD: FIXED_FILES})
    assert ws.prepare_workspace(target(LODASH), forge=forge).status == ws.PROPOSED

    unset = dataclasses.replace(target(LODASH), base_branch=None)
    assert ws.prepare_workspace(unset, forge=forge).status == ws.PROPOSED
    forge.default = "release-1"
    assert ws.prepare_workspace(unset, forge=forge).status == ws.LINKED


def test_two_projects_in_one_repository_each_get_their_own_pull_request(
    monkeypatch, work, tmp_path
):
    files = {
        f"apps/{app}/{name}": content
        for app in ("one", "two")
        for name, content in (
            ("package.json", json.dumps(NPM_PACKAGE, indent=2) + "\n"),
            ("package-lock.json", json.dumps(_lock("4.17.20"), indent=2) + "\n"),
        )
    }
    npm_sandbox(monkeypatch, work, make_repo(tmp_path / "monorepo", files))
    one = target(LODASH, hint="apps/one/package-lock.json")
    two = target(LODASH, hint="apps/two/package-lock.json")

    first = ws.prepare_workspace(one, forge=Forge([]))
    assert first.status == ws.PROPOSED, first.reason
    fixed_one = files | {f"apps/one/{name}": text for name, text in FIXED_FILES.items()}
    pull = _pr(1, ws.pull_request_title(LODASH), first.branch)
    forge = Forge([pull], {HEAD: fixed_one})

    second = ws.prepare_workspace(two, forge=forge)
    assert second.status == ws.PROPOSED, second.reason
    assert second.branch != first.branch
    assert second.scope.changed == ("apps/two/package-lock.json", "apps/two/package.json")

    again = ws.prepare_workspace(one, forge=forge)
    assert again.status == ws.LINKED
    assert (again.linked["number"], again.linked["matched_by"]) == (1, "branch")

    misnamed = Forge([_pr(1, "x", second.branch)], {HEAD: fixed_one})
    assert ws.prepare_workspace(two, forge=misnamed).status == ws.PROPOSED

    both = Forge(
        [pull, _pr(2, RENOVATE.title, "renovate/all", head=OTHER_HEAD)],
        {
            HEAD: fixed_one,
            OTHER_HEAD: fixed_one
            | {f"apps/two/{name}": text for name, text in FIXED_FILES.items()},
        },
    )
    linked = ws.prepare_workspace(two, forge=both)
    assert (linked.status, linked.linked["number"]) == (ws.LINKED, 2)


def test_an_unreadable_pull_request_is_not_linked_and_leaves_dedupe_unchecked(
    monkeypatch, work, npm_repo
):
    from athena.remediation.dedupe import ForgeUnavailable

    npm_sandbox(monkeypatch, work, npm_repo)
    forge = Forge([RENOVATE])

    def refuse(*_args):
        raise ForgeUnavailable("api.github.com answered 403")

    forge.read_file = refuse
    outcome = ws.prepare_workspace(target(LODASH), forge=forge)
    assert outcome.status == ws.PROPOSED
    assert outcome.dedupe_checked is False
    assert {
        "step": "dedupe", "outcome": "unchecked", "reason": "api.github.com answered 403"
    } in outcome.evidence


@pytest.mark.parametrize(
    ("vendor", "outcome"), [({}, "equivalent"), ({"vendor/a/a.go": "package a\n"}, "different")]
)
def test_an_open_pr_that_drops_the_vendored_module_list_is_not_linked(vendor, outcome):
    xnet = Upgrade("golang", "golang.org/x/net", "0.30.0", "0.33.0")
    before = "module example.com/a\n\ngo 1.27\n\nrequire golang.org/x/net v0.30.0\n"
    after = before.replace("v0.30.0", "v0.33.0")
    plan = EditPlan(xnet, ".", (ManifestEdit("go.mod", before, after),))
    pull = _pr(3, "Update module golang.org/x/net to v0.33.0", "renovate/net")
    other = {OTHER_HEAD: {"go.mod": after, "vendor/b/b.go": "package b\n"}}
    seen = SimpleNamespace(branch="athena/x", evidence=[])
    match = ws._equivalent(
        Forge([pull], {HEAD: {"go.mod": after, **vendor}, **other}),
        [pull], target(xnet), seen, plan, "main",
    )
    assert (match is not None) == (outcome == "equivalent")
    assert [step["outcome"] for step in seen.evidence] == [outcome]


def test_an_open_pr_with_the_same_diff_is_linked_after_the_checks(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    reference = ws.prepare_workspace(target(LODASH))
    forge = Forge([_pr(4, "Group: weekly", "renovate/all", diff_sha256=reference.diff_sha256)])
    outcome = ws.prepare_workspace(target(LODASH), forge=forge)

    assert outcome.status == ws.LINKED
    assert outcome.linked["matched_by"] == "diff"
    assert outcome.digest == reference.digest


def test_an_unrelated_open_pr_does_not_stop_the_proposal(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    forge = Forge([_pr(5, "Update dependency lodash to v4.17.20", "renovate/x")])
    outcome = ws.prepare_workspace(target(LODASH), forge=forge)
    assert outcome.status == ws.PROPOSED
    assert outcome.dedupe_checked


def test_without_a_forge_dedupe_is_recorded_as_unchecked(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    assert ws.prepare_workspace(target(LODASH)).dedupe_checked is False


def test_a_suggested_edit_must_pass_the_same_checks(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    before = (npm_repo / "package.json").read_text()
    sloppy = before.replace('"^4.17.20"', '"^4.17.21"').replace('"1.3.0"', '"1.3.1"')
    outcome = ws.prepare_workspace(
        target(LODASH), suggestion=[ManifestEdit("package.json", before, sloppy)]
    )
    assert outcome.status == ws.BLOCKED
    assert outcome.drafted_by == ws.SUGGESTED
    assert "package.json differs from the planned upgrade of lodash" in outcome.scope.problems


def test_a_suggested_edit_equal_to_the_plan_is_proposed(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    before = (npm_repo / "package.json").read_text()
    exact = before.replace('"^4.17.20"', '"^4.17.21"')
    outcome = ws.prepare_workspace(
        target(LODASH), suggestion=[ManifestEdit("package.json", before, exact)]
    )
    assert outcome.status == ws.PROPOSED
    assert outcome.drafted_by == ws.SUGGESTED


def test_an_unplannable_repository_is_blocked_and_cleaned_up(monkeypatch, work, tmp_path):
    repo = make_repo(tmp_path / "fixture", {"package.json": json.dumps({"name": "x"})})
    sandbox = install(monkeypatch, FakeSandbox(work, repo))
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.BLOCKED
    assert "declares lodash directly" in outcome.reason
    assert sandbox.ran("rm", "-rf")
    assert not any(work.iterdir())


def test_a_failed_clone_is_reported_as_failed(monkeypatch, work, tmp_path):
    sandbox = install(monkeypatch, FakeSandbox(work, tmp_path / "missing"))
    outcome = ws.prepare_workspace(target(LODASH))
    assert outcome.status == ws.FAILED
    assert "Clone failed" in outcome.reason
    assert sandbox.ran("clone")


def test_branch_names_are_safe_git_refs_scoped_to_one_project_and_base():
    assert ws.branch_stem(XNET) == "athena/golang/golang.org-x-net-0.33.0"
    scoped = Upgrade("npm", "@scope/pkg", "1", "2.0.0")
    assert ws.branch_stem(scoped) == "athena/npm/scope-pkg-2.0.0"

    def named(base, *manifests):
        return ws.branch_name(scoped, base=base, manifests=manifests)

    assert re.fullmatch(r"athena/npm/scope-pkg-2\.0\.0-[0-9a-f]{10}", named("main", "a", "b"))
    assert named("main", "a", "b") == named("main", "b", "a")
    assert len({named("main", "a"), named("main", "b"), named("dev", "a"), named(None, "a")}) == 4


def test_an_unreachable_forge_leaves_dedupe_unchecked_and_says_why(monkeypatch, work, npm_repo):
    from athena.remediation.dedupe import ForgeUnavailable

    npm_sandbox(monkeypatch, work, npm_repo)

    class Down:
        def open_pull_requests(self, repository):
            raise ForgeUnavailable("api.github.com answered 503")

    outcome = ws.prepare_workspace(target(LODASH), forge=Down())
    assert outcome.status == ws.PROPOSED
    assert outcome.dedupe_checked is False
    assert {"step": "dedupe", "outcome": "unchecked", "reason": "api.github.com answered 503"} in (
        outcome.evidence
    )


def test_a_reachable_forge_records_the_checked_dedupe(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    outcome = ws.prepare_workspace(target(LODASH), forge=Forge([]))
    assert outcome.dedupe_checked is True
    assert outcome.evidence[0] == {"step": "dedupe", "outcome": "checked", "open_pull_requests": 0}


def test_pull_request_text_names_the_upgrade_in_a_dedupe_readable_title():
    from athena.remediation.dedupe import title_target

    title = ws.pull_request_title(LODASH)
    assert title_target(title) == LODASH.to_version
    assert LODASH.package in title
    assert "finding `f-1`" in ws.pull_request_body(LODASH, "f-1")


def _job_only(spec: SandboxSpec) -> str:
    """The one job directory a sandbox sees; fails if it sees anything else on the volume."""
    directories = {m.subpath for m in spec.mounts}
    assert None not in directories, f"{spec.command} mounts the whole work volume"
    for mount in spec.mounts:
        assert mount.target == f"/work/{mount.subpath}"
    [checkout] = {d.removesuffix("-deps") for d in directories}
    return checkout


def test_steps_that_run_after_repository_code_see_only_their_own_job(monkeypatch, work, npm_repo):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    outcomes = [ws.prepare_workspace(target(LODASH)) for _ in range(2)]
    assert [o.status for o in outcomes] == [ws.PROPOSED] * 2

    steps = [
        s
        for s in sandbox.specs
        if s.command[0] not in ("clone", "rm") and s.command[-2:] != ["rev-parse", "HEAD"]
    ]
    assert {s.command[0] for s in steps} == {"npm", "--no-optional-locks"}
    assert len({_job_only(s) for s in steps}) == 2


def _docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        ["docker", *args],  # noqa: S607
        capture_output=True, text=True, timeout=120, check=False,
    )


@pytest.fixture
def sandbox_image():
    """The pinned toolchain image, or a local Python image: the mounts are what is under test."""
    if shutil.which("docker") is None:
        pytest.skip("needs Docker")
    pinned = get_settings().python_image
    if os.environ.get("CI"):
        _docker("pull", "--quiet", pinned)
    for image in (pinned, "python:3.12-slim", "python:3.12-alpine"):
        if _docker("image", "inspect", image).returncode == 0:
            return image
    pytest.skip("needs a local Python image")


@pytest.fixture
def job_volume(sandbox_image):
    version = _docker("version", "--format", "{{.Server.Version}}").stdout.split(".")[0]
    if not version.isdigit() or int(version) < 26:
        pytest.skip("volume-subpath needs Docker Engine 26")
    name = f"athena-test-{uuid.uuid4().hex[:12]}"
    assert _docker("volume", "create", name).returncode == 0
    yield name
    _docker("volume", "rm", "-f", name)


def test_concurrent_jobs_cannot_read_or_write_a_sibling_workspace(
    job_volume, sandbox_image, monkeypatch
):
    settings = get_settings().model_copy(
        update={"work_volume": job_volume, "python_image": sandbox_image}
    )
    monkeypatch.setattr(ws, "run_sandboxed", run_locally)
    jobs = [f"checkout-{uuid.uuid4().hex[:12]}" for _ in range(2)]
    seed = "; ".join(
        f"mkdir -p /work/{j} /work/{j}-deps && echo {j} > /work/{j}/secret" for j in jobs
    )
    seeded = _docker(
        "run", "--rm", "-v", f"{job_volume}:/work", settings.python_image,
        "sh", "-c", f"{seed}; chown -R 10001:10001 /work",
    )
    assert seeded.returncode == 0, seeded.stderr

    attack = """
import os, pathlib, time
own, sibling = os.environ["OWN"], os.environ["SIBLING"]
(pathlib.Path("/work") / own / "ready").write_text("up")
(pathlib.Path("/work") / f"{own}-deps" / "cache").write_text("mine")
time.sleep(1.5)
print("sees", sorted(os.listdir("/work")) == sorted([own, f"{own}-deps"]))
for path in (f"/work/{sibling}", f"/work/{sibling}-deps", f"/work/{own}/../{sibling}"):
    try:
        os.makedirs(path, exist_ok=True)
        (pathlib.Path(path) / "secret").write_text("poisoned")
        print("wrote", path)
    except OSError as exc:
        print("refused", type(exc).__name__)
print("own", (pathlib.Path("/work") / own / "secret").read_text().strip() == own)
"""

    def run(own: str, sibling: str) -> SandboxResult:
        outcome = ws.WorkspaceOutcome(status=ws.FAILED, branch="b")
        workspace = ws._Workspace(target(REQUESTS), outcome, settings)
        workspace.checkout = own
        plan = SimpleNamespace(project_dir=".")
        return workspace.toolchain(
            "test", plan, ["python", "-c", attack], fetch=False,
            extra_env={"OWN": own, "SIBLING": sibling},
        )

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(run, jobs, reversed(jobs)))
    for result in results:
        assert result.ok, result.stderr
        assert result.stdout.splitlines() == [
            "sees True", *["refused OSError"] * 3, "own True"
        ]
    check = _docker(
        "run", "--rm", "-v", f"{job_volume}:/work:ro", settings.python_image,
        "sh", "-c", "ls /work; cat /work/*/secret",
    )
    assert "poisoned" not in check.stdout
    assert sorted(check.stdout.split()) == sorted([*jobs, *(f"{j}-deps" for j in jobs), *jobs])


def test_a_missing_job_directory_stops_the_sandbox_from_starting(job_volume, sandbox_image):
    absent = "checkout-0123456789ab"
    result = run_locally(
        SandboxSpec(
            image=sandbox_image,
            command=["python", "-c", "print('ran')"],
            mounts=[Mount(job_volume, f"/work/{absent}", read_only=False, subpath=absent)],
        )
    )
    assert not result.ok
    assert "ran" not in result.stdout
