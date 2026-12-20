from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import uuid
from collections.abc import Callable

import pytest

from athena.config import get_settings
from athena.remediation import workspace as ws
from athena.remediation.dedupe import OpenPullRequest
from athena.remediation.upgrade import ManifestEdit, Upgrade
from athena.scanners import git as git_scanner
from athena.scanners.sandbox import NO_NETWORK, SandboxResult, SandboxSpec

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
    assert outcome.branch == "athena/npm/lodash-4.17.21"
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


class Forge:
    def __init__(self, prs):
        self.prs = prs
        self.asked: list[str] = []

    def open_pull_requests(self, repository):
        self.asked.append(repository)
        return self.prs


def test_an_equivalent_open_pr_is_linked_without_opening_a_workspace(monkeypatch, work, npm_repo):
    sandbox = npm_sandbox(monkeypatch, work, npm_repo)
    forge = Forge(
        [
            OpenPullRequest(
                12,
                "Update dependency lodash to v4.17.21",
                "renovate/lodash-4.x",
                url="https://github.com/acme/app/pull/12",
                author="renovate[bot]",
            ),
        ]
    )
    outcome = ws.prepare_workspace(target(LODASH), forge=forge)

    assert outcome.status == ws.LINKED
    assert outcome.linked["number"] == 12
    assert outcome.linked["matched_by"] == "title"
    assert outcome.dedupe_checked
    assert forge.asked == ["github.com/acme/app"]
    assert sandbox.specs == []


def test_an_open_pr_with_the_same_diff_is_linked_after_the_checks(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    reference = ws.prepare_workspace(target(LODASH))
    forge = Forge(
        [OpenPullRequest(4, "Group: weekly", "renovate/all", diff_sha256=reference.diff_sha256)]
    )
    outcome = ws.prepare_workspace(target(LODASH), forge=forge)

    assert outcome.status == ws.LINKED
    assert outcome.linked["matched_by"] == "diff"
    assert outcome.digest == reference.digest


def test_an_unrelated_open_pr_does_not_stop_the_proposal(monkeypatch, work, npm_repo):
    npm_sandbox(monkeypatch, work, npm_repo)
    forge = Forge([OpenPullRequest(5, "Update dependency lodash to v4.17.20", "renovate/x")])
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


def test_branch_names_are_safe_git_refs():
    assert ws.branch_name(XNET) == "athena/golang/golang.org-x-net-0.33.0"
    assert ws.branch_name(Upgrade("npm", "@scope/pkg", "1", "2.0.0")) == (
        "athena/npm/scope-pkg-2.0.0"
    )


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
