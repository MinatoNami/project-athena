from __future__ import annotations

import contextlib
import types
import uuid

import pytest
from sqlalchemy import select

from athena.db.models import Asset, CodeFinding, Finding, ScanRun
from athena.queue import UNCLAIMED
from athena.scanners import git
from athena.scanners.git import CheckoutError
from athena.scanners.sandbox import SandboxResult
from athena.supplychain import wfx

SHA = "a" * 40
WORKFLOW = b"on: push\njobs: {}\n"


def _heads(*names: str) -> str:
    return "".join(f"{SHA}\trefs/heads/{name}\n" for name in names)


def test_ls_remote_output_becomes_branch_names():
    heads = wfx.parse_heads(_heads("main", "chore/ab12cd34") + "\n")
    assert heads.branches == [(SHA, "main"), (SHA, "chore/ab12cd34")]
    assert heads.complete


def test_a_line_that_is_not_a_head_is_malformed_not_ignored():
    heads = wfx.parse_heads(f"{SHA}\trefs/tags/v1\nnot a line\n{SHA}\trefs/heads/\n")
    assert heads.branches == [] and heads.malformed == 3 and not heads.complete


def test_too_many_heads_is_truncated(monkeypatch):
    monkeypatch.setattr(wfx, "MAX_HEADS", 2)
    heads = wfx.parse_heads(_heads("a", "b", "c"))
    assert len(heads.branches) == 2 and heads.truncated and not heads.complete


@pytest.mark.parametrize(
    ("name", "severity"),
    [
        ("wfx-docs", "high"),
        ("chore/ab12cd34", "medium"),
        ("ci-check-1234", "medium"),
        ("chore/update-deps", None),
        ("chore/AB12CD34", None),
        ("chore/ab12cd345", None),
        ("feature/wfx-docs", None),
        ("wfx-docs-2", None),
        ("ci-check-123", None),
        ("main", None),
    ],
)
def test_branch_names_match_the_campaigns_shapes_only(name, severity):
    rule = wfx.branch_rule(name)
    assert (rule.severity if rule else None) == severity


def test_a_branch_observation_carries_its_provenance_and_escapes_the_name():
    [obs] = wfx.branches(wfx.parse_heads(_heads("wfx-docs", "main")))
    assert obs.kind == "supply-chain" and obs.rule_id == "wfx-branch" and obs.severity == "high"
    assert obs.path == "refs/heads/wfx-docs"
    assert obs.detail["observed_via"] == "git ls-remote --heads"
    assert obs.detail["branch_commit"] == SHA
    assert obs.detail["campaign"].startswith("wfx-loot")
    assert any("stepsecurity" in s for s in obs.detail["sources"])


def _tree(tmp_path, files: dict[str, bytes]):
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return tmp_path


def test_only_top_level_workflow_yaml_files_are_hashed(tmp_path):
    root = _tree(
        tmp_path,
        {
            ".github/workflows/ci.yml": WORKFLOW,
            ".github/workflows/release.yaml": WORKFLOW,
            ".github/workflows/README.md": b"x",
            ".github/workflows/nested/x.yml": WORKFLOW,
        },
    )
    snapshot = wfx.workflow_snapshot(root)
    assert set(snapshot.files) == {".github/workflows/ci.yml", ".github/workflows/release.yaml"}
    assert snapshot.complete


def test_a_symlinked_or_oversized_workflow_is_unread(tmp_path, monkeypatch):
    root = _tree(tmp_path, {".github/workflows/big.yml": b"x" * 20, "target.yml": WORKFLOW})
    (root / ".github/workflows/link.yml").symlink_to(root / "target.yml")
    monkeypatch.setattr(wfx, "MAX_WORKFLOW_BYTES", 10)
    snapshot = wfx.workflow_snapshot(root)
    assert snapshot.files == {}
    assert sorted(snapshot.unread) == [".github/workflows/big.yml", ".github/workflows/link.yml"]
    assert not snapshot.complete


def test_a_repository_without_workflows_is_complete_and_empty(tmp_path):
    snapshot = wfx.workflow_snapshot(tmp_path)
    assert snapshot.files == {} and snapshot.complete


def test_added_modified_and_removed_workflows_are_each_a_change():
    found = wfx.workflow_changes(
        {"w/a.yml": "1", "w/b.yml": "2", "w/c.yml": "9"},
        {"w/b.yml": "2", "w/c.yml": "3", "w/d.yml": "4"},
        commit="new",
        previous_commit="old",
    )
    assert {(o.path, o.detail["change"]) for o in found} == {
        ("w/a.yml", "added"),
        ("w/c.yml", "modified"),
        ("w/d.yml", "removed"),
    }
    modified = next(o for o in found if o.path == "w/c.yml")
    assert modified.detail["previous_sha256"] == "3" and modified.detail["sha256"] == "9"
    assert modified.detail["previous_commit"] == "old" and modified.severity == "medium"


def test_a_workflow_named_like_the_stealer_is_high_whatever_the_baseline():
    [obs] = wfx.workflow_names(
        {".github/workflows/build-audit-a1b2c3.yml": "h", ".github/workflows/ci.yml": "h"},
        commit="c",
    )
    assert obs.rule_id == "wfx-workflow-name" and obs.severity == "high"


def test_the_probe_file_is_flagged(tmp_path):
    assert wfx.probe_file(tmp_path, commit="c") == []
    _tree(tmp_path, {"docs/wfx-audit.md": b"notes"})
    [obs] = wfx.probe_file(tmp_path, commit="c")
    assert obs.rule_id == "wfx-probe-file" and obs.path == "docs/wfx-audit.md"


def test_branch_listing_runs_in_the_pinned_git_image_behind_its_own_egress(monkeypatch):
    seen = []

    def capture(spec):
        seen.append(spec)
        return SandboxResult(exit_code=0, stdout=_heads("main"), stderr="")

    monkeypatch.setattr(git, "run_sandboxed", capture)
    assert git.remote_heads("https://example.com/acme/app.git") == _heads("main")
    [spec] = seen
    assert spec.command == ["ls-remote", "--heads", "--", "https://example.com/acme/app.git"]
    assert spec.egress.purpose == "git.ls-remote" and spec.mounts == []


def test_branch_listing_refuses_an_unsafe_url_and_reports_a_failure(monkeypatch):
    with pytest.raises(CheckoutError):
        git.remote_heads("ext::sh -c id")
    monkeypatch.setattr(
        git, "run_sandboxed", lambda spec: SandboxResult(exit_code=128, stdout="", stderr="denied")
    )
    with pytest.raises(CheckoutError, match="denied"):
        git.remote_heads("https://example.com/acme/app.git")


@pytest.fixture
def repo(tmp_path, session, monkeypatch):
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

    state = types.SimpleNamespace(heads=_heads("main"), fail=False)

    def heads(url):
        if state.fail:
            raise CheckoutError("Listing branches failed (128): denied")
        return state.heads

    monkeypatch.setattr(repository, "session_scope", scope)
    monkeypatch.setattr(repository, "publish", lambda *_a, **_k: None)
    monkeypatch.setattr(repository, "remote_heads", heads)
    monkeypatch.setattr(
        repository, "get_settings", lambda: types.SimpleNamespace(work_dir=str(tmp_path))
    )
    tree = tmp_path / "checkout-0123456789ab"
    (tree / ".github/workflows").mkdir(parents=True)
    (tree / ".github/workflows/ci.yml").write_bytes(WORKFLOW)
    state.repository, state.asset, state.tree = repository, asset, tree
    return state


def _scan(state, commit: str, ref: str | None = "main") -> None:
    state.repository._scan_supply_chain(
        str(state.asset.id),
        state.tree.name,
        url="https://example.com/acme/api.git",
        ref=ref,
        commit=commit,
    )


def _open(session, asset) -> dict[str, CodeFinding]:
    rows = session.execute(
        select(CodeFinding).where(
            CodeFinding.asset_id == asset.id,
            CodeFinding.kind == "supply-chain",
            CodeFinding.resolved_at.is_(None),
        )
    ).scalars()
    return {f.rule_id: f for f in rows}


def _run(session, asset) -> ScanRun:
    return (
        session.execute(
            select(ScanRun)
            .where(ScanRun.asset_id == asset.id, ScanRun.kind == "supply-chain")
            .order_by(ScanRun.finished_at.desc())
        )
        .scalars()
        .first()
    )


@pytest.mark.usefixtures("engine")
def test_the_first_scan_records_a_baseline_and_raises_nothing(session, repo):
    _scan(repo, "1" * 40)
    assert _open(session, repo.asset) == {}
    run = _run(session, repo.asset)
    assert run.status == "succeeded" and run.stats["workflow_baseline"] == "recorded"
    baseline = repo.asset.attributes["workflow_files"]
    assert baseline["ref"] == "main" and baseline["commit"] == "1" * 40
    assert list(baseline["files"]) == [".github/workflows/ci.yml"]


@pytest.mark.usefixtures("engine")
def test_a_changed_workflow_is_raised_then_resolves_when_unchanged(session, repo):
    _scan(repo, "1" * 40)
    (repo.tree / ".github/workflows/ci.yml").write_bytes(WORKFLOW + b"# exfil\n")
    _scan(repo, "2" * 40)
    finding = _open(session, repo.asset)["wfx-workflow-changed"]
    assert finding.detail["change"] == "modified"
    assert finding.detail["previous_commit"] == "1" * 40
    stored = session.execute(
        select(Finding).where(Finding.asset_id == repo.asset.id, Finding.kind == "misconfiguration")
    ).scalar_one()
    assert stored.detail["code"]["scan_kind"] == "supply-chain"

    _scan(repo, "2" * 40)
    assert _open(session, repo.asset) == {}


@pytest.mark.usefixtures("engine")
def test_a_new_default_branch_rebaselines_instead_of_comparing(session, repo):
    _scan(repo, "1" * 40, ref="main")
    (repo.tree / ".github/workflows/ci.yml").write_bytes(b"other")
    _scan(repo, "2" * 40, ref="trunk")
    assert _open(session, repo.asset) == {}
    assert _run(session, repo.asset).stats["workflow_baseline"] == "recorded"


@pytest.mark.usefixtures("engine")
def test_campaign_branches_are_raised_and_a_failed_listing_never_clears_them(session, repo):
    repo.heads = _heads("main", "wfx-docs")
    _scan(repo, "1" * 40)
    assert _open(session, repo.asset)["wfx-branch"].severity == "high"

    repo.fail = True
    _scan(repo, "1" * 40)
    run = _run(session, repo.asset)
    assert run.status == "partial" and "branches not listed" in run.error
    assert "wfx-branch" in _open(session, repo.asset)

    repo.fail, repo.heads = False, _heads("main")
    _scan(repo, "1" * 40)
    assert _open(session, repo.asset) == {}


@pytest.mark.usefixtures("engine")
def test_an_unreadable_workflow_keeps_the_last_complete_baseline(session, repo):
    _scan(repo, "1" * 40)
    (repo.tree / ".github/workflows/ci.yml").unlink()
    (repo.tree / ".github/workflows/ci.yml").symlink_to(repo.tree / "elsewhere.yml")
    _scan(repo, "2" * 40)
    assert _run(session, repo.asset).status == "partial"
    assert repo.asset.attributes["workflow_files"]["commit"] == "1" * 40


@pytest.mark.usefixtures("engine")
def test_a_stealer_workflow_and_probe_file_are_raised_on_the_first_scan(session, repo):
    (repo.tree / ".github/workflows/build-audit-x9y8z7.yml").write_bytes(WORKFLOW)
    (repo.tree / "docs").mkdir()
    (repo.tree / "docs/wfx-audit.md").write_bytes(b"notes")
    _scan(repo, "1" * 40)
    assert set(_open(session, repo.asset)) == {"wfx-workflow-name", "wfx-probe-file"}


@pytest.mark.usefixtures("engine")
def test_a_repository_scan_runs_the_supply_chain_rules(session, monkeypatch, tmp_path):
    from athena.workers import repository

    calls = []
    monkeypatch.setattr(repository, "_scan_code", lambda *a, **k: None)
    monkeypatch.setattr(repository, "_scan_supply_chain", lambda *a, **k: calls.append(k))
    monkeypatch.setattr(repository, "clone", lambda url, **_: ("checkout-1", "a" * 40))
    monkeypatch.setattr(repository, "remove_checkout", lambda *_, **__: None)
    monkeypatch.setattr(
        repository,
        "get_settings",
        lambda: types.SimpleNamespace(
            work_volume="v", work_dir=str(tmp_path), code_scans_enabled=True,
            reachability_scans_enabled=False,
        ),
    )

    @contextlib.contextmanager
    def scope():
        yield session
        session.flush()

    monkeypatch.setattr(repository, "session_scope", scope)
    monkeypatch.setattr(
        repository.syft,
        "scan_directory",
        lambda *_, **__: (types.SimpleNamespace(ok=True, json=lambda: {}), "1.0.0"),
    )
    monkeypatch.setattr(repository.syft, "parse", lambda _: ([], [], []))
    monkeypatch.setattr(repository.manifests, "declarations", lambda _: [])
    monkeypatch.setattr(repository.manifests, "gaps", lambda *_: [])
    asset = Asset(
        kind="repository",
        identity_key=f"r-{uuid.uuid4().hex}",
        display_name="acme/api",
        attributes={"clone_url": "https://example.com/acme/api.git", "default_branch": "main"},
    )
    session.add(asset)
    session.flush()
    repository.scan_repository({"asset_id": str(asset.id)})
    assert calls == [
        {
            "url": "https://example.com/acme/api.git", "ref": "main", "commit": "a" * 40,
            "claim": UNCLAIMED,
        }
    ]
