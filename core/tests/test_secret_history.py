from __future__ import annotations

import json
import types
import uuid

import pytest

from athena.scanners import git, secrets
from athena.scanners.sandbox import SandboxResult

CHECKOUT = "checkout-0123456789ab"


def _key(seed: str) -> str:
    body = (seed * 100)[:93]
    return f"sk-ant-api03-{body}AA"


def _hit(secret: str, *, path: str, commit: str = "", date: str = "", line: int = 3) -> dict:
    return {
        "RuleID": "anthropic-api-key",
        "Description": "Identified an Anthropic API Key",
        "StartLine": line,
        "EndLine": line,
        "StartColumn": 9,
        "Match": f'KEY = "{secret}"',
        "Secret": secret,
        "File": path if commit else f"/scan/{CHECKOUT}/{path}",
        "Commit": commit,
        "Entropy": 5.1,
        "Author": "Some Developer",
        "Email": "dev@example.invalid",
        "Date": date,
        "Message": "add config",
        "Tags": ["ai-provider"],
    }


def _blob(observations) -> str:
    return json.dumps([o.__dict__ for o in observations], default=str)


def test_working_tree_hits_carry_a_hash_and_preview_but_never_the_value():
    key = _key("Ab3")
    [obs] = secrets.parse(json.dumps([_hit(key, path="app/.env")]), checkout=CHECKOUT)
    assert obs.detail["in_history"] is False
    assert obs.detail["secret_hash"] == secrets.secret_hash(key)
    assert obs.detail["preview"] == f"{key[:4]}… ({len(key)} chars)"
    assert key not in _blob([obs]) and key[4:20] not in _blob([obs])


def test_a_history_only_hit_carries_commit_author_time_and_path():
    current, old = _key("Cd4"), _key("Ef5")
    tree = secrets.parse(json.dumps([_hit(current, path="app/.env")]), checkout=CHECKOUT)
    history = json.dumps(
        [
            _hit(current, path="app/.env", commit="c" * 40, date="2026-03-01T10:00:00Z"),
            _hit(old, path="deploy/old.env", commit="b" * 40, date="2026-02-01T09:00:00Z"),
        ]
    )
    [found] = secrets.parse_history(history, checkout=CHECKOUT, working_tree=tree)
    assert found.kind == "secret" and found.rule_id == "anthropic-api-key"
    assert found.path == "deploy/old.env" and found.line == 3
    assert found.detail["in_history"] is True
    assert found.detail["commit"] == "b" * 40
    assert found.detail["author_time"] == "2026-02-01T09:00:00Z"
    assert found.detail["secret_hash"] == secrets.secret_hash(old)
    assert "(in git history)" in found.title
    blob = _blob([found])
    assert old not in blob and "dev@example.invalid" not in blob and "Some Developer" not in blob


def test_a_secret_moved_between_files_is_still_deduplicated_against_the_tree():
    key = _key("Gh6")
    tree = secrets.parse(json.dumps([_hit(key, path="new/place.env")]), checkout=CHECKOUT)
    history = json.dumps([_hit(key, path="old/place.env", commit="a" * 40, date="2026-01-01")])
    assert secrets.parse_history(history, checkout=CHECKOUT, working_tree=tree) == []


def test_redacted_reports_fall_back_to_rule_path_and_entropy_for_deduplication():
    tree_hit = {**_hit("x", path="app/.env"), "Secret": "REDACTED", "Match": "REDACTED"}
    tree = secrets.parse(json.dumps([tree_hit]), checkout=CHECKOUT)
    history_hit = {**_hit("x", path="app/.env", commit="a" * 40), "Secret": "REDACTED"}
    assert (
        secrets.parse_history(json.dumps([history_hit]), checkout=CHECKOUT, working_tree=tree) == []
    )


def test_a_replaced_secret_of_equal_entropy_in_the_same_file_is_still_reported():
    current, old = _key("Ab1"), _key("bA1")
    tree = secrets.parse(json.dumps([_hit(current, path="app/.env")]), checkout=CHECKOUT)
    history = [
        _hit(current, path="app/.env", commit="c" * 40, date="2026-03-01T10:00:00Z"),
        _hit(old, path="app/.env", commit="b" * 40, date="2026-02-01T10:00:00Z"),
    ]
    [found] = secrets.parse_history(json.dumps(history), checkout=CHECKOUT, working_tree=tree)
    assert found.detail["secret_hash"] == secrets.secret_hash(old)


@pytest.mark.parametrize("redacted", ["tree", "history"])
def test_a_report_with_one_redacted_side_falls_back_to_the_loose_match(redacted):
    key = _key("Rs5")
    tree_hit = _hit(key, path="app/.env")
    history_hit = _hit(key, path="app/.env", commit="a" * 40)
    (tree_hit if redacted == "tree" else history_hit)["Secret"] = "REDACTED"  # noqa: S105
    tree = secrets.parse(json.dumps([tree_hit]), checkout=CHECKOUT)
    history = json.dumps([history_hit])
    assert secrets.parse_history(history, checkout=CHECKOUT, working_tree=tree) == []


def test_two_secrets_first_exposed_in_one_commit_file_and_entropy_are_two_findings():
    first, second = _key("Ab1"), _key("bA1")
    hits = [_hit(k, path="app/.env", commit="b" * 40, date="2026-02-01") for k in (first, second)]
    found = secrets.parse_history(json.dumps(hits), checkout=CHECKOUT)
    assert len({o.fingerprint for o in found}) == 2
    assert len({o.detail["identity_group"] for o in found}) == 2

    tree = secrets.parse(json.dumps([_hit(first, path="app/.env")]), checkout=CHECKOUT)
    [left] = secrets.parse_history(json.dumps(hits), checkout=CHECKOUT, working_tree=tree)
    [same] = [o for o in found if o.detail["secret_hash"] == secrets.secret_hash(second)]
    assert left.fingerprint == same.fingerprint, "identity does not depend on what else is found"


def test_one_secret_in_many_commits_is_one_finding_from_its_earliest_commit():
    key = _key("Jk7")
    history = json.dumps(
        [
            _hit(key, path="a.env", commit="2" * 40, date="2026-05-01T00:00:00Z"),
            _hit(key, path="b.env", commit="1" * 40, date="2026-04-01T00:00:00Z"),
        ]
    )
    [found] = secrets.parse_history(history, checkout=CHECKOUT)
    assert found.detail["commit"] == "1" * 40 and found.path == "b.env"
    assert found.detail["commits"] == 2
    assert [o["commit"] for o in found.detail["occurrences"]] == ["1" * 40, "2" * 40]
    again = secrets.parse_history(history, checkout=CHECKOUT)[0]
    assert again.fingerprint == found.fingerprint


def test_history_identity_differs_from_working_tree_identity():
    key = _key("Lm8")
    [tree] = secrets.parse(json.dumps([_hit(key, path="x.env")]), checkout=CHECKOUT)
    [hist] = secrets.parse_history(
        json.dumps([_hit(key, path="x.env", commit="f" * 40)]), checkout=CHECKOUT
    )
    assert tree.fingerprint != hist.fingerprint


def test_the_secret_hash_is_keyed_by_the_master_key(monkeypatch):
    key = _key("Np9")
    settings = secrets.get_settings()
    monkeypatch.setattr(settings, "master_key", "first", raising=False)
    first = secrets.secret_hash(key)
    monkeypatch.setattr(settings, "master_key", "second", raising=False)
    assert secrets.secret_hash(key) != first


def test_a_short_secret_preview_reveals_nothing():
    assert secrets.preview("hunter2") == "… (7 chars)"


class FakeGitleaks:
    def __init__(self, *, tree: SandboxResult, history: SandboxResult):
        self.results = {"dir": tree, "git": history}
        self.specs = []

    def __call__(self, spec):
        self.specs.append(spec)
        return self.results[spec.command[0]]


def _ok(entries) -> SandboxResult:
    return SandboxResult(exit_code=0, stdout=json.dumps(entries), stderr="")


@pytest.fixture
def fake(monkeypatch):
    def install(**kwargs) -> FakeGitleaks:
        runner = FakeGitleaks(**kwargs)
        monkeypatch.setattr(secrets, "run_sandboxed", runner)
        return runner

    return install


def test_a_complete_run_scans_tree_and_history_with_the_vendored_rules(fake, tmp_path):
    current, old = _key("Qr1"), _key("St2")
    runner = fake(
        tree=_ok([_hit(current, path="app/.env")]),
        history=_ok(
            [
                _hit(current, path="app/.env", commit="c" * 40),
                _hit(old, path="old.env", commit="d" * 40),
            ]
        ),
    )
    result = secrets.run(CHECKOUT, work_volume="vol", work_dir=str(tmp_path), history_complete=True)
    assert result.status == "succeeded" and result.error is None
    assert [o.detail["in_history"] for o in result.observations] == [False, True]
    assert result.stats["history"] == "complete" and result.stats["history_only"] == 1
    tree_spec, history_spec = runner.specs
    assert tree_spec.command[:2] == ["dir", f"/scan/{CHECKOUT}"]
    assert history_spec.command[:2] == ["git", f"/scan/{CHECKOUT}"]
    for spec in runner.specs:
        assert spec.network == "none" and spec.egress is None
        assert [(m.target, m.read_only) for m in spec.mounts] == [("/scan", True)]
        config = spec.command[spec.command.index("--config") + 1]
        assert config.startswith("/scan/secretrules-") and config.endswith("/gitleaks.toml")
        assert "--redact" not in spec.command
    assert list(tmp_path.iterdir()) == []


def test_a_shallow_history_is_partial_not_clean(fake, tmp_path):
    fake(tree=_ok([]), history=_ok([]))
    result = secrets.run(
        CHECKOUT, work_volume="vol", work_dir=str(tmp_path), history_complete=False
    )
    assert result.status == "partial" and "shallow" in result.error
    assert result.stats["history"] == "partial"


def test_a_failed_history_scan_keeps_tree_hits_but_is_partial(fake, tmp_path):
    fake(
        tree=_ok([_hit(_key("Uv3"), path="a.env")]),
        history=SandboxResult(exit_code=1, stdout="", stderr="fatal: not a git repository"),
    )
    result = secrets.run(CHECKOUT, work_volume="vol", work_dir=str(tmp_path), history_complete=True)
    assert result.status == "partial" and len(result.observations) == 1
    assert "history" in result.error and result.stats["history"] == "failed"


def test_a_failed_tree_scan_fails_and_records_nothing(fake, tmp_path):
    runner = fake(
        tree=SandboxResult(exit_code=-1, stdout="", stderr="", timed_out=True),
        history=_ok([]),
    )
    result = secrets.run(CHECKOUT, work_volume="vol", work_dir=str(tmp_path), history_complete=True)
    assert result.status == "timeout" and result.observations is None
    assert len(runner.specs) == 1 and list(tmp_path.iterdir()) == []


class FakeGit:
    def __init__(self, answers):
        self.answers = list(answers)
        self.specs = []

    def __call__(self, spec):
        self.specs.append(spec)
        return self.answers.pop(0)


def _git(stdout: str, code: int = 0) -> SandboxResult:
    return SandboxResult(exit_code=code, stdout=stdout, stderr="")


URL = "https://example.com/acme/app.git"


def test_a_complete_clone_is_not_fetched_again(monkeypatch):
    runner = FakeGit([_git("false\n")])
    monkeypatch.setattr(git, "run_sandboxed", runner)
    assert git.ensure_full_history(URL, CHECKOUT, work_volume="vol") is True
    assert len(runner.specs) == 1 and runner.specs[0].egress is None


def test_a_shallow_clone_is_deepened_through_the_egress_proxy(monkeypatch):
    runner = FakeGit([_git("true\n"), _git(""), _git("false\n")])
    monkeypatch.setattr(git, "run_sandboxed", runner)
    assert git.ensure_full_history(URL, CHECKOUT, work_volume="vol") is True
    fetch = runner.specs[1]
    assert fetch.command[-3:] == ["--unshallow", "--quiet", "origin"]
    assert fetch.egress is not None and fetch.egress.purpose == git.CLONE_PURPOSE
    assert fetch.mounts[0].read_only is False


@pytest.mark.parametrize(
    "answers",
    [
        [_git("true\n"), _git("", code=128)],
        [_git("true\n"), _git(""), _git("true\n")],
        [_git("", code=1), _git("", code=128)],
    ],
)
def test_history_that_cannot_be_deepened_is_not_complete(monkeypatch, answers):
    monkeypatch.setattr(git, "run_sandboxed", FakeGit(answers))
    assert git.ensure_full_history(URL, CHECKOUT, work_volume="vol") is False


def test_an_unexpected_checkout_name_is_refused():
    with pytest.raises(git.CheckoutError):
        git.is_shallow("../etc", work_volume="vol")


@pytest.mark.usefixtures("engine")
def test_the_worker_records_history_hits_as_secret_findings_without_values(
    session, monkeypatch, tmp_path
):
    import contextlib

    from athena.db.models import Asset, Finding, ScanRun
    from athena.workers import repository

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

    def no_sandbox(*_a, **_k):
        raise repository.SandboxError("no sandbox in tests")

    old = _key("Wx4")
    fake_gitleaks = FakeGitleaks(
        tree=_ok([]),
        history=_ok([_hit(old, path="old.env", commit="e" * 40, date="2026-01-02T03:04:05Z")]),
    )
    monkeypatch.setattr(secrets, "run_sandboxed", fake_gitleaks)
    monkeypatch.setattr(repository, "ensure_full_history", lambda *_a, **_k: False)
    monkeypatch.setattr(repository, "session_scope", scope)
    monkeypatch.setattr(repository, "publish", lambda *_a, **_k: None)
    monkeypatch.setattr(repository.content_scans, "session_scope", scope)
    monkeypatch.setattr(repository.content_scans, "publish", lambda *_a, **_k: None)
    monkeypatch.setattr(repository.content_scans.yarax, "compiled_rules", no_sandbox)
    monkeypatch.setattr(repository.misconfig, "scan", no_sandbox)
    monkeypatch.setattr(
        repository,
        "get_settings",
        lambda: types.SimpleNamespace(
            work_dir=str(tmp_path), gitleaks_image="g:v8.30.1", trivy_image="t:1"
        ),
    )
    (tmp_path / CHECKOUT).mkdir()

    repository._scan_code(str(asset.id), CHECKOUT, work_volume="vol", commit="ab" * 20, url=URL)

    findings = (
        session.query(Finding).filter(Finding.asset_id == asset.id, Finding.kind == "secret").all()
    )
    [finding] = findings
    assert finding.detail["in_history"] is True
    assert finding.detail["commit"] == "e" * 40
    assert finding.detail["code"]["path"] == "old.env"
    assert old not in json.dumps(finding.detail, default=str)
    run = (
        session.query(ScanRun)
        .filter(ScanRun.asset_id == asset.id, ScanRun.tool == "gitleaks")
        .one()
    )
    assert run.status == "partial" and "shallow" in run.error
