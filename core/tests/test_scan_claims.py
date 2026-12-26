"""A scan whose claim was taken over must record nothing, wherever in the scan it lost the claim."""

from __future__ import annotations

import contextlib
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import select, text

from athena.aiassets import scan as ai_scan
from athena.aiassets.discover import Discovery
from athena.codefindings.model import CodeObservation
from athena.config import get_settings
from athena.db.base import session_scope
from athena.db.models import Asset, Finding, Job, ScanRun
from athena.inventory.service import ObservedComponent
from athena.queue import claim, enqueue
from athena.scanners import layers, osv, yarax
from athena.scanners.git import CheckoutError
from athena.scanners.image_identity import IdentityUnconfirmed, LocalImage
from athena.scanners.sandbox import SandboxError, SandboxResult
from athena.scanners.secrets import SecretScan
from athena.scanners.startup_hooks import HookScan
from athena.supplychain.forge import ForgeCheck
from athena.workers import content_scans, image, repository, worker

pytestmark = pytest.mark.usefixtures("engine")

TABLES = ("scan_run", "finding", "asset", "asset_component", "job", "outbox", "audit_event")
KINDS = {"repository": repository.SCAN_REPOSITORY, "image": image.SCAN_IMAGE}
OK = SandboxResult(exit_code=0, stdout="{}", stderr="")


def _observation(kind: str) -> CodeObservation:
    return CodeObservation(
        kind=kind, rule_id="rule", title="found by the newer scan", severity="high",
        path="a.txt", line=1, fingerprint=f"{kind}-fingerprint",
    )


class Race:
    """Worker A loses its claim at one step of its scan; worker B then runs the job to the end."""

    def __init__(self, asset_id, kind: str) -> None:
        self.asset_id, self.kind = asset_id, kind
        self.lose_at: str | None = None
        self.fail_with: Exception | SandboxResult | None = None
        self.stale = True
        self.reached: list[str] = []
        self.after_newer: dict | None = None

    def step(self, name: str, *, stale=None, newer=None):
        def run(*_args, **_kwargs):
            if not self.stale:
                return newer
            self.reached.append(name)
            if name != self.lose_at:
                return stale
            self.take_over()
            if isinstance(self.fail_with, Exception):
                raise self.fail_with
            return self.fail_with or stale

        return run

    def take_over(self) -> None:
        with session_scope() as other:
            other.execute(
                text(
                    "UPDATE job SET lease_until = now() - interval '1 hour'"
                    " WHERE kind = :kind AND finished_at IS NULL"
                ),
                {"kind": self.kind},
            )
        self.stale = False
        assert worker._run_one() is True
        self.stale = True
        self.after_newer = self.snapshot()

    def snapshot(self) -> dict:
        with session_scope() as session:
            return {
                table: session.execute(
                    text(f"SELECT to_jsonb(t)::text AS row FROM {table} t ORDER BY 1")  # noqa: S608
                ).scalars().all()
                for table in TABLES
            }


def _asset(session, kind: str) -> Asset:
    attributes = (
        {"clone_url": "https://example.invalid/acme/api.git", "default_branch": "main"}
        if kind == "repository"
        else {"repository": "ghcr.io/acme/api", "tag": "1.0"}
    )
    asset = Asset(
        kind=kind, identity_key=f"{kind}-{uuid.uuid4().hex}", display_name="acme/api",
        attributes=attributes,
    )
    session.add(asset)
    session.flush()
    enqueue(
        session, kind=KINDS[kind], key=str(asset.id), payload={"asset_id": str(asset.id)}
    )
    session.commit()
    return asset


def _components(name: str):
    return [ObservedComponent(ecosystem="npm", name=name, version="1.0.0")], [], []


@pytest.fixture
def race(request, session, monkeypatch, tmp_path):
    kind = request.param
    asset = _asset(session, kind)
    state = Race(asset.id, KINDS[kind])
    settings = get_settings()
    monkeypatch.setattr(settings, "work_dir", str(tmp_path), raising=False)
    for flag in ("code_scans_enabled", "reachability_scans_enabled", "image_layer_scans_enabled"):
        monkeypatch.setattr(settings, flag, True, raising=False)
    monkeypatch.setattr(worker, "claim", lambda s: claim(s, kinds=[KINDS[kind]]))

    def patch(target, name, step, **results):
        monkeypatch.setattr(target, name, state.step(step, **results))

    patch(content_scans.startup_hooks, "scan_tree", "hooks", stale=HookScan(),
          newer=HookScan(observations=[_observation("startup-hook")]))
    rules = yarax.CompiledRules("yarax-cache/k.yarc", "1.25.0", "cd" * 32, compiled_now=False)
    monkeypatch.setattr(yarax, "compiled_rules", lambda *_a, **_k: rules)
    patch(yarax, "scan", "yara", stale=OK, newer=OK)
    monkeypatch.setattr(
        yarax, "parse",
        lambda *_a, **_k: SimpleNamespace(
            files_matched=0, error_count=0, errors=[], unreadable_lines=0,
            observations=[] if state.stale else [_observation("malicious_package")],
        ),
    )
    monkeypatch.setattr(
        repository.syft, "parse",
        lambda _: _components("stale-lib" if state.stale else "newer-lib"),
    )

    if kind == "image":
        @contextlib.contextmanager
        def extracted(_reference):
            state.step("extract")()
            yield layers.ImageTree(
                scratch="imagelayers-0123456789ab", local_root=tmp_path, complete=True,
                reason=None, summary={},
            )

        local = LocalImage("sha256:" + "a1" * 32, (), "ghcr.io/acme/api:1.0", by_digest=False)
        patch(image.image_identity, "locate", "locate", stale=local, newer=local)
        monkeypatch.setattr(image.image_identity, "confirm_syft", lambda *_: None)
        monkeypatch.setattr(layers, "extracted", extracted)
        monkeypatch.setattr(image.syft, "image_os", lambda _: None)
        patch(image.syft, "scan_image", "syft", stale=(OK, "1"), newer=(OK, "1"))
    else:
        patch(repository, "clone", "clone", stale=("checkout-1", "a" * 40),
              newer=("checkout-2", "b" * 40))
        monkeypatch.setattr(repository, "remove_checkout", lambda *_a, **_k: None)
        monkeypatch.setattr(repository, "_history_complete", lambda *_a, **_k: True)
        patch(repository.secrets, "run", "secrets", stale=SecretScan("succeeded", []),
              newer=SecretScan("succeeded", [_observation("secret")]))
        patch(repository.misconfig, "scan", "misconfig", stale=OK, newer=OK)
        monkeypatch.setattr(
            repository.misconfig, "parse",
            lambda _: ([] if state.stale else [_observation("misconfiguration")], {}),
        )
        monkeypatch.setattr(repository.misconfig, "version_of", lambda _: "1")
        patch(ai_scan, "discover", "ai-assets", stale=Discovery(), newer=Discovery())
        patch(repository, "remote_heads", "supply-chain", stale="", newer="")
        monkeypatch.setattr(repository, "repository_on_forge", lambda _: "acme/api")
        monkeypatch.setattr(repository, "forge_reader_from_settings", lambda: object())
        patch(repository.supply_forge, "check", "forge", stale=ForgeCheck(), newer=ForgeCheck())
        failed = osv.ReachabilityScan(osv.FAILED, error="off")
        patch(repository.osv, "scan", "reachability", stale=failed, newer=failed)
        patch(repository.syft, "scan_directory", "syft", stale=(OK, "1"), newer=(OK, "1"))
        monkeypatch.setattr(repository.manifests, "declarations", lambda _: [])
        monkeypatch.setattr(repository.manifests, "gaps", lambda *_: [])

    yield state

    session.rollback()
    owned = {"id": str(asset.id)}
    session.execute(text("DELETE FROM job WHERE payload->>'asset_id' = :id"), owned)
    session.execute(text("DELETE FROM finding WHERE asset_id = CAST(:id AS uuid)"), owned)
    session.execute(text("DELETE FROM asset_component WHERE asset_id = CAST(:id AS uuid)"), owned)
    session.execute(text("DELETE FROM scan_run WHERE asset_id = CAST(:id AS uuid)"), owned)
    session.execute(text("DELETE FROM asset WHERE id = CAST(:id AS uuid)"), owned)
    session.commit()


def _assert_only_the_newer_scan_counts(race: Race, session) -> None:
    # It stops at its next commit, which after these two steps comes only with the first scanner.
    until_a_commit = {"clone": ["secrets"], "locate": ["extract", "hooks"]}
    went_on = race.reached[race.reached.index(race.lose_at) + 1 :]
    assert went_on == ([] if race.fail_with else until_a_commit.get(race.lose_at, []))
    after = race.snapshot()
    for table in TABLES:
        assert after[table] == race.after_newer[table], table

    session.expire_all()
    job = session.execute(select(Job).where(Job.kind == race.kind)).scalar_one()
    assert job.succeeded is True and job.claim_generation == 2
    states = session.execute(
        select(Finding.state).where(Finding.asset_id == race.asset_id)
    ).scalars().all()
    assert len(states) == (4 if race.kind == repository.SCAN_REPOSITORY else 2)
    assert set(states) == {"discovered"}
    names = session.execute(
        text(
            "SELECT c.name FROM asset_component a JOIN component c ON c.id = a.component_id"
            " WHERE a.asset_id = :id"
        ),
        {"id": race.asset_id},
    ).scalars().all()
    assert names == ["newer-lib"]


REPOSITORY_STEPS = (
    "clone", "secrets", "misconfig", "hooks", "yara", "ai-assets", "supply-chain", "forge",
    "syft",
)


@pytest.mark.parametrize(
    ("race", "lose_at"),
    [
        *(("repository", step) for step in REPOSITORY_STEPS),
        *(("image", step) for step in ("locate", "hooks", "yara", "syft")),
    ],
    indirect=["race"],
)
def test_a_stale_result_changes_nothing_after_a_newer_one(race, lose_at, session):
    race.lose_at = lose_at
    assert worker._run_one() is True
    _assert_only_the_newer_scan_counts(race, session)


SYFT_FAILED = (SandboxResult(exit_code=1, stdout="", stderr="broken"), "1")


@pytest.mark.parametrize(
    ("race", "lose_at", "failure"),
    [
        ("repository", "clone", CheckoutError("clone refused")),
        ("repository", "secrets", SandboxError("runner is gone")),
        ("repository", "syft", SandboxError("runner is gone")),
        ("repository", "syft", SYFT_FAILED),
        ("image", "locate", IdentityUnconfirmed("the tag moved")),
        ("image", "locate", SandboxError("runner is gone")),
        ("image", "extract", layers.ExtractionFailed("bad archive")),
        ("image", "syft", SandboxError("runner is gone")),
        ("image", "syft", SYFT_FAILED),
    ],
    indirect=["race"],
)
def test_a_stale_failure_changes_nothing_after_a_newer_result(race, lose_at, failure, session):
    race.lose_at, race.fail_with = lose_at, failure
    assert worker._run_one() is True
    _assert_only_the_newer_scan_counts(race, session)


@pytest.mark.parametrize("race", ["repository", "image"], indirect=True)
def test_a_scan_that_keeps_its_claim_records_its_results(race, session):
    assert worker._run_one() is True
    session.expire_all()
    job = session.execute(select(Job).where(Job.kind == race.kind)).scalar_one()
    assert job.succeeded is True and job.result["status"] == "succeeded"
    tools = session.execute(
        select(ScanRun.tool).where(ScanRun.asset_id == race.asset_id)
    ).scalars().all()
    assert "syft" in tools and yarax.TOOL in tools
