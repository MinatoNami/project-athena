from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from sqlalchemy.orm import Session, sessionmaker

from athena.approvals.attention import (
    escalate_needs_human,
    executor_lock_parts,
    reconcile_at_startup,
    stuck_applying,
)
from athena.approvals.verification import complete_verifications, runs_for, start_verifications
from athena.db.models import Finding, PatchWorkspace
from athena.db.roles import API, SCHEDULER, WORKER
from athena.remediation.dedupe import ForgeUnavailable
from tests.forge_support import kind_in
from tests.signer_support import make_change_record, make_user, wipe_signer_state
from tests.test_inventory import _STEADY, _absence_scan, _vulnerable_repo


@pytest.fixture
def requester(engine):
    with engine.begin() as connection:
        wipe_signer_state(connection)
        user = make_user(connection, "operator")
    yield user
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(text("DELETE FROM app_user WHERE id = :id"), {"id": user})


@pytest.fixture
def repo(engine, requester):
    with Session(engine, expire_on_commit=False) as session:
        asset, vulnerable, finding = _vulnerable_repo(session, f"verify-{uuid.uuid4().hex[:6]}")
        session.commit()
    yield asset, vulnerable, finding
    with engine.begin() as connection:
        wipe_signer_state(connection)
        connection.execute(
            text(
                "DELETE FROM job WHERE payload->>'asset_id' = :a "
                "OR kind = 'verify.observe_merge'"
            ),
            {"a": str(asset.id)},
        )
        connection.execute(text("DELETE FROM finding WHERE asset_id = :a"), {"a": asset.id})
        connection.execute(text("DELETE FROM asset WHERE id = :a"), {"a": asset.id})


def _force(engine, change, state, *, health="none", window=None, grant=None):
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER change_record_guard"))
        connection.execute(
            text(
                "UPDATE change_record SET state = :state, health_state = :health, "
                "window_ends_at = CAST(:window AS timestamptz), claimed_by_grant = :grant "
                "WHERE id = :id"
            ),
            {"state": state, "health": health, "window": window, "grant": grant, "id": change},
        )
        connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER change_record_guard"))


def _change_for(engine, requester, finding, state="verified", **kwargs):
    with engine.begin() as connection:
        change = make_change_record(
            connection,
            requester,
            finding_id=finding.id,
            advisory_revision=finding.advisory_revision,
        )
    _force(engine, change, state, **kwargs)
    return change


def _as(role_engines, role, fn, *args):
    with Session(role_engines[role], expire_on_commit=False) as session:
        out = fn(session, *args)
        session.commit()
    return out


def _finding(engine, finding_id):
    with Session(engine) as session:
        return session.get(Finding, finding_id)


def _audit(engine, subject, action=None):
    clause = "AND action = :action " if action else ""
    with engine.connect() as connection:
        return [
            (row.action, row.actor, row.detail)
            for row in connection.execute(
                text(
                    f"SELECT action, actor, detail FROM audit_event WHERE subject = :s {clause}"  # noqa: S608
                    "ORDER BY seq"
                ),
                {"s": subject, "action": action},
            )
        ]


def _rescan(engine, asset, components, *, run_id=None, commit=None, **kwargs):
    stats = {"verification_run_id": run_id} if run_id else {}
    if commit:
        stats["commit"] = commit
    with Session(engine, expire_on_commit=False) as session:
        merged = session.merge(asset)
        run = _absence_scan(session, merged, components, stats=stats, **kwargs)
        session.commit()
    return run


def _make_due(engine):
    with engine.begin() as connection:
        connection.execute(text("UPDATE verification_run SET next_due_at = now()"))


def _run_row(engine, run_id):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT * FROM verification_run WHERE id = :id"), {"id": run_id}
        ).one()


def _expire(engine, run_id):
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE verification_run SET deadline_at = now() - interval '1 minute' "
                "WHERE id = :id"
            ),
            {"id": run_id},
        )


def _jobs(engine, kind, run_id):
    with engine.connect() as connection:
        return connection.execute(
            text(
                "SELECT payload FROM job WHERE kind = :kind "
                "AND payload->>'verification_run_id' = :run AND finished_at IS NULL ORDER BY id"
            ),
            {"kind": kind, "run": str(run_id)},
        ).scalars().all()


def _notified(engine, kind, change):
    with engine.connect() as connection:
        return connection.execute(
            text("SELECT count(*) FROM notification WHERE group_key = :k"),
            {"k": f"{kind}:{change}"},
        ).scalar_one()


def test_a_verified_change_rescans_and_resolves_its_finding_with_evidence(
    engine, role_engines, requester, repo
):
    asset, _, finding = repo
    change = _change_for(engine, requester, finding)

    started = _as(role_engines, SCHEDULER, start_verifications)

    assert [(r["state"], r["scan_kind"]) for r in started] == [("scanning", "scan.repository")]
    run_id = started[0]["id"]
    assert _finding(engine, finding.id).state == "verifying"
    with engine.connect() as connection:
        queued = connection.execute(
            text("SELECT kind, payload FROM job WHERE key = :k"), {"k": f"verify:{run_id}"}
        ).one()
    assert queued.kind == "scan.repository"
    assert queued.payload == {"asset_id": str(asset.id), "verification_run_id": run_id}
    assert _as(role_engines, SCHEDULER, start_verifications) == []
    assert _as(role_engines, SCHEDULER, complete_verifications) == []

    scan = _rescan(engine, asset, [_STEADY], run_id=run_id)
    _make_due(engine)
    finished = _as(role_engines, SCHEDULER, complete_verifications)

    assert [(r["state"], r["scan_run_id"]) for r in finished] == [("resolved", str(scan.id))]
    assert _finding(engine, finding.id).state == "resolved"
    resolved = _audit(engine, f"finding:{finding.id}", "FINDING_RESOLVED")
    assert len(resolved) == 1
    assert resolved[0][1] == "system:verify"
    assert resolved[0][2]["change_record_id"] == str(change)
    assert resolved[0][2]["scan_run"]["id"] == str(scan.id)
    with engine.connect() as connection:
        evidence = connection.execute(
            text("SELECT kind, source_ref, value FROM evidence WHERE finding_id = :f"),
            {"f": finding.id},
        ).all()
    assert [(e.kind, e.source_ref) for e in evidence if e.kind == "verification"] == [
        ("verification", f"change_record:{change}")
    ]
    shown = _as(role_engines, API, runs_for, change)
    assert [(r["state"], r["finding_id"]) for r in shown] == [("resolved", str(finding.id))]


def test_a_rescan_that_still_reports_the_finding_reopens_it_and_alerts(
    engine, role_engines, requester, repo
):
    asset, vulnerable, finding = repo
    change = _change_for(engine, requester, finding)
    started = _as(role_engines, SCHEDULER, start_verifications)

    _rescan(engine, asset, [vulnerable, _STEADY], run_id=started[0]["id"])
    finished = _as(role_engines, SCHEDULER, complete_verifications)

    assert [r["state"] for r in finished] == ["reopened"]
    assert _finding(engine, finding.id).state == "discovered"
    reopened = _audit(engine, f"finding:{finding.id}", "FINDING_REOPENED")
    assert len(reopened) == 1
    assert reopened[0][2]["note"] == "the rescan after the change still reports the finding"
    assert reopened[0][2]["change_record_id"] == str(change)
    assert [a for a, _, _ in _audit(engine, f"change_record:{change}")] == ["CHANGE_VERIFY_FAILED"]
    assert _notified(engine, "change.verify_failed", change) == 1


def test_a_partial_rescan_is_never_clean_and_times_out_inconclusive(
    engine, role_engines, requester, repo
):
    asset, _, finding = repo
    change = _change_for(engine, requester, finding)
    started = _as(role_engines, SCHEDULER, start_verifications)

    _rescan(engine, asset, [_STEADY], status="partial", run_id=started[0]["id"])
    assert _as(role_engines, SCHEDULER, complete_verifications) == []
    assert _finding(engine, finding.id).state == "verifying"

    _expire(engine, started[0]["id"])
    finished = _as(role_engines, SCHEDULER, complete_verifications)

    assert [r["state"] for r in finished] == ["inconclusive"]
    assert _finding(engine, finding.id).state == "discovered"
    assert _notified(engine, "change.verify_failed", change) == 1


def test_verification_waits_for_the_health_window_to_pass(engine, role_engines, requester, repo):
    _, _, finding = repo
    _change_for(engine, requester, finding, health="watching", window="2099-01-01T00:00:00Z")

    assert _as(role_engines, SCHEDULER, start_verifications) == []
    assert _finding(engine, finding.id).state == "discovered"


@pytest.mark.parametrize("state", ["rolled_back", "needs_human", "applying"])
def test_only_verified_changes_are_verified(engine, role_engines, requester, repo, state):
    _, _, finding = repo
    _change_for(engine, requester, finding, state=state)

    assert _as(role_engines, SCHEDULER, start_verifications) == []


def test_a_finding_whose_asset_cannot_be_rescanned_is_inconclusive_at_once(
    engine, role_engines, requester
):
    from tests.test_control import _make_finding

    with Session(engine, expire_on_commit=False) as session:
        finding, asset, component, vulnerability = _make_finding(session)
        session.commit()
    try:
        change = _change_for(engine, requester, finding)
        started = _as(role_engines, SCHEDULER, start_verifications)

        assert [r["state"] for r in started] == ["inconclusive"]
        assert "cannot be rescanned" in started[0]["reason"]
        assert _finding(engine, finding.id).state == "discovered"
        assert _notified(engine, "change.verify_failed", change) == 1
    finally:
        with engine.begin() as connection:
            wipe_signer_state(connection)
            connection.execute(text("DELETE FROM finding WHERE id = :f"), {"f": finding.id})
            connection.execute(
                text("DELETE FROM vulnerability WHERE id = :v"), {"v": vulnerability.id}
            )
            connection.execute(text("DELETE FROM component WHERE id = :c"), {"c": component.id})
            connection.execute(text("DELETE FROM asset WHERE id = :a"), {"a": asset.id})


def _grant_row(engine, change):
    with engine.begin() as connection:
        challenge = connection.execute(
            text(
                "INSERT INTO signer_challenge (purpose, nonce, challenge, binding_hash, binding, "
                "change_record_id, subject_user_id, expires_at) VALUES ('approve', "
                ":nonce, :challenge, repeat('0', 64), '{}'::jsonb, :c, "
                "gen_random_uuid(), now() + interval '1 minute') RETURNING id"
            ),
            {"c": change, "nonce": os.urandom(32), "challenge": os.urandom(32)},
        ).scalar_one()
        credential = connection.execute(
            text(
                "INSERT INTO approver_credential (user_id, role, credential_id, public_key, "
                "algorithm, enrolled_by) SELECT requester_id, 'approver', :cred, '\\x00', -8, "
                "'test' FROM change_record WHERE id = :c RETURNING id"
            ),
            {"c": change, "cred": uuid.uuid4().hex + uuid.uuid4().hex},
        ).scalar_one()
        grant = connection.execute(
            text(
                "INSERT INTO approval_grant (change_record_id, challenge_id, credential_id, "
                "approver_id, action, target, parameters, dry_run_hash, payload, signature, "
                "key_id, nonce, issued_at, expires_at) VALUES (:c, :ch, :cr, gen_random_uuid(), "
                "'noop', 'asset:fixture', '{}'::jsonb, repeat('0', 64), '{}', 'x', 'k', :n, "
                "now(), now() + interval '5 minutes') RETURNING id"
            ),
            {"c": change, "ch": challenge, "cr": credential, "n": uuid.uuid4().hex},
        ).scalar_one()
    return grant


def test_a_needs_human_change_is_escalated_once(engine, role_engines, requester):
    with engine.begin() as connection:
        change = make_change_record(connection, requester)
    grant = _grant_row(engine, change)
    _force(engine, change, "needs_human", grant=grant)

    escalated = _as(role_engines, SCHEDULER, escalate_needs_human)

    assert escalated == [str(change)]
    assert _as(role_engines, SCHEDULER, escalate_needs_human) == []
    assert _notified(engine, "change.needs_human", change) == 1
    audited = _audit(engine, f"change_record:{change}", "CHANGE_ESCALATED")
    assert len(audited) == 1
    assert audited[0][2]["grant_id"] == str(grant)
    with engine.connect() as connection:
        assert connection.execute(
            text("SELECT attention_notified_at IS NOT NULL FROM change_record WHERE id = :id"),
            {"id": change},
        ).scalar_one()


def test_startup_reconciliation_surfaces_applying_changes_no_executor_holds(
    engine, role_engines, requester, monkeypatch
):
    with engine.begin() as connection:
        held = make_change_record(connection, requester, target="asset:held")
        orphan = make_change_record(connection, requester, target="asset:orphan")
    held_grant = _grant_row(engine, held)
    orphan_grant = _grant_row(engine, orphan)
    _force(engine, held, "applying", grant=held_grant)
    _force(engine, orphan, "applying", grant=orphan_grant)
    key = int.from_bytes(held_grant.bytes[:8], "big", signed=True)

    with role_engines["athena_executor"].connect() as executor:
        assert executor.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": key}).scalar()
        executor.commit()
        listed = _as(role_engines, API, stuck_applying)
        surfaced = _as(role_engines, SCHEDULER, reconcile_at_startup)
        executor.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": key})
        executor.commit()

    assert [s["change_record_id"] for s in listed] == [str(orphan)]
    assert [s["change_record_id"] for s in surfaced] == [str(orphan)]
    assert _audit(engine, f"change_record:{held}", "CHANGE_STUCK_APPLYING") == []
    assert len(_audit(engine, f"change_record:{orphan}", "CHANGE_STUCK_APPLYING")) == 1
    assert _notified(engine, "change.stuck_applying", orphan) == 1
    assert {s["change_record_id"] for s in _as(role_engines, API, stuck_applying)} == {
        str(held),
        str(orphan),
    }


def test_the_lock_parts_match_postgres_for_a_negative_key():
    grant = uuid.UUID("ff000000-0000-0001-0000-000000000000")
    assert executor_lock_parts(grant) == (0xFF000000, 1)


def test_the_scheduler_reconciles_once_and_sweeps_changes_on_an_interval(monkeypatch):
    from athena.workers import scheduler

    calls: list[str] = []
    monkeypatch.setattr(
        "athena.approvals.attention.reconcile_at_startup", lambda s: calls.append("reconcile") or []
    )
    monkeypatch.setattr(
        "athena.approvals.attention.escalate_needs_human", lambda s: calls.append("escalate") or []
    )
    monkeypatch.setattr(
        "athena.approvals.verification.sweep",
        lambda s: calls.append("verify") or {"started": 0, "finished": 0},
    )
    last_run: dict[str, float] = {}

    for now in (1000.0, 1010.0, 1100.0):
        scheduler._reconcile_changes_once(None, last_run)
        scheduler._sweep_changes(None, last_run, now)

    assert calls == ["reconcile", "escalate", "verify", "escalate", "verify"]


def test_only_the_scan_the_run_asked_for_can_settle_it(engine, role_engines, requester, repo):
    asset, _, finding = repo
    _change_for(engine, requester, finding)
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]

    _rescan(engine, asset, [_STEADY])
    _rescan(engine, asset, [_STEADY], run_id=str(uuid.uuid4()))
    _rescan(engine, asset, [_STEADY], run_id=run_id, tool="trivy")
    _rescan(engine, asset, [_STEADY], run_id=run_id, kind="secret")
    assert _as(role_engines, SCHEDULER, complete_verifications) == []
    assert _finding(engine, finding.id).state == "verifying"

    scan = _rescan(engine, asset, [_STEADY], run_id=run_id)
    _make_due(engine)
    finished = _as(role_engines, SCHEDULER, complete_verifications)
    assert [(r["state"], r["scan_run_id"]) for r in finished] == [("resolved", str(scan.id))]


def test_a_host_collection_issued_before_the_change_cannot_settle_it(
    engine, role_engines, requester, repo
):
    asset, _, finding = repo
    _change_for(engine, requester, finding)
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]
    with engine.begin() as connection:
        connection.execute(text("UPDATE verification_run SET scan_kind = 'host'"))
        connection.execute(
            text("UPDATE asset SET kind = 'host' WHERE id = :a"), {"a": asset.id}
        )
        node = connection.execute(
            text(
                "INSERT INTO node (id, display_name, asset_id, public_key, capabilities) "
                "VALUES (gen_random_uuid(), :n, :a, :k, '[]') RETURNING id"
            ),
            {"n": f"n-{run_id}", "a": asset.id, "k": run_id.encode()},
        ).scalar_one()

    asset.kind = "host"

    def collected(issued):
        scan = _rescan(engine, asset, [_STEADY], kind="host", tool="athena-node/list_packages")
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO node_task (id, node_id, capability, args, issued_at, expires_at, "
                    "nonce, completed_at, succeeded, scan_run_id) VALUES (gen_random_uuid(), :n, "
                    "'list_packages', '{}', now() + CAST(:issued AS interval), now(), "
                    "gen_random_uuid()::text, now(), true, :s)"
                ),
                {"n": node, "issued": issued, "s": scan.id},
            )
        return scan

    try:
        collected("-1 hour")
        assert _as(role_engines, SCHEDULER, complete_verifications) == []
        with engine.connect() as connection:
            asked = connection.execute(
                text(
                    "SELECT count(*) FROM node_task WHERE node_id = :n AND completed_at IS NULL "
                    "AND capability = 'list_packages'"
                ),
                {"n": node},
            ).scalar_one()
        assert asked == 1

        scan = collected("1 second")
        _make_due(engine)
        finished = _as(role_engines, SCHEDULER, complete_verifications)
        assert [(r["state"], r["scan_run_id"]) for r in finished] == [("resolved", str(scan.id))]
    finally:
        with engine.begin() as connection:
            connection.execute(text("DELETE FROM node WHERE id = :n"), {"n": node})


BRANCH = "athena/pypi/fix"
MERGE = "a" * 40
LATER = "b" * 40
UNRELATED = "c" * 40


class Forge:
    def __init__(self) -> None:
        self.state = "open"
        self.base = "main"
        self.branch = BRANCH
        self.descendants = {MERGE, LATER}
        self.down = False
        self.asked: list[tuple] = []
        self.files: dict[str, str] = {}

    def pull_request(self, repository, number):
        from athena.remediation.dedupe import ForgeUnavailable
        from athena.remediation.forge import PullRequestStatus

        self.asked.append((repository, number))
        if self.down:
            raise ForgeUnavailable("api.github.com answered 503")
        merged = self.state == "merged"
        return PullRequestStatus(
            number, "", self.state, self.branch, self.base,
            MERGE if merged else None, datetime.now(UTC) if merged else None,
        )

    def contains(self, repository, ancestor, commit):
        self.asked.append((ancestor, commit))
        return commit in self.descendants

    def read_file(self, repository, commit, path):
        self.asked.append((commit, path))
        return self.files.get(path)

    def path_kind(self, repository, commit, path):
        self.asked.append((commit, path))
        return kind_in(self.files, path)


@pytest.fixture
def forge(monkeypatch, role_engines):
    import athena.db.base as base
    from athena.workers import verify_jobs

    fake = Forge()
    monkeypatch.setattr(verify_jobs, "forge_client", lambda: fake)
    monkeypatch.setattr(base, "_engine", role_engines[WORKER])
    monkeypatch.setattr(
        base,
        "_factory",
        sessionmaker(bind=role_engines[WORKER], expire_on_commit=False, future=True),
    )
    return fake


def _pull_request_change(
    engine, requester, finding, *, reference=True, action="forge.open_pull_request"
):
    change = _change_for(engine, requester, finding)
    recorded = {"number": 7, "url": "https://forge/7", "branch": BRANCH, "base": "main"}
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER USER"))
        connection.execute(
            text(
                "UPDATE change_record SET action = :action, "
                "applied_reference = CAST(:reference AS jsonb) WHERE id = :id"
            ),
            {
                "id": change,
                "action": action,
                "reference": json.dumps(recorded) if reference else None,
            },
        )
        connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER USER"))
    return change


def _observe(engine, run_id):
    """Run every merge job the scheduler queued, as the worker would."""
    from athena.workers.verify_jobs import observe_merge

    out = [observe_merge(p) for p in _jobs(engine, "verify.observe_merge", run_id)]
    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE job SET finished_at = now() WHERE kind = 'verify.observe_merge' "
                "AND payload->>'verification_run_id' = :r"
            ),
            {"r": str(run_id)},
        )
    return out


def _sweep(engine, role_engines):
    _make_due(engine)
    return _as(role_engines, SCHEDULER, complete_verifications)


@pytest.mark.parametrize("action", ["forge.open_pull_request", "package.pin"])
def test_a_clean_scan_cannot_resolve_a_pull_request_that_is_still_open(
    engine, role_engines, requester, repo, forge, action
):
    asset, _, finding = repo
    _pull_request_change(engine, requester, finding, action=action)
    started = _as(role_engines, SCHEDULER, start_verifications)
    run_id = started[0]["id"]
    assert (started[0]["state"], started[0]["pull_number"]) == ("scanning", 7)
    assert _jobs(engine, "scan.repository", run_id) == []

    _rescan(engine, asset, [_STEADY])
    _rescan(engine, asset, [_STEADY], run_id=run_id, commit=LATER)
    assert [o["status"] for o in _observe(engine, run_id)] == ["waiting"]
    assert _sweep(engine, role_engines) == []
    assert _finding(engine, finding.id).state == "verifying"
    assert _run_row(engine, run_id).merge_note == "pull request 7 is still open"

    _expire(engine, run_id)
    finished = _sweep(engine, role_engines)
    assert [r["state"] for r in finished] == ["inconclusive"]
    assert "still open" in finished[0]["reason"]
    assert _finding(engine, finding.id).state == "discovered"


@pytest.mark.parametrize("commit", [MERGE, LATER])
def test_a_merged_pull_request_resolves_on_a_rescan_that_contains_the_merge(
    engine, role_engines, requester, repo, forge, commit
):
    asset, _, finding = repo
    change = _pull_request_change(engine, requester, finding)
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]
    before = _rescan(engine, asset, [_STEADY], run_id=run_id, commit=commit)

    forge.state = "merged"
    assert _observe(engine, run_id) == [{"status": "merged", "merge_commit": MERGE}]
    observed = _run_row(engine, run_id)
    assert (observed.merge_commit, observed.scan_requested_at) == (MERGE, None)
    assert _sweep(engine, role_engines) == []
    assert _jobs(engine, "scan.repository", run_id) == [
        {"asset_id": str(asset.id), "verification_run_id": run_id}
    ]
    assert _sweep(engine, role_engines) == [], f"scan {before.id} predates the merge"

    scan = _rescan(engine, asset, [_STEADY], run_id=run_id, commit=commit)
    finished = _sweep(engine, role_engines)
    if commit != MERGE:
        assert finished == []
        assert _observe(engine, run_id) == [{"status": "covered", "commit": LATER}]
        finished = _sweep(engine, role_engines)

    assert [(r["state"], r["scan_run_id"]) for r in finished] == [("resolved", str(scan.id))]
    assert "CHANGE_MERGE_OBSERVED" in [a for a, _, _ in _audit(engine, f"change_record:{change}")]
    [(_, _, detail)] = _audit(engine, f"finding:{finding.id}", "FINDING_RESOLVED")
    assert detail["merge"]["commit"] == MERGE
    assert detail["scan_run"]["commit"] == commit


def _go_change(
    engine, requester, finding, *, branch=BRANCH, action="forge.open_pull_request"
):
    _pull_request_change(engine, requester, finding, action=action)
    with engine.begin() as connection:
        package = connection.execute(
            text("UPDATE component SET ecosystem = 'golang' WHERE id = :id RETURNING name"),
            {"id": finding.component_id},
        ).scalar_one()
    with Session(engine) as session:
        session.add(
            PatchWorkspace(
                finding_id=finding.id,
                asset_id=finding.asset_id,
                requested_by="test",
                status="linked",
                linked_pr={"number": 7, "url": "https://forge/7"},
                ecosystem="golang",
                package=package,
                from_version="1.0",
                to_version="2.0",
                repository="github.com/acme/app",
                branch=branch,
                project_dir="svc",
            )
        )
        session.commit()
    return package


def _merged_and_scanned(engine, role_engines, forge, asset):
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]
    forge.state = "merged"
    _observe(engine, run_id)
    assert _sweep(engine, role_engines) == []
    _rescan(engine, asset, [_STEADY], run_id=run_id, commit=MERGE)
    assert _sweep(engine, role_engines) == [], "what Go builds was not checked yet"
    return run_id


@pytest.mark.parametrize(
    ("path", "content", "reason"),
    [
        (
            "go.work",
            "go 1.27\n\nuse ./svc\n\nreplace {} => ./old\n",
            "go.work replaces {}",
        ),
        (
            "svc/vendor/modules.txt",
            "# {} v1.0.0\n## explicit\n",
            "svc/vendor/modules.txt lists {} v1.0.0",
        ),
        (
            "svc/vendor/example.com/a/a.go",
            "package a\n",
            "svc/vendor/modules.txt does not list {} v2.0.0",
        ),
    ],
    ids=["go-work", "vendor", "vendor-without-its-list"],
)
def test_a_merged_go_upgrade_that_is_not_what_go_builds_is_not_marked_fixed(
    engine, role_engines, requester, repo, forge, path, content, reason
):
    asset, _, finding = repo
    package = _go_change(engine, requester, finding)
    forge.files = {
        "svc/go.mod": f"module example.com/svc\n\nrequire {package} v2.0.0\n",
        path: content.format(package),
    }
    run_id = _merged_and_scanned(engine, role_engines, forge, asset)
    assert _observe(engine, run_id) == [{"status": "not_covered", "commit": MERGE}]
    assert _sweep(engine, role_engines) == []
    assert _finding(engine, finding.id).state == "verifying"

    _expire(engine, run_id)
    [finished] = _sweep(engine, role_engines)
    assert finished["state"] == "inconclusive"
    assert reason.format(package) in finished["reason"]
    assert _finding(engine, finding.id).state == "discovered"


def test_a_merged_go_upgrade_is_fixed_once_its_workspace_is_checked(
    engine, role_engines, requester, repo, forge
):
    asset, _, finding = repo
    package = _go_change(engine, requester, finding)
    forge.files = {
        "svc/go.mod": f"module example.com/svc\n\nrequire {package} v2.0.0\n",
        "go.work": "go 1.27\n\nuse ./svc\n",
    }
    run_id = _merged_and_scanned(engine, role_engines, forge, asset)
    assert _observe(engine, run_id) == [{"status": "covered", "commit": MERGE}]
    assert (MERGE, "go.work") in forge.asked
    assert [r["state"] for r in _sweep(engine, role_engines)] == ["resolved"]


@pytest.mark.parametrize("fixed_version", [None, "4.0.0"])
@pytest.mark.parametrize(
    ("vendored", "status", "state"),
    [("v2.0.0", "covered", "resolved"), ("v3.0.0", "not_covered", "verifying")],
    ids=["refreshed", "still-malicious"],
)
def test_a_merged_go_pin_is_checked_against_the_pinned_version(
    engine, role_engines, requester, repo, forge, vendored, status, state, fixed_version
):
    asset, _, finding = repo
    package = _go_change(engine, requester, finding, action="package.pin")
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE component SET version = '3.0.0' WHERE id = :id"),
            {"id": finding.component_id},
        )
        connection.execute(
            text("UPDATE finding SET fixed_version = :fixed WHERE id = :id"),
            {"id": finding.id, "fixed": fixed_version},
        )
    forge.files = {
        "svc/go.mod": f"module example.com/svc\n\nrequire {package} v2.0.0\n",
        "svc/vendor/modules.txt": f"# {package} {vendored}\n## explicit\n",
    }
    run_id = _merged_and_scanned(engine, role_engines, forge, asset)
    assert _observe(engine, run_id) == [{"status": status, "commit": MERGE}]
    _sweep(engine, role_engines)
    assert _finding(engine, finding.id).state == state


def test_a_merged_go_upgrade_of_an_unrecorded_project_is_not_marked_fixed(
    engine, role_engines, requester, repo, forge
):
    asset, _, finding = repo
    _go_change(engine, requester, finding, branch="athena/other")
    run_id = _merged_and_scanned(engine, role_engines, forge, asset)
    _observe(engine, run_id)
    assert _sweep(engine, role_engines) == []
    assert "not on record" in _run_row(engine, run_id).merge_note


def test_a_merged_go_upgrade_is_not_marked_fixed_when_the_vendor_lookup_fails(
    engine, role_engines, requester, repo, forge
):
    asset, _, finding = repo
    package = _go_change(engine, requester, finding)
    forge.files = {"svc/go.mod": f"module example.com/svc\n\nrequire {package} v2.0.0\n"}

    def refuse(*_args):
        raise ForgeUnavailable("api.github.com answered 502")

    forge.path_kind = refuse
    run_id = _merged_and_scanned(engine, role_engines, forge, asset)
    _observe(engine, run_id)
    assert _sweep(engine, role_engines) == []
    assert "answered 502" in _run_row(engine, run_id).merge_note
    assert _finding(engine, finding.id).state == "verifying"


def test_a_rescan_without_the_merged_commit_does_not_count_either_way(
    engine, role_engines, requester, repo, forge
):
    asset, vulnerable, finding = repo
    _pull_request_change(engine, requester, finding)
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]
    forge.state = "merged"
    _observe(engine, run_id)
    _sweep(engine, role_engines)

    for components in ([_STEADY], [vulnerable, _STEADY]):
        _rescan(engine, asset, components, run_id=run_id, commit=UNRELATED)
        assert _sweep(engine, role_engines) == []
        _observe(engine, run_id)
        assert _sweep(engine, role_engines) == []
    assert "lacks the merge" in _run_row(engine, run_id).merge_note
    assert _finding(engine, finding.id).state == "verifying"

    _rescan(engine, asset, [vulnerable, _STEADY], run_id=run_id, commit=MERGE)
    assert [r["state"] for r in _sweep(engine, role_engines)] == ["reopened"]


@pytest.mark.parametrize(
    ("broken", "note"),
    [
        ({"state": "closed"}, "closed without being merged"),
        ({"state": "merged", "base": "develop"}, "merged into another branch"),
        ({"state": "merged", "branch": "someone/else"}, "not from the branch"),
        ({"down": True}, "answered 503"),
    ],
)
def test_only_the_changes_own_merge_counts(
    engine, role_engines, requester, repo, forge, broken, note
):
    _, _, finding = repo
    _pull_request_change(engine, requester, finding)
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]
    for name, value in broken.items():
        setattr(forge, name, value)

    assert [o["status"] for o in _observe(engine, run_id)] == ["waiting"]
    row = _run_row(engine, run_id)
    assert row.merge_observed_at is None
    assert note in row.merge_note


def test_a_change_with_no_recorded_pull_request_or_reader_is_never_credited(
    engine, role_engines, requester, repo, forge, monkeypatch
):
    from athena.workers import verify_jobs

    _, _, finding = repo
    _pull_request_change(engine, requester, finding, reference=False)
    run_id = _as(role_engines, SCHEDULER, start_verifications)[0]["id"]
    forge.state = "merged"
    assert _observe(engine, run_id) == [{"status": "waiting", "reason": verify_jobs.NO_REFERENCE}]
    assert forge.asked == []

    monkeypatch.setattr(verify_jobs, "forge_client", lambda: None)
    _sweep(engine, role_engines)
    assert _observe(engine, run_id) == [{"status": "waiting", "reason": verify_jobs.NO_READER}]


def test_the_database_refuses_to_resolve_an_unmerged_pull_request(
    engine, role_engines, requester, repo, forge
):
    _, _, finding = repo
    _pull_request_change(engine, requester, finding)
    _as(role_engines, SCHEDULER, start_verifications)
    with pytest.raises(IntegrityError), engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE verification_run SET state = 'resolved', reason = 'x', "
                "completed_at = now()"
            )
        )


def test_a_clean_run_behind_a_full_batch_of_waiting_runs_still_finishes(
    engine, role_engines, requester, repo
):
    from athena.approvals.verification import BATCH

    asset, _, finding = repo
    for _ in range(BATCH):
        _pull_request_change(engine, requester, finding)
    assert len(_as(role_engines, SCHEDULER, start_verifications)) == BATCH
    change = _change_for(engine, requester, finding)
    [clean] = _as(role_engines, SCHEDULER, start_verifications)
    _rescan(engine, asset, [_STEADY], run_id=clean["id"])

    assert _as(role_engines, SCHEDULER, complete_verifications) == []
    finished = _as(role_engines, SCHEDULER, complete_verifications)

    assert [(r["state"], r["change_record_id"]) for r in finished] == [("resolved", str(change))]
    with engine.connect() as connection:
        waiting = connection.execute(
            text(
                "SELECT count(*) FROM verification_run "
                "WHERE state = 'scanning' AND next_due_at > now()"
            )
        ).scalar_one()
    assert waiting == BATCH


def test_the_worker_writes_only_the_merge_observation(role_engines):
    for statement in (
        "UPDATE verification_run SET state = 'resolved'",
        "UPDATE verification_run SET scan_requested_at = now()",
        "UPDATE change_record SET applied_reference = '{}'",
        "SELECT parameters FROM change_record LIMIT 1",
    ):
        with pytest.raises(ProgrammingError), role_engines[WORKER].begin() as connection:
            connection.execute(text(statement))
