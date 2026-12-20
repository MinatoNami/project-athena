from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.approvals.attention import (
    escalate_needs_human,
    executor_lock_parts,
    reconcile_at_startup,
    stuck_applying,
)
from athena.approvals.verification import complete_verifications, runs_for, start_verifications
from athena.db.models import Finding
from athena.db.roles import API, SCHEDULER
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
            text("DELETE FROM job WHERE payload->>'asset_id' = :a"), {"a": str(asset.id)}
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


def _rescan(engine, asset, components, **kwargs):
    with Session(engine, expire_on_commit=False) as session:
        merged = session.merge(asset)
        run = _absence_scan(session, merged, components, **kwargs)
        session.commit()
    return run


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
    assert queued.payload == {"asset_id": str(asset.id)}
    assert _as(role_engines, SCHEDULER, start_verifications) == []
    assert _as(role_engines, SCHEDULER, complete_verifications) == []

    scan = _rescan(engine, asset, [_STEADY])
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
    _as(role_engines, SCHEDULER, start_verifications)

    _rescan(engine, asset, [vulnerable, _STEADY])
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

    _rescan(engine, asset, [_STEADY], status="partial")
    assert _as(role_engines, SCHEDULER, complete_verifications) == []
    assert _finding(engine, finding.id).state == "verifying"

    with engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE verification_run SET deadline_at = now() - interval '1 minute' "
                "WHERE id = :id"
            ),
            {"id": started[0]["id"]},
        )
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


def test_a_pull_request_change_waits_for_the_merge_instead_of_reopening(
    engine, role_engines, requester, repo
):
    asset, vulnerable, finding = repo
    with engine.begin() as connection:
        change = make_change_record(
            connection,
            requester,
            finding_id=finding.id,
            advisory_revision=finding.advisory_revision,
        )
        connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER USER"))
        connection.execute(
            text(
                "UPDATE change_record SET action = 'forge.open_pull_request', state = 'verified' "
                "WHERE id = :id"
            ),
            {"id": change},
        )
        connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER USER"))
    started = _as(role_engines, SCHEDULER, start_verifications)
    assert started[0]["state"] == "scanning"

    _rescan(engine, asset, [vulnerable, _STEADY])
    assert _as(role_engines, SCHEDULER, complete_verifications) == []
    assert _finding(engine, finding.id).state == "verifying"
    with engine.connect() as connection:
        rounds = connection.execute(
            text("SELECT count(*) FROM job WHERE key LIKE :k"),
            {"k": f"verify:{started[0]['id']}:%"},
        ).scalar_one()
    assert rounds == 1

    _rescan(engine, asset, [_STEADY])
    finished = _as(role_engines, SCHEDULER, complete_verifications)
    assert [r["state"] for r in finished] == ["resolved"]
