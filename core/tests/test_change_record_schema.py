from __future__ import annotations

import hashlib
import json
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, InternalError, ProgrammingError

from athena.db.roles import API, EXECUTOR, SIGNER, WORKER
from tests.test_db_roles import _allowed, _denied

CHECK_VIOLATION = "23514"


def _digest(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@pytest.fixture
def requester(engine):
    user_id = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO app_user (id, email, password_hash, role) "
                "VALUES (:id, :email, 'x', 'operator')"
            ),
            {"id": user_id, "email": f"req-{user_id.hex[:10]}@example.test"},
        )
    yield user_id
    with engine.begin() as connection:
        _purge(connection, user_id)
        connection.execute(text("DELETE FROM app_user WHERE id = :id"), {"id": user_id})


def _purge(connection, user_id):
    records = list(
        connection.execute(
            text("SELECT id FROM change_record WHERE requester_id = :u"), {"u": user_id}
        ).scalars()
    )
    if not records:
        return
    connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER change_record_guard"))
    connection.execute(
        text("UPDATE change_record SET claimed_by_grant = NULL WHERE id = ANY(:ids)"),
        {"ids": records},
    )
    connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER change_record_guard"))
    grants = list(
        connection.execute(
            text(
                "SELECT approver_id, credential_id FROM approval_grant "
                "WHERE change_record_id = ANY(:ids)"
            ),
            {"ids": records},
        ).all()
    )
    connection.execute(
        text("DELETE FROM approval_grant WHERE change_record_id = ANY(:ids)"), {"ids": records}
    )
    connection.execute(
        text("DELETE FROM signer_challenge WHERE change_record_id = ANY(:ids)"), {"ids": records}
    )
    for _, credential in grants:
        connection.execute(
            text("DELETE FROM approver_credential WHERE id = :id"), {"id": credential}
        )
    connection.execute(text("DELETE FROM change_record WHERE id = ANY(:ids)"), {"ids": records})
    for approver, _ in grants:
        connection.execute(text("DELETE FROM app_user WHERE id = :id"), {"id": approver})


def _insert_as_api(role_engines, requester_id, **extra):
    plan = {"action": "noop", "target": "asset:1", "changes": []}
    columns = {
        "action": "noop",
        "target": "asset:1",
        "parameters": "{}",
        "dry_run_output": json.dumps(plan),
        "dry_run_digest": _digest(plan),
        "requester_id": requester_id,
        **extra,
    }
    names = ", ".join(columns)
    values = ", ".join(
        f"CAST(:{c} AS jsonb)" if c in ("parameters", "dry_run_output") else f":{c}"
        for c in columns
    )
    statement = f"INSERT INTO change_record ({names}) VALUES ({values}) RETURNING id"  # noqa: S608
    with role_engines[API].begin() as connection:
        return connection.execute(text(statement), columns).scalar_one()


def _signed_grant(engine, record_id, *, state="issued"):
    credential_owner = uuid.uuid4()
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO app_user (id, email, password_hash, role) "
                "VALUES (:id, :email, 'x', 'approver')"
            ),
            {"id": credential_owner, "email": f"apr-{credential_owner.hex[:10]}@example.test"},
        )
        credential = connection.execute(
            text(
                "INSERT INTO approver_credential (user_id, role, credential_id, public_key, "
                "algorithm, enrolled_by) VALUES (:u, 'approver', :cid, '\\x00', -8, 'test') "
                "RETURNING id"
            ),
            {"u": credential_owner, "cid": secrets.token_urlsafe(24)},
        ).scalar_one()
        nonce = os.urandom(32)
        challenge = connection.execute(
            text(
                "INSERT INTO signer_challenge (purpose, nonce, challenge, binding_hash, binding, "
                "change_record_id, subject_user_id, expires_at) VALUES ('approve', :n, :c, :b, "
                "'{}'::jsonb, :r, :u, now() + interval '1 minute') RETURNING id"
            ),
            {
                "n": nonce,
                "c": hashlib.sha256(nonce).digest(),
                "b": "0" * 64,
                "r": record_id,
                "u": credential_owner,
            },
        ).scalar_one()
        now = datetime.now(UTC)
        return connection.execute(
            text(
                "INSERT INTO approval_grant (change_record_id, challenge_id, credential_id, "
                "approver_id, action, target, parameters, dry_run_hash, payload, signature, "
                "key_id, nonce, issued_at, expires_at) VALUES (:r, :ch, :cr, :u, 'noop', "
                "'asset:1', '{}'::jsonb, :h, '{}', 'sig', 'k', :nonce, :i, :e) RETURNING id"
            ),
            {
                "r": record_id,
                "ch": challenge,
                "cr": credential,
                "u": credential_owner,
                "h": "0" * 64,
                "nonce": secrets.token_hex(16),
                "i": now,
                "e": now + timedelta(minutes=5),
            },
        ).scalar_one()


def _approve(engine, record_id):
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE change_record SET state = 'approved' WHERE id = :id"), {"id": record_id}
        )


def test_the_api_creates_a_record_that_starts_proposed_and_unclaimed(role_engines, requester):
    record_id = _insert_as_api(role_engines, requester)
    row = _allowed(
        role_engines[API],
        "SELECT state, claimed_by_grant FROM change_record WHERE id = :id",
        {"id": record_id},
    )
    assert row == [("proposed", None)]


@pytest.mark.parametrize("column", ["claimed_by_grant", "state", "id", "created_at"])
def test_the_api_cannot_set_anything_but_the_creation_columns(role_engines, requester, column):
    values = {
        "claimed_by_grant": str(uuid.uuid4()),
        "state": "approved",
        "id": str(uuid.uuid4()),
        "created_at": "2020-01-01T00:00:00Z",
    }
    _denied(
        role_engines[API],
        "INSERT INTO change_record (action, target, dry_run_output, dry_run_digest, "  # noqa: S608
        f"requester_id, {column}) VALUES ('noop', 'x', '{{}}'::jsonb, :d, :r, :v)",
        {"d": "0" * 64, "r": requester, "v": values[column]},
    )


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE change_record SET state = 'approved'",
        "UPDATE change_record SET claimed_by_grant = gen_random_uuid()",
        "DELETE FROM change_record",
        "INSERT INTO approval_grant (change_record_id) VALUES (gen_random_uuid())",
        "UPDATE approval_grant SET state = 'issued'",
        "INSERT INTO signer_challenge (purpose) VALUES ('approve')",
        "UPDATE signer_challenge SET consumed_at = NULL",
        "INSERT INTO approver_credential (user_id) VALUES (gen_random_uuid())",
        "UPDATE approver_credential SET role = 'admin'",
    ],
)
def test_the_api_can_only_read_signer_owned_state(role_engines, statement):
    _denied(role_engines[API], statement)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE change_record SET target = 'elsewhere'",
        "UPDATE change_record SET dry_run_digest = dry_run_digest",
        "INSERT INTO change_record (action) VALUES ('noop')",
        "INSERT INTO approval_grant (change_record_id) VALUES (gen_random_uuid())",
        "UPDATE approval_grant SET payload = payload",
        "UPDATE approver_credential SET sign_count = sign_count",
        "SELECT 1 FROM signer_challenge LIMIT 1",
        "SELECT risk_band FROM finding LIMIT 1",
    ],
)
def test_the_executor_touches_only_claim_columns(role_engines, statement):
    _denied(role_engines[EXECUTOR], statement)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE change_record SET claimed_by_grant = gen_random_uuid()",
        "UPDATE change_record SET target = 'elsewhere'",
        "INSERT INTO change_record (action) VALUES ('noop')",
        "UPDATE approver_credential SET role = 'admin'",
        "UPDATE approver_credential SET public_key = public_key",
        "UPDATE approval_grant SET payload = payload",
        "SELECT password_hash FROM app_user LIMIT 1",
        "SELECT mfa_secret FROM app_user LIMIT 1",
        "SELECT title FROM finding LIMIT 1",
        "UPDATE control_state SET halted = false",
    ],
)
def test_the_signer_writes_only_its_own_tables(role_engines, statement):
    _denied(role_engines[SIGNER], statement)


def test_the_signer_reads_only_the_columns_it_checks(role_engines):
    _allowed(role_engines[SIGNER], "SELECT id, role, disabled_at FROM app_user LIMIT 1")
    _allowed(
        role_engines[SIGNER],
        "SELECT id, advisory_revision, vulnerability_id FROM finding LIMIT 1",
    )
    _allowed(role_engines[SIGNER], "SELECT id, revision FROM vulnerability LIMIT 1")
    _allowed(role_engines[SIGNER], "SELECT halted FROM control_state")


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT dry_run_output FROM change_record LIMIT 1",
        "SELECT 1 FROM approval_grant LIMIT 1",
        "SELECT 1 FROM approver_credential LIMIT 1",
    ],
)
def test_the_worker_has_no_access_to_approvals(role_engines, statement):
    _denied(role_engines[WORKER], statement)


def _claim(connection, record_id, grant_id) -> int:
    return connection.execute(
        text(
            "UPDATE change_record SET state = 'applying', claimed_by_grant = :g "
            "WHERE id = :id AND state = 'approved' AND claimed_by_grant IS NULL"
        ),
        {"g": grant_id, "id": record_id},
    ).rowcount


def test_the_executor_claims_a_normally_created_record_once(role_engines, engine, requester):
    record_id = _insert_as_api(role_engines, requester)
    first = _signed_grant(engine, record_id)
    second = _signed_grant(engine, record_id)
    _approve(engine, record_id)

    with role_engines[EXECUTOR].begin() as connection:
        assert _claim(connection, record_id, first) == 1
        connection.execute(
            text("UPDATE approval_grant SET state = 'applying' WHERE id = :g"), {"g": first}
        )
    with role_engines[EXECUTOR].begin() as connection:
        assert _claim(connection, record_id, second) == 0
        connection.execute(
            text(
                "UPDATE approval_grant SET state = 'consumed', outcome = 'lost_claim' WHERE id = :g"
            ),
            {"g": second},
        )
    with role_engines[EXECUTOR].begin() as connection:
        finished = connection.execute(
            text(
                "UPDATE change_record SET state = 'verified' "
                "WHERE id = :id AND claimed_by_grant = :g AND state = 'applying'"
            ),
            {"id": record_id, "g": first},
        ).rowcount
        connection.execute(
            text(
                "UPDATE approval_grant SET state = 'consumed', outcome = 'verified' WHERE id = :g"
            ),
            {"g": first},
        )
    assert finished == 1
    rows = _allowed(
        role_engines[API],
        "SELECT state, claimed_by_grant FROM change_record WHERE id = :id",
        {"id": record_id},
    )
    assert rows == [("verified", first)]


def _rejected(connection_factory, statement, params):
    with connection_factory.connect() as connection:
        with pytest.raises((IntegrityError, InternalError, ProgrammingError)) as caught:
            connection.execute(text(statement), params)
        connection.rollback()
    assert caught.value.orig.sqlstate == CHECK_VIOLATION, caught.value


def test_a_claim_cannot_be_moved_to_another_grant(role_engines, engine, requester):
    record_id = _insert_as_api(role_engines, requester)
    first = _signed_grant(engine, record_id)
    second = _signed_grant(engine, record_id)
    _approve(engine, record_id)
    with role_engines[EXECUTOR].begin() as connection:
        assert _claim(connection, record_id, first) == 1
    _rejected(
        role_engines[EXECUTOR],
        "UPDATE change_record SET claimed_by_grant = :g WHERE id = :id",
        {"g": second, "id": record_id},
    )


def test_a_grant_for_another_record_cannot_claim(role_engines, engine, requester):
    record_id = _insert_as_api(role_engines, requester)
    other = _insert_as_api(role_engines, requester)
    foreign = _signed_grant(engine, other)
    _approve(engine, record_id)
    _rejected(
        role_engines[EXECUTOR],
        "UPDATE change_record SET state = 'applying', claimed_by_grant = :g WHERE id = :id",
        {"g": foreign, "id": record_id},
    )


def test_an_unapproved_record_cannot_be_claimed_or_applied(role_engines, engine, requester):
    record_id = _insert_as_api(role_engines, requester)
    grant = _signed_grant(engine, record_id)
    _rejected(
        role_engines[EXECUTOR],
        "UPDATE change_record SET state = 'applying', claimed_by_grant = :g WHERE id = :id",
        {"g": grant, "id": record_id},
    )
    _rejected(
        role_engines[EXECUTOR],
        "UPDATE change_record SET state = 'applying' WHERE id = :id",
        {"id": record_id},
    )


def test_even_the_owner_cannot_rewrite_a_record(engine, role_engines, requester):
    record_id = _insert_as_api(role_engines, requester)
    _rejected(
        engine,
        "UPDATE change_record SET dry_run_digest = :d WHERE id = :id",
        {"d": "f" * 64, "id": record_id},
    )


def test_a_final_grant_cannot_be_reopened(role_engines, engine, requester):
    record_id = _insert_as_api(role_engines, requester)
    grant = _signed_grant(engine, record_id)
    with role_engines[EXECUTOR].begin() as connection:
        connection.execute(
            text("UPDATE approval_grant SET state = 'consumed' WHERE id = :g"), {"g": grant}
        )
    _rejected(
        role_engines[EXECUTOR],
        "UPDATE approval_grant SET state = 'issued' WHERE id = :g",
        {"g": grant},
    )
    _rejected(
        role_engines[EXECUTOR],
        "UPDATE approval_grant SET state = 'applying' WHERE id = :g",
        {"g": grant},
    )
