from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from athena.db.roles import (
    API,
    EGRESS_PROXY,
    EXECUTOR,
    SANDBOX_RUNNER,
    SCHEDULER,
    SERVICE_ROLES,
    SIGNER,
    WORKER,
    grant_privileges,
    provision_logins,
    revoke_everything,
    role_status,
    scram_sha256,
)

INSUFFICIENT_PRIVILEGE = "42501"
UNGRANTED_TABLES = {"secret"}
AUDIT_WRITERS = {API, WORKER, SCHEDULER, SIGNER, EXECUTOR, SANDBOX_RUNNER}


def _denied(role_engine, statement: str, params: dict | None = None) -> None:
    with role_engine.connect() as connection:
        with pytest.raises(ProgrammingError) as caught:
            connection.execute(text(statement), params or {})
        connection.rollback()
    assert caught.value.orig.sqlstate == INSUFFICIENT_PRIVILEGE, caught.value


def _allowed(role_engine, statement: str, params: dict | None = None):
    with role_engine.connect() as connection:
        result = connection.execute(text(statement), params or {}).all()
        connection.rollback()
    return result


def test_every_service_logs_in_as_itself_and_not_as_a_superuser(role_engines):
    for role, role_engine in role_engines.items():
        with role_engine.connect() as connection:
            status = role_status(connection)
        assert status["user"] == role
        assert status["privileged"] is False
        assert status["missing"] == []


def test_the_test_superuser_is_reported_as_privileged(engine):
    with engine.connect() as connection:
        status = role_status(connection)
    assert status["privileged"] is True


@pytest.mark.parametrize(
    "statement",
    [
        "DROP TRIGGER audit_event_no_update ON audit_event",
        "ALTER TABLE audit_event DISABLE TRIGGER audit_event_no_update",
        "ALTER TABLE finding ADD COLUMN smuggled text",
        "DROP TABLE job",
        "TRUNCATE job",
        "CREATE TABLE smuggled (id int)",
        "CREATE FUNCTION smuggled() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "UPDATE secret SET id = id",
    ],
)
def test_api_cannot_change_schema_or_triggers(role_engines, statement):
    _denied(role_engines[API], statement)


@pytest.mark.parametrize("role", sorted(SERVICE_ROLES.values()))
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_event SET actor = 'forged' WHERE seq = (SELECT max(seq) FROM audit_event)",
        "DELETE FROM audit_event WHERE seq = (SELECT max(seq) FROM audit_event)",
        "TRUNCATE audit_event",
    ],
)
def test_nobody_can_rewrite_the_audit_chain(role_engines, role, statement):
    _denied(role_engines[role], statement)


def test_audit_privileges_are_select_and_insert_for_every_role(engine):
    with engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT grantee, privilege_type FROM information_schema.role_table_grants "
                "WHERE table_name = 'audit_event' AND grantee = ANY(:roles)"
            ),
            {"roles": list(SERVICE_ROLES.values())},
        ).all()
    granted: dict[str, set[str]] = {}
    for grantee, privilege in rows:
        granted.setdefault(grantee, set()).add(privilege)
    assert granted == {role: {"SELECT", "INSERT"} for role in AUDIT_WRITERS}


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO finding (asset_id, component_id, vulnerability_id) "
        "SELECT gen_random_uuid(), gen_random_uuid(), 'X'",
        "UPDATE finding SET state = state",
        "DELETE FROM finding",
        "SELECT risk_band FROM finding LIMIT 1",
        "SELECT 1 FROM app_user LIMIT 1",
        "UPDATE job SET priority = priority",
        "INSERT INTO job (kind, key) VALUES ('system.echo', 'smuggled')",
        "SELECT 1 FROM secret LIMIT 1",
    ],
)
def test_executor_reads_jobs_and_appends_audit_only(role_engines, statement):
    _denied(role_engines[EXECUTOR], statement)


def test_executor_reads_jobs(role_engines):
    _allowed(role_engines[EXECUTOR], "SELECT id FROM job LIMIT 1")


@pytest.mark.parametrize(
    ("role", "statement"),
    [
        (WORKER, "UPDATE app_user SET role = role"),
        (WORKER, "INSERT INTO bootstrap_token (token_hash) VALUES ('x')"),
        (WORKER, "DELETE FROM idempotency_key"),
        (SCHEDULER, "UPDATE asset SET owner = owner"),
        (SCHEDULER, "UPDATE app_user SET role = role"),
        (SCHEDULER, "DELETE FROM finding"),
        (SIGNER, "SELECT title FROM finding LIMIT 1"),
        (SIGNER, "INSERT INTO job (kind, key) VALUES ('system.echo', 'smuggled')"),
        (API, "INSERT INTO vulnerability (id) VALUES ('SMUGGLED-1')"),
        (API, "DELETE FROM finding"),
        (API, "INSERT INTO egress_log (purpose) VALUES ('smuggled')"),
    ],
)
def test_services_cannot_write_outside_their_own_tables(role_engines, role, statement):
    _denied(role_engines[role], statement)


def test_every_application_table_is_granted_to_some_service(engine):
    with engine.connect() as connection:
        tables = set(
            connection.execute(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                    "UNION SELECT viewname FROM pg_views WHERE schemaname = 'public'"
                )
            ).scalars()
        )
        granted = set(
            connection.execute(
                text(
                    "SELECT DISTINCT table_name FROM information_schema.role_table_grants "
                    "WHERE table_schema = 'public' AND grantee = ANY(:roles)"
                ),
                {"roles": list(SERVICE_ROLES.values())},
            ).scalars()
        )
    assert tables - UNGRANTED_TABLES == granted, (
        "grant new tables to the services that use them with grant_privileges "
        "in the migration that creates them"
    )


@pytest.mark.parametrize("role", [API, WORKER, SCHEDULER, SIGNER, SANDBOX_RUNNER])
def test_core_services_append_to_the_audit_chain(role_engines, role):
    from sqlalchemy.orm import Session

    from athena.audit import record

    with Session(role_engines[role]) as session:
        event = record(
            session,
            actor=f"system:{role}",
            action="ROLE_PROBE",
            subject=f"role:{role}",
            detail={"probe": True},
        )
        session.commit()
        assert event.seq is not None


def test_executor_appends_through_its_own_writer(role_engines):
    from athena_executor.audit import record

    with role_engines[EXECUTOR].begin() as connection:
        entry = record(
            connection,
            actor="executor",
            action="ROLE_PROBE",
            subject=f"role:{EXECUTOR}",
            detail={"probe": True},
        )
    assert entry.seq is not None


def test_the_chain_stays_intact_after_appends_by_every_role(role_engines):
    from sqlalchemy.orm import Session

    from athena.audit import record, verify_chain

    with Session(role_engines[SCHEDULER]) as session:
        record(session, actor="system:probe", action="ROLE_PROBE", subject="role:chain")
        session.commit()
    with Session(role_engines[API]) as session:
        assert verify_chain(session)["intact"] is True


@pytest.fixture
def api_as_its_role(role_engines, monkeypatch, engine):
    from sqlalchemy.orm import sessionmaker

    import athena.db.base as base
    from athena.api.auth import hash_token
    from athena.db.models import Session_, User

    api_engine = role_engines[API]
    monkeypatch.setattr(base, "_engine", api_engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=api_engine, expire_on_commit=False, future=True)
    )

    owner = sessionmaker(bind=engine, expire_on_commit=False, future=True)()
    user = User(
        email=f"auditor-{uuid.uuid4().hex[:8]}@example.test",
        password_hash=secrets.token_hex(16),
        role="auditor",
    )
    owner.add(user)
    owner.flush()
    token = secrets.token_urlsafe(32)
    owner.add(
        Session_(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    owner.commit()
    yield token
    owner.execute(text("DELETE FROM app_user WHERE id = :id"), {"id": user.id})
    owner.commit()
    owner.close()


def test_audit_routes_work_under_the_api_role(api_as_its_role):
    from fastapi.testclient import TestClient

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE

    client = TestClient(create_app(), cookies={SESSION_COOKIE: api_as_its_role})
    listed = client.get("/api/v1/audit")
    assert listed.status_code == 200, listed.text
    assert listed.json()["events"]
    verified = client.get("/api/v1/audit/verify")
    assert verified.status_code == 200, verified.text
    assert verified.json()["intact"] is True


def test_host_state_routes_work_under_the_api_role(api_as_its_role, engine):
    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session

    from athena.api.app import create_app
    from athena.api.auth import SESSION_COOKIE
    from athena.db.models import Node
    from athena.inventory.identity import AssetKind
    from athena.inventory.service import register_asset, start_scan
    from athena.nodes import host_state

    with Session(engine) as owner:
        host, _ = register_asset(
            owner, kind=AssetKind.HOST, identity_key=f"host:{uuid.uuid4()}", display_name="h"
        )
        owner.flush()
        node = Node(
            display_name="h", public_key=uuid.uuid4().bytes * 2, capabilities=[], asset_id=host.id
        )
        owner.add(node)
        run = start_scan(owner, asset=host, kind="host", tool="athena-node/list_processes")
        host_state.processes(
            owner, asset=host, run=run, data=[{"pid": 1, "user": "root", "command": "init"}]
        )
        owner.commit()
        node_id = node.id

    client = TestClient(create_app(), cookies={SESSION_COOKIE: api_as_its_role})
    for view in ("host-state", "processes", "services", "files", "binaries", "auth-events"):
        response = client.get(f"/api/v1/nodes/{node_id}/{view}")
        assert response.status_code == 200, (view, response.text)
    assert client.get(f"/api/v1/nodes/{node_id}/processes").json()["total"] == 1


def test_doctor_role_checks_pass_under_the_api_role(api_as_its_role):
    from athena.cli import _role_checks

    checks = {name: ok for name, ok, _ in _role_checks()}
    assert checks == {
        "database roles": True,
        "database identity": True,
        "migration owner": False,
    }


def test_doctor_fails_when_connected_as_a_superuser(engine, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    import athena.db.base as base
    from athena.cli import _role_checks

    monkeypatch.setattr(base, "_engine", engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=engine, expire_on_commit=False, future=True)
    )
    checks = {name: (ok, detail) for name, ok, detail in _role_checks()}
    assert checks["database identity"][0] is False
    assert "superuser" in checks["database identity"][1]


def test_doctor_fails_when_a_role_is_missing(engine, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    import athena.cli as cli
    import athena.db.base as base
    import athena.db.roles as roles

    real = roles.role_status

    def without_signer(bind):
        status = real(bind)
        return {**status, "missing": [SIGNER]}

    monkeypatch.setattr(roles, "role_status", without_signer)
    monkeypatch.setattr(base, "_engine", engine)
    monkeypatch.setattr(
        base, "_factory", sessionmaker(bind=engine, expire_on_commit=False, future=True)
    )
    checks = {name: (ok, detail) for name, ok, detail in cli._role_checks()}
    assert checks["database roles"][0] is False
    assert SIGNER in checks["database roles"][1]


def test_downgrade_revokes_every_privilege(engine):
    with engine.connect() as connection:
        transaction = connection.begin()
        revoke_everything(connection, SERVICE_ROLES.values())
        remaining = connection.execute(
            text(
                "SELECT count(*) FROM information_schema.role_table_grants "
                "WHERE table_schema = 'public' AND grantee = ANY(:roles)"
            ),
            {"roles": list(SERVICE_ROLES.values())},
        ).scalar_one()
        sequences = connection.execute(
            text("SELECT has_sequence_privilege(:role, 'audit_event_seq_seq', 'USAGE')"),
            {"role": API},
        ).scalar_one()
        transaction.rollback()
    assert remaining == 0
    assert sequences is False


def test_the_grant_helper_refuses_to_open_up_the_audit_table(engine):
    with engine.connect() as connection:
        for privileges in (("UPDATE",), ("DELETE",), ("TRUNCATE",), ("SELECT", "INSERT", "DELETE")):
            with pytest.raises(ValueError):
                grant_privileges(connection, {API: {"audit_event": privileges}})
        connection.rollback()


def test_scram_verifier_matches_the_postgres_format():
    verifier = scram_sha256("correct horse", salt=b"0123456789abcdef")
    assert verifier.startswith("SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg==$")
    assert verifier != scram_sha256("correct horse")


def test_provisioning_skips_services_without_a_password_file(engine, tmp_path):
    (tmp_path / "api_db_password").write_text("  \n", encoding="utf-8")
    with engine.connect() as connection:
        transaction = connection.begin()
        outcome = provision_logins(connection, tmp_path)
        transaction.rollback()
    assert outcome["enabled"] == []
    assert outcome["skipped"] == sorted(SERVICE_ROLES.values())


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT 1 FROM secret LIMIT 1",
        "SELECT 1 FROM finding LIMIT 1",
        "UPDATE finding SET state = state",
        "INSERT INTO finding (asset_id, component_id, vulnerability_id) "
        "SELECT gen_random_uuid(), gen_random_uuid(), 'X'",
        "SELECT 1 FROM notification_channel LIMIT 1",
        "SELECT 1 FROM audit_event LIMIT 1",
        "INSERT INTO sandbox_run (id, image, purpose, expires_at) "
        "VALUES (gen_random_uuid(), 'x', 'x', now())",
        "UPDATE sandbox_run SET finished_at = now()",
        "DELETE FROM sandbox_connection",
        "SELECT 1 FROM job LIMIT 1",
    ],
)
def test_egress_proxy_touches_only_the_sandbox_ledger(role_engines, statement):
    _denied(role_engines[EGRESS_PROXY], statement)


def test_egress_proxy_reads_grants_and_records_connections(role_engines, engine, monkeypatch):
    from sqlalchemy.orm import sessionmaker

    import athena.db.base as base
    from athena.scanners.egress import Destination, EgressAllowlist
    from athena.scanners.egress_ledger import DatabaseLedger

    ledger = DatabaseLedger()
    allowlist = EgressAllowlist(
        purpose="role-probe",
        subject="role:egress-proxy",
        destinations=(Destination(host="github.com", port=443),),
    )

    def use(made) -> None:
        monkeypatch.setattr(base, "_engine", made)
        monkeypatch.setattr(
            base, "_factory", sessionmaker(bind=made, expire_on_commit=False, future=True)
        )

    use(role_engines[SANDBOX_RUNNER])
    run_id = ledger.open_run(allowlist, image="probe", timeout=60)

    use(role_engines[EGRESS_PROXY])
    grant = ledger.active_grant(run_id)
    assert grant is not None and grant.permits("github.com", 443)
    connection_id = ledger.connection_opened(
        run_id=run_id,
        method="CONNECT",
        host="github.com",
        port=443,
        address=None,
        allowed=True,
        reason=None,
    )
    assert connection_id is not None
    ledger.connection_closed(connection_id, bytes_up=10, bytes_down=20)

    use(role_engines[SANDBOX_RUNNER])
    ledger.close_run(run_id, exit_code=0, outcome="ok")

    with engine.begin() as connection:
        row = connection.execute(
            text("SELECT bytes_down, closed_at FROM sandbox_connection WHERE id = :id"),
            {"id": connection_id},
        ).one()
        assert row.bytes_down == 20 and row.closed_at is not None
        connection.execute(text("DELETE FROM sandbox_run WHERE id = :id"), {"id": run_id})


INDICATOR_INSERT = (
    "INSERT INTO indicator (source, source_ref, type, value, confidence, valid_from,"
    " valid_until, asserted_at, content_hash) VALUES ('misp', 'role-probe', 'ipv4',"
    " '192.0.2.1', 50, now(), now() + interval '1 day', now(), 'x')"
)


def test_the_worker_writes_indicators_and_matches_but_never_deletes_them(role_engines):
    with role_engines[WORKER].connect() as connection:
        connection.execute(text(INDICATOR_INSERT))
        connection.execute(text("UPDATE indicator SET confidence = confidence"))
        connection.execute(text("UPDATE indicator_match SET confidence = confidence"))
        connection.rollback()
    _denied(role_engines[WORKER], "DELETE FROM indicator")
    _denied(role_engines[WORKER], "DELETE FROM indicator_match")


@pytest.mark.parametrize("role", [API, SCHEDULER, SIGNER, EXECUTOR, EGRESS_PROXY])
def test_only_the_worker_writes_indicators(role_engines, role):
    _denied(role_engines[role], INDICATOR_INSERT)
    _denied(role_engines[role], "UPDATE indicator_match SET retracted_at = now()")


def test_the_api_reads_indicators_and_matches(role_engines):
    _allowed(role_engines[API], "SELECT 1 FROM indicator LIMIT 1")
    _allowed(role_engines[API], "SELECT 1 FROM indicator_match LIMIT 1")


def test_only_the_worker_may_create_or_drop_telemetry_partitions(role_engines, engine):
    today = datetime.now(UTC).date()
    for role in (API, SCHEDULER, SIGNER, EXECUTOR, EGRESS_PROXY):
        _denied(role_engines[role], "SELECT telemetry_ensure_partition(:d)", {"d": today})
        _denied(
            role_engines[role],
            "SELECT telemetry_drop_partitions_before(:d)",
            {"d": today - timedelta(days=400)},
        )
    with role_engines[WORKER].connect() as connection:
        name = connection.execute(
            text("SELECT telemetry_ensure_partition(:d)"), {"d": today}
        ).scalar_one()
        connection.commit()
    assert name == f"telemetry_event_{today:%Y%m%d}"
    with engine.connect() as connection:
        public = connection.execute(
            text(
                "SELECT bool_or(has_function_privilege('public', p.oid, 'EXECUTE')) "
                "FROM pg_proc p WHERE p.proname LIKE 'telemetry_%'"
            )
        ).scalar_one()
    assert public is False


@pytest.mark.parametrize(
    ("role", "statement"),
    [
        (WORKER, "CREATE TABLE telemetry_part.smuggled (id int)"),
        (WORKER, "DROP TABLE telemetry_event"),
        (WORKER, "DELETE FROM telemetry_event"),
        (
            WORKER,
            "INSERT INTO telemetry_batch (id, source_id, format, records, record_count, "
            "received_by) VALUES (gen_random_uuid(), 's', 'tetragon', '[]', 0, 'x')",
        ),
        (API, "INSERT INTO telemetry_source (source_id, format) VALUES ('s', 'tetragon')"),
        (API, "UPDATE telemetry_source SET accepted = 0"),
        (API, "DELETE FROM telemetry_coverage"),
        (SCHEDULER, "SELECT 1 FROM telemetry_event LIMIT 1"),
    ],
)
def test_telemetry_tables_follow_least_privilege(role_engines, role, statement):
    _denied(role_engines[role], statement)


def test_the_api_stages_batches_and_reads_events(role_engines):
    _allowed(
        role_engines[API],
        "INSERT INTO telemetry_batch (id, source_id, format, records, record_count, received_by) "
        "VALUES (gen_random_uuid(), 's', 'tetragon', '[]', 0, 'x') RETURNING id",
    )
    _allowed(role_engines[API], "SELECT id FROM telemetry_event LIMIT 1")


MANDATE_INSERT = (
    "INSERT INTO investigation_mandate (mandate_id, finding_id, key_id, canonical_body, "
    "signature, issued_at, expires_at) VALUES (gen_random_uuid(), gen_random_uuid(), 'k', "
    "'{}', '\\x00'::bytea, now(), now() + interval '5 minutes') RETURNING mandate_id"
)


def test_the_worker_reads_and_records_mandates(role_engines):
    _allowed(role_engines[WORKER], MANDATE_INSERT)
    _allowed(role_engines[WORKER], "SELECT mandate_id FROM investigation_mandate LIMIT 1")
    _allowed(role_engines[SIGNER], "SELECT mandate_id FROM investigation_mandate LIMIT 1")


@pytest.mark.parametrize(
    ("role", "statement"),
    [
        (WORKER, "UPDATE investigation_mandate SET key_id = 'forged'"),
        (WORKER, "DELETE FROM investigation_mandate"),
        (WORKER, "TRUNCATE investigation_mandate"),
        (WORKER, "ALTER TABLE investigation_mandate DISABLE TRIGGER USER"),
        (WORKER, "DROP TRIGGER investigation_mandate_no_update ON investigation_mandate"),
        (SIGNER, MANDATE_INSERT),
        (SIGNER, "UPDATE investigation_mandate SET key_id = 'forged'"),
        (API, "SELECT 1 FROM investigation_mandate LIMIT 1"),
        (API, MANDATE_INSERT),
        (SCHEDULER, MANDATE_INSERT),
        (EXECUTOR, "SELECT 1 FROM investigation_mandate LIMIT 1"),
        (EGRESS_PROXY, MANDATE_INSERT),
    ],
)
def test_nobody_but_migrate_alters_mandates(role_engines, role, statement):
    _denied(role_engines[role], statement)


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT 1 FROM finding LIMIT 1",
        "SELECT 1 FROM job LIMIT 1",
        "SELECT 1 FROM secret LIMIT 1",
        "INSERT INTO job (kind, key) VALUES ('system.echo', 'smuggled')",
        "DELETE FROM sandbox_run",
        "SELECT 1 FROM sandbox_connection LIMIT 1",
        "UPDATE audit_event SET actor = actor",
    ],
)
def test_sandbox_runner_touches_only_the_run_ledger_and_the_audit_chain(role_engines, statement):
    _denied(role_engines[SANDBOX_RUNNER], statement)


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO sandbox_run (id, image, purpose, expires_at) "
        "VALUES (gen_random_uuid(), 'x', 'x', now())",
        "UPDATE sandbox_run SET finished_at = now()",
    ],
)
def test_the_worker_can_no_longer_write_egress_grants(role_engines, statement):
    _denied(role_engines[WORKER], statement)


def test_the_column_grant_helper_refuses_delete_and_the_audit_table(engine):
    from athena.db.roles import grant_column_privileges

    with engine.connect() as connection:
        with pytest.raises(ValueError):
            grant_column_privileges(connection, {API: {"finding": {"DELETE": ("id",)}}})
        with pytest.raises(ValueError):
            grant_column_privileges(connection, {API: {"audit_event": {"SELECT": ("seq",)}}})
        connection.rollback()
