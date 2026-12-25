from __future__ import annotations

import secrets
import uuid
from urllib.parse import urlsplit, urlunsplit

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from athena.db.roles import (
    MIGRATE,
    SERVICE_ROLES,
    bootstrap_migrate_role,
    migration_owner_status,
    provision_logins,
)
from tests.conftest import _dsn_for


def _with_database(dsn: str, name: str) -> str:
    parts = urlsplit(dsn)
    return urlunsplit((parts.scheme, parts.netloc, f"/{name}", parts.query, parts.fragment))


def _alembic(dsn: str, verb: str, target: str) -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", dsn)
    getattr(command, verb)(cfg, target)


@pytest.fixture
def fresh_database(engine):
    superuser_dsn = engine.url.render_as_string(hide_password=False)
    name = f"athena_migrate_{uuid.uuid4().hex[:10]}"
    admin = create_engine(superuser_dsn, isolation_level="AUTOCOMMIT", future=True)
    with admin.connect() as connection:
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    created = []

    def connect(dsn: str):
        made = create_engine(dsn, future=True)
        created.append(made)
        return made

    yield _with_database(superuser_dsn, name), connect
    for made in created:
        made.dispose()
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        for role in SERVICE_ROLES.values():
            connection.execute(text(f'ALTER ROLE "{role}" NOLOGIN'))
    admin.dispose()


def _bootstrap(superuser, password: str) -> dict:
    with superuser.begin() as connection:
        return bootstrap_migrate_role(connection, password)


def _owners(engine) -> dict:
    with engine.connect() as connection:
        return migration_owner_status(connection)


def test_a_fresh_install_is_migrated_by_a_non_superuser_owner(fresh_database, tmp_path):
    superuser_dsn, connect = fresh_database
    superuser = connect(superuser_dsn)
    password = secrets.token_urlsafe(24)
    outcome = _bootstrap(superuser, password)
    assert outcome["role"] == MIGRATE

    migrate_dsn = _dsn_for(superuser_dsn, MIGRATE, password)
    _alembic(migrate_dsn, "upgrade", "head")
    assert _owners(superuser) == {"owners": [MIGRATE], "superuser_owners": []}

    migrate = connect(migrate_dsn)
    with migrate.connect() as connection:
        attributes = connection.execute(
            text(
                "SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls, "
                "rolinherit FROM pg_roles WHERE rolname = current_user"
            )
        ).one()
    assert tuple(attributes) == (False, True, False, False, False, False)

    for service in SERVICE_ROLES:
        (tmp_path / f"{service}_db_password").write_text(secrets.token_urlsafe(16))
    with migrate.begin() as connection:
        enabled = provision_logins(connection, tmp_path)
    assert enabled == {"enabled": sorted(SERVICE_ROLES.values()), "skipped": []}

    _alembic(migrate_dsn, "downgrade", "0032")
    _alembic(migrate_dsn, "upgrade", "head")
    assert _owners(superuser)["superuser_owners"] == []


def test_an_existing_install_moves_ownership_to_the_migrate_role(fresh_database):
    superuser_dsn, connect = fresh_database
    superuser = connect(superuser_dsn)
    _alembic(superuser_dsn, "upgrade", "head")
    before = _owners(superuser)
    assert before["superuser_owners"]

    password = secrets.token_urlsafe(24)
    outcome = _bootstrap(superuser, password)
    assert outcome["transferred"] > 0
    assert set(outcome["administers"]) == set(SERVICE_ROLES.values())
    assert _owners(superuser) == {"owners": [MIGRATE], "superuser_owners": []}
    with superuser.connect() as connection:
        leftovers = connection.execute(
            text(
                "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname = 'public' AND pg_get_userbyid(p.proowner) <> :owner"
            ),
            {"owner": MIGRATE},
        ).scalar_one()
        enum_owner = connection.execute(
            text("SELECT pg_get_userbyid(typowner) FROM pg_type WHERE typname = 'finding_state'")
        ).scalar_one()
    assert leftovers == 0
    assert enum_owner == MIGRATE

    rotated = secrets.token_urlsafe(24)
    again = _bootstrap(superuser, rotated)
    assert again["created"] is False
    assert again["transferred"] == 0

    stale = create_engine(_dsn_for(superuser_dsn, MIGRATE, password), future=True)
    with pytest.raises(DBAPIError):
        stale.connect()
    stale.dispose()

    migrate = connect(_dsn_for(superuser_dsn, MIGRATE, rotated))
    with migrate.connect() as connection:
        transaction = connection.begin()
        connection.execute(text("DROP TRIGGER audit_event_no_update ON audit_event"))
        transaction.rollback()
    _alembic(_dsn_for(superuser_dsn, MIGRATE, rotated), "downgrade", "0031")
    _alembic(_dsn_for(superuser_dsn, MIGRATE, rotated), "upgrade", "head")
    assert _owners(superuser)["superuser_owners"] == []


def test_the_migrate_role_cannot_escalate_or_bootstrap_itself(fresh_database):
    superuser_dsn, connect = fresh_database
    superuser = connect(superuser_dsn)
    password = secrets.token_urlsafe(24)
    _bootstrap(superuser, password)
    migrate = connect(_dsn_for(superuser_dsn, MIGRATE, password))
    for statement in (
        f'ALTER ROLE "{MIGRATE}" SUPERUSER',
        f'ALTER ROLE "{MIGRATE}" BYPASSRLS',
        "CREATE ROLE athena_probe SUPERUSER",
        "ALTER SYSTEM SET log_statement = 'none'",
    ):
        with pytest.raises(DBAPIError), migrate.begin() as connection:
            connection.execute(text(statement))
    with migrate.begin() as connection, pytest.raises(PermissionError):
        bootstrap_migrate_role(connection, password)


def test_db_bootstrap_cli_creates_the_role_and_audits_once_the_chain_exists(
    fresh_database, tmp_path, monkeypatch
):
    import athena.config as config
    from athena.cli import main

    superuser_dsn, connect = fresh_database
    superuser = connect(superuser_dsn)
    parts = urlsplit(superuser_dsn)
    settings = config.Settings(
        db_host=parts.hostname,
        db_port=parts.port or 5432,
        db_name=parts.path.lstrip("/"),
        db_user=parts.username,
        db_password=parts.password,
        db_role_secrets_dir=str(tmp_path),
    )
    monkeypatch.setattr(config, "_settings", settings)
    assert main(["db-bootstrap"]) == 2

    password = secrets.token_urlsafe(24)
    (tmp_path / "migrate_db_password").write_text(password + "\n")
    assert main(["db-bootstrap"]) == 0
    _alembic(_dsn_for(superuser_dsn, MIGRATE, password), "upgrade", "head")
    assert main(["db-bootstrap"]) == 0
    with superuser.connect() as connection:
        audited = connection.execute(
            text(
                "SELECT actor, detail FROM audit_event "
                "WHERE action = 'DB_MIGRATE_ROLE_BOOTSTRAPPED'"
            )
        ).all()
    assert len(audited) == 1
    assert audited[0].actor == "host:db-bootstrap"
    assert audited[0].detail["created"] is False
