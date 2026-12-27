from __future__ import annotations

import os
import secrets
from urllib.parse import quote, unquote, urlsplit, urlunsplit

import pytest

INTEGRATION_DSN = os.environ.get("ATHENA_TEST_DB_URL")

if INTEGRATION_DSN:
    parts = urlsplit(INTEGRATION_DSN)
    os.environ.setdefault("ATHENA_DB_HOST", parts.hostname or "localhost")
    os.environ.setdefault("ATHENA_DB_PORT", str(parts.port or 5432))
    os.environ.setdefault("ATHENA_DB_NAME", parts.path.lstrip("/") or "athena")
    os.environ.setdefault("ATHENA_DB_USER", unquote(parts.username or "athena"))
    os.environ.setdefault("ATHENA_DB_PASSWORD", unquote(parts.password or ""))


@pytest.fixture(scope="session")
def engine():
    if not INTEGRATION_DSN:
        pytest.skip("ATHENA_TEST_DB_URL not set; skipping integration tests")

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine

    _ensure_database_exists(INTEGRATION_DSN)

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", INTEGRATION_DSN)

    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")

    return create_engine(INTEGRATION_DSN, future=True)


def _ensure_database_exists(dsn: str) -> None:
    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import OperationalError

    target = urlsplit(dsn).path.lstrip("/")
    try:
        create_engine(dsn).connect().close()
        return
    except OperationalError as exc:
        if "does not exist" not in str(exc):
            raise

    admin = create_engine(
        dsn.rsplit("/", 1)[0] + "/postgres", isolation_level="AUTOCOMMIT", future=True
    )
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{target}"'))
    admin.dispose()


@pytest.fixture
def session(engine):
    from sqlalchemy.orm import sessionmaker

    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    s = factory()
    try:
        yield s
        s.rollback()
    finally:
        s.close()


def _dsn_for(dsn: str, user: str, password: str) -> str:
    parts = urlsplit(dsn)
    host = parts.hostname or "localhost"
    port = f":{parts.port}" if parts.port else ""
    netloc = f"{quote(user, safe='')}:{quote(password, safe='')}@{host}{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


@pytest.fixture(scope="module")
def role_engines(engine, tmp_path_factory):
    from sqlalchemy import create_engine, text

    from athena.db.roles import SERVICE_ROLES, provision_logins

    secrets_dir = tmp_path_factory.mktemp("role-secrets")
    passwords = {}
    for service, role in SERVICE_ROLES.items():
        password = secrets.token_urlsafe(24)
        (secrets_dir / f"{service}_db_password").write_text(password + "\n", encoding="utf-8")
        passwords[role] = password

    with engine.begin() as connection:
        outcome = provision_logins(connection, secrets_dir)
    assert outcome == {"enabled": sorted(SERVICE_ROLES.values()), "skipped": []}

    engines = {
        role: create_engine(_dsn_for(engine.url.render_as_string(hide_password=False), role, pw))
        for role, pw in passwords.items()
    }
    yield engines
    for made in engines.values():
        made.dispose()
    with engine.begin() as connection:
        for role in SERVICE_ROLES.values():
            connection.execute(text(f'ALTER ROLE "{role}" NOLOGIN'))


@pytest.fixture(autouse=True)
def test_mandate_signer(monkeypatch):
    import athena.workers.investigate as worker
    from tests.mandate_signer import InMemoryMandateSigner

    signer = InMemoryMandateSigner()
    monkeypatch.setattr(worker, "mandate_signer", lambda: signer)
    monkeypatch.setattr(worker, "mandate_verifier", signer.verifier)
    return signer
