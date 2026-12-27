from __future__ import annotations

import pytest
from sqlalchemy import text

from athena.db.roles import API, EGRESS_PROXY, EXECUTOR, SCHEDULER, SIGNER, WORKER
from athena.inventory.identity import AssetKind, IdentityError, identity_for

CLOUD_TABLES = ("cloud_account", "cloud_credential")
HEAD_TABLES = {"cloud_account"}


def _tables(engine) -> set[str]:
    with engine.connect() as conn:
        return set(
            conn.execute(
                text(
                    "SELECT table_name FROM information_schema.tables "
                    "WHERE table_schema = 'public' AND table_name = ANY(:names)"
                ),
                {"names": list(CLOUD_TABLES)},
            ).scalars()
        )


def _privilege(engine, role: str, table: str, privilege: str) -> bool:
    with engine.connect() as conn:
        return bool(
            conn.execute(
                text("SELECT has_table_privilege(:role, :table, :privilege)"),
                {"role": role, "table": table, "privilege": privilege},
            ).scalar_one()
        )


def test_migration_0083_round_trips(engine):
    from alembic import command
    from alembic.config import Config

    from tests.conftest import INTEGRATION_DSN

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", INTEGRATION_DSN)
    command.downgrade(cfg, "0029")
    assert _tables(engine) == set()
    command.upgrade(cfg, "0083")
    assert _tables(engine) == set(CLOUD_TABLES)
    command.upgrade(cfg, "head")
    assert _tables(engine) == HEAD_TABLES
    assert _privilege(engine, API, "cloud_account", "INSERT")


def test_migration_0093_moves_credentials_out_of_the_database(engine):
    from alembic import command
    from alembic.config import Config

    from tests.conftest import INTEGRATION_DSN

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", INTEGRATION_DSN)
    command.downgrade(cfg, "0092")
    assert _tables(engine) == set(CLOUD_TABLES)
    assert _privilege(engine, WORKER, "cloud_credential", "SELECT")
    command.upgrade(cfg, "head")
    assert _tables(engine) == HEAD_TABLES
    with engine.connect() as conn:
        columns = set(
            conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = 'cloud_account'"
                )
            ).scalars()
        )
    assert "credential_profile" in columns and "credential_id" not in columns


@pytest.mark.parametrize(
    ("role", "table", "privilege", "expected"),
    [
        (API, "cloud_account", "DELETE", True),
        (WORKER, "cloud_account", "UPDATE", True),
        (WORKER, "cloud_account", "INSERT", False),
        (SCHEDULER, "cloud_account", "UPDATE", False),
        (SIGNER, "cloud_account", "SELECT", False),
        (EXECUTOR, "cloud_account", "SELECT", False),
        (EGRESS_PROXY, "cloud_account", "SELECT", False),
    ],
)
def test_cloud_tables_are_granted_least_privilege(engine, role, table, privilege, expected):
    assert _privilege(engine, role, table, privilege) is expected


def test_a_credential_profile_is_a_name_not_a_value(engine):
    with engine.connect() as conn:
        check = conn.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname = 'cloud_account_credential_profile_name'"
            )
        ).scalar_one()
    assert "a-z0-9" in check


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("arn:aws:iam::123456789012:role/Deploy", "arn:aws:iam::123456789012:role/Deploy"),
        (
            "/subscriptions/ABC/resourceGroups/CI/providers/X/y/Builder",
            "/subscriptions/abc/resourcegroups/ci/providers/x/y/builder",
        ),
        (
            "//compute.googleapis.com/projects/p/zones/z/instances/i",
            "//compute.googleapis.com/projects/p/zones/z/instances/i",
        ),
    ],
)
def test_cloud_resources_are_identified_by_their_arn_or_uri(uri, expected):
    assert identity_for(AssetKind.CLOUD_RESOURCE, uri=f"  {uri} ") == expected


@pytest.mark.parametrize("uri", ["", "a", "arn:aws:iam::1:role/with space", "-flag"])
def test_unusable_cloud_identities_are_refused(uri):
    with pytest.raises(IdentityError):
        identity_for(AssetKind.CLOUD_RESOURCE, uri=uri)
