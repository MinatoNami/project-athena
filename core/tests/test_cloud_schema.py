from __future__ import annotations

import pytest
from sqlalchemy import text

from athena.db.roles import API, EGRESS_PROXY, EXECUTOR, SCHEDULER, SIGNER, WORKER
from athena.inventory.identity import AssetKind, IdentityError, identity_for

CLOUD_TABLES = ("cloud_account", "cloud_credential")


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
    command.upgrade(cfg, "head")
    assert _tables(engine) == set(CLOUD_TABLES)
    assert _privilege(engine, API, "cloud_account", "INSERT")


@pytest.mark.parametrize(
    ("role", "table", "privilege", "expected"),
    [
        (API, "cloud_account", "DELETE", True),
        (API, "cloud_credential", "INSERT", True),
        (WORKER, "cloud_account", "UPDATE", True),
        (WORKER, "cloud_account", "INSERT", False),
        (WORKER, "cloud_credential", "SELECT", True),
        (WORKER, "cloud_credential", "UPDATE", False),
        (SCHEDULER, "cloud_credential", "SELECT", False),
        (SIGNER, "cloud_credential", "SELECT", False),
        (EXECUTOR, "cloud_credential", "SELECT", False),
        (EGRESS_PROXY, "cloud_credential", "SELECT", False),
    ],
)
def test_cloud_tables_are_granted_least_privilege(engine, role, table, privilege, expected):
    assert _privilege(engine, role, table, privilege) is expected


def test_a_credential_can_only_be_read_only(engine):
    with engine.connect() as conn:
        check = conn.execute(
            text(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conrelid = 'cloud_credential'::regclass AND contype = 'c' "
                "AND pg_get_constraintdef(oid) LIKE '%access%'"
            )
        ).scalar_one()
    assert "read_only" in check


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
