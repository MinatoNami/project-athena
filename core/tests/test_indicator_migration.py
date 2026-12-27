from __future__ import annotations

from sqlalchemy import text


def _tables(engine) -> set[str]:
    with engine.connect() as connection:
        return set(
            connection.execute(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
                    " AND tablename IN ('indicator', 'indicator_match')"
                )
            ).scalars()
        )


def _grants(engine) -> set[tuple[str, str, str]]:
    with engine.connect() as connection:
        return {
            tuple(row)
            for row in connection.execute(
                text(
                    "SELECT grantee, table_name, privilege_type"
                    " FROM information_schema.role_table_grants"
                    " WHERE table_name IN ('indicator', 'indicator_match')"
                    " AND grantee LIKE 'athena\\_%'"
                )
            )
        }


def test_the_indicator_migration_downgrades_and_upgrades_cleanly(engine):
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", engine.url.render_as_string(hide_password=False))
    previous = ScriptDirectory.from_config(cfg).get_revision("0082").down_revision

    assert _tables(engine) == {"indicator", "indicator_match"}
    granted = _grants(engine)
    assert ("athena_worker", "indicator", "INSERT") in granted
    assert ("athena_api", "indicator_match", "SELECT") in granted
    assert not any(privilege == "DELETE" for _, _, privilege in granted)

    command.downgrade(cfg, previous)
    assert _tables(engine) == set()
    assert _grants(engine) == set()

    command.upgrade(cfg, "head")
    assert _tables(engine) == {"indicator", "indicator_match"}
    assert _grants(engine) == granted
