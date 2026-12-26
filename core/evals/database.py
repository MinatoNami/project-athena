from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

CORE = Path(__file__).resolve().parents[1]
TEST_URL = "ATHENA_TEST_DB_URL"


def from_test_url() -> str | None:
    dsn = os.environ.get(TEST_URL)
    if not dsn:
        return None
    parts = urlsplit(dsn)
    os.environ.setdefault("ATHENA_DB_HOST", parts.hostname or "localhost")
    os.environ.setdefault("ATHENA_DB_PORT", str(parts.port or 5432))
    os.environ.setdefault("ATHENA_DB_NAME", parts.path.lstrip("/") or "athena")
    os.environ.setdefault("ATHENA_DB_USER", unquote(parts.username or "athena"))
    os.environ.setdefault("ATHENA_DB_PASSWORD", unquote(parts.password or ""))
    return dsn


def migrate(dsn: str) -> None:
    from alembic import command
    from alembic.config import Config

    config = Config(str(CORE / "alembic.ini"))
    config.set_main_option("script_location", str(CORE / "athena" / "db" / "migrations"))
    config.set_main_option("sqlalchemy.url", dsn)
    command.upgrade(config, "head")


def prepare() -> None:
    if (dsn := from_test_url()) is not None:
        migrate(dsn)
