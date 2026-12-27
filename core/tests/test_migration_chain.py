from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

CORE = Path(__file__).resolve().parents[1]
MIGRATIONS = CORE / "athena/db/migrations"


def test_revision_ids_are_unique():
    # alembic only warns when two files share a revision id, and drops one of them
    found = Counter(
        revision
        for path in (MIGRATIONS / "versions").glob("*.py")
        for revision in re.findall(r'^revision = "(\w+)"', path.read_text(), re.M)
    )
    assert [revision for revision, count in found.items() if count > 1] == []


def test_there_is_one_head():
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    assert len(ScriptDirectory.from_config(config).get_heads()) == 1
