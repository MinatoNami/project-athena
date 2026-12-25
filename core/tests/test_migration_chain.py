from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "athena/db/migrations/versions"


def _assigned(name: str) -> list[str]:
    pattern = re.compile(rf'^{name} = "(\w+)"', re.M)
    return [m for path in VERSIONS.glob("*.py") for m in pattern.findall(path.read_text())]


def test_revision_ids_are_unique_and_form_one_line():
    # alembic only warns when two files share a revision id, and drops one of them
    revisions = _assigned("revision")
    assert [r for r, n in Counter(revisions).items() if n > 1] == []
    parents = _assigned("down_revision")
    assert [r for r, n in Counter(parents).items() if n > 1] == []
    assert len(set(revisions) - set(parents)) == 1
