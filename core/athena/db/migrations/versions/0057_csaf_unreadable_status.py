from __future__ import annotations

from alembic import op

revision = "0057"
down_revision = "0056"
branch_labels = None
depends_on = None

BEFORE = "'unchecked', 'signed', 'hashed', 'unverified', 'rejected'"


def _allow(statuses: str) -> None:
    op.execute("ALTER TABLE csaf_document DROP CONSTRAINT IF EXISTS csaf_document_integrity")
    op.execute(
        "ALTER TABLE csaf_document ADD CONSTRAINT csaf_document_integrity"
        f" CHECK (integrity IN ({statuses}))"
    )


def upgrade() -> None:
    _allow(f"{BEFORE}, 'unreadable'")


def downgrade() -> None:
    op.execute(
        "UPDATE csaf_document SET integrity = 'unchecked', read_revision = NULL"
        " WHERE integrity = 'unreadable'"
    )
    _allow(BEFORE)
