from __future__ import annotations

from alembic import op

revision = "0056"
down_revision = "0059"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE csaf_document ADD COLUMN read_revision timestamptz")


def downgrade() -> None:
    op.execute("ALTER TABLE csaf_document DROP COLUMN IF EXISTS read_revision")
