from __future__ import annotations

from alembic import op

revision = "0096"
down_revision = "0093"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE job ADD COLUMN claim_generation bigint NOT NULL DEFAULT 0")


def downgrade() -> None:
    op.execute("ALTER TABLE job DROP COLUMN claim_generation")
