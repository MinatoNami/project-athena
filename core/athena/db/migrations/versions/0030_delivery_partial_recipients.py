from __future__ import annotations

from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE notification_delivery ADD COLUMN undelivered_recipients jsonb")


def downgrade() -> None:
    op.execute("ALTER TABLE notification_delivery DROP COLUMN IF EXISTS undelivered_recipients")
