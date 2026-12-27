from __future__ import annotations

from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE notification_delivery ADD COLUMN undelivered_recipients jsonb")
    op.execute("ALTER TABLE notification_delivery ADD COLUMN refused_recipients jsonb")
    op.execute("ALTER TABLE notification_delivery DROP CONSTRAINT notification_delivery_state_check")
    op.execute(
        "ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_state_check "
        "CHECK (state IN ('pending','delivered','partial','failed','cancelled'))"
    )


def downgrade() -> None:
    op.execute("UPDATE notification_delivery SET state = 'failed' WHERE state = 'partial'")
    op.execute("ALTER TABLE notification_delivery DROP CONSTRAINT notification_delivery_state_check")
    op.execute(
        "ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_state_check "
        "CHECK (state IN ('pending','delivered','failed','cancelled'))"
    )
    op.execute("ALTER TABLE notification_delivery DROP COLUMN IF EXISTS refused_recipients")
    op.execute("ALTER TABLE notification_delivery DROP COLUMN IF EXISTS undelivered_recipients")
