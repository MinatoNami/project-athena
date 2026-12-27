from __future__ import annotations

from alembic import op

revision = "0095"
down_revision = "0094"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE node ADD COLUMN status varchar(16)"
        " CONSTRAINT node_status_known CHECK (status IS NULL OR status IN"
        " ('reporting', 'late', 'offline', 'never_reported', 'revoked'))"
    )
    op.execute("ALTER TABLE node ADD COLUMN status_changed_at timestamptz")


def downgrade() -> None:
    op.execute("ALTER TABLE node DROP COLUMN status_changed_at")
    op.execute("ALTER TABLE node DROP COLUMN status")
