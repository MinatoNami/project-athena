from __future__ import annotations

from alembic import op

revision = "0059"
down_revision = "0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE node ADD COLUMN user_paths jsonb NOT NULL DEFAULT '[]'::jsonb")


def downgrade() -> None:
    op.execute("ALTER TABLE node DROP COLUMN IF EXISTS user_paths")
