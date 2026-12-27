from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql as pg

revision = "0065"
down_revision = "0064"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("investigation", sa.Column("consumed_evidence_ids", pg.JSONB))


def downgrade() -> None:
    op.drop_column("investigation", "consumed_evidence_ids")
