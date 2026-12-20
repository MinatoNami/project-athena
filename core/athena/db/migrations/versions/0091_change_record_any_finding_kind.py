from __future__ import annotations

from alembic import op

revision = "0091"
down_revision = "0090"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE change_record DROP CONSTRAINT change_record_check")
    op.execute(
        "ALTER TABLE change_record ADD CONSTRAINT change_record_revision_needs_finding"
        " CHECK (advisory_revision IS NULL OR finding_id IS NOT NULL)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE change_record DROP CONSTRAINT change_record_revision_needs_finding")
    op.execute(
        "ALTER TABLE change_record ADD CONSTRAINT change_record_check"
        " CHECK ((finding_id IS NULL) = (advisory_revision IS NULL)) NOT VALID"
    )
