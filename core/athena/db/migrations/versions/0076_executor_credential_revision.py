from __future__ import annotations

from alembic import op

from athena.db.roles import API, grant_column_privileges, revoke_column_privileges

revision = "0076"
down_revision = "0075"
branch_labels = None
depends_on = None

# The API names a sealed value by its digest and still cannot read the value.
COLUMN_GRANTS = {API: {"executor_credential": {"SELECT": ("id", "name", "revision")}}}


def upgrade() -> None:
    op.execute(
        "ALTER TABLE executor_credential ADD COLUMN revision text NOT NULL "
        "GENERATED ALWAYS AS (encode(sha256(sealed), 'hex')) STORED"
    )
    grant_column_privileges(op.get_bind(), COLUMN_GRANTS)


def downgrade() -> None:
    revoke_column_privileges(op.get_bind(), COLUMN_GRANTS)
    op.execute("ALTER TABLE executor_credential DROP COLUMN revision")
