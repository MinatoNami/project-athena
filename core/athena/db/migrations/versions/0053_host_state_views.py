from __future__ import annotations

from alembic import op

from athena.db.roles import API, grant_privileges, revoke_privileges

revision = "0053"
down_revision = "0029"
branch_labels = None
depends_on = None

GRANTS = {
    API: {
        "host_process": ("SELECT",),
        "host_service": ("SELECT",),
        "host_file": ("SELECT", "UPDATE"),
        "host_binary": ("SELECT",),
        "host_auth_event": ("SELECT",),
    }
}


def upgrade() -> None:
    op.execute("ALTER TABLE host_file ADD COLUMN baseline jsonb")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("ALTER TABLE host_file DROP COLUMN IF EXISTS baseline")
