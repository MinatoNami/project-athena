from __future__ import annotations

from alembic import op

from athena.db.roles import WORKER, grant_privileges, revoke_privileges

revision = "0085"
down_revision = "0084"
branch_labels = None
depends_on = None

GRANTS = {WORKER: {"runtime_policy": ("SELECT", "UPDATE")}}
OBSERVE_ONLY = "status IN ('draft', 'validated', 'observing')"
WITH_ENFORCEMENT = "status IN ('draft', 'validated', 'observing', 'enforcing', 'removed')"


def upgrade() -> None:
    op.execute("ALTER TABLE runtime_policy DROP CONSTRAINT runtime_policy_status_check")
    op.execute(
        f"ALTER TABLE runtime_policy ADD CONSTRAINT runtime_policy_status_check "
        f"CHECK ({WITH_ENFORCEMENT})"
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("ALTER TABLE runtime_policy DROP CONSTRAINT runtime_policy_status_check")
    op.execute(
        "UPDATE runtime_policy SET status = 'observing', status_changed_by = 'system:migrate', "
        "status_changed_at = now() WHERE status = 'enforcing'"
    )
    op.execute(
        "UPDATE runtime_policy SET status = 'validated', status_changed_by = 'system:migrate', "
        "status_changed_at = now() WHERE status = 'removed'"
    )
    op.execute(
        f"ALTER TABLE runtime_policy ADD CONSTRAINT runtime_policy_status_check "
        f"CHECK ({OBSERVE_ONLY})"
    )
