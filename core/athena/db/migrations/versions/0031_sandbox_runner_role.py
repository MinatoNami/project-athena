from __future__ import annotations

from alembic import op

from athena.db.roles import (
    SANDBOX_RUNNER,
    WORKER,
    ensure_roles,
    grant_privileges,
    revoke_everything,
    revoke_privileges,
)

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None

RUNNER_GRANTS = {
    SANDBOX_RUNNER: {
        "sandbox_run": ("SELECT", "INSERT", "UPDATE"),
        "audit_event": ("SELECT", "INSERT"),
    },
}
WORKER_LEDGER_WRITES = {WORKER: {"sandbox_run": ("INSERT", "UPDATE")}}


def upgrade() -> None:
    bind = op.get_bind()
    ensure_roles(bind, [SANDBOX_RUNNER])
    revoke_everything(bind, [SANDBOX_RUNNER])
    grant_privileges(bind, RUNNER_GRANTS)
    revoke_privileges(bind, WORKER_LEDGER_WRITES)


def downgrade() -> None:
    bind = op.get_bind()
    grant_privileges(bind, WORKER_LEDGER_WRITES)
    revoke_everything(bind, [SANDBOX_RUNNER])
