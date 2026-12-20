from __future__ import annotations

from alembic import op

from athena.db.roles import (
    SCHEDULER,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_privileges,
)

revision = "0074"
down_revision = "0073"
branch_labels = None
depends_on = None

GRANTS = {
    SCHEDULER: {
        "playbook_version": ("SELECT",),
        "playbook_run": ("SELECT", "UPDATE"),
        "playbook_step_state": ("SELECT", "INSERT", "UPDATE"),
        "approval_proposal": ("SELECT",),
        "change_record": ("SELECT",),
    },
}

COLUMN_GRANTS = {
    SCHEDULER: {"approval_proposal": {"UPDATE": ("state",)}},
}

WITH_READY = (
    "'proposed', 'awaiting_operator', 'blocked', 'ready', 'joining', 'completed', 'failed'"
)
WITHOUT_READY = "'proposed', 'awaiting_operator', 'blocked', 'joining', 'completed', 'failed'"


def _states(allowed: str) -> None:
    op.execute(
        "ALTER TABLE playbook_step_state DROP CONSTRAINT IF EXISTS playbook_step_state_state_check"
    )
    op.execute(
        "ALTER TABLE playbook_step_state ADD CONSTRAINT playbook_step_state_state_check "
        f"CHECK (state IN ({allowed}))"
    )


def upgrade() -> None:
    _states(WITH_READY)
    op.execute(
        "CREATE INDEX playbook_step_proposal ON playbook_step_state (proposal_id) "
        "WHERE proposal_id IS NOT NULL"
    )
    grant_privileges(op.get_bind(), GRANTS)
    grant_column_privileges(op.get_bind(), COLUMN_GRANTS)


def downgrade() -> None:
    revoke_column_privileges(op.get_bind(), COLUMN_GRANTS)
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP INDEX IF EXISTS playbook_step_proposal")
    op.execute(
        "UPDATE playbook_step_state SET state = 'blocked', reason = 'downgraded from ready' "
        "WHERE state = 'ready'"
    )
    _states(WITHOUT_READY)
