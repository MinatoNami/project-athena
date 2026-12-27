from __future__ import annotations

from alembic import op

revision = "0075"
down_revision = "0074"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Concurrent runs could link the same proposal. The oldest link keeps it.
    op.execute(
        """
        WITH ranked AS (
            SELECT id, row_number() OVER (
                PARTITION BY proposal_id ORDER BY created_at, id) AS place
            FROM playbook_step_state WHERE proposal_id IS NOT NULL
        )
        UPDATE playbook_step_state s
        SET proposal_id = NULL,
            state = CASE WHEN s.state = 'proposed' THEN 'blocked' ELSE s.state END,
            reason = 'the linked proposal belonged to another run',
            updated_at = now()
        FROM ranked WHERE ranked.id = s.id AND ranked.place > 1
        """
    )
    op.execute("DROP INDEX IF EXISTS playbook_step_proposal")
    op.execute(
        "CREATE UNIQUE INDEX playbook_step_one_proposal ON playbook_step_state (proposal_id) "
        "WHERE proposal_id IS NOT NULL"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS playbook_step_one_proposal")
    op.execute(
        "CREATE INDEX playbook_step_proposal ON playbook_step_state (proposal_id) "
        "WHERE proposal_id IS NOT NULL"
    )
