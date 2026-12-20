from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0060"
down_revision = "0029"
branch_labels = None
depends_on = None

GRANTS = {
    API: {"evidence_request": ("SELECT",)},
    WORKER: {"evidence_request": ("SELECT", "INSERT", "UPDATE")},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE evidence_request (
            id             uuid PRIMARY KEY,
            finding_id     uuid NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
            asset_id       text NOT NULL,
            query_id       text NOT NULL,
            requested_by   text NOT NULL,
            status         varchar(16) NOT NULL
                           CHECK (status IN ('denied', 'queued', 'dispatched', 'completed')),
            rule           text,
            reason         text,
            policy_version text,
            policy_sha256  text,
            mandate_id     text,
            node_id        uuid REFERENCES node(id) ON DELETE SET NULL,
            node_task_id   uuid REFERENCES node_task(id) ON DELETE SET NULL,
            outcome        varchar(16)
                           CHECK (outcome IS NULL OR outcome IN ('ok', 'unavailable', 'incomplete')),
            evidence_id    uuid REFERENCES evidence(id) ON DELETE SET NULL,
            created_at     timestamptz NOT NULL DEFAULT now(),
            dispatched_at  timestamptz,
            completed_at   timestamptz,
            CHECK (char_length(asset_id) <= 200 AND char_length(query_id) <= 200)
        )
        """
    )
    op.execute("CREATE INDEX evidence_request_finding ON evidence_request (finding_id, status)")
    op.execute("CREATE INDEX evidence_request_task ON evidence_request (node_task_id)")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS evidence_request")
