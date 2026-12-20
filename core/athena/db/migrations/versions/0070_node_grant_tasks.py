from __future__ import annotations

from alembic import op

from athena.db.roles import (
    API,
    EXECUTOR,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_privileges,
)

revision = "0070"
down_revision = "0064"
branch_labels = None
depends_on = None

TABLE_GRANTS = {
    EXECUTOR: {"node_grant_task": ("SELECT", "INSERT")},
    API: {"node_grant_task": ("SELECT",)},
}
COLUMN_GRANTS = {
    EXECUTOR: {"node": {"SELECT": ("id", "public_key", "revoked_at")}},
    API: {
        "node_grant_task": {
            "UPDATE": ("dispatched_at", "completed_at", "result_payload", "result_signature")
        }
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE node_grant_task (
            id               uuid PRIMARY KEY,
            grant_id         uuid NOT NULL REFERENCES approval_grant(id) ON DELETE CASCADE,
            node_id          uuid NOT NULL REFERENCES node(id) ON DELETE CASCADE,
            op               varchar(16) NOT NULL CHECK (op IN ('apply', 'verify', 'rollback')),
            grant_payload    text NOT NULL CHECK (length(grant_payload) BETWEEN 2 AND 65536),
            grant_signature  text NOT NULL CHECK (length(grant_signature) BETWEEN 1 AND 256),
            nonce            char(32) NOT NULL UNIQUE CHECK (nonce ~ '^[0-9a-f]{32}$'),
            created_at       timestamptz NOT NULL DEFAULT now(),
            expires_at       timestamptz NOT NULL,
            dispatched_at    timestamptz,
            completed_at     timestamptz,
            result_payload   text CHECK (length(result_payload) <= 1048576),
            result_signature text CHECK (length(result_signature) <= 256),
            CHECK (expires_at > created_at),
            CHECK ((completed_at IS NULL) = (result_payload IS NULL)),
            CHECK ((result_payload IS NULL) = (result_signature IS NULL))
        )
        """
    )
    op.execute(
        "CREATE INDEX node_grant_task_pending_idx ON node_grant_task (node_id, created_at) "
        "WHERE completed_at IS NULL"
    )
    op.execute("CREATE INDEX node_grant_task_grant_idx ON node_grant_task (grant_id)")
    op.execute(
        """
        CREATE FUNCTION node_grant_task_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.id, NEW.grant_id, NEW.node_id, NEW.op, NEW.grant_payload,
                NEW.grant_signature, NEW.nonce, NEW.created_at, NEW.expires_at)
               IS DISTINCT FROM
               (OLD.id, OLD.grant_id, OLD.node_id, OLD.op, OLD.grant_payload,
                OLD.grant_signature, OLD.nonce, OLD.created_at, OLD.expires_at) THEN
                RAISE EXCEPTION 'node_grant_task: the delivered grant is immutable';
            END IF;
            IF OLD.completed_at IS NOT NULL THEN
                RAISE EXCEPTION 'node_grant_task: a completed task cannot change';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER node_grant_task_guard BEFORE UPDATE ON node_grant_task "
        "FOR EACH ROW EXECUTE FUNCTION node_grant_task_guard()"
    )
    bind = op.get_bind()
    grant_privileges(bind, TABLE_GRANTS)
    grant_column_privileges(bind, COLUMN_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_column_privileges(bind, COLUMN_GRANTS)
    revoke_privileges(bind, TABLE_GRANTS)
    op.execute("DROP TABLE IF EXISTS node_grant_task")
    op.execute("DROP FUNCTION IF EXISTS node_grant_task_guard()")
