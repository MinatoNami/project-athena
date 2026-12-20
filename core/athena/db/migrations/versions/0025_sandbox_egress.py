from __future__ import annotations

from alembic import op

from athena.db.roles import (
    EGRESS_PROXY,
    WORKER,
    ensure_roles,
    grant_privileges,
    revoke_everything,
    revoke_privileges,
)

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None

GRANTS = {
    WORKER: {"sandbox_run": ("SELECT", "INSERT", "UPDATE")},
    EGRESS_PROXY: {
        "sandbox_run": ("SELECT",),
        "sandbox_connection": ("SELECT", "INSERT", "UPDATE"),
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE sandbox_run (
            id           uuid PRIMARY KEY,
            purpose      varchar(64) NOT NULL,
            subject      text NOT NULL DEFAULT '',
            image        text NOT NULL,
            destinations jsonb NOT NULL DEFAULT '[]'::jsonb,
            started_at   timestamptz NOT NULL DEFAULT now(),
            expires_at   timestamptz NOT NULL,
            finished_at  timestamptz,
            exit_code    integer,
            outcome      varchar(16)
        )
        """
    )
    op.execute("CREATE INDEX sandbox_run_started_at_idx ON sandbox_run (started_at)")
    op.execute(
        """
        CREATE TABLE sandbox_connection (
            id          bigserial PRIMARY KEY,
            run_id      uuid REFERENCES sandbox_run(id) ON DELETE CASCADE,
            at          timestamptz NOT NULL DEFAULT now(),
            method      varchar(16) NOT NULL,
            host        text NOT NULL,
            port        integer NOT NULL,
            address     text,
            allowed     boolean NOT NULL,
            reason      text,
            bytes_up    bigint NOT NULL DEFAULT 0,
            bytes_down  bigint NOT NULL DEFAULT 0,
            closed_at   timestamptz
        )
        """
    )
    op.execute("CREATE INDEX sandbox_connection_run_idx ON sandbox_connection (run_id)")
    op.execute(
        "CREATE INDEX sandbox_connection_denied_idx ON sandbox_connection (at) WHERE NOT allowed"
    )
    bind = op.get_bind()
    ensure_roles(bind, [EGRESS_PROXY])
    revoke_everything(bind, [EGRESS_PROXY])
    grant_privileges(bind, GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_privileges(bind, GRANTS)
    revoke_everything(bind, [EGRESS_PROXY])
    op.execute("DROP TABLE IF EXISTS sandbox_connection")
    op.execute("DROP TABLE IF EXISTS sandbox_run")
