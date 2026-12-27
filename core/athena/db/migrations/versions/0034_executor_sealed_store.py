from __future__ import annotations

from alembic import op

from athena.db.roles import (
    API,
    EXECUTOR,
    EXECUTOR_EGRESS,
    ensure_roles,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_everything,
    revoke_privileges,
)

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None

TABLE_GRANTS = {
    API: {"executor_credential": ("INSERT",)},
    EXECUTOR: {"executor_credential": ("SELECT",)},
    EXECUTOR_EGRESS: {"executor_egress_connection": ("SELECT", "INSERT", "UPDATE")},
}
COLUMN_GRANTS = {
    EXECUTOR_EGRESS: {"approval_grant": {"SELECT": ("id", "state", "parameters")}},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE executor_credential (
            id           bigserial PRIMARY KEY,
            name         varchar(128) NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_.-]{0,127}$'),
            key_id       char(16) NOT NULL CHECK (key_id ~ '^[0-9a-f]{16}$'),
            sealed       bytea NOT NULL CHECK (length(sealed) BETWEEN 58 AND 16441),
            submitted_by uuid NOT NULL,
            submitted_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute("CREATE INDEX executor_credential_name_idx ON executor_credential (name, id DESC)")
    op.execute(
        """
        CREATE TABLE executor_egress_connection (
            id          bigserial PRIMARY KEY,
            grant_id    uuid REFERENCES approval_grant(id) ON DELETE CASCADE,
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
    op.execute(
        "CREATE INDEX executor_egress_connection_grant_idx ON executor_egress_connection (grant_id)"
    )
    op.execute(
        "CREATE INDEX executor_egress_connection_denied_idx "
        "ON executor_egress_connection (at) WHERE NOT allowed"
    )
    bind = op.get_bind()
    ensure_roles(bind, [EXECUTOR_EGRESS])
    revoke_everything(bind, [EXECUTOR_EGRESS])
    grant_privileges(bind, TABLE_GRANTS)
    grant_column_privileges(bind, COLUMN_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_column_privileges(bind, COLUMN_GRANTS)
    revoke_privileges(bind, TABLE_GRANTS)
    revoke_everything(bind, [EXECUTOR_EGRESS])
    op.execute("DROP TABLE IF EXISTS executor_egress_connection")
    op.execute("DROP TABLE IF EXISTS executor_credential")
