from __future__ import annotations

from alembic import op

from athena.db.roles import (
    API,
    SIGNER,
    WORKER,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_privileges,
)

revision = "0033"
down_revision = "0031"
branch_labels = None
depends_on = None

TABLE_GRANTS = {
    SIGNER: {"signed_mandate": ("SELECT", "INSERT")},
    API: {"signed_mandate": ("SELECT",)},
    WORKER: {"signed_mandate": ("SELECT",)},
}

COLUMN_GRANTS = {
    SIGNER: {"finding": {"SELECT": ("asset_id", "component_id")}},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE signed_mandate (
            id               uuid PRIMARY KEY,
            parent_id        uuid REFERENCES signed_mandate(id) ON DELETE RESTRICT,
            finding_id       uuid NOT NULL,
            investigation_id uuid,
            body             text NOT NULL,
            digest           char(64) NOT NULL UNIQUE CHECK (digest ~ '^[0-9a-f]{64}$'),
            key_id           text NOT NULL,
            caller           varchar(32) NOT NULL,
            expires_at       timestamptz NOT NULL,
            signed_at        timestamptz NOT NULL DEFAULT now(),
            CHECK (parent_id IS DISTINCT FROM id),
            CHECK (expires_at > signed_at)
        )
        """
    )
    op.execute("CREATE INDEX signed_mandate_finding ON signed_mandate (finding_id, signed_at)")
    op.execute("CREATE INDEX signed_mandate_parent ON signed_mandate (parent_id)")
    op.execute(
        """
        CREATE FUNCTION signed_mandate_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'signed_mandate is append-only' USING ERRCODE = 'check_violation';
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER signed_mandate_immutable BEFORE UPDATE OR DELETE ON signed_mandate "
        "FOR EACH ROW EXECUTE FUNCTION signed_mandate_immutable()"
    )
    bind = op.get_bind()
    grant_privileges(bind, TABLE_GRANTS)
    grant_column_privileges(bind, COLUMN_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_column_privileges(bind, COLUMN_GRANTS)
    revoke_privileges(bind, TABLE_GRANTS)
    op.execute("DROP TABLE IF EXISTS signed_mandate")
    op.execute("DROP FUNCTION IF EXISTS signed_mandate_immutable()")
