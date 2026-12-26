from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0093"
down_revision = "0092"
branch_labels = None
depends_on = None

CREDENTIAL_GRANTS = {
    API: {"cloud_credential": ("SELECT", "INSERT", "UPDATE", "DELETE")},
    WORKER: {"cloud_credential": ("SELECT",)},
}


def upgrade() -> None:
    op.execute(
        "ALTER TABLE cloud_account ADD COLUMN credential_profile varchar(32) NOT NULL"
        " DEFAULT 'default'"
        " CONSTRAINT cloud_account_credential_profile_name"
        " CHECK (credential_profile ~ '^[a-z0-9][a-z0-9_-]{0,31}$')"
    )
    op.execute("ALTER TABLE cloud_account DROP COLUMN credential_id")
    revoke_privileges(op.get_bind(), CREDENTIAL_GRANTS)
    op.execute("DROP TABLE cloud_credential")


def downgrade() -> None:
    op.execute(
        """
        CREATE TABLE cloud_credential (
            id              uuid PRIMARY KEY,
            provider        varchar(16) NOT NULL CHECK (provider IN ('aws','azure','gcp')),
            access          varchar(16) NOT NULL DEFAULT 'read_only'
                            CHECK (access = 'read_only'),
            wrapped_dek     bytea NOT NULL,
            dek_nonce       bytea NOT NULL,
            ciphertext      bytea NOT NULL,
            nonce           bytea NOT NULL,
            created_by      text NOT NULL,
            created_at      timestamptz NOT NULL DEFAULT now(),
            rotated_at      timestamptz
        )
        """
    )
    grant_privileges(op.get_bind(), CREDENTIAL_GRANTS)
    op.execute(
        "ALTER TABLE cloud_account ADD COLUMN credential_id uuid"
        " REFERENCES cloud_credential(id) ON DELETE RESTRICT"
    )
    op.execute("ALTER TABLE cloud_account DROP COLUMN credential_profile")
