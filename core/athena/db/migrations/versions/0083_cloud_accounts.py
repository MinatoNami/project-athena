from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0083"
down_revision = "0029"
branch_labels = None
depends_on = None

GRANTS = {
    API: {
        "cloud_credential": ("SELECT", "INSERT", "UPDATE", "DELETE"),
        "cloud_account": ("SELECT", "INSERT", "UPDATE", "DELETE"),
    },
    WORKER: {
        "cloud_credential": ("SELECT",),
        "cloud_account": ("SELECT", "UPDATE"),
    },
}


def upgrade() -> None:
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
    op.execute(
        """
        CREATE TABLE cloud_account (
            id               uuid PRIMARY KEY,
            provider         varchar(16) NOT NULL CHECK (provider IN ('aws','azure','gcp')),
            account_ref      text NOT NULL,
            display_name     text NOT NULL,
            regions          text[] NOT NULL DEFAULT '{}',
            credential_id    uuid NOT NULL REFERENCES cloud_credential(id) ON DELETE RESTRICT,
            enabled          boolean NOT NULL DEFAULT true,
            created_by       text NOT NULL,
            created_at       timestamptz NOT NULL DEFAULT now(),
            updated_at       timestamptz NOT NULL DEFAULT now(),
            last_scan_at     timestamptz,
            last_scan_status varchar(16)
                             CHECK (last_scan_status IN ('succeeded','partial','failed','timeout')),
            last_scan_run_id uuid REFERENCES scan_run(id) ON DELETE SET NULL,
            CONSTRAINT cloud_account_identity_uniq UNIQUE (provider, account_ref)
        )
        """
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS cloud_account")
    op.execute("DROP TABLE IF EXISTS cloud_credential")
