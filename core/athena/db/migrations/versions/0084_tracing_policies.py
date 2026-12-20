from __future__ import annotations

from alembic import op

from athena.db.roles import API, grant_privileges, revoke_privileges

revision = "0084"
down_revision = "0083"
branch_labels = None
depends_on = None

GRANTS = {API: {"runtime_policy": ("SELECT", "INSERT", "UPDATE")}}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE runtime_policy (
            id                uuid PRIMARY KEY,
            name              varchar(253) NOT NULL,
            version           integer NOT NULL CHECK (version >= 1),
            kind              varchar(32) NOT NULL
                              CHECK (kind IN ('TracingPolicy', 'TracingPolicyNamespaced')),
            source            varchar(16) NOT NULL CHECK (source IN ('generated', 'supplied')),
            content_hash      varchar(64) NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
            spec              jsonb,
            document          jsonb NOT NULL,
            status            varchar(16) NOT NULL DEFAULT 'draft'
                              CHECK (status IN ('draft', 'validated', 'observing')),
            validation_errors jsonb NOT NULL DEFAULT '[]'::jsonb,
            finding_id        uuid REFERENCES finding(id) ON DELETE SET NULL,
            created_by        text NOT NULL,
            created_at        timestamptz NOT NULL DEFAULT now(),
            validated_at      timestamptz,
            status_changed_by text,
            status_changed_at timestamptz,
            CONSTRAINT uq_runtime_policy_version UNIQUE (name, version)
        )
        """
    )
    op.execute("CREATE INDEX runtime_policy_finding ON runtime_policy (finding_id)")
    op.execute("CREATE INDEX runtime_policy_created ON runtime_policy (created_at DESC)")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS runtime_policy")
