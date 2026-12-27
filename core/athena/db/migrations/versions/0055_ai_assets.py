from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0055"
down_revision = "0053"
branch_labels = None
depends_on = None

GRANTS = {
    WORKER: {"ai_asset": ("SELECT", "INSERT", "UPDATE", "DELETE")},
    API: {"ai_asset": ("SELECT",)},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE ai_asset (
            asset_id          uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            source            varchar(16) NOT NULL,
            config_path       text NOT NULL,
            asset_type        varchar(24) NOT NULL,
            name              text NOT NULL,
            client            varchar(32) NOT NULL,
            transport         varchar(16),
            command           text,
            args              jsonb NOT NULL DEFAULT '[]'::jsonb,
            url               text,
            package           text,
            package_ecosystem varchar(16),
            package_version   text,
            package_pinned    boolean,
            env_keys          jsonb NOT NULL DEFAULT '[]'::jsonb,
            config_sha256     text,
            detail            jsonb NOT NULL DEFAULT '{}'::jsonb,
            scan_run_id       uuid NOT NULL,
            first_seen        timestamptz NOT NULL DEFAULT now(),
            observed_at       timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (asset_id, source, config_path, asset_type, name),
            CONSTRAINT ai_asset_source_check CHECK (source IN ('host', 'repository')),
            CONSTRAINT ai_asset_type_check CHECK (
                asset_type IN ('mcp_server', 'agent_config', 'agent_instructions', 'model')
            )
        )
        """
    )
    op.execute("CREATE INDEX ai_asset_type_name ON ai_asset (asset_type, name)")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS ai_asset")
