from __future__ import annotations

from alembic import op

revision = "0029"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE host_process (
            asset_id    uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            pid         integer NOT NULL,
            user_name   text NOT NULL,
            command     text NOT NULL,
            scan_run_id uuid NOT NULL,
            observed_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (asset_id, pid)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE host_service (
            asset_id    uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            name        text NOT NULL,
            active      text NOT NULL,
            sub         text,
            scan_run_id uuid NOT NULL,
            observed_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (asset_id, name)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE host_file (
            asset_id        uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            category        varchar(24) NOT NULL,
            path            text NOT NULL,
            file_type       varchar(16) NOT NULL,
            sha256          text,
            previous_sha256 text,
            size            bigint,
            mode            integer,
            uid             bigint,
            gid             bigint,
            mtime           timestamptz,
            detail          jsonb NOT NULL DEFAULT '{}'::jsonb,
            scan_run_id     uuid NOT NULL,
            first_seen      timestamptz NOT NULL DEFAULT now(),
            observed_at     timestamptz NOT NULL DEFAULT now(),
            changed_at      timestamptz,
            PRIMARY KEY (asset_id, category, path)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE host_binary (
            asset_id    uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            path        text NOT NULL,
            build_id    text,
            size        bigint,
            source      varchar(16) NOT NULL,
            package     text,
            scan_run_id uuid NOT NULL,
            observed_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (asset_id, path)
        )
        """
    )
    op.execute("CREATE INDEX host_binary_build_id ON host_binary (build_id)")
    op.execute(
        """
        CREATE TABLE host_auth_event (
            asset_id    uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            event_key   text NOT NULL,
            occurred_at timestamptz NOT NULL,
            identifier  text,
            pid         integer,
            outcome     varchar(16) NOT NULL,
            user_name   text,
            remote      text,
            message     text NOT NULL,
            observed_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (asset_id, event_key)
        )
        """
    )
    op.execute("CREATE INDEX host_auth_event_asset_time ON host_auth_event (asset_id, occurred_at)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS host_auth_event")
    op.execute("DROP TABLE IF EXISTS host_binary")
    op.execute("DROP TABLE IF EXISTS host_file")
    op.execute("DROP TABLE IF EXISTS host_service")
    op.execute("DROP TABLE IF EXISTS host_process")
