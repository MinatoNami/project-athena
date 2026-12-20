from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None

GRANTS = {
    API: {
        "notification_channel": ("SELECT", "INSERT", "UPDATE"),
        "notification_delivery": ("SELECT", "INSERT", "UPDATE"),
    },
    WORKER: {
        "notification_channel": ("SELECT",),
        "notification_delivery": ("SELECT", "INSERT", "UPDATE"),
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE notification_channel (
            id              uuid PRIMARY KEY,
            name            text NOT NULL UNIQUE,
            kind            varchar(16) NOT NULL
                            CHECK (kind IN ('slack','telegram','email','webhook','ticket_webhook')),
            host            text NOT NULL,
            settings        jsonb NOT NULL DEFAULT '{}'::jsonb,
            min_urgency     varchar(16) NOT NULL DEFAULT 'urgent'
                            CHECK (min_urgency IN ('urgent','routine')),
            wrapped_dek     bytea NOT NULL,
            dek_nonce       bytea NOT NULL,
            ciphertext      bytea NOT NULL,
            nonce           bytea NOT NULL,
            created_by      text NOT NULL,
            created_at      timestamptz NOT NULL DEFAULT now(),
            disabled_by     text,
            disabled_at     timestamptz
        )
        """
    )
    op.execute(
        """
        CREATE TABLE notification_delivery (
            id              uuid PRIMARY KEY,
            channel_id      uuid NOT NULL REFERENCES notification_channel(id) ON DELETE CASCADE,
            notification_id uuid REFERENCES notification(id) ON DELETE SET NULL,
            finding_id      uuid REFERENCES finding(id) ON DELETE SET NULL,
            purpose         varchar(16) NOT NULL
                            CHECK (purpose IN ('notification','test','ticket')),
            state           varchar(16) NOT NULL DEFAULT 'pending'
                            CHECK (state IN ('pending','delivered','failed','cancelled')),
            attempts        integer NOT NULL DEFAULT 0,
            max_attempts    integer NOT NULL DEFAULT 5,
            last_status     integer,
            last_error      text,
            payload_sha256  text,
            created_at      timestamptz NOT NULL DEFAULT now(),
            attempted_at    timestamptz,
            finished_at     timestamptz
        )
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX notification_delivery_once "
        "ON notification_delivery (channel_id, notification_id) "
        "WHERE notification_id IS NOT NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX notification_delivery_one_ticket "
        "ON notification_delivery (channel_id, finding_id) "
        "WHERE purpose = 'ticket'"
    )
    op.execute(
        "CREATE INDEX notification_delivery_channel_recent "
        "ON notification_delivery (channel_id, created_at DESC)"
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS notification_delivery")
    op.execute("DROP TABLE IF EXISTS notification_channel")
