from __future__ import annotations

from alembic import op

revision = "0040"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "ALTER TABLE notification_channel DROP CONSTRAINT IF EXISTS notification_channel_kind_check"
    )
    op.execute(
        "ALTER TABLE notification_channel ADD CONSTRAINT notification_channel_kind_check "
        "CHECK (kind IN ('slack','telegram','email','webhook','ticket_webhook',"
        "'jira','servicenow'))"
    )
    op.execute(
        "ALTER TABLE notification_delivery "
        "DROP CONSTRAINT IF EXISTS notification_delivery_purpose_check"
    )
    op.execute(
        "ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_purpose_check "
        "CHECK (purpose IN ('notification','test','ticket','digest'))"
    )
    op.execute(
        "ALTER TABLE notification_delivery "
        "ADD COLUMN ticket_key text, ADD COLUMN ticket_url text, ADD COLUMN digest_id uuid"
    )
    op.execute(
        "ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_ticket_url_https "
        "CHECK (ticket_url IS NULL OR ticket_url LIKE 'https://%')"
    )
    op.execute(
        "CREATE UNIQUE INDEX notification_delivery_one_digest "
        "ON notification_delivery (channel_id, digest_id) WHERE digest_id IS NOT NULL"
    )
    op.execute(
        "CREATE INDEX notification_delivery_finding_tickets "
        "ON notification_delivery (finding_id) WHERE purpose = 'ticket'"
    )
    op.execute("ALTER TABLE notification ADD COLUMN digest_id uuid")
    op.execute(
        "CREATE INDEX notification_digest_unsent ON notification (sent_at) "
        "WHERE state = 'digested' AND digest_id IS NULL"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS notification_digest_unsent")
    op.execute("ALTER TABLE notification DROP COLUMN IF EXISTS digest_id")
    op.execute("DELETE FROM notification_delivery WHERE purpose = 'digest'")
    op.execute("DELETE FROM notification_channel WHERE kind IN ('jira','servicenow')")
    op.execute("DROP INDEX IF EXISTS notification_delivery_finding_tickets")
    op.execute("DROP INDEX IF EXISTS notification_delivery_one_digest")
    op.execute(
        "ALTER TABLE notification_delivery "
        "DROP CONSTRAINT IF EXISTS notification_delivery_ticket_url_https"
    )
    op.execute(
        "ALTER TABLE notification_delivery DROP COLUMN IF EXISTS digest_id, "
        "DROP COLUMN IF EXISTS ticket_url, DROP COLUMN IF EXISTS ticket_key"
    )
    op.execute(
        "ALTER TABLE notification_delivery "
        "DROP CONSTRAINT IF EXISTS notification_delivery_purpose_check"
    )
    op.execute(
        "ALTER TABLE notification_delivery ADD CONSTRAINT notification_delivery_purpose_check "
        "CHECK (purpose IN ('notification','test','ticket'))"
    )
    op.execute(
        "ALTER TABLE notification_channel DROP CONSTRAINT IF EXISTS notification_channel_kind_check"
    )
    op.execute(
        "ALTER TABLE notification_channel ADD CONSTRAINT notification_channel_kind_check "
        "CHECK (kind IN ('slack','telegram','email','webhook','ticket_webhook'))"
    )
