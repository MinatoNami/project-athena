from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0081"
down_revision = "0080"
branch_labels = None
depends_on = None

RULE_STATUSES = ("enabled", "disabled", "test")
LEVELS = ("informational", "low", "medium", "high", "critical")
REASON_CODES = (
    "not_applicable",
    "compensating_control",
    "accepted_risk",
    "false_positive",
    "fix_scheduled",
)

GRANTS = {
    WORKER: {
        "detection_rule": ("SELECT", "INSERT", "UPDATE"),
        "detection_rule_version": ("SELECT", "INSERT"),
        "detection_suppression": ("SELECT",),
        "detection_batch": ("SELECT", "INSERT", "UPDATE"),
    },
    API: {
        "detection_rule": ("SELECT", "UPDATE"),
        "detection_rule_version": ("SELECT",),
        "detection_suppression": ("SELECT", "INSERT", "UPDATE"),
        "detection_batch": ("SELECT",),
    },
}


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def upgrade() -> None:
    op.execute(
        f"""
        CREATE TABLE detection_rule (
            id                uuid PRIMARY KEY,
            title             text NOT NULL,
            version           integer NOT NULL CONSTRAINT detection_rule_version_positive
                                  CHECK (version >= 1),
            yaml              text NOT NULL,
            content_hash      varchar(64) NOT NULL,
            attack_ids        text[] NOT NULL DEFAULT '{{}}',
            level             varchar(16) NOT NULL CONSTRAINT detection_rule_level_known
                                  CHECK (level IN ({_in(LEVELS)})),
            status            varchar(16) NOT NULL CONSTRAINT detection_rule_status_known
                                  CHECK (status IN ({_in(RULE_STATUSES)})),
            status_set_by     text,
            status_changed_at timestamptz NOT NULL DEFAULT now(),
            logsource         jsonb NOT NULL,
            source_path       text NOT NULL,
            retired_at        timestamptz,
            created_at        timestamptz NOT NULL DEFAULT now(),
            updated_at        timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute("CREATE INDEX detection_rule_status ON detection_rule (status)")
    op.execute(
        """
        CREATE TABLE detection_rule_version (
            rule_id      uuid NOT NULL REFERENCES detection_rule(id),
            version      integer NOT NULL,
            yaml         text NOT NULL,
            content_hash varchar(64) NOT NULL,
            attack_ids   text[] NOT NULL DEFAULT '{}',
            synced_at    timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (rule_id, version)
        )
        """
    )
    op.execute(
        f"""
        CREATE TABLE detection_suppression (
            id          uuid PRIMARY KEY,
            rule_id     uuid NOT NULL REFERENCES detection_rule(id),
            asset_id    uuid REFERENCES asset(id) ON DELETE CASCADE,
            node_id     uuid,
            subject_ref text,
            reason_code varchar(32) NOT NULL CONSTRAINT detection_suppression_reason_known
                            CHECK (reason_code IN ({_in(REASON_CODES)})),
            reason      text NOT NULL,
            created_by  text NOT NULL,
            created_at  timestamptz NOT NULL DEFAULT now(),
            expires_at  timestamptz,
            revoked_at  timestamptz,
            revoked_by  text,
            CONSTRAINT detection_suppression_revoker
                CHECK (revoked_at IS NULL OR revoked_by IS NOT NULL)
        )
        """
    )
    op.execute(
        "CREATE INDEX detection_suppression_rule ON detection_suppression (rule_id) "
        "WHERE revoked_at IS NULL"
    )
    op.execute(
        """
        CREATE TABLE detection_batch (
            batch_id     uuid PRIMARY KEY,
            started_at   timestamptz NOT NULL DEFAULT now(),
            processed_at timestamptz,
            result       jsonb NOT NULL DEFAULT '{}'::jsonb
        )
        """
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS detection_batch")
    op.execute("DROP TABLE IF EXISTS detection_suppression")
    op.execute("DROP TABLE IF EXISTS detection_rule_version")
    op.execute("DROP TABLE IF EXISTS detection_rule")
