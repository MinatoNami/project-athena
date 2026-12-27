from __future__ import annotations

from alembic import op

from athena.db.roles import (
    API,
    EXECUTOR,
    SCHEDULER,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_privileges,
)

revision = "0044"
down_revision = "0042"
branch_labels = None
depends_on = None

TABLE_GRANTS = {
    API: {"verification_run": ("SELECT",)},
    SCHEDULER: {
        "verification_run": ("SELECT", "INSERT", "UPDATE"),
        "change_record": ("SELECT",),
        "notification_channel": ("SELECT",),
        "notification_delivery": ("SELECT", "INSERT"),
    },
}

COLUMN_GRANTS = {
    API: {
        "change_record": {
            "UPDATE": ("rollback_requested_at", "rollback_requested_by", "rollback_reason")
        },
    },
    SCHEDULER: {"change_record": {"UPDATE": ("attention_notified_at",)}},
    EXECUTOR: {
        "change_record": {"UPDATE": ("health_state", "window_ends_at")},
        "action_autonomy": {"SELECT": ("action_class", "max_concurrent", "requires_window")},
        "change_window": {
            "SELECT": (
                "kind",
                "action_class",
                "starts_at",
                "ends_at",
                "reason",
                "cancelled_at",
            )
        },
        "approval_proposal": {
            "SELECT": ("change_record_id", "rollout_group", "rollout_stage", "state")
        },
    },
}

GUARD = """
CREATE OR REPLACE FUNCTION change_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    claimed_record uuid;
BEGIN
    IF (NEW.id, NEW.action, NEW.target, NEW.parameters, NEW.finding_id,
        NEW.advisory_revision, NEW.dry_run_output, NEW.dry_run_digest,
        NEW.requester_id, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.action, OLD.target, OLD.parameters, OLD.finding_id,
        OLD.advisory_revision, OLD.dry_run_output, OLD.dry_run_digest,
        OLD.requester_id, OLD.created_at) THEN
        RAISE EXCEPTION 'change_record is immutable except its lifecycle columns'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.rollback_requested_at IS NOT NULL
       AND (NEW.rollback_requested_at, NEW.rollback_requested_by, NEW.rollback_reason)
           IS DISTINCT FROM
           (OLD.rollback_requested_at, OLD.rollback_requested_by, OLD.rollback_reason) THEN
        RAISE EXCEPTION 'change_record % already records a rollback request', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.rollback_requested_at IS NULL AND NEW.rollback_requested_at IS NOT NULL THEN
        IF OLD.state <> 'verified' OR NEW.state <> 'verified'
           OR OLD.window_ends_at IS NULL OR OLD.window_ends_at <= now()
           OR OLD.health_state NOT IN ('watching', 'passed') THEN
            RAISE EXCEPTION 'change_record % is not verified within its rollback window', OLD.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    IF OLD.attention_notified_at IS NOT NULL
       AND NEW.attention_notified_at IS DISTINCT FROM OLD.attention_notified_at THEN
        RAISE EXCEPTION 'change_record % was already escalated', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state IN ('rolled_back', 'failed', 'cancelled')
       AND (NEW.state, NEW.claimed_by_grant, NEW.health_state, NEW.window_ends_at)
           IS DISTINCT FROM
           (OLD.state, OLD.claimed_by_grant, OLD.health_state, OLD.window_ends_at) THEN
        RAISE EXCEPTION 'change_record % is final', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'verified'
       AND (NEW.state, NEW.claimed_by_grant) IS DISTINCT FROM (OLD.state, OLD.claimed_by_grant)
       AND (NEW.claimed_by_grant IS DISTINCT FROM OLD.claimed_by_grant
            OR NEW.state NOT IN ('rolled_back', 'needs_human')
            OR NOT (OLD.health_state = 'watching' OR OLD.rollback_requested_at IS NOT NULL)) THEN
        RAISE EXCEPTION 'change_record % is final', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.health_state IS DISTINCT FROM OLD.health_state AND NOT (
        (OLD.health_state = 'none' AND NEW.health_state = 'watching'
         AND OLD.state = 'applying' AND NEW.state = 'verified')
        OR (OLD.health_state = 'watching'
            AND NEW.health_state IN ('passed', 'failed', 'cancelled'))
    ) THEN
        RAISE EXCEPTION 'change_record health cannot move from % to %',
            OLD.health_state, NEW.health_state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.window_ends_at IS DISTINCT FROM OLD.window_ends_at
       AND NOT (OLD.health_state = 'none' AND NEW.health_state = 'watching') THEN
        RAISE EXCEPTION 'change_record % window is set once, when watching starts', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.health_state = 'watching' AND NEW.state <> 'verified' THEN
        RAISE EXCEPTION 'change_record % leaves verified only by ending its watch', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.claimed_by_grant IS DISTINCT FROM OLD.claimed_by_grant THEN
        IF OLD.claimed_by_grant IS NOT NULL THEN
            RAISE EXCEPTION 'change_record % is already claimed', OLD.id
                USING ERRCODE = 'check_violation';
        END IF;
        IF OLD.state <> 'approved' OR NEW.state <> 'applying' THEN
            RAISE EXCEPTION 'a claim moves change_record from approved to applying'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT change_record_id INTO claimed_record
            FROM approval_grant WHERE id = NEW.claimed_by_grant;
        IF claimed_record IS DISTINCT FROM NEW.id THEN
            RAISE EXCEPTION 'grant % was not issued for change_record %',
                NEW.claimed_by_grant, NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    IF NEW.state IN ('applying', 'verified', 'rolled_back', 'needs_human', 'failed')
       AND NEW.claimed_by_grant IS NULL THEN
        RAISE EXCEPTION 'change_record % must be claimed before state %', NEW.id, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'approved' AND OLD.state NOT IN ('proposed', 'approved') THEN
        RAISE EXCEPTION 'change_record % cannot return to approved', NEW.id
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$
"""

ORIGINAL_GUARD = """
CREATE OR REPLACE FUNCTION change_record_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    claimed_record uuid;
BEGIN
    IF (NEW.id, NEW.action, NEW.target, NEW.parameters, NEW.finding_id,
        NEW.advisory_revision, NEW.dry_run_output, NEW.dry_run_digest,
        NEW.requester_id, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.action, OLD.target, OLD.parameters, OLD.finding_id,
        OLD.advisory_revision, OLD.dry_run_output, OLD.dry_run_digest,
        OLD.requester_id, OLD.created_at) THEN
        RAISE EXCEPTION 'change_record is immutable except state and claimed_by_grant'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state IN ('verified', 'rolled_back', 'failed', 'cancelled')
       AND (NEW.state, NEW.claimed_by_grant)
           IS DISTINCT FROM (OLD.state, OLD.claimed_by_grant) THEN
        RAISE EXCEPTION 'change_record % is final', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.claimed_by_grant IS DISTINCT FROM OLD.claimed_by_grant THEN
        IF OLD.claimed_by_grant IS NOT NULL THEN
            RAISE EXCEPTION 'change_record % is already claimed', OLD.id
                USING ERRCODE = 'check_violation';
        END IF;
        IF OLD.state <> 'approved' OR NEW.state <> 'applying' THEN
            RAISE EXCEPTION 'a claim moves change_record from approved to applying'
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT change_record_id INTO claimed_record
            FROM approval_grant WHERE id = NEW.claimed_by_grant;
        IF claimed_record IS DISTINCT FROM NEW.id THEN
            RAISE EXCEPTION 'grant % was not issued for change_record %',
                NEW.claimed_by_grant, NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    IF NEW.state IN ('applying', 'verified', 'rolled_back', 'needs_human', 'failed')
       AND NEW.claimed_by_grant IS NULL THEN
        RAISE EXCEPTION 'change_record % must be claimed before state %', NEW.id, NEW.state
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'approved' AND OLD.state NOT IN ('proposed', 'approved') THEN
        RAISE EXCEPTION 'change_record % cannot return to approved', NEW.id
            USING ERRCODE = 'check_violation';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END;
$$
"""


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE change_record
            ADD COLUMN health_state varchar(12) NOT NULL DEFAULT 'none'
                CHECK (health_state IN ('none', 'watching', 'passed', 'failed', 'cancelled')),
            ADD COLUMN window_ends_at timestamptz,
            ADD COLUMN rollback_requested_at timestamptz,
            ADD COLUMN rollback_requested_by text,
            ADD COLUMN rollback_reason text
                CHECK (rollback_reason IS NULL OR length(rollback_reason) BETWEEN 1 AND 2000),
            ADD COLUMN attention_notified_at timestamptz,
            ADD CONSTRAINT change_record_watch_has_window
                CHECK (health_state <> 'watching' OR window_ends_at IS NOT NULL),
            ADD CONSTRAINT change_record_rollback_request_complete
                CHECK ((rollback_requested_at IS NULL) = (rollback_requested_by IS NULL)
                       AND (rollback_requested_at IS NULL) = (rollback_reason IS NULL))
        """
    )
    op.execute(
        "CREATE INDEX change_record_watched ON change_record (updated_at) "
        "WHERE state = 'verified' AND (health_state = 'watching' "
        "OR rollback_requested_at IS NOT NULL)"
    )
    op.execute(GUARD)
    op.execute(
        """
        CREATE TABLE verification_run (
            id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            change_record_id uuid NOT NULL UNIQUE REFERENCES change_record(id) ON DELETE RESTRICT,
            finding_id       uuid NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
            asset_id         uuid REFERENCES asset(id) ON DELETE SET NULL,
            scan_kind        varchar(32),
            prior_state      varchar(24) NOT NULL,
            state            varchar(16) NOT NULL DEFAULT 'scanning' CHECK (state IN (
                                 'scanning', 'resolved', 'reopened', 'inconclusive')),
            scan_run_id      uuid REFERENCES scan_run(id) ON DELETE SET NULL,
            reason           text,
            deadline_at      timestamptz NOT NULL,
            created_at       timestamptz NOT NULL DEFAULT now(),
            completed_at     timestamptz,
            CHECK ((state = 'scanning') = (completed_at IS NULL)),
            CHECK (state = 'scanning' OR reason IS NOT NULL)
        )
        """
    )
    op.execute(
        "CREATE INDEX verification_run_open ON verification_run (created_at) "
        "WHERE state = 'scanning'"
    )
    bind = op.get_bind()
    grant_privileges(bind, TABLE_GRANTS)
    grant_column_privileges(bind, COLUMN_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_column_privileges(bind, COLUMN_GRANTS)
    revoke_privileges(bind, TABLE_GRANTS)
    op.execute("DROP TABLE IF EXISTS verification_run")
    op.execute(ORIGINAL_GUARD)
    op.execute("DROP INDEX IF EXISTS change_record_watched")
    op.execute(
        """
        ALTER TABLE change_record
            DROP CONSTRAINT IF EXISTS change_record_rollback_request_complete,
            DROP CONSTRAINT IF EXISTS change_record_watch_has_window,
            DROP COLUMN IF EXISTS attention_notified_at,
            DROP COLUMN IF EXISTS rollback_reason,
            DROP COLUMN IF EXISTS rollback_requested_by,
            DROP COLUMN IF EXISTS rollback_requested_at,
            DROP COLUMN IF EXISTS window_ends_at,
            DROP COLUMN IF EXISTS health_state
        """
    )
