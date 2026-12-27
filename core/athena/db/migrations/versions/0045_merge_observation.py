from __future__ import annotations

from alembic import op

from athena.db.roles import (
    EXECUTOR,
    EXECUTOR_EGRESS,
    WORKER,
    grant_column_privileges,
    grant_privileges,
    revoke_column_privileges,
    revoke_privileges,
)

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None

TABLE_GRANTS = {WORKER: {"verification_run": ("SELECT",)}}

COLUMN_GRANTS = {
    WORKER: {
        "change_record": {"SELECT": ("id", "action", "target", "state", "applied_reference")},
        "verification_run": {
            "UPDATE": (
                "merge_commit",
                "merged_at",
                "merge_observed_at",
                "merge_note",
                "covering_commit",
                "checked_commit",
                "next_due_at",
            )
        },
    },
    EXECUTOR: {
        "change_record": {"UPDATE": ("applied_reference",)},
        "approval_grant": {"UPDATE": ("rollback_started_at",)},
        "action_autonomy": {"SELECT": ("level",)},
        "finding": {"SELECT": ("id", "advisory_revision", "vulnerability_id")},
        "vulnerability": {"SELECT": ("id", "revision")},
    },
    EXECUTOR_EGRESS: {"approval_grant": {"SELECT": ("rollback_started_at",)}},
}


def upgrade() -> None:
    op.execute(
        "ALTER TABLE change_record ADD COLUMN applied_reference jsonb "
        "CHECK (applied_reference IS NULL OR jsonb_typeof(applied_reference) = 'object')"
    )
    op.execute(
        """
        CREATE FUNCTION change_record_reference_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.applied_reference IS DISTINCT FROM OLD.applied_reference
               AND (OLD.applied_reference IS NOT NULL
                    OR OLD.state <> 'applying' OR NEW.state <> 'verified') THEN
                RAISE EXCEPTION
                    'change_record % records what it applied once, when it is verified', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER change_record_reference_guard BEFORE UPDATE ON change_record "
        "FOR EACH ROW EXECUTE FUNCTION change_record_reference_guard()"
    )
    op.execute("ALTER TABLE approval_grant ADD COLUMN rollback_started_at timestamptz")
    op.execute(
        """
        CREATE FUNCTION approval_grant_rollback_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.rollback_started_at IS NOT NULL
               AND NEW.rollback_started_at IS DISTINCT FROM OLD.rollback_started_at
               AND (NEW.state <> 'consumed' OR NOT EXISTS (
                    SELECT 1 FROM change_record c
                    WHERE c.claimed_by_grant = NEW.id AND c.state = 'verified'
                      AND (c.health_state = 'watching'
                           OR c.rollback_requested_at IS NOT NULL))) THEN
                RAISE EXCEPTION 'approval_grant % has no accepted rollback to run', OLD.id
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER approval_grant_rollback_guard BEFORE UPDATE ON approval_grant "
        "FOR EACH ROW EXECUTE FUNCTION approval_grant_rollback_guard()"
    )
    op.execute(
        """
        ALTER TABLE verification_run
            ADD COLUMN awaits_merge boolean NOT NULL DEFAULT false,
            ADD COLUMN next_due_at timestamptz NOT NULL DEFAULT now(),
            ADD COLUMN scan_requested_at timestamptz,
            ADD COLUMN pull_number integer,
            ADD COLUMN pull_url text,
            ADD COLUMN merge_commit varchar(64)
                CHECK (merge_commit ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'),
            ADD COLUMN merged_at timestamptz,
            ADD COLUMN merge_observed_at timestamptz,
            ADD COLUMN merge_note text,
            ADD COLUMN covering_commit varchar(64),
            ADD COLUMN checked_commit varchar(64),
            ADD CONSTRAINT verification_run_merge_complete
                CHECK ((merge_observed_at IS NULL) = (merge_commit IS NULL)),
            ADD CONSTRAINT verification_run_merge_before_resolve
                CHECK (state <> 'resolved' OR NOT awaits_merge OR merge_observed_at IS NOT NULL)
        """
    )
    op.execute(
        "UPDATE verification_run v SET awaits_merge = true FROM change_record c "
        "WHERE c.id = v.change_record_id AND c.action = 'forge.open_pull_request' "
        "AND v.state <> 'resolved'"
    )
    op.execute(
        "UPDATE verification_run SET scan_requested_at = created_at WHERE NOT awaits_merge"
    )
    op.execute("DROP INDEX IF EXISTS verification_run_open")
    op.execute(
        "CREATE INDEX verification_run_due ON verification_run (next_due_at, id) "
        "WHERE state = 'scanning'"
    )
    bind = op.get_bind()
    grant_privileges(bind, TABLE_GRANTS)
    grant_column_privileges(bind, COLUMN_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_column_privileges(bind, COLUMN_GRANTS)
    revoke_privileges(bind, TABLE_GRANTS)
    op.execute("DROP INDEX IF EXISTS verification_run_due")
    op.execute(
        """
        ALTER TABLE verification_run
            DROP CONSTRAINT IF EXISTS verification_run_merge_before_resolve,
            DROP CONSTRAINT IF EXISTS verification_run_merge_complete,
            DROP COLUMN IF EXISTS checked_commit,
            DROP COLUMN IF EXISTS covering_commit,
            DROP COLUMN IF EXISTS merge_note,
            DROP COLUMN IF EXISTS merge_observed_at,
            DROP COLUMN IF EXISTS merged_at,
            DROP COLUMN IF EXISTS merge_commit,
            DROP COLUMN IF EXISTS pull_url,
            DROP COLUMN IF EXISTS pull_number,
            DROP COLUMN IF EXISTS scan_requested_at,
            DROP COLUMN IF EXISTS next_due_at,
            DROP COLUMN IF EXISTS awaits_merge
        """
    )
    op.execute(
        "CREATE INDEX verification_run_open ON verification_run (created_at) "
        "WHERE state = 'scanning'"
    )
    op.execute("DROP TRIGGER IF EXISTS approval_grant_rollback_guard ON approval_grant")
    op.execute("DROP FUNCTION IF EXISTS approval_grant_rollback_guard()")
    op.execute("ALTER TABLE approval_grant DROP COLUMN IF EXISTS rollback_started_at")
    op.execute("DROP TRIGGER IF EXISTS change_record_reference_guard ON change_record")
    op.execute("DROP FUNCTION IF EXISTS change_record_reference_guard()")
    op.execute("ALTER TABLE change_record DROP COLUMN IF EXISTS applied_reference")
