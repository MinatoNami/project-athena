from __future__ import annotations

from alembic import op

from athena.db.roles import API, grant_privileges, revoke_privileges

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None

GRANTS = {
    API: {
        "approval_proposal": ("SELECT", "INSERT", "UPDATE"),
        "action_autonomy": ("SELECT", "INSERT", "UPDATE"),
        "change_window": ("SELECT", "INSERT", "UPDATE"),
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE action_autonomy (
            action_class    varchar(64) PRIMARY KEY
                            CHECK (action_class ~ '^[a-z][a-z0-9_.-]{0,63}$'),
            level           smallint NOT NULL CHECK (level IN (0, 1)),
            max_concurrent  integer CHECK (max_concurrent IS NULL OR max_concurrent > 0),
            requires_window boolean NOT NULL DEFAULT false,
            updated_by      text NOT NULL,
            updated_at      timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute(
        "INSERT INTO action_autonomy (action_class, level, updated_by) "
        "VALUES ('noop', 1, 'migration:0042')"
    )
    op.execute(
        """
        CREATE TABLE change_window (
            id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            kind         varchar(16) NOT NULL CHECK (kind IN ('maintenance', 'freeze')),
            action_class varchar(64) CHECK (action_class ~ '^[a-z][a-z0-9_.-]{0,63}$'),
            starts_at    timestamptz NOT NULL,
            ends_at      timestamptz NOT NULL,
            reason       text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
            created_by   text NOT NULL,
            created_at   timestamptz NOT NULL DEFAULT now(),
            cancelled_at timestamptz,
            cancelled_by text,
            CHECK (ends_at > starts_at),
            CHECK ((cancelled_at IS NULL) = (cancelled_by IS NULL))
        )
        """
    )
    op.execute(
        "CREATE INDEX change_window_open ON change_window (kind, ends_at) "
        "WHERE cancelled_at IS NULL"
    )
    op.execute(
        """
        CREATE TABLE approval_proposal (
            id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            change_record_id   uuid NOT NULL UNIQUE
                               REFERENCES change_record(id) ON DELETE RESTRICT,
            source             varchar(16) NOT NULL
                               CHECK (source IN ('planner', 'patch_workspace')),
            patch_workspace_id uuid UNIQUE REFERENCES patch_workspace(id) ON DELETE RESTRICT,
            summary            text NOT NULL CHECK (length(summary) BETWEEN 1 AND 500),
            evidence           jsonb NOT NULL DEFAULT '[]'::jsonb
                               CHECK (jsonb_typeof(evidence) = 'array'),
            diff               text,
            rollout_group      uuid,
            rollout_stage      varchar(8) NOT NULL DEFAULT 'single'
                               CHECK (rollout_stage IN ('single', 'canary', 'fleet')),
            state              varchar(16) NOT NULL DEFAULT 'ready'
                               CHECK (state IN ('ready', 'stale', 'withdrawn')),
            stale_reason       text,
            requested_by       text NOT NULL,
            notified_at        timestamptz,
            created_at         timestamptz NOT NULL DEFAULT now(),
            updated_at         timestamptz NOT NULL DEFAULT now(),
            CHECK ((source = 'patch_workspace') = (patch_workspace_id IS NOT NULL)),
            CHECK ((rollout_stage = 'single') = (rollout_group IS NULL)),
            CHECK (state <> 'stale' OR stale_reason IS NOT NULL)
        )
        """
    )
    op.execute(
        "CREATE INDEX approval_proposal_open ON approval_proposal (created_at DESC) "
        "WHERE state = 'ready'"
    )
    op.execute(
        "CREATE INDEX approval_proposal_rollout ON approval_proposal (rollout_group) "
        "WHERE rollout_group IS NOT NULL"
    )
    op.execute(
        """
        CREATE FUNCTION approval_proposal_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF (NEW.id, NEW.change_record_id, NEW.source, NEW.patch_workspace_id, NEW.summary,
                NEW.evidence, NEW.diff, NEW.rollout_group, NEW.rollout_stage,
                NEW.requested_by, NEW.created_at)
               IS DISTINCT FROM
               (OLD.id, OLD.change_record_id, OLD.source, OLD.patch_workspace_id, OLD.summary,
                OLD.evidence, OLD.diff, OLD.rollout_group, OLD.rollout_stage,
                OLD.requested_by, OLD.created_at) THEN
                RAISE EXCEPTION 'approval_proposal is immutable except state and notification'
                    USING ERRCODE = 'check_violation';
            END IF;
            IF OLD.state <> 'ready' AND NEW.state IS DISTINCT FROM OLD.state THEN
                RAISE EXCEPTION 'approval_proposal % is %, which is final', OLD.id, OLD.state
                    USING ERRCODE = 'check_violation';
            END IF;
            NEW.updated_at := now();
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER approval_proposal_guard BEFORE UPDATE ON approval_proposal "
        "FOR EACH ROW EXECUTE FUNCTION approval_proposal_guard()"
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS approval_proposal")
    op.execute("DROP FUNCTION IF EXISTS approval_proposal_guard()")
    op.execute("DROP TABLE IF EXISTS change_window")
    op.execute("DROP TABLE IF EXISTS action_autonomy")
