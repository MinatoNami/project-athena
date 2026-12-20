from __future__ import annotations

from alembic import op

from athena.db.roles import API, grant_privileges, revoke_privileges

revision = "0072"
down_revision = "0064"
branch_labels = None
depends_on = None

GRANTS = {
    API: {
        "playbook_version": ("SELECT", "INSERT"),
        "playbook_run": ("SELECT", "INSERT", "UPDATE"),
        "playbook_step_state": ("SELECT", "INSERT", "UPDATE"),
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE playbook_version (
            id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            playbook_id text NOT NULL CHECK (playbook_id ~ '^playbook--[0-9a-f-]{36}$'),
            version     integer NOT NULL CHECK (version > 0),
            name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 2000),
            document    jsonb NOT NULL CHECK (jsonb_typeof(document) = 'object'),
            sha256      char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
            origin      varchar(16) NOT NULL CHECK (origin IN ('shipped', 'imported')),
            imported_by text NOT NULL,
            created_at  timestamptz NOT NULL DEFAULT now(),
            UNIQUE (playbook_id, version),
            UNIQUE (playbook_id, sha256)
        )
        """
    )
    op.execute(
        """
        CREATE FUNCTION playbook_version_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'playbook_version % is immutable', OLD.id
                USING ERRCODE = 'check_violation';
        END;
        $$
        """
    )
    op.execute(
        "CREATE TRIGGER playbook_version_immutable BEFORE UPDATE ON playbook_version "
        "FOR EACH ROW EXECUTE FUNCTION playbook_version_immutable()"
    )
    op.execute(
        """
        CREATE TABLE playbook_run (
            id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            playbook_version_id uuid NOT NULL
                                REFERENCES playbook_version(id) ON DELETE RESTRICT,
            finding_id          uuid NOT NULL REFERENCES finding(id) ON DELETE RESTRICT,
            state               varchar(16) NOT NULL DEFAULT 'active'
                                CHECK (state IN ('active', 'completed', 'failed')),
            failure_reason      text,
            requester_id        uuid NOT NULL REFERENCES app_user(id) ON DELETE RESTRICT,
            started_by          text NOT NULL,
            created_at          timestamptz NOT NULL DEFAULT now(),
            updated_at          timestamptz NOT NULL DEFAULT now(),
            finished_at         timestamptz,
            CHECK ((state = 'active') = (finished_at IS NULL)),
            CHECK ((state = 'failed') = (failure_reason IS NOT NULL))
        )
        """
    )
    op.execute("CREATE INDEX playbook_run_finding ON playbook_run (finding_id, created_at DESC)")
    op.execute(
        "CREATE INDEX playbook_run_active ON playbook_run (created_at DESC) WHERE state = 'active'"
    )
    op.execute(
        """
        CREATE TABLE playbook_step_state (
            id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            run_id       uuid NOT NULL REFERENCES playbook_run(id) ON DELETE CASCADE,
            step_id      text NOT NULL,
            step_type    varchar(16) NOT NULL
                         CHECK (step_type IN ('start', 'end', 'action', 'if-condition', 'parallel')),
            kind         varchar(16) NOT NULL CHECK (kind IN ('control', 'executor', 'human')),
            branch_of    text,
            state        varchar(24) NOT NULL CHECK (state IN (
                             'proposed', 'awaiting_operator', 'blocked', 'joining',
                             'completed', 'failed')),
            outcome      varchar(8) CHECK (outcome IN ('success', 'failure')),
            output       jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(output) = 'object'),
            next_steps   jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(next_steps) = 'array'),
            proposal_id  uuid REFERENCES approval_proposal(id) ON DELETE RESTRICT,
            reason       text,
            completed_by text,
            created_at   timestamptz NOT NULL DEFAULT now(),
            updated_at   timestamptz NOT NULL DEFAULT now(),
            UNIQUE (run_id, step_id),
            CHECK (state <> 'proposed' OR proposal_id IS NOT NULL),
            CHECK ((state IN ('completed', 'failed')) = (outcome IS NOT NULL))
        )
        """
    )
    op.execute(
        "CREATE INDEX playbook_step_waiting ON playbook_step_state (run_id) "
        "WHERE state IN ('proposed', 'awaiting_operator', 'blocked', 'joining')"
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS playbook_step_state")
    op.execute("DROP TABLE IF EXISTS playbook_run")
    op.execute("DROP TABLE IF EXISTS playbook_version")
    op.execute("DROP FUNCTION IF EXISTS playbook_version_immutable()")
