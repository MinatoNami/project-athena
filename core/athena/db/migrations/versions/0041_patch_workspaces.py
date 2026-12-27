from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None

GRANTS = {
    WORKER: {"patch_workspace": ("SELECT", "INSERT", "UPDATE")},
    API: {"patch_workspace": ("SELECT",)},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE patch_workspace (
            id                uuid PRIMARY KEY,
            finding_id        uuid NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
            asset_id          uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            job_id            bigint,
            requested_by      text NOT NULL,
            status            varchar(16) NOT NULL DEFAULT 'running'
                              CHECK (status IN ('running', 'proposed', 'blocked', 'linked', 'failed')),
            reason            text,
            repository        text NOT NULL,
            base_branch       text,
            base_commit       text,
            branch            text NOT NULL,
            ecosystem         varchar(32) NOT NULL,
            package           text NOT NULL,
            from_version      text NOT NULL,
            to_version        text NOT NULL,
            advisory_revision integer,
            project_dir       text,
            drafted_by        varchar(16) NOT NULL DEFAULT 'deterministic'
                              CHECK (drafted_by IN ('deterministic', 'suggested')),
            changed_files     jsonb NOT NULL DEFAULT '[]'::jsonb,
            scope_ok          boolean,
            scope_problems    jsonb NOT NULL DEFAULT '[]'::jsonb,
            diff              text,
            diff_sha256       text,
            test_outcome      varchar(16)
                              CHECK (test_outcome IN
                                     ('passed', 'failed', 'no_tests', 'timed_out', 'not_run')),
            test_exit_code    integer,
            test_log          text,
            dry_run           jsonb,
            digest            text CHECK (digest IS NULL OR digest ~ '^[0-9a-f]{64}$'),
            dedupe_checked    boolean NOT NULL DEFAULT false,
            linked_pr         jsonb,
            evidence          jsonb NOT NULL DEFAULT '[]'::jsonb,
            created_at        timestamptz NOT NULL DEFAULT now(),
            finished_at       timestamptz,
            CONSTRAINT patch_workspace_proposal_is_checked CHECK (
                status <> 'proposed' OR (
                    scope_ok IS TRUE AND test_outcome = 'passed'
                    AND digest IS NOT NULL AND diff_sha256 IS NOT NULL
                )
            ),
            CONSTRAINT patch_workspace_link_names_a_pr CHECK (
                status <> 'linked' OR linked_pr IS NOT NULL
            )
        )
        """
    )
    op.execute(
        "CREATE INDEX patch_workspace_finding ON patch_workspace (finding_id, created_at DESC)"
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS patch_workspace")
