from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None

GRANTS = {
    API: {
        "regulatory_event": ("SELECT", "INSERT", "UPDATE"),
        "regulatory_report": ("SELECT", "INSERT", "UPDATE"),
    },
    WORKER: {
        "regulatory_event": ("SELECT",),
        "regulatory_report": ("SELECT", "UPDATE"),
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE regulatory_event (
            id                    uuid PRIMARY KEY,
            regime                varchar(8) NOT NULL CHECK (regime IN ('cra', 'nis2')),
            trigger_kind          varchar(32) NOT NULL CHECK (
                (regime = 'cra' AND trigger_kind IN ('exploited_vulnerability', 'severe_incident'))
                OR (regime = 'nis2' AND trigger_kind = 'significant_incident')
            ),
            product_key           text,
            finding_id            uuid REFERENCES finding (id) ON DELETE SET NULL,
            title                 text NOT NULL CHECK (length(title) > 0),
            summary               text NOT NULL DEFAULT '',
            aware_at              timestamptz NOT NULL,
            corrective_measure_at timestamptz,
            destination           text NOT NULL DEFAULT '',
            created_by            text NOT NULL,
            created_at            timestamptz NOT NULL DEFAULT now(),
            CHECK ((regime = 'cra') = (product_key IS NOT NULL))
        )
        """
    )
    op.execute("CREATE INDEX ix_regulatory_event_created ON regulatory_event (created_at DESC)")
    op.execute(
        """
        CREATE TABLE regulatory_report (
            id                     uuid PRIMARY KEY,
            event_id               uuid NOT NULL REFERENCES regulatory_event (id) ON DELETE CASCADE,
            stage                  varchar(16) NOT NULL
                                   CHECK (stage IN ('early_warning', 'notification', 'final_report')),
            due_at                 timestamptz,
            state                  varchar(16) NOT NULL DEFAULT 'draft'
                                   CHECK (state IN ('draft', 'ready', 'submitted')),
            draft                  text NOT NULL,
            drafted_by             text NOT NULL,
            drafted_at             timestamptz NOT NULL,
            ready_by               text,
            ready_at               timestamptz,
            submitted_by           text,
            submitted_at           timestamptz,
            submission_reference   text,
            submission_recorded_at timestamptz,
            reminders_sent         jsonb NOT NULL DEFAULT '[]'::jsonb,
            CONSTRAINT regulatory_report_stage_uniq UNIQUE (event_id, stage),
            CHECK (
                state <> 'submitted'
                OR (submitted_by IS NOT NULL AND submitted_at IS NOT NULL
                    AND submission_reference IS NOT NULL AND submission_recorded_at IS NOT NULL)
            ),
            CHECK (state <> 'ready' OR (ready_by IS NOT NULL AND ready_at IS NOT NULL))
        )
        """
    )
    op.execute(
        "CREATE INDEX ix_regulatory_report_open_due ON regulatory_report (due_at) "
        "WHERE state <> 'submitted'"
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS regulatory_report")
    op.execute("DROP TABLE IF EXISTS regulatory_event")
