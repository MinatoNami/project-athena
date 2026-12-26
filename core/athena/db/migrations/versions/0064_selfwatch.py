from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0064"
down_revision = "0061"
branch_labels = None
depends_on = None

SELFWATCH_TABLES = (
    "selfwatch_bucket",
    "selfwatch_sample",
    "selfwatch_baseline",
    "selfwatch_destination",
    "selfwatch_drift",
)

GRANTS = {
    WORKER: {
        **{table: ("SELECT", "INSERT", "UPDATE", "DELETE") for table in SELFWATCH_TABLES},
        "sandbox_connection": ("SELECT",),
    },
    API: {
        "selfwatch_baseline": ("SELECT",),
        "selfwatch_destination": ("SELECT",),
        "selfwatch_drift": ("SELECT",),
    },
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE selfwatch_bucket (
            bucket_start timestamptz PRIMARY KEY,
            evaluated    boolean NOT NULL,
            observation  jsonb,
            computed_at  timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute(
        """
        CREATE TABLE selfwatch_sample (
            agent        text NOT NULL,
            feature      text NOT NULL,
            bucket_start timestamptz NOT NULL,
            value        double precision NOT NULL,
            PRIMARY KEY (agent, feature, bucket_start)
        )
        """
    )
    op.execute("CREATE INDEX ix_selfwatch_sample_bucket ON selfwatch_sample (bucket_start)")
    op.execute(
        """
        CREATE TABLE selfwatch_baseline (
            agent        text NOT NULL,
            feature      text NOT NULL,
            state        varchar(16) NOT NULL CHECK (state IN ('learning', 'ready')),
            method       varchar(32) NOT NULL,
            window_start timestamptz NOT NULL,
            window_end   timestamptz NOT NULL,
            samples      integer NOT NULL,
            min_samples  integer NOT NULL,
            median       double precision NOT NULL,
            mad          double precision NOT NULL,
            p95          double precision NOT NULL,
            upper_limit  double precision NOT NULL,
            version      integer NOT NULL DEFAULT 1,
            learned_at   timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (agent, feature)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE selfwatch_destination (
            agent      text NOT NULL,
            host       text NOT NULL,
            first_seen timestamptz NOT NULL,
            last_seen  timestamptz NOT NULL,
            PRIMARY KEY (agent, host)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE selfwatch_drift (
            id           bigserial PRIMARY KEY,
            agent        text NOT NULL,
            kind         varchar(32) NOT NULL,
            feature      text NOT NULL,
            bucket_start timestamptz NOT NULL,
            severity     varchar(16) NOT NULL CHECK (severity IN ('medium', 'high')),
            observed     double precision,
            detail       jsonb NOT NULL DEFAULT '{}'::jsonb,
            raised_at    timestamptz NOT NULL DEFAULT now(),
            UNIQUE (agent, kind, feature, bucket_start)
        )
        """
    )
    op.execute("CREATE INDEX ix_selfwatch_drift_raised ON selfwatch_drift (raised_at DESC)")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    for table in reversed(SELFWATCH_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table}")
