from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0080"
down_revision = "0076"
branch_labels = None
depends_on = None

PARTITION_SCHEMA = "telemetry_part"
FUNCTIONS = (
    "telemetry_ensure_partition(date)",
    "telemetry_drop_partitions_before(date)",
)

GRANTS = {
    WORKER: {
        "telemetry_event": ("SELECT", "INSERT"),
        "telemetry_source": ("SELECT", "INSERT", "UPDATE"),
        "telemetry_source_day": ("SELECT", "INSERT", "UPDATE", "DELETE"),
        "telemetry_coverage": ("SELECT", "INSERT", "UPDATE", "DELETE"),
        "telemetry_batch": ("SELECT", "UPDATE", "DELETE"),
    },
    API: {
        "telemetry_event": ("SELECT",),
        "telemetry_source": ("SELECT",),
        "telemetry_source_day": ("SELECT",),
        "telemetry_coverage": ("SELECT",),
        "telemetry_batch": ("SELECT", "INSERT"),
    },
}


def upgrade() -> None:
    op.execute(f"CREATE SCHEMA {PARTITION_SCHEMA}")
    op.execute("REVOKE ALL ON SCHEMA telemetry_part FROM PUBLIC")
    op.execute("CREATE SEQUENCE telemetry_event_id_seq")
    op.execute(
        """
        CREATE TABLE telemetry_event (
            id              bigint NOT NULL DEFAULT nextval('telemetry_event_id_seq'),
            event_time      timestamptz NOT NULL,
            received_at     timestamptz NOT NULL DEFAULT now(),
            batch_id        uuid NOT NULL,
            source_id       varchar(160) NOT NULL,
            asset_id        uuid,
            class_uid       integer NOT NULL,
            category_uid    integer NOT NULL,
            activity_id     integer NOT NULL,
            type_uid        bigint NOT NULL,
            severity_id     integer NOT NULL,
            product         varchar(64) NOT NULL,
            log_name        varchar(64) NOT NULL,
            hostname        text,
            fingerprint     char(64) NOT NULL,
            ocsf            jsonb NOT NULL,
            raw             jsonb NOT NULL,
            screen_flagged  boolean NOT NULL,
            screen_complete boolean NOT NULL,
            screen_rules    text[] NOT NULL DEFAULT '{}',
            screen          jsonb NOT NULL,
            PRIMARY KEY (event_time, id),
            UNIQUE (source_id, fingerprint, event_time)
        ) PARTITION BY RANGE (event_time)
        """
    )
    op.execute("ALTER SEQUENCE telemetry_event_id_seq OWNED BY telemetry_event.id")
    op.execute(
        "CREATE INDEX telemetry_event_source_time ON telemetry_event (source_id, event_time)"
    )
    op.execute("CREATE INDEX telemetry_event_asset_time ON telemetry_event (asset_id, event_time)")
    op.execute("CREATE INDEX telemetry_event_host_time ON telemetry_event (hostname, event_time)")
    op.execute("CREATE INDEX telemetry_event_batch ON telemetry_event (batch_id)")
    op.execute(
        """
        CREATE TABLE telemetry_source (
            source_id       varchar(160) PRIMARY KEY,
            format          varchar(16) NOT NULL,
            asset_id        uuid REFERENCES asset(id) ON DELETE SET NULL,
            node_id         uuid,
            daily_budget    integer CHECK (daily_budget > 0),
            first_event_at  timestamptz,
            last_event_at   timestamptz,
            first_ingest_at timestamptz NOT NULL DEFAULT now(),
            last_ingest_at  timestamptz,
            accepted        bigint NOT NULL DEFAULT 0,
            rejected        bigint NOT NULL DEFAULT 0,
            over_budget     bigint NOT NULL DEFAULT 0,
            duplicates      bigint NOT NULL DEFAULT 0,
            out_of_window   bigint NOT NULL DEFAULT 0
        )
        """
    )
    op.execute(
        """
        CREATE TABLE telemetry_source_day (
            source_id   varchar(160) NOT NULL
                        REFERENCES telemetry_source(source_id) ON DELETE CASCADE,
            day         date NOT NULL,
            accepted    bigint NOT NULL DEFAULT 0,
            rejected    bigint NOT NULL DEFAULT 0,
            over_budget bigint NOT NULL DEFAULT 0,
            PRIMARY KEY (source_id, day)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE telemetry_coverage (
            source_id    varchar(160) NOT NULL
                         REFERENCES telemetry_source(source_id) ON DELETE CASCADE,
            bucket_start timestamptz NOT NULL,
            accepted     integer NOT NULL DEFAULT 0,
            over_budget  integer NOT NULL DEFAULT 0,
            PRIMARY KEY (source_id, bucket_start)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE telemetry_batch (
            id           uuid PRIMARY KEY,
            source_id    varchar(160) NOT NULL,
            format       varchar(16) NOT NULL,
            hint         varchar(32),
            records      jsonb NOT NULL,
            record_count integer NOT NULL,
            received_at  timestamptz NOT NULL DEFAULT now(),
            received_by  text NOT NULL,
            node_id      uuid,
            asset_id     uuid,
            processed_at timestamptz,
            result       jsonb
        )
        """
    )
    op.execute("CREATE INDEX telemetry_batch_received ON telemetry_batch (received_at)")
    op.execute(
        """
        CREATE FUNCTION telemetry_ensure_partition(day date) RETURNS text
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        SET TimeZone = 'UTC'
        AS $fn$
        DECLARE
            name text;
            today date := (now() AT TIME ZONE 'UTC')::date;
        BEGIN
            IF day IS NULL THEN
                RAISE EXCEPTION 'a partition day is required';
            END IF;
            IF day < today - 400 OR day > today + 7 THEN
                RAISE EXCEPTION 'partition day % is outside the accepted window', day;
            END IF;
            name := 'telemetry_event_' || to_char(day, 'YYYYMMDD');
            PERFORM pg_advisory_xact_lock(hashtext('telemetry_event_partitions'));
            IF to_regclass('telemetry_part.' || name) IS NULL THEN
                EXECUTE format(
                    'CREATE TABLE telemetry_part.%I PARTITION OF public.telemetry_event '
                    'FOR VALUES FROM (%L) TO (%L)',
                    name, day::timestamptz, (day + 1)::timestamptz
                );
            END IF;
            RETURN name;
        END
        $fn$
        """
    )
    op.execute(
        """
        CREATE FUNCTION telemetry_drop_partitions_before(cutoff date) RETURNS SETOF text
        LANGUAGE plpgsql SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        SET TimeZone = 'UTC'
        AS $fn$
        DECLARE
            name text;
        BEGIN
            IF cutoff IS NULL OR cutoff > (now() AT TIME ZONE 'UTC')::date THEN
                RAISE EXCEPTION 'retention cutoff % would drop current data', cutoff;
            END IF;
            PERFORM pg_advisory_xact_lock(hashtext('telemetry_event_partitions'));
            FOR name IN
                SELECT c.relname
                  FROM pg_inherits i
                  JOIN pg_class c ON c.oid = i.inhrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE i.inhparent = 'public.telemetry_event'::regclass
                   AND n.nspname = 'telemetry_part'
                   AND c.relname ~ '^telemetry_event_[0-9]{8}$'
                   AND to_date(substr(c.relname, 17), 'YYYYMMDD') < cutoff
                 ORDER BY c.relname
            LOOP
                EXECUTE format('DROP TABLE telemetry_part.%I', name);
                RETURN NEXT name;
            END LOOP;
        END
        $fn$
        """
    )
    for function in FUNCTIONS:
        op.execute(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC")
        op.execute(f'GRANT EXECUTE ON FUNCTION {function} TO "{WORKER}"')
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    for function in FUNCTIONS:
        op.execute(f"DROP FUNCTION IF EXISTS {function}")
    op.execute("DROP TABLE IF EXISTS telemetry_batch")
    op.execute("DROP TABLE IF EXISTS telemetry_coverage")
    op.execute("DROP TABLE IF EXISTS telemetry_source_day")
    op.execute("DROP TABLE IF EXISTS telemetry_source")
    op.execute("DROP TABLE IF EXISTS telemetry_event")
    op.execute("DROP SEQUENCE IF EXISTS telemetry_event_id_seq")
    op.execute("DROP SCHEMA IF EXISTS telemetry_part CASCADE")
