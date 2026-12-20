from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0082"
down_revision = "0081"
branch_labels = None
depends_on = None

INDICATOR_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "process")
MATCH_KINDS = ("exact", "parent_domain", "url_host")

GRANTS = {
    WORKER: {
        "indicator": ("SELECT", "INSERT", "UPDATE"),
        "indicator_match": ("SELECT", "INSERT", "UPDATE"),
    },
    API: {"indicator": ("SELECT",), "indicator_match": ("SELECT",)},
}


def upgrade() -> None:
    types = ", ".join(f"'{kind}'" for kind in INDICATOR_TYPES)
    kinds = ", ".join(f"'{kind}'" for kind in MATCH_KINDS)
    op.execute(
        f"""
        CREATE TABLE indicator (
            id             bigserial PRIMARY KEY,
            source         varchar(32) NOT NULL,
            source_ref     text NOT NULL,
            type           varchar(16) NOT NULL CONSTRAINT indicator_type_known
                               CHECK (type IN ({types})),
            value          text NOT NULL,
            confidence     smallint NOT NULL CONSTRAINT indicator_confidence_range
                               CHECK (confidence BETWEEN 0 AND 100),
            valid_from     timestamptz NOT NULL,
            valid_until    timestamptz NOT NULL,
            asserted_at    timestamptz NOT NULL,
            attack_ids     text[] NOT NULL DEFAULT '{{}}',
            labels         text[] NOT NULL DEFAULT '{{}}',
            revoked_at     timestamptz,
            revoked_reason text,
            content_hash   text NOT NULL,
            first_seen     timestamptz NOT NULL DEFAULT now(),
            updated_at     timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT indicator_identity_uniq UNIQUE (source, source_ref, type, value),
            CONSTRAINT indicator_revocation_reason
                CHECK (revoked_at IS NULL OR revoked_reason IS NOT NULL)
        )
        """
    )
    op.execute(
        "CREATE INDEX indicator_live_lookup ON indicator (type, value) WHERE revoked_at IS NULL"
    )
    op.execute("CREATE INDEX indicator_source_ref ON indicator (source, source_ref)")
    op.execute(
        f"""
        CREATE TABLE indicator_match (
            id               bigserial PRIMARY KEY,
            indicator_id     bigint NOT NULL REFERENCES indicator(id),
            evidence_ref     text NOT NULL,
            finding_id       uuid REFERENCES finding(id) ON DELETE SET NULL,
            raised_finding   boolean NOT NULL DEFAULT false,
            observable_type  varchar(16) NOT NULL,
            observable_value text NOT NULL,
            match_kind       varchar(16) NOT NULL CONSTRAINT indicator_match_kind_known
                                 CHECK (match_kind IN ({kinds})),
            confidence       smallint NOT NULL CONSTRAINT indicator_match_confidence_range
                                 CHECK (confidence BETWEEN 0 AND 100),
            observed_at      timestamptz NOT NULL,
            matched_at       timestamptz NOT NULL DEFAULT now(),
            retracted_at     timestamptz,
            retracted_reason text,
            CONSTRAINT indicator_match_uniq UNIQUE (indicator_id, evidence_ref, observable_value),
            CONSTRAINT indicator_match_retraction_reason
                CHECK (retracted_at IS NULL OR retracted_reason IS NOT NULL)
        )
        """
    )
    op.execute("CREATE INDEX indicator_match_finding ON indicator_match (finding_id)")
    op.execute("CREATE INDEX indicator_match_evidence ON indicator_match (evidence_ref)")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS indicator_match")
    op.execute("DROP TABLE IF EXISTS indicator")
