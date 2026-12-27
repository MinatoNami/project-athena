from __future__ import annotations

from alembic import op

from athena.db.roles import API, WORKER, grant_privileges, revoke_privileges

revision = "0052"
down_revision = "0029"
branch_labels = None
depends_on = None

GRANTS = {
    WORKER: {"csaf_document": ("SELECT", "INSERT", "UPDATE")},
    API: {"csaf_document": ("SELECT",)},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE csaf_document (
            provider         text NOT NULL,
            url              text NOT NULL,
            source_record    text,
            integrity        varchar(16) NOT NULL DEFAULT 'unchecked',
            integrity_detail text,
            first_listed_at  timestamptz NOT NULL DEFAULT now(),
            last_read_at     timestamptz,
            retracted_at     timestamptz,
            PRIMARY KEY (provider, url),
            CONSTRAINT csaf_document_integrity CHECK (
                integrity IN ('unchecked', 'signed', 'hashed', 'unverified', 'rejected')
            )
        )
        """
    )
    op.execute("CREATE INDEX csaf_document_source_record ON csaf_document (source_record)")
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS csaf_document")
