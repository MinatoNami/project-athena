from __future__ import annotations

from alembic import op

from athena.db.roles import SIGNER, WORKER, grant_privileges, revoke_privileges

revision = "0061"
down_revision = "0029"
branch_labels = None
depends_on = None

GRANTS = {
    WORKER: {"investigation_mandate": ("SELECT", "INSERT")},
    SIGNER: {"investigation_mandate": ("SELECT",)},
}


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE investigation_mandate (
            mandate_id        uuid PRIMARY KEY,
            finding_id        uuid NOT NULL,
            parent_mandate_id uuid REFERENCES investigation_mandate(mandate_id),
            key_id            text NOT NULL,
            canonical_body    text NOT NULL,
            signature         bytea NOT NULL,
            issued_at         timestamptz NOT NULL,
            expires_at        timestamptz NOT NULL,
            recorded_at       timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT investigation_mandate_expires_after_issue CHECK (expires_at > issued_at),
            CONSTRAINT investigation_mandate_not_its_own_parent
                CHECK (parent_mandate_id IS NULL OR parent_mandate_id <> mandate_id)
        )
        """
    )
    op.execute(
        "CREATE INDEX investigation_mandate_finding ON investigation_mandate (finding_id, issued_at)"
    )
    op.execute(
        """
        CREATE FUNCTION investigation_mandate_immutable() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'investigation_mandate is immutable (attempted %)', TG_OP
                USING ERRCODE = 'restrict_violation';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER investigation_mandate_no_update
            BEFORE UPDATE OR DELETE ON investigation_mandate
            FOR EACH ROW EXECUTE FUNCTION investigation_mandate_immutable();

        CREATE TRIGGER investigation_mandate_no_truncate
            BEFORE TRUNCATE ON investigation_mandate
            EXECUTE FUNCTION investigation_mandate_immutable();
        """
    )
    grant_privileges(op.get_bind(), GRANTS)


def downgrade() -> None:
    revoke_privileges(op.get_bind(), GRANTS)
    op.execute("DROP TABLE IF EXISTS investigation_mandate")
    op.execute("DROP FUNCTION IF EXISTS investigation_mandate_immutable()")
