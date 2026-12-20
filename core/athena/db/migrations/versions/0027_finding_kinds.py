from __future__ import annotations

from alembic import op

revision = "0027"
down_revision = "0023"
branch_labels = None
depends_on = None

FINDING_KINDS = (
    "vulnerability",
    "misconfiguration",
    "exposure",
    "secret",
    "malicious_package",
    "ai_asset",
    "detection",
    "incident",
)

VULNERABILITY_COLUMNS = (
    "vulnerability_id",
    "component_id",
    "match_method",
    "match_confidence",
    "advisory_revision",
    "asset_id",
)


def upgrade() -> None:
    kinds = ", ".join(f"'{kind}'" for kind in FINDING_KINDS)
    op.execute(
        f"""
        ALTER TABLE finding
            ADD COLUMN kind varchar(24) NOT NULL DEFAULT 'vulnerability'
                CONSTRAINT finding_kind_known CHECK (kind IN ({kinds})),
            ADD COLUMN class_uid integer NOT NULL DEFAULT 2002,
            ADD COLUMN node_id uuid REFERENCES node(id) ON DELETE CASCADE,
            ADD COLUMN cloud_resource_ref text,
            ADD COLUMN identity_ref text,
            ADD COLUMN fingerprint text,
            ADD COLUMN title text,
            ADD COLUMN severity varchar(16),
            ADD COLUMN detail jsonb NOT NULL DEFAULT '{{}}'::jsonb
        """
    )
    for column in VULNERABILITY_COLUMNS:
        op.execute(f"ALTER TABLE finding ALTER COLUMN {column} DROP NOT NULL")
    required = " AND ".join(f"{column} IS NOT NULL" for column in VULNERABILITY_COLUMNS)
    op.execute(
        f"""
        ALTER TABLE finding
            ADD CONSTRAINT finding_vulnerability_identity CHECK (
                kind <> 'vulnerability' OR ({required} AND class_uid = 2002)
            ),
            ADD CONSTRAINT finding_fingerprint_identity CHECK (
                kind = 'vulnerability'
                OR (fingerprint IS NOT NULL AND title IS NOT NULL AND severity IS NOT NULL)
            ),
            ADD CONSTRAINT finding_has_subject CHECK (
                num_nonnulls(asset_id, node_id, cloud_resource_ref, identity_ref) >= 1
            )
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX finding_fingerprint_uniq ON finding (kind, fingerprint)"
        " WHERE kind <> 'vulnerability'"
    )
    op.execute("CREATE INDEX finding_kind_state ON finding (kind, state)")


def downgrade() -> None:
    op.execute("DELETE FROM finding WHERE kind <> 'vulnerability'")
    op.execute("DROP INDEX IF EXISTS finding_kind_state")
    op.execute("DROP INDEX IF EXISTS finding_fingerprint_uniq")
    op.execute(
        """
        ALTER TABLE finding
            DROP CONSTRAINT IF EXISTS finding_has_subject,
            DROP CONSTRAINT IF EXISTS finding_fingerprint_identity,
            DROP CONSTRAINT IF EXISTS finding_vulnerability_identity
        """
    )
    for column in VULNERABILITY_COLUMNS:
        op.execute(f"ALTER TABLE finding ALTER COLUMN {column} SET NOT NULL")
    op.execute(
        """
        ALTER TABLE finding
            DROP COLUMN detail,
            DROP COLUMN severity,
            DROP COLUMN title,
            DROP COLUMN fingerprint,
            DROP COLUMN identity_ref,
            DROP COLUMN cloud_resource_ref,
            DROP COLUMN node_id,
            DROP COLUMN class_uid,
            DROP COLUMN kind
        """
    )
