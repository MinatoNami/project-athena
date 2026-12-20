from __future__ import annotations

import hashlib
import json

import sqlalchemy as sa
from alembic import op

from athena.db.roles import API, SCHEDULER, WORKER, grant_privileges, revoke_privileges

revision = "0050"
down_revision = "0051"
branch_labels = None
depends_on = None

CLASS_UID = {
    "secret": 2006,
    "misconfiguration": 2003,
    "malicious_package": 2004,
    "ai_asset": 2007,
}
SCAN_KIND_TO_FINDING_KIND = {
    "secret": "secret",
    "misconfiguration": "misconfiguration",
    "startup-hook": "misconfiguration",
    "malicious_package": "malicious_package",
    "ai-asset": "ai_asset",
    "ai-asset-scan": "ai_asset",
}

VIEW_GRANTS = {role: {"code_finding": ("SELECT",)} for role in (API, WORKER, SCHEDULER)}
TABLE_GRANTS = {
    API: {"code_finding": ("SELECT",)},
    WORKER: {"code_finding": ("SELECT", "INSERT", "UPDATE")},
    SCHEDULER: {"code_finding": ("SELECT",)},
}

VIEW = """
CREATE VIEW code_finding AS
SELECT f.id,
       f.asset_id,
       f.detail -> 'code' ->> 'scan_kind' AS kind,
       f.kind AS finding_kind,
       f.detail -> 'code' ->> 'tool' AS tool,
       f.detail -> 'code' ->> 'tool_version' AS tool_version,
       f.detail -> 'code' ->> 'rule_id' AS rule_id,
       f.title,
       CASE f.severity WHEN 'informational' THEN 'info' ELSE f.severity END AS severity,
       f.detail -> 'code' ->> 'path' AS path,
       (f.detail -> 'code' ->> 'line')::integer AS line,
       f.detail -> 'code' ->> 'fingerprint' AS fingerprint,
       f.detail - 'code' AS detail,
       (f.detail -> 'code' ->> 'scan_run_id')::uuid AS scan_run_id,
       f.first_seen,
       COALESCE((f.detail -> 'code' ->> 'last_seen')::timestamptz, f.last_evaluated_at)
           AS last_seen,
       CASE WHEN f.state IN ('resolved', 'false_positive', 'mitigated', 'accepted_risk')
            THEN f.state_changed_at END AS resolved_at,
       f.state
  FROM finding f
 WHERE f.kind <> 'vulnerability'
   AND f.asset_id IS NOT NULL
   AND f.detail ? 'code'
"""


def _fingerprint(kind: str, asset_id: str, key: str) -> str:
    canonical = json.dumps([kind, [asset_id, None, None, None], key], separators=(",", ":"))
    return f"{kind}:{hashlib.sha256(canonical.encode()).hexdigest()}"


def _severity(value: str) -> str:
    return "informational" if value == "info" else value


def _iso(value) -> str | None:
    return value.isoformat() if value is not None else None


def upgrade() -> None:
    bind = op.get_bind()
    rows = (
        bind.execute(
            sa.text(
                "SELECT id, asset_id, kind, tool, tool_version, rule_id, title, severity, path,"
                " line, fingerprint, detail, scan_run_id, first_seen, last_seen, resolved_at"
                " FROM code_finding ORDER BY first_seen, id"
            )
        )
        .mappings()
        .all()
    )
    insert = sa.text(
        "INSERT INTO finding (id, group_key, kind, class_uid, asset_id, fingerprint, title,"
        " severity, detail, state, first_seen, state_changed_at, last_evaluated_at)"
        " VALUES (:id, :group_key, :kind, :class_uid, :asset_id, :fingerprint, :title,"
        " :severity, CAST(:detail AS jsonb), CAST(:state AS finding_state), :first_seen,"
        " :state_changed_at, :last_evaluated_at)"
    )
    batch = []
    for row in rows:
        scan_kind = row["kind"]
        kind = SCAN_KIND_TO_FINDING_KIND.get(scan_kind)
        if kind is None:
            raise RuntimeError(f"code_finding {row['id']} has unknown kind {scan_kind!r}")
        detail = dict(row["detail"] or {})
        detail["code"] = {
            "scan_kind": scan_kind,
            "tool": row["tool"],
            "tool_version": row["tool_version"],
            "rule_id": row["rule_id"],
            "path": row["path"],
            "line": row["line"],
            "fingerprint": row["fingerprint"],
            "scan_run_id": str(row["scan_run_id"]),
            "last_seen": _iso(row["last_seen"]),
        }
        resolved = row["resolved_at"] is not None
        batch.append(
            {
                "id": row["id"],
                "group_key": f"{kind}:{row['fingerprint']}",
                "kind": kind,
                "class_uid": CLASS_UID[kind],
                "asset_id": row["asset_id"],
                "fingerprint": _fingerprint(kind, str(row["asset_id"]), row["fingerprint"]),
                "title": row["title"],
                "severity": _severity(row["severity"]),
                "detail": json.dumps(detail),
                "state": "resolved" if resolved else "discovered",
                "first_seen": row["first_seen"],
                "state_changed_at": row["resolved_at"] if resolved else row["first_seen"],
                "last_evaluated_at": row["last_seen"],
            }
        )
        if len(batch) >= 1000:
            bind.execute(insert, batch)
            batch.clear()
    if batch:
        bind.execute(insert, batch)

    op.execute("DROP TABLE code_finding")
    op.execute(
        "CREATE INDEX finding_code_scope ON finding"
        " (asset_id, (detail -> 'code' ->> 'scan_kind'), (detail -> 'code' ->> 'tool'))"
        " WHERE detail ? 'code'"
    )
    op.execute(VIEW)
    grant_privileges(bind, VIEW_GRANTS)


def downgrade() -> None:
    bind = op.get_bind()
    revoke_privileges(bind, VIEW_GRANTS)
    op.execute("DROP VIEW code_finding")
    op.execute("DROP INDEX IF EXISTS finding_code_scope")
    op.execute(
        """
        CREATE TABLE code_finding (
            id uuid PRIMARY KEY,
            asset_id uuid NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
            kind varchar(24) NOT NULL,
            tool text NOT NULL,
            tool_version text,
            rule_id text NOT NULL,
            title text NOT NULL,
            severity varchar(16) NOT NULL,
            path text NOT NULL,
            line integer,
            fingerprint text NOT NULL,
            detail jsonb NOT NULL DEFAULT '{}'::jsonb,
            scan_run_id uuid NOT NULL,
            first_seen timestamptz NOT NULL DEFAULT now(),
            last_seen timestamptz NOT NULL DEFAULT now(),
            resolved_at timestamptz,
            CONSTRAINT uq_code_finding_identity UNIQUE (asset_id, fingerprint)
        )
        """
    )
    op.execute(
        "CREATE INDEX ix_code_finding_open ON code_finding (asset_id, kind)"
        " WHERE resolved_at IS NULL"
    )
    op.execute(
        """
        INSERT INTO code_finding (id, asset_id, kind, tool, tool_version, rule_id, title,
                                  severity, path, line, fingerprint, detail, scan_run_id,
                                  first_seen, last_seen, resolved_at)
        SELECT DISTINCT ON (f.asset_id, f.detail -> 'code' ->> 'fingerprint')
               f.id, f.asset_id, f.detail -> 'code' ->> 'scan_kind',
               f.detail -> 'code' ->> 'tool', f.detail -> 'code' ->> 'tool_version',
               f.detail -> 'code' ->> 'rule_id', f.title,
               CASE f.severity WHEN 'informational' THEN 'info' ELSE f.severity END,
               f.detail -> 'code' ->> 'path', (f.detail -> 'code' ->> 'line')::integer,
               f.detail -> 'code' ->> 'fingerprint', f.detail - 'code',
               (f.detail -> 'code' ->> 'scan_run_id')::uuid, f.first_seen,
               COALESCE((f.detail -> 'code' ->> 'last_seen')::timestamptz, f.last_evaluated_at),
               CASE WHEN f.state IN ('resolved', 'false_positive', 'mitigated', 'accepted_risk')
                    THEN f.state_changed_at END
          FROM finding f
         WHERE f.kind <> 'vulnerability' AND f.asset_id IS NOT NULL AND f.detail ? 'code'
         ORDER BY f.asset_id, f.detail -> 'code' ->> 'fingerprint', f.last_evaluated_at DESC
        """
    )
    op.execute(
        "DELETE FROM finding WHERE kind <> 'vulnerability' AND asset_id IS NOT NULL"
        " AND detail ? 'code'"
    )
    grant_privileges(bind, TABLE_GRANTS)
