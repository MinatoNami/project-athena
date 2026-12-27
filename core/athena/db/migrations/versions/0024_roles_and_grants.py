from __future__ import annotations

from alembic import op

from athena.db.roles import (
    API,
    EXECUTOR,
    SCHEDULER,
    SIGNER,
    WORKER,
    ensure_roles,
    grant_privileges,
    revoke_everything,
)

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None

R = ("SELECT",)
RI = ("SELECT", "INSERT")
RU = ("SELECT", "UPDATE")
RD = ("SELECT", "DELETE")
RIU = ("SELECT", "INSERT", "UPDATE")
RID = ("SELECT", "INSERT", "DELETE")
RIUD = ("SELECT", "INSERT", "UPDATE", "DELETE")

READABLE = (
    "advisory_source",
    "affected_range",
    "alembic_version",
    "app_session",
    "app_user",
    "asset",
    "asset_component",
    "asset_edge",
    "audit_event",
    "bootstrap_token",
    "code_finding",
    "component",
    "control_state",
    "egress_log",
    "evidence",
    "finding",
    "idempotency_key",
    "intel_source",
    "investigation",
    "investigation_hold",
    "job",
    "merge_candidate",
    "node",
    "node_enrolment_token",
    "node_nonce",
    "node_task",
    "notification",
    "outbox",
    "scan_run",
    "suppression",
    "vulnerability",
)


def _reads(**writes: tuple[str, ...]) -> dict[str, tuple[str, ...]]:
    return {table: writes.get(table, R) for table in READABLE}


GRANTS = {
    API: _reads(
        app_user=RIU,
        app_session=RIU,
        bootstrap_token=RIU,
        idempotency_key=RIUD,
        node=RIU,
        node_enrolment_token=RIU,
        node_nonce=RID,
        node_task=RIU,
        job=RIUD,
        outbox=RI,
        asset=RIU,
        asset_edge=RIU,
        merge_candidate=RIU,
        finding=RU,
        evidence=RIUD,
        suppression=RIU,
        notification=RIU,
        control_state=RIU,
        investigation_hold=RID,
        audit_event=RI,
    ),
    WORKER: _reads(
        asset=RIU,
        asset_edge=RIU,
        component=RIU,
        asset_component=RIUD,
        scan_run=RIU,
        merge_candidate=RIU,
        node=RIU,
        node_task=RIU,
        vulnerability=RIU,
        affected_range=RIUD,
        advisory_source=RIU,
        intel_source=RIU,
        finding=RIU,
        evidence=RIUD,
        egress_log=RI,
        suppression=RIU,
        notification=RIU,
        investigation=RIU,
        code_finding=RIU,
        job=RIUD,
        outbox=RI,
        control_state=RIU,
        investigation_hold=RID,
        audit_event=RI,
    ),
    SCHEDULER: _reads(
        job=RI,
        outbox=RI,
        node_task=RI,
        node_nonce=RD,
        idempotency_key=RD,
        evidence=RI,
        finding=RU,
        notification=RIU,
        audit_event=RI,
    ),
    SIGNER: {"audit_event": RI},
    EXECUTOR: {"job": R, "audit_event": RI},
}


def upgrade() -> None:
    bind = op.get_bind()
    ensure_roles(bind, GRANTS)
    revoke_everything(bind, GRANTS)
    grant_privileges(bind, GRANTS)


def downgrade() -> None:
    revoke_everything(op.get_bind(), GRANTS)
