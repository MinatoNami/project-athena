from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select, text

from athena.db.base import session_scope
from athena.db.models import (
    AffectedRange,
    Asset,
    AssetComponent,
    AssetEdge,
    Component,
    Evidence,
    Finding,
    InvestigationRecord,
    Node,
    Vulnerability,
)
from athena.intel.authority import SOURCE_AUTHORITY, Authority

DEFAULT_SOURCE = {"deb": "ubuntu", "rpm": "redhat", "apk": "alpine"}

EVAL_COMPONENT_MARK = "eval-fixture"

EVAL_ADVISORY_PREFIX = "EVAL-"
EVAL_IDENTITY_PREFIX = "eval:"
EVAL_SCAN_RUN = uuid.UUID("00000000-0000-0000-0000-00000000e7a1")


def _asset(session, case, *, kind: str, suffix: str, spec: dict[str, Any]) -> Asset:
    asset = Asset(
        kind=kind,
        identity_key=f"{EVAL_IDENTITY_PREFIX}{case.id}:{suffix}",
        display_name=spec.get("display_name", suffix),
        tier=spec.get("tier", "unknown"),
        exposure=spec.get("exposure", "unknown"),
        criticality=spec.get("criticality"),
        attributes=spec.get("attributes", {}),
        last_inventoried_at=datetime.now(UTC),
    )
    session.add(asset)
    return asset


def build(case) -> dict[str, Any]:
    now = datetime.now(UTC)
    with session_scope() as session:
        host = _asset(session, case, kind=case.asset.get("kind", "host"),
                      suffix="asset", spec=case.asset)
        if case.node_enrolled:
            session.flush()
            session.add(
                Node(
                    asset_id=host.id,
                    display_name=f"{EVAL_IDENTITY_PREFIX}{case.id}",
                    public_key=uuid.uuid5(uuid.NAMESPACE_URL, case.id).bytes * 2,
                    platform="linux",
                    capabilities=[],
                )
            )

        for index, svc in enumerate(case.services):
            service = _asset(
                session, case, kind="service", suffix=f"svc{index}",
                spec={
                    "display_name": svc.get("name", f"service-{index}"),
                    "tier": case.asset.get("tier", "unknown"),
                    "exposure": svc.get("exposure", case.asset.get("exposure", "unknown")),
                    "attributes": {
                        "port": svc.get("port"),
                        "protocol": svc.get("protocol", "tcp"),
                        "address": svc.get("address"),
                        "process": svc.get("process"),
                        "process_known": bool(svc.get("process")),
                    },
                },
            )
            session.flush()
            session.add(AssetEdge(src_id=service.id, dst_id=host.id,
                                  relation="runs_on", observed_at=now))

        component = session.execute(
            select(Component).where(
                Component.ecosystem == case.component["ecosystem"],
                Component.name == case.component["name"],
                Component.version == case.component["version"],
            )
        ).scalars().first()
        if component is None:
            component = Component(
                ecosystem=case.component["ecosystem"],
                name=case.component["name"],
                version=case.component["version"],
                purl=f"pkg:{case.component['ecosystem']}/"
                     f"{case.component['name']}@{case.component['version']}",
                cpe=EVAL_COMPONENT_MARK,
            )
            session.add(component)
            session.flush()

        session.add(AssetComponent(
            asset_id=host.id, component_id=component.id,
            scope=case.component.get("scope", "os"),
            install_path=case.component.get("install_path"),
            is_running=case.component.get("is_running"),
            observed_at=now, scan_run_id=EVAL_SCAN_RUN,
        ))

        adv = case.advisory
        if not adv["id"].startswith(EVAL_ADVISORY_PREFIX):
            raise ValueError(f"{case.id}: advisory id must start with {EVAL_ADVISORY_PREFIX}")
        vulnerability = Vulnerability(
            id=adv["id"],
            summary=" ".join(adv.get("summary", "").split()),
            details=adv.get("details"),
            severity=adv.get("severity"),
            cvss_score=adv.get("cvss_score"),
            cvss_vector=adv.get("cvss_vector"),
            cwe=adv.get("cwe", []),
            epss_score=adv.get("epss"),
            kev=adv.get("kev", False),
            exploit_public=adv.get("exploit_public", False),
            published_at=now,
            content_hash=f"eval-{case.id}",
            revision=1,
        )
        session.add(vulnerability)
        session.flush()
        ecosystem = case.component["ecosystem"]
        source = adv.get("source") or DEFAULT_SOURCE.get(ecosystem, "osv")
        session.add(AffectedRange(
            vulnerability_id=vulnerability.id,
            ecosystem=ecosystem,
            package=case.component["name"],
            introduced="0",
            fixed=case.fixed_version,
            source=source,
            authority=int(SOURCE_AUTHORITY.get(source, Authority.HEURISTIC)),
            distro=case.asset.get("attributes", {}).get("distro"),
            distro_release=case.asset.get("attributes", {}).get("distro_release"),
            channel="standard",
            source_record=vulnerability.id,
        ))

        finding = Finding(
            group_key=f"{vulnerability.id}:{case.component['name']}",
            vulnerability_id=vulnerability.id,
            asset_id=host.id,
            component_id=component.id,
            state="discovered",
            match_method="purl",
            match_confidence=1.0,
            fixed_version=case.fixed_version,
            fix_channel="standard",
            advisory_revision=1,
            first_seen=now,
            state_changed_at=now,
        )
        session.add(finding)
        session.flush()

        if case.reachability:
            source = case.reachability.get("source", "osv-scanner")
            session.add(Evidence(
                finding_id=finding.id,
                kind="reachability",
                claim=f"{source} call analysis: {case.reachability['status']}",
                value={"status": case.reachability["status"], "source": source,
                       "analysed": [vulnerability.id]},
                source_ref=source,
                content_hash=f"eval-{case.id}-reachability",
            ))
            session.flush()

        return {
            "finding_id": str(finding.id),
            "asset_id": str(host.id),
            "component_id": str(component.id),
            "vulnerability_id": vulnerability.id,
        }


def clear() -> int:
    with session_scope() as session:
        vuln_ids = session.execute(
            select(Vulnerability.id).where(Vulnerability.id.like(f"{EVAL_ADVISORY_PREFIX}%"))
        ).scalars().all()
        asset_ids = session.execute(
            select(Asset.id).where(Asset.identity_key.like(f"{EVAL_IDENTITY_PREFIX}%"))
        ).scalars().all()

        if vuln_ids:
            session.execute(
                delete(InvestigationRecord)
                .where(InvestigationRecord.vulnerability_id.in_(vuln_ids))
            )
        if asset_ids:
            component_ids = session.execute(
                select(AssetComponent.component_id).where(
                    AssetComponent.asset_id.in_(asset_ids),
                    AssetComponent.component_id.in_(
                        select(Component.id).where(Component.cpe == EVAL_COMPONENT_MARK)
                    ),
                )
            ).scalars().all()
            session.execute(delete(Finding).where(Finding.asset_id.in_(asset_ids)))
            session.execute(delete(Node).where(Node.asset_id.in_(asset_ids)))
            session.execute(
                delete(AssetEdge).where(
                    AssetEdge.src_id.in_(asset_ids) | AssetEdge.dst_id.in_(asset_ids)
                )
            )
            session.execute(
                delete(AssetComponent).where(AssetComponent.asset_id.in_(asset_ids))
            )
            session.execute(delete(Asset).where(Asset.id.in_(asset_ids)))
            if component_ids:
                session.execute(delete(Component).where(Component.id.in_(component_ids)))
        if vuln_ids:
            session.execute(
                delete(AffectedRange).where(AffectedRange.vulnerability_id.in_(vuln_ids))
            )
            session.execute(delete(Vulnerability).where(Vulnerability.id.in_(vuln_ids)))

        session.execute(text(
            "DELETE FROM evidence WHERE finding_id NOT IN (SELECT id FROM finding)"
        ))
        return len(asset_ids) + len(vuln_ids)
