from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

import structlog
from sqlalchemy import func, select

from athena.audit import record
from athena.db.base import session_scope
from athena.db.models import Asset, AssetEdge, Node, NodeTask, ScanRun
from athena.inventory.classify import derive
from athena.inventory.identity import AssetKind, IdentityError, identity_for
from athena.inventory.purl import build_purl
from athena.inventory.service import (
    ObservedComponent,
    finish_scan,
    link,
    record_components,
    register_asset,
    start_scan,
)
from athena.nodes import host_state
from athena.nodes.fleet import INGEST_KIND, NODES_TOPIC, has_active_node
from athena.nodes.protocol import EVIDENCE_CAPABILITY
from athena.queue import enqueue, publish
from athena.queue.registry import handler
from athena.remediation import link_image_source
from athena.supplychain import agent_framework

log = structlog.get_logger(__name__)

PACKAGE_ECOSYSTEM = {
    "deb": "deb", "rpm": "rpm", "apk": "apk", "brew": "brew", "pypi": "pypi", "npm": "npm",
}


@handler(INGEST_KIND)
def ingest(payload: dict[str, Any]) -> dict[str, Any]:
    task_id = payload["task_id"]

    with session_scope() as session:
        task = session.get(NodeTask, task_id)
        if task is not None and task.capability == EVIDENCE_CAPABILITY:
            return _evidence_result(session, task)
        if task is None or not task.succeeded or not task.result:
            return {"status": "skipped", "reason": "no usable result"}

        node = session.get(Node, task.node_id)
        if node is None or node.asset_id is None:
            return {"status": "skipped", "reason": "node has no asset"}

        asset = session.get(Asset, node.asset_id)
        if asset is None:
            return {"status": "skipped", "reason": "asset missing"}

        capability = task.capability
        reported = task.result.get("capability")
        if reported is not None and reported != capability:
            log.warning(
                "node.ingest_capability_mismatch",
                assigned=capability, reported=reported, task=str(task.id),
            )
            publish(session, topic=NODES_TOPIC, subject_id=str(node.id))
            return {"status": "skipped", "reason": "result capability differs from the task"}
        data = task.result.get("data")

        session.execute(
            select(func.pg_advisory_xact_lock(func.hashtextextended(f"{asset.id}:{capability}", 0)))
        )
        newer_run = (
            _newer_applied_run(session, task=task, asset=asset)
            if capability != "list_auth_events"
            else None
        )
        if newer_run is not None:
            # That run covers this result too, so the collector is not reported as failed.
            task.scan_run_id = newer_run
            publish(session, topic=NODES_TOPIC, subject_id=str(node.id))
            log.info("node.ingest_stale", capability=capability, task=str(task.id))
            return {"status": "skipped", "reason": "a newer observation was already applied"}

        # The asset before the audit chain, which applying a result may write to: enrolment and
        # revocation take them in that order.
        session.refresh(asset, with_for_update={"key_share": True})
        run = start_scan(
            session,
            asset=asset,
            kind="host",
            tool=f"athena-node/{capability}",
            tool_version=node.agent_version,
        )
        try:
            with session.begin_nested():
                stats = _apply(
                    session, asset=asset, run=run, capability=capability, data=data,
                    tool_version=node.agent_version, node_id=node.id,
                )
        except Exception as exc:  # noqa: BLE001
            finish_scan(
                session, run, status="failed", error=f"{type(exc).__name__}: {exc}"[:500]
            )
            task.scan_run_id = run.id
            publish(session, topic=NODES_TOPIC, subject_id=str(node.id))
            log.warning("node.ingest_failed", capability=capability, error=str(exc))
            return {"status": "failed", "capability": capability}

        complete = stats.get("complete", True)
        finish_scan(
            session, run, status="succeeded" if complete else "partial", stats=stats,
            error=None if complete else "incomplete observation; previous state kept",
        )
        task.scan_run_id = run.id
        if asset.tombstoned_at is not None and has_active_node(session, asset.id):
            # Revoking one of a host's nodes used to hide the host while another still reported.
            # A late result from the last, revoked node does not bring it back.
            asset.tombstoned_at = None
            stats = {**stats, "asset_restored": True}

        record(
            session,
            actor=f"node:{node.id}",
            action="HOST_OBSERVED",
            subject=f"asset:{asset.id}",
            detail={"capability": capability, **stats},
        )
        publish(session, topic="assets", subject_id=str(asset.id))
        publish(session, topic=NODES_TOPIC, subject_id=str(node.id))
        if capability == "list_packages":
            enqueue(
                session,
                kind="correlate.asset",
                key=f"{asset.id}:node-packages",
                payload={"asset_id": str(asset.id)},
                priority=4,
            )

    log.info("node.ingested", capability=capability, asset=str(node.asset_id), **stats)
    return {"status": "succeeded", "capability": capability, **stats}


def announce_abandoned(session, payload: dict[str, Any]) -> None:
    """The job ran out of attempts, so the collector now counts as failed."""
    task = session.get(NodeTask, payload["task_id"])
    if task is not None:
        publish(session, topic=NODES_TOPIC, subject_id=str(task.node_id))


def _evidence_result(session, task: NodeTask) -> dict[str, Any]:
    from athena.investigation.evidence import complete_from_task

    evidence = complete_from_task(session, task)
    if evidence is None:
        return {"status": "skipped", "reason": "no open evidence request for this task"}
    return {
        "status": "succeeded",
        "capability": EVIDENCE_CAPABILITY,
        "outcome": evidence.value.get("status"),
    }


@handler("evidence.sweep")
def sweep_evidence_requests(payload: dict[str, Any]) -> dict[str, Any]:
    from athena.investigation.evidence import sweep

    with session_scope() as session:
        return {"status": "succeeded", **sweep(session)}


def _newer_applied_run(session, *, task: NodeTask, asset: Asset) -> uuid.UUID | None:
    """The run of a later-issued task that reached the inventory. Failed runs are linked to
    their task as well, but they changed nothing."""
    return session.execute(
        select(NodeTask.scan_run_id)
        .join(Node, Node.id == NodeTask.node_id)
        .join(ScanRun, ScanRun.id == NodeTask.scan_run_id)
        .where(
            Node.asset_id == asset.id,
            NodeTask.capability == task.capability,
            ScanRun.status != "failed",
            NodeTask.issued_at > task.issued_at,
        )
        .order_by(NodeTask.issued_at.desc())
        .limit(1)
    ).scalar_one_or_none()


def _apply(
    session, *, asset: Asset, run, capability: str, data: Any, tool_version: str | None = None,
    node_id=None,
) -> dict[str, Any]:
    stats = _dispatch(
        session, asset=asset, run=run, capability=capability, data=data,
        tool_version=tool_version, node_id=node_id,
    )

    if capability in ("list_ports", "inspect_docker"):
        stats = {**stats, "derived": derive(session)}
    return stats


def _dispatch(
    session, *, asset: Asset, run, capability: str, data: Any, tool_version: str | None = None,
    node_id=None,
) -> dict[str, Any]:
    match capability:
        case "get_system_info":
            return _system_info(session, asset=asset, data=data)
        case "list_packages":
            return _packages(session, asset=asset, run=run, data=data)
        case "list_ports":
            return _ports(session, asset=asset, data=data)
        case "list_processes":
            return host_state.processes(session, asset=asset, run=run, data=data)
        case "list_services":
            return host_state.services(session, asset=asset, run=run, data=data)
        case "inspect_docker":
            return _docker(session, asset=asset, data=data)
        case "check_file_integrity":
            return host_state.file_integrity(
                session, asset=asset, run=run, data=data, node_id=node_id
            )
        case "list_pth_files":
            return host_state.pth_files(
                session, asset=asset, run=run, data=data, tool_version=tool_version
            )
        case "list_agent_configs":
            node = session.get(Node, node_id) if node_id else None
            return host_state.agent_configs(
                session, asset=asset, run=run, data=data,
                user_paths=node.user_paths if node is not None else None,
            )
        case "list_binaries":
            return host_state.binaries(session, asset=asset, run=run, data=data)
        case "list_auth_events":
            return host_state.auth_events(session, asset=asset, data=data)
    return {"ignored": capability}


def _distro_release(data: dict) -> tuple[str | None, str | None]:
    import re

    distro = (data.get("os_id") or "").strip().lower() or None
    release = (data.get("os_version_id") or "").strip() or None

    pretty = (data.get("os_version") or "").strip()
    if distro is None and pretty:
        first = pretty.split()[0].lower()
        distro = first or None
    if release is None and pretty:
        match = re.search(r"(\d+\.\d+)", pretty)
        release = match.group(1) if match else None
    return distro, release


def _system_info(session, *, asset: Asset, data: dict) -> dict[str, Any]:
    data = data or {}
    distro, release = _distro_release(data)
    asset.attributes = {
        **asset.attributes,
        "os": data.get("os"),
        "os_version": data.get("os_version"),
        "distro": distro,
        "distro_release": release,
        "kernel": data.get("kernel"),
        "os_build": data.get("os_build"),
        "arch": data.get("arch"),
        "hostname": data.get("hostname"),
    }
    if data.get("hostname"):
        asset.display_name = data["hostname"]
    return {
        "os": data.get("os_version") or data.get("os") or "unknown",
        "distro_release": release or "unknown",
    }


def _packages(session, *, asset: Asset, run, data: list) -> dict[str, Any]:
    if not isinstance(data, list):
        raise ValueError("list_packages result carries no package list")
    components: list[ObservedComponent] = []
    malformed = 0
    for pkg in data:
        row = pkg if isinstance(pkg, dict) else {}
        name, version = row.get("name"), row.get("version")
        if not name or not version:
            malformed += 1
            continue
        ecosystem = PACKAGE_ECOSYSTEM.get(pkg.get("source", ""), "generic")
        qualifiers = {k: v for k, v in (("arch", pkg.get("arch")),) if v}
        components.append(
            ObservedComponent(
                ecosystem=ecosystem,
                name=name,
                version=version,
                scope="os",
                purl=build_purl(ecosystem, name, version, qualifiers=qualifiers),
            )
        )
    count = record_components(
        session, asset=asset, run=run, components=components, conclusive=malformed == 0
    )
    malicious = agent_framework.evaluate(session, asset, complete=malformed == 0)
    return {"packages": count, "malicious_packages": malicious}


def _process_name(raw: str | None) -> str | None:
    if not raw:
        return None
    import re

    match = re.search(r'\(\("([^"]+)"', raw)
    if match:
        return match.group(1)
    return raw if raw.replace("-", "").replace("_", "").replace(".", "").isalnum() else None


def _ports(session, *, asset: Asset, data: list) -> dict[str, Any]:
    exposed = 0
    seen: set[str] = set()
    for entry in data or []:
        port, protocol = entry.get("port"), entry.get("protocol", "tcp")
        if not port:
            continue
        address = entry.get("address", "")
        loopback = address.startswith("127.") or address in ("::1", "[::1]")
        exposure = "isolated" if loopback else "internal"
        if not loopback:
            exposed += 1

        try:
            key = identity_for(
                AssetKind.SERVICE,
                host_key=asset.identity_key,
                protocol=protocol.replace("tcp6", "tcp").replace("udp6", "udp"),
                port=int(port),
            )
        except (IdentityError, ValueError):
            continue

        process = _process_name(entry.get("process"))
        service, _ = register_asset(
            session,
            kind=AssetKind.SERVICE,
            identity_key=key,
            display_name=(
                f"{process} {protocol}/{port}"
                if process
                else f"{protocol}/{port} on {address or '*'}"
            ),
            attributes={
                "address": address,
                "protocol": protocol,
                "port": port,
                "process": process,
                "process_known": process is not None,
            },
        )
        service.exposure = exposure
        service.last_inventoried_at = datetime.now(UTC)
        link(session, src=service, dst=asset, relation="runs_on")
        seen.add(key)

    retired = _retire_unseen_services(session, asset=asset, seen=seen, reported=len(data or []))
    return {
        "listening_ports": len(data or []),
        "non_loopback": exposed,
        "retired": retired,
    }


def _retire_unseen_services(session, *, asset: Asset, seen: set[str], reported: int) -> int:
    if not reported:
        log.warning("node.empty_port_report", asset=str(asset.id))
        return 0

    now = datetime.now(UTC)
    rows = session.execute(
        select(Asset)
        .join(AssetEdge, AssetEdge.src_id == Asset.id)
        .where(
            AssetEdge.dst_id == asset.id,
            AssetEdge.relation == "runs_on",
            Asset.kind == AssetKind.SERVICE,
            Asset.tombstoned_at.is_(None),
        )
    ).scalars().all()

    retired = 0
    for service in rows:
        if service.identity_key in seen:
            continue
        service.tombstoned_at = now
        retired += 1
    if retired:
        log.info("node.services_retired", asset=str(asset.id), retired=retired,
                 still_listening=len(seen))
    return retired


_IMAGE_ID = re.compile(r"^[0-9a-f]{12}$|^[0-9a-f]{64}$")


def _normalise_image_ref(ref: str) -> str:
    ref = (ref or "").strip()
    if not ref or ":" in ref or "@" in ref or _IMAGE_ID.match(ref):
        return ref
    return f"{ref}:latest"


def _docker(session, *, asset: Asset, data: dict) -> dict[str, Any]:
    data = data or {}
    images_by_ref: dict[str, Asset] = {}
    images_by_id: dict[str, Asset] = {}

    for image in data.get("images") or []:
        digest = image.get("digest")
        if not digest:
            continue
        try:
            key = identity_for(AssetKind.IMAGE, digest=digest)
        except IdentityError:
            continue
        repo, tag = image.get("repository", "<none>"), image.get("tag", "<none>")
        image_id = (image.get("id") or "").strip().lower()
        image_asset, _ = register_asset(
            session,
            kind=AssetKind.IMAGE,
            identity_key=key,
            display_name=f"{repo}:{tag}",
            attributes={"repository": repo, "tag": tag, "digest": digest},
        )
        link_image_source(session, image_asset)
        images_by_ref[f"{repo}:{tag}"] = image_asset
        if image_id:
            images_by_id[image_id] = image_asset

    containers = 0
    for container in data.get("containers") or []:
        cid = container.get("id")
        if not cid:
            continue
        key = identity_for(AssetKind.CONTAINER, host_key=asset.identity_key, container_id=cid)
        container_asset, _ = register_asset(
            session,
            kind=AssetKind.CONTAINER,
            identity_key=key,
            display_name=container.get("name") or cid[:12],
            attributes={
                "image": container.get("image"),
                "state": container.get("state"),
                **(
                    {"published_ports": container["ports"]}
                    if "ports" in container
                    else {}
                ),
            },
        )
        containers += 1
        link(session, src=container_asset, dst=asset, relation="runs_on")

        raw_ref = (container.get("image") or "").strip()
        image_asset = images_by_ref.get(_normalise_image_ref(raw_ref))
        if image_asset is None and _IMAGE_ID.match(raw_ref):
            image_asset = images_by_id.get(raw_ref.lower())
        if image_asset is not None:
            link(
                session, src=container_asset, dst=image_asset,
                relation="built_from", confidence=0.8,
            )

    return {"images": len(images_by_ref), "containers": containers}
