from __future__ import annotations

import contextlib
import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena import __version__
from athena.aiassets.configs import MCP_SERVER, MODEL, is_secret_name, parse_package
from athena.db.models import AiAsset, Asset, AssetComponent, Component, ScanRun
from athena.inventory.purl import build_purl, parse_purl

SPEC_VERSION = "1.7"

_ASSET_TYPE = {
    "image": "container",
    "container": "container",
    "host": "operating-system",
    "repository": "application",
    "service": "application",
    "network_host": "device",
}


def component_purl(component: Component) -> str | None:
    if component.purl and parse_purl(component.purl):
        return component.purl
    if component.ecosystem == "generic":
        return None
    try:
        return build_purl(component.ecosystem, component.name, component.version)
    except Exception:  # noqa: BLE001
        return None


CODE_SCAN_KINDS = (
    "secret",
    "misconfiguration",
    "startup-hook",
    "malicious_package",
    "ai-asset",
    "ai-asset-scan",
    "supply-chain",
)
AI_INVENTORY_KIND = "ai-asset"
HOST_PACKAGES_TOOL = "athena-node/list_packages"


def _inventory_runs(asset: Asset) -> list[Any]:
    conditions: list[Any] = [ScanRun.kind.notin_(CODE_SCAN_KINDS)]
    if asset.kind == "host":
        conditions.append(ScanRun.tool == HOST_PACKAGES_TOOL)
    return conditions


def sbom_for(session: Session, asset: Asset) -> dict[str, Any]:
    rows = session.execute(
        select(Component, AssetComponent)
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .where(AssetComponent.asset_id == asset.id)
        .order_by(Component.ecosystem, Component.name, Component.version)
    ).all()

    last_scan = (
        session.execute(
            select(ScanRun)
            .where(ScanRun.asset_id == asset.id, *_inventory_runs(asset))
            .order_by(ScanRun.started_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )

    components: list[dict[str, Any]] = []
    seen: set[str] = set()
    for component, link in rows:
        ref = str(component.id)
        if ref in seen:
            continue
        seen.add(ref)
        entry: dict[str, Any] = {
            "type": "operating-system" if component.ecosystem == "linux-kernel" else "library",
            "bom-ref": ref,
            "name": component.name,
            "version": component.version,
            "scope": "required",
            "properties": [
                {"name": "athena:ecosystem", "value": component.ecosystem},
                {"name": "athena:scope", "value": link.scope},
            ],
        }
        if (purl := component_purl(component)) is not None:
            entry["purl"] = purl
        if component.cpe:
            entry["cpe"] = component.cpe
        if link.install_path:
            entry["properties"].append({"name": "athena:install_path", "value": link.install_path})
        components.append(entry)

    properties = [
        {"name": "athena:asset_id", "value": str(asset.id)},
        {"name": "athena:asset_kind", "value": asset.kind},
        {"name": "athena:tier", "value": asset.tier},
    ]
    if last_scan is not None:
        properties += [
            {"name": "athena:scan_run", "value": str(last_scan.id)},
            {"name": "athena:scan_status", "value": last_scan.status},
            {"name": "athena:scan_tool", "value": last_scan.tool},
        ]
        if last_scan.status != "succeeded":
            properties.append(
                {
                    "name": "athena:completeness",
                    "value": (
                        f"the most recent scan was {last_scan.status}; this list may be incomplete"
                    ),
                }
            )
    else:
        properties.append(
            {"name": "athena:completeness", "value": "never scanned: no components observed"}
        )

    tools: list[dict[str, Any]] = [
        {"type": "application", "name": "athena", "version": __version__},
    ]
    if last_scan is not None and last_scan.tool:
        tools.append(
            {
                "type": "application",
                "name": last_scan.tool,
                "version": last_scan.tool_version or "unknown",
            }
        )

    ai_components, services, dependencies, ai_properties = ai_bom(session, asset)
    components += ai_components
    properties += ai_properties

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": {"components": tools},
            "component": {
                "type": _ASSET_TYPE.get(asset.kind, "application"),
                "bom-ref": f"asset:{asset.id}",
                "name": asset.display_name,
            },
            "properties": properties,
        },
        "components": components,
    }
    if services:
        bom["services"] = services
    if dependencies:
        bom["dependencies"] = dependencies
    return bom


def _prop(name: str, value: Any) -> dict[str, str]:
    return {"name": name, "value": str(value)}


def _ai_ref(row: AiAsset, prefix: str) -> str:
    identity = "\x1f".join((row.source, row.config_path, row.asset_type, row.name))
    return f"{prefix}:{hashlib.sha256(identity.encode()).hexdigest()[:32]}"


def _ai_properties(row: AiAsset) -> list[dict[str, str]]:
    props = [
        _prop("athena:ai_asset:type", row.asset_type),
        _prop("athena:ai_asset:source", row.source),
        _prop("athena:ai_asset:client", row.client),
        _prop("athena:ai_asset:config_path", row.config_path),
    ]
    if row.asset_type != MCP_SERVER:
        return props
    props.append(_prop("athena:mcp:server_name", row.name))
    if row.transport:
        props.append(_prop("athena:mcp:transport", row.transport))
    if row.command:
        props.append(_prop("athena:mcp:command", row.command))
    if row.args:
        props.append(_prop("athena:mcp:args", " ".join(row.args)))
    if row.url:
        props.append(_prop("athena:mcp:url", row.url))
    if row.package:
        props.append(_prop("athena:mcp:package", row.package))
        props.append(_prop("athena:mcp:package_pinned", str(bool(row.package_pinned)).lower()))
    for key in row.env_keys or []:
        props.append(_prop("athena:mcp:env_key", key))
    return props


def _package_component(row: AiAsset) -> dict[str, Any] | None:
    if not row.package or row.package_ecosystem not in ("npm", "pypi", "oci"):
        return None
    package = parse_package(row.package_ecosystem, row.package)
    if package is None:
        return None
    entry: dict[str, Any] = {
        "type": "container" if row.package_ecosystem == "oci" else "application",
        "bom-ref": _ai_ref(row, "ai-package"),
        "name": package.name,
        "properties": [
            _prop("athena:ai_asset:type", "mcp_server_package"),
            _prop("athena:ecosystem", row.package_ecosystem),
            _prop("athena:mcp:package_pinned", str(bool(package.pinned)).lower()),
        ],
    }
    if package.version:
        entry["version"] = package.version
    if package.pinned and row.package_ecosystem in ("npm", "pypi"):
        with contextlib.suppress(ValueError):
            entry["purl"] = build_purl(row.package_ecosystem, package.name, package.version)
    return entry


def ai_bom(
    session: Session, asset: Asset
) -> tuple[list[dict], list[dict], list[dict], list[dict[str, str]]]:
    rows = (
        session.execute(
            select(AiAsset)
            .where(AiAsset.asset_id == asset.id)
            .order_by(AiAsset.source, AiAsset.config_path, AiAsset.asset_type, AiAsset.name)
        )
        .scalars()
        .all()
    )
    components: list[dict] = []
    services: list[dict] = []
    dependencies: list[dict] = []
    for row in rows:
        if row.asset_type == MCP_SERVER:
            service: dict[str, Any] = {
                "bom-ref": _ai_ref(row, "ai-service"),
                "name": row.name,
                "properties": _ai_properties(row),
            }
            if row.url:
                service["endpoints"] = [row.url]
            if (row.detail or {}).get("header_keys") or any(
                is_secret_name(k) for k in row.env_keys or []
            ):
                service["authenticated"] = True
            services.append(service)
            if package := _package_component(row):
                components.append(package)
                dependencies.append({"ref": service["bom-ref"], "dependsOn": [package["bom-ref"]]})
            continue
        entry: dict[str, Any] = {
            "type": "machine-learning-model" if row.asset_type == MODEL else "file",
            "bom-ref": _ai_ref(row, "ai-asset"),
            "name": row.name if row.asset_type == MODEL else row.config_path,
            "properties": _ai_properties(row),
        }
        if row.config_sha256 and row.asset_type != MODEL:
            entry["hashes"] = [{"alg": "SHA-256", "content": row.config_sha256}]
        components.append(entry)

    properties: list[dict[str, str]] = []
    if rows:
        properties.append(_prop("athena:ai_assets", len(rows)))
    last = (
        session.execute(
            select(ScanRun)
            .where(ScanRun.asset_id == asset.id, ScanRun.kind == AI_INVENTORY_KIND)
            .order_by(ScanRun.started_at.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    if last is not None and last.status != "succeeded":
        properties.append(
            _prop(
                "athena:ai_assets_completeness",
                f"the most recent AI asset inventory was {last.status}; AI assets may be missing",
            )
        )
    return components, services, dependencies, properties
