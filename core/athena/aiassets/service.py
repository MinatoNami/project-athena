from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from athena.aiassets.configs import AGENT_CONFIG, MCP_SERVER, AiAssetEntry
from athena.audit import record
from athena.db.models import AiAsset, Asset, Finding, ScanRun
from athena.findings.kinds import (
    CLOSED_STATES,
    FindingSpec,
    Subject,
    fingerprint,
    record_finding,
    resolve_absent,
)

KIND = "ai_asset"
INVENTORY_RUN_KIND = "ai-asset"
SCANNER_RUN_KIND = "ai-asset-scan"
INVENTORY_TOOL = "athena-ai-inventory"
INVENTORY_TOOL_VERSION = "1"
SOURCE_INVENTORY = "inventory"
SOURCE_SCANNER = "mcp-scanner"
REPOSITORY = "repository"
HOST = "host"

HOST_CLIENTS = {
    "/etc/claude-code": "claude-code",
    "/etc/opt/claude-code": "claude-code",
    "/etc/codex": "codex",
    "/etc/gemini-cli": "gemini-cli",
    "/etc/cursor": "cursor",
    "/etc/mcp": "generic",
}

_UPDATED = [
    "client",
    "transport",
    "command",
    "args",
    "url",
    "package",
    "package_ecosystem",
    "package_version",
    "package_pinned",
    "env_keys",
    "config_sha256",
    "detail",
    "scan_run_id",
    "observed_at",
]


@dataclass
class ScannerReport:
    status: str | None
    tool_version: str | None = None
    hits: list[Any] = field(default_factory=list)
    scanned: int = 0
    error: str | None = None

    @property
    def complete(self) -> bool:
        return self.status in (None, "succeeded")


def _row(asset: Asset, source: str, entry: AiAssetEntry, run: ScanRun, now) -> dict[str, Any]:
    return {
        "asset_id": asset.id,
        "source": source,
        "config_path": entry.config_path,
        "asset_type": entry.asset_type,
        "name": entry.name,
        "client": entry.client[:32],
        "transport": entry.transport,
        "command": entry.command,
        "args": entry.args,
        "url": entry.url,
        "package": entry.package,
        "package_ecosystem": entry.package_ecosystem,
        "package_version": entry.package_version,
        "package_pinned": entry.package_pinned,
        "env_keys": entry.env_keys,
        "config_sha256": entry.config_sha256,
        "detail": entry.detail,
        "scan_run_id": run.id,
        "observed_at": now,
    }


def store_inventory(
    session: Session,
    *,
    asset: Asset,
    source: str,
    entries: list[AiAssetEntry],
    run: ScanRun,
    complete: bool,
) -> dict[str, int]:
    now = datetime.now(UTC)
    rows = list({e.key(): _row(asset, source, e, run, now) for e in entries}.values())
    if rows:
        stmt = insert(AiAsset)
        session.execute(
            stmt.on_conflict_do_update(
                index_elements=["asset_id", "source", "config_path", "asset_type", "name"],
                set_={column: stmt.excluded[column] for column in _UPDATED},
            ),
            rows,
        )
    removed = 0
    if complete:
        removed = (
            session.execute(
                delete(AiAsset).where(
                    AiAsset.asset_id == asset.id,
                    AiAsset.source == source,
                    AiAsset.scan_run_id != run.id,
                )
            ).rowcount
            or 0
        )
    return {"stored": len(rows), "removed": removed}


def _entry_key(entry: AiAssetEntry) -> str:
    return f"{entry.config_path}\x1f{entry.asset_type}\x1f{entry.name}"


def _spec(asset: Asset, entry: AiAssetEntry, rule: str, severity: str, title: str, detail):
    return FindingSpec(
        kind=KIND,
        subject=Subject(asset_id=asset.id),
        key=f"{rule}\x1f{_entry_key(entry)}",
        title=title[:300],
        severity=severity,
        detail={
            "rule": rule,
            "config_path": entry.config_path,
            "asset_type": entry.asset_type,
            "name": entry.name,
            "client": entry.client,
            **detail,
        },
    )


def _preserved_scanner_findings(
    session: Session, asset: Asset, entries: list[AiAssetEntry]
) -> set[str]:
    current = {(e.config_path, e.asset_type, e.name) for e in entries}
    kept: set[str] = set()
    for finding in session.execute(
        select(Finding).where(
            Finding.kind == KIND,
            Finding.asset_id == asset.id,
            Finding.state.notin_(CLOSED_STATES),
        )
    ).scalars():
        detail = finding.detail or {}
        identity = (detail.get("config_path"), detail.get("asset_type"), detail.get("name"))
        if detail.get("source") == SOURCE_SCANNER and identity in current:
            kept.add(finding.fingerprint)
    return kept


def record_findings(
    session: Session,
    *,
    asset: Asset,
    entries: list[AiAssetEntry],
    inventory_complete: bool,
    scanner: ScannerReport,
) -> dict[str, int]:
    counts = {"created": 0, "refreshed": 0, "regressed": 0, "resolved": 0}
    present: set[str] = set()
    by_key = {e.key(): e for e in entries}
    specs: list[FindingSpec] = []
    for entry in entries:
        for signal in entry.signals:
            specs.append(
                _spec(
                    asset,
                    entry,
                    signal.rule,
                    signal.severity,
                    signal.title,
                    {"source": SOURCE_INVENTORY, **signal.detail},
                )
            )
    for hit in scanner.hits:
        entry = by_key.get(hit.entry_key)
        if entry is None:
            continue
        threats = ", ".join(hit.threats) or "a YARA rule match"
        specs.append(
            _spec(
                asset,
                entry,
                "mcp-scanner-yara",
                hit.severity,
                f"MCP Scanner flagged {entry.asset_type.replace('_', ' ')} "
                f"{entry.name!r}: {threats}",
                {
                    "source": SOURCE_SCANNER,
                    "tool_version": scanner.tool_version,
                    "threats": hit.threats,
                    "taxonomy": hit.taxonomy,
                    "summary": hit.summary,
                },
            )
        )
    for spec in specs:
        _, outcome = record_finding(session, spec)
        counts[outcome] += 1
        present.add(fingerprint(spec.kind, spec.subject, spec.key))
    if inventory_complete and not scanner.complete:
        present |= _preserved_scanner_findings(session, asset, entries)
    counts["resolved"] = resolve_absent(
        session,
        kind=KIND,
        subject=Subject(asset_id=asset.id),
        present=present,
        complete=inventory_complete,
    )
    return counts


def record_repository_scan(
    session: Session,
    *,
    asset: Asset,
    discovery,
    scanner: ScannerReport,
    commit: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    inventory_status = "succeeded" if discovery.complete else "partial"
    run = ScanRun(
        asset_id=asset.id,
        kind=INVENTORY_RUN_KIND,
        tool=INVENTORY_TOOL,
        tool_version=INVENTORY_TOOL_VERSION,
        status=inventory_status,
        finished_at=now,
        error=None if discovery.complete else _incomplete(discovery),
        stats={**discovery.stats(), **({"commit": commit[:12]} if commit else {})},
    )
    session.add(run)
    if scanner.status is not None:
        session.add(
            ScanRun(
                asset_id=asset.id,
                kind=SCANNER_RUN_KIND,
                tool=SOURCE_SCANNER,
                tool_version=scanner.tool_version,
                status=scanner.status,
                finished_at=now,
                error=scanner.error,
                stats={
                    "scanned": scanner.scanned,
                    "hits": len(scanner.hits),
                    "analyzers": ["yara"],
                    "mode": "static, offline",
                },
            )
        )
    session.flush()
    stored = store_inventory(
        session,
        asset=asset,
        source=REPOSITORY,
        entries=discovery.entries,
        run=run,
        complete=discovery.complete,
    )
    counts = record_findings(
        session,
        asset=asset,
        entries=discovery.entries,
        inventory_complete=discovery.complete,
        scanner=scanner,
    )
    summary = {
        "inventory": inventory_status,
        "scanner": scanner.status or "nothing to scan",
        "mcp_servers": sum(1 for e in discovery.entries if e.asset_type == MCP_SERVER),
        "entries": len(discovery.entries),
        **stored,
        **{f"findings_{k}": v for k, v in counts.items()},
    }
    record(
        session,
        actor="system:worker",
        action="AI_ASSETS_INVENTORIED",
        subject=f"asset:{asset.id}",
        detail=summary,
    )
    return summary


def _incomplete(discovery) -> str:
    parts = []
    if discovery.unread:
        parts.append(f"{len(discovery.unread)} config file(s) not read")
    if discovery.parse_errors:
        parts.append(f"{len(discovery.parse_errors)} config file(s) not parsed")
    if discovery.truncated:
        parts.append("file or server limit reached")
    return "; ".join(parts)


def host_client(path: str) -> str:
    directory = posixpath.dirname(path)
    return HOST_CLIENTS.get(directory, "generic")


def host_entries(rows: list[dict[str, Any]]) -> list[AiAssetEntry]:
    entries: list[AiAssetEntry] = []
    for row in rows:
        detail = row.get("detail") or {}
        client = host_client(row["path"])
        file_detail = {"format": detail.get("format")}
        for key in ("parse_error", "unread", "names_capped"):
            if detail.get(key):
                file_detail[key] = detail[key]
        entries.append(
            AiAssetEntry(
                asset_type=AGENT_CONFIG,
                name=posixpath.basename(row["path"]),
                config_path=row["path"],
                client=client,
                config_sha256=row.get("sha256"),
                detail=file_detail,
            )
        )
        for name in detail.get("server_names") or []:
            entries.append(
                AiAssetEntry(
                    asset_type=MCP_SERVER,
                    name=name,
                    config_path=row["path"],
                    client=client,
                    config_sha256=row.get("sha256"),
                    detail={"observed": "name and file hash only"},
                )
            )
    return entries


def record_host_configs(
    session: Session, *, asset: Asset, run: ScanRun, rows: list[dict[str, Any]], complete: bool
) -> dict[str, int]:
    return store_inventory(
        session,
        asset=asset,
        source=HOST,
        entries=host_entries(rows),
        run=run,
        complete=complete,
    )
