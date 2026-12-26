from __future__ import annotations

import base64
import binascii
import hashlib
import posixpath
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert

from athena.aiassets.service import record_host_configs
from athena.codefindings.service import record_code_scan
from athena.db.models import (
    Asset,
    HostAuthEvent,
    HostBinary,
    HostFile,
    HostProcess,
    HostService,
)
from athena.nodes import integrity
from athena.nodes.paths import validate_system_path
from athena.scanners import startup_hooks

MAX_PROCESSES = 20_000
MAX_SERVICES = 5_000
MAX_INTEGRITY_ENTRIES = 4_096
MAX_PTH_FILES = 512
MAX_PTH_BYTES = 64 * 1024
MAX_AGENT_CONFIGS = 128
MAX_SERVER_NAMES = 64
MAX_SERVER_NAME_CHARS = 128
MAX_BINARIES = 4_096
MAX_AUTH_EVENTS = 2_000
MAX_AUTH_EVENTS_KEPT = 20_000
AUTH_EVENT_RETENTION = timedelta(days=30)
AUTH_EVENT_FUTURE_SKEW = timedelta(days=1)
MAX_PATH_CHARS = 4_096
MAX_TEXT_CHARS = 512
MAX_REPORTED_PATHS = 20

PTH_TOOL = "athena-node-pth"

CATEGORY_INTEGRITY = "integrity"
CATEGORY_PTH = "pth"
CATEGORY_AGENT_CONFIG = "agent_config"

FILE_TYPES = {"file", "dir", "symlink", "other", "missing"}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_BUILD_ID = re.compile(r"^[0-9a-f]{2,128}$")


class Malformed(ValueError):
    pass


class OutOfScope(Malformed):
    pass


@dataclass
class Batch:
    rows: list[dict[str, Any]] = field(default_factory=list)
    malformed: int = 0
    capped: bool = False


def _text(value: Any, limit: int = MAX_TEXT_CHARS) -> str | None:
    if not isinstance(value, str):
        return None
    return value[:limit]


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or len(value) > MAX_PATH_CHARS:
        raise Malformed("path")
    if "\x00" in value:
        raise Malformed("path")
    return value


def _int(value: Any, *, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise Malformed("integer")
    return value


def _sha(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not _SHA256.match(value):
        raise Malformed("sha256")
    return value


def _timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    if not isinstance(value, str) or len(value) > 64:
        raise Malformed("timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Malformed("timestamp") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _report(data: Any, key: str) -> tuple[dict, list]:
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        raise ValueError(f"result carries no {key} list")
    return data, data[key]


def _report_errors(report: dict) -> list[dict[str, str]]:
    errors = report.get("errors") or []
    if not isinstance(errors, list):
        raise ValueError("errors must be a list")
    return [
        {"path": _text(e.get("path"), 256) or "", "reason": _text(e.get("reason"), 200) or ""}
        for e in errors[:MAX_REPORTED_PATHS]
        if isinstance(e, dict)
    ]


def _collect(items: list, cap: int, parse) -> Batch:
    batch = Batch(capped=len(items) > cap)
    for item in items[:cap]:
        try:
            if not isinstance(item, dict):
                raise Malformed("entry")
            batch.rows.append(parse(item))
        except Malformed:
            batch.malformed += 1
    return batch


def _upsert(session, model, rows: list[dict[str, Any]], *, keys: list[str], update: list[str]):
    if not rows:
        return
    stmt = insert(model)
    session.execute(
        stmt.on_conflict_do_update(
            index_elements=keys,
            set_={column: stmt.excluded[column] for column in update},
        ),
        rows,
    )


def _drop_unseen(session, model, *, asset: Asset, run_id, **scope) -> int:
    conditions = [model.asset_id == asset.id, model.scan_run_id != run_id]
    conditions += [getattr(model, column) == value for column, value in scope.items()]
    return session.execute(delete(model).where(*conditions)).rowcount or 0


def _dedupe(rows: list[dict[str, Any]], *keys: str) -> list[dict[str, Any]]:
    by_key = {tuple(row[k] for k in keys): row for row in rows}
    return list(by_key.values())


def processes(session, *, asset: Asset, run, data: Any) -> dict[str, Any]:
    if not isinstance(data, list):
        raise ValueError("list_processes result carries no process list")
    now = datetime.now(UTC)

    def parse(item: dict) -> dict[str, Any]:
        user, command = _text(item.get("user"), 64), _text(item.get("command"), 256)
        if not user or not command:
            raise Malformed("process")
        return {
            "asset_id": asset.id,
            "pid": _int(item.get("pid"), low=1, high=2**31 - 1),
            "user_name": user,
            "command": command,
            "scan_run_id": run.id,
            "observed_at": now,
        }

    batch = _collect(data, MAX_PROCESSES, parse)
    rows = _dedupe(batch.rows, "pid")
    complete = bool(rows) and not batch.capped and not batch.malformed
    _upsert(
        session,
        HostProcess,
        rows,
        keys=["asset_id", "pid"],
        update=["user_name", "command", "scan_run_id", "observed_at"],
    )
    removed = _drop_unseen(session, HostProcess, asset=asset, run_id=run.id) if complete else 0
    return {
        "processes": len(rows),
        "processes_removed": removed,
        "malformed": batch.malformed,
        "capped": batch.capped,
        "complete": complete,
    }


def services(session, *, asset: Asset, run, data: Any) -> dict[str, Any]:
    if not isinstance(data, list):
        raise ValueError("list_services result carries no service list")
    now = datetime.now(UTC)

    def parse(item: dict) -> dict[str, Any]:
        name, active = _text(item.get("name"), 256), _text(item.get("active"), 32)
        if not name or not active:
            raise Malformed("service")
        return {
            "asset_id": asset.id,
            "name": name,
            "active": active,
            "sub": _text(item.get("sub"), 32),
            "scan_run_id": run.id,
            "observed_at": now,
        }

    batch = _collect(data, MAX_SERVICES, parse)
    rows = _dedupe(batch.rows, "name")
    complete = bool(rows) and not batch.capped and not batch.malformed
    _upsert(
        session,
        HostService,
        rows,
        keys=["asset_id", "name"],
        update=["active", "sub", "scan_run_id", "observed_at"],
    )
    removed = _drop_unseen(session, HostService, asset=asset, run_id=run.id) if complete else 0
    return {
        "services": len(rows),
        "services_active": sum(1 for r in rows if r["active"] == "active"),
        "services_removed": removed,
        "malformed": batch.malformed,
        "capped": batch.capped,
        "complete": complete,
    }


def _store_files(
    session, *, asset: Asset, run, category: str, rows: list[dict[str, Any]], complete: bool
) -> dict[str, Any]:
    now = datetime.now(UTC)
    previous = {
        row.path: row
        for row in session.execute(
            select(
                HostFile.path,
                HostFile.file_type,
                HostFile.sha256,
                HostFile.previous_sha256,
                HostFile.mode,
                HostFile.uid,
                HostFile.gid,
                HostFile.first_seen,
                HostFile.changed_at,
            ).where(HostFile.asset_id == asset.id, HostFile.category == category)
        )
    }
    changed: list[str] = []
    new = 0
    for row in rows:
        row.update(asset_id=asset.id, category=category, scan_run_id=run.id, observed_at=now)
        before = previous.get(row["path"])
        if before is None:
            new += 1
            row.update(first_seen=now, previous_sha256=None, changed_at=None)
            continue
        row["first_seen"] = before.first_seen
        differs = before.file_type != row["file_type"] or any(
            row[column] is not None and getattr(before, column) != row[column]
            for column in ("sha256", "mode", "uid", "gid")
        )
        if differs:
            changed.append(row["path"])
            row.update(previous_sha256=before.sha256, changed_at=now)
        else:
            row.update(previous_sha256=before.previous_sha256, changed_at=before.changed_at)
            if row["sha256"] is None:
                row["sha256"] = before.sha256
    _upsert(
        session,
        HostFile,
        rows,
        keys=["asset_id", "category", "path"],
        update=[
            "file_type",
            "sha256",
            "previous_sha256",
            "size",
            "mode",
            "uid",
            "gid",
            "mtime",
            "detail",
            "scan_run_id",
            "observed_at",
            "changed_at",
        ],
    )
    removed = (
        _drop_unseen(session, HostFile, asset=asset, run_id=run.id, category=category)
        if complete
        else 0
    )
    return {
        "files": len(rows),
        "new": new,
        "baseline": not previous,
        "changed": len(changed),
        "changed_paths": sorted(changed)[:MAX_REPORTED_PATHS],
        "removed": removed,
    }


def file_integrity(
    session, *, asset: Asset, run, data: Any, node_id: uuid.UUID | None = None
) -> dict[str, Any]:
    report, entries = _report(data, "entries")
    errors = _report_errors(report)

    def parse(item: dict) -> dict[str, Any]:
        file_type = item.get("type")
        if file_type not in FILE_TYPES:
            raise Malformed("type")
        missing = file_type == "missing"
        digest = _sha(item.get("sha256"))
        hash_error = _text(item.get("hash_error"), 200)
        if file_type == "file" and digest is None and not hash_error:
            hash_error = "no hash was reported"
        return {
            "path": _path(item.get("path")),
            "file_type": file_type,
            "sha256": digest,
            "size": None if missing else _int(item.get("size", 0), low=0, high=2**62),
            "mode": None if missing else _int(item.get("mode", 0), low=0, high=0o7777),
            "uid": None if missing else _int(item.get("uid", -1), low=-1, high=2**32),
            "gid": None if missing else _int(item.get("gid", -1), low=-1, high=2**32),
            "mtime": None if missing else _timestamp(item.get("mtime")),
            "detail": {"hash_error": hash_error} if hash_error else {},
        }

    batch = _collect(entries, MAX_INTEGRITY_ENTRIES, parse)
    rows = _dedupe(batch.rows, "path")
    complete = (
        not errors and not report.get("truncated") and not batch.capped and not batch.malformed
    )
    unhashed = sum(1 for r in rows if r["file_type"] == "file" and not r["sha256"])
    integrity.lock_asset(session, asset.id)
    previous = integrity.snapshot(session, asset)
    # Unseen rows are dropped only after evaluation, which keeps the ones it has yet to report.
    stats = _store_files(
        session, asset=asset, run=run, category=CATEGORY_INTEGRITY, rows=rows, complete=False
    )
    if complete:
        stats.update(
            integrity.evaluate(
                session, asset=asset, node_id=node_id, run_id=run.id, rows=rows, previous=previous
            )
        )
        stats["removed"] = _drop_unseen(
            session, HostFile, asset=asset, run_id=run.id, category=CATEGORY_INTEGRITY
        )
    return {
        **stats,
        "unhashed": unhashed,
        "errors": errors,
        "malformed": batch.malformed,
        "truncated": bool(report.get("truncated")) or batch.capped,
        "complete": complete,
    }


def _decode_content(value: Any) -> bytes | None:
    if not value:
        return None
    if not isinstance(value, str) or len(value) > MAX_PTH_BYTES * 2:
        raise Malformed("content")
    try:
        content = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise Malformed("content") from exc
    if len(content) > MAX_PTH_BYTES:
        raise Malformed("content")
    return content


def pth_files(session, *, asset: Asset, run, data: Any, tool_version: str | None) -> dict:
    report, files = _report(data, "files")
    errors = _report_errors(report)
    site_dirs = report.get("site_dirs")
    if not isinstance(site_dirs, list):
        raise ValueError("result carries no site_dirs list")

    observations = []
    unread: list[str] = []
    allowlisted: list[str] = []

    def parse(item: dict) -> dict[str, Any]:
        path = _path(item.get("path"))
        content = _decode_content(item.get("content_b64"))
        reason = _text(item.get("unread"), 200)
        digest = _sha(item.get("sha256"))
        detail: dict[str, Any] = {}
        if content is None:
            unread.append(path)
            detail["unread"] = reason or "no content"
        else:
            digest = startup_hooks.sha256(content)
            known = startup_hooks.benign_reason(posixpath.basename(path), content)
            if known:
                allowlisted.append(path)
                detail["expected_benign_shape"] = known
            found = startup_hooks.observations_for(path, content, known_hook=known)
            detail["executable_lines"] = len(found)
            observations.extend(found)
        return {
            "path": path,
            "file_type": "file",
            "sha256": digest,
            "size": _int(item.get("size", 0), low=0, high=2**62),
            "mode": None,
            "uid": None,
            "gid": None,
            "mtime": None,
            "detail": detail,
        }

    batch = _collect(files, MAX_PTH_FILES, parse)
    rows = _dedupe(batch.rows, "path")
    complete = (
        bool(site_dirs)
        and not errors
        and not unread
        and not report.get("truncated")
        and not batch.capped
        and not batch.malformed
    )
    stored = _store_files(
        session, asset=asset, run=run, category=CATEGORY_PTH, rows=rows, complete=complete
    )
    scan_stats = {
        "pth_files": len(rows),
        "site_dirs": len(site_dirs),
        "allowlisted": allowlisted[:MAX_REPORTED_PATHS],
        "unread": unread[:MAX_REPORTED_PATHS],
        "truncated": bool(report.get("truncated")) or batch.capped,
    }
    counts = record_code_scan(
        session,
        asset=asset,
        kind=startup_hooks.KIND,
        tool=PTH_TOOL,
        tool_version=tool_version,
        status="succeeded" if complete else "partial",
        observations=observations,
        error=None if complete else _incomplete_reason(site_dirs, errors, unread, batch),
        stats=scan_stats,
    )
    return {
        **stored,
        "executable_lines": len(observations),
        "findings_new": counts["new"],
        "findings_resolved": counts["resolved"],
        "unread": len(unread),
        "errors": errors,
        "malformed": batch.malformed,
        "complete": complete,
    }


def _incomplete_reason(site_dirs, errors, unread, batch: Batch) -> str:
    if not site_dirs:
        return "no system site-packages directory was found"
    parts = []
    if errors:
        parts.append(f"{len(errors)} site directory(ies) unreadable")
    if unread:
        parts.append(f"{len(unread)} .pth file(s) not read")
    if batch.malformed:
        parts.append(f"{batch.malformed} malformed entry(ies)")
    if batch.capped:
        parts.append("file limit reached")
    return "; ".join(parts) or "file limit reached"


def _server_names(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise Malformed("server_names")
    names = [n[:MAX_SERVER_NAME_CHARS] for n in value[:MAX_SERVER_NAMES] if isinstance(n, str)]
    return sorted(set(names))


def _config_scope(path: str, user_paths: frozenset[str]) -> str:
    if path in user_paths:
        return "user"
    try:
        validate_system_path(path)
    except ValueError as exc:
        raise OutOfScope(path) from exc
    return "system"


def agent_configs(
    session, *, asset: Asset, run, data: Any, user_paths: list[str] | None = None
) -> dict[str, Any]:
    report, configs = _report(data, "configs")
    errors = _report_errors(report)
    allowed = frozenset(user_paths or ())
    refused: list[str] = []

    def parse(item: dict) -> dict[str, Any]:
        path = _path(item.get("path"))
        try:
            scope = _config_scope(path, allowed)
        except OutOfScope:
            refused.append(path)
            raise
        names = _server_names(item.get("server_names", []))
        detail: dict[str, Any] = {
            "format": _text(item.get("format"), 8),
            "server_names": names,
            "scope": scope,
        }
        if item.get("names_capped") or len(item.get("server_names") or []) > MAX_SERVER_NAMES:
            detail["names_capped"] = True
        if not all(isinstance(n, str) for n in item.get("server_names") or []):
            detail["parse_error"] = "a server name was not text"
        for key in ("parse_error", "unread"):
            if value := _text(item.get(key), 200):
                detail[key] = value
        return {
            "path": path,
            "file_type": "file",
            "sha256": _sha(item.get("sha256")),
            "size": _int(item.get("size", 0), low=0, high=2**62),
            "mode": None,
            "uid": None,
            "gid": None,
            "mtime": None,
            "detail": detail,
        }

    batch = _collect(configs, MAX_AGENT_CONFIGS, parse)
    rows = _dedupe(batch.rows, "path")
    unread = [r["path"] for r in rows if "unread" in r["detail"]]
    partial_servers = [
        r["path"] for r in rows if "parse_error" in r["detail"] or "names_capped" in r["detail"]
    ]
    complete = (
        not errors
        and not unread
        and not partial_servers
        and not report.get("truncated")
        and not batch.capped
        and not batch.malformed
    )
    stored = _store_files(
        session,
        asset=asset,
        run=run,
        category=CATEGORY_AGENT_CONFIG,
        rows=rows,
        complete=complete,
    )
    inventory = record_host_configs(session, asset=asset, run=run, rows=rows, complete=complete)
    return {
        **stored,
        "ai_assets": inventory["stored"],
        "configs": len(rows),
        "mcp_servers": sum(len(r["detail"]["server_names"]) for r in rows),
        "user_configs": sum(1 for r in rows if r["detail"]["scope"] == "user"),
        "out_of_scope": sorted(refused)[:MAX_REPORTED_PATHS],
        "unread": len(unread),
        "errors": errors,
        "malformed": batch.malformed,
        "complete": complete,
    }


def binaries(session, *, asset: Asset, run, data: Any) -> dict[str, Any]:
    report, items = _report(data, "binaries")
    errors = _report_errors(report)
    sources = report.get("sources")
    if not isinstance(sources, list):
        raise ValueError("result carries no sources list")
    now = datetime.now(UTC)

    def parse(item: dict) -> dict[str, Any]:
        build_id = item.get("build_id") or None
        if build_id is not None and not (isinstance(build_id, str) and _BUILD_ID.match(build_id)):
            raise Malformed("build_id")
        source = item.get("source")
        if source not in ("package", "process"):
            raise Malformed("source")
        return {
            "asset_id": asset.id,
            "path": _path(item.get("path")),
            "build_id": build_id,
            "size": _int(item.get("size", 0), low=0, high=2**62),
            "source": source,
            "package": _text(item.get("package"), 256),
            "scan_run_id": run.id,
            "observed_at": now,
        }

    batch = _collect(items, MAX_BINARIES, parse)
    rows = _dedupe(batch.rows, "path")
    complete = (
        bool(sources)
        and not errors
        and not report.get("truncated")
        and not batch.capped
        and not batch.malformed
    )
    _upsert(
        session,
        HostBinary,
        rows,
        keys=["asset_id", "path"],
        update=["build_id", "size", "source", "package", "scan_run_id", "observed_at"],
    )
    removed = _drop_unseen(session, HostBinary, asset=asset, run_id=run.id) if complete else 0
    return {
        "binaries": len(rows),
        "with_build_id": sum(1 for r in rows if r["build_id"]),
        "binaries_removed": removed,
        "sources": [s for s in sources if isinstance(s, str)][:4],
        "errors": errors,
        "malformed": batch.malformed,
        "complete": complete,
    }


_AUTH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("accepted", re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<remote>\S+)")),
    ("invalid_user", re.compile(r"^Invalid user (?P<user>\S*) from (?P<remote>\S+)")),
    (
        "failed",
        re.compile(r"^Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<remote>\S+)"),
    ),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=")),
    ("session", re.compile(r"session (?:opened|closed) for user (?P<user>[^\s(]+)")),
]


def classify_auth_message(message: str) -> tuple[str, str | None, str | None]:
    for outcome, pattern in _AUTH_PATTERNS:
        if match := pattern.search(message):
            groups = match.groupdict()
            return outcome, (groups.get("user") or None), groups.get("remote")
    return "other", None, None


def auth_events(session, *, asset: Asset, data: Any) -> dict[str, Any]:
    report, events = _report(data, "events")
    now = datetime.now(UTC)
    oldest = now - AUTH_EVENT_RETENTION

    def parse(item: dict) -> dict[str, Any]:
        cursor = item.get("cursor")
        if not isinstance(cursor, str) or not cursor or len(cursor) > 256:
            raise Malformed("cursor")
        raw_ts = item.get("timestamp_us")
        if not isinstance(raw_ts, str) or not raw_ts.isdigit() or len(raw_ts) > 20:
            raise Malformed("timestamp")
        occurred = datetime.fromtimestamp(int(raw_ts) / 1_000_000, tz=UTC)
        if occurred > now + AUTH_EVENT_FUTURE_SKEW:
            raise Malformed("timestamp")
        message = _text(item.get("message")) or ""
        outcome, user, remote = classify_auth_message(message)
        pid = item.get("pid")
        return {
            "asset_id": asset.id,
            "event_key": hashlib.sha256(cursor.encode("utf-8", "replace")).hexdigest(),
            "occurred_at": occurred,
            "identifier": _text(item.get("identifier"), 64),
            "pid": pid if isinstance(pid, int) and 0 < pid < 2**31 else None,
            "outcome": outcome,
            "user_name": _text(user, 64),
            "remote": _text(remote, 128),
            "message": message,
            "observed_at": now,
        }

    batch = _collect(events, MAX_AUTH_EVENTS, parse)
    rows = [r for r in _dedupe(batch.rows, "event_key") if r["occurred_at"] >= oldest]
    inserted = 0
    if rows:
        result = session.execute(
            insert(HostAuthEvent).on_conflict_do_nothing().returning(HostAuthEvent.event_key),
            rows,
        )
        inserted = len(result.all())
    expired = (
        session.execute(
            delete(HostAuthEvent).where(
                HostAuthEvent.asset_id == asset.id, HostAuthEvent.occurred_at < oldest
            )
        ).rowcount
        or 0
    )
    overflow = (
        select(HostAuthEvent.event_key)
        .where(HostAuthEvent.asset_id == asset.id)
        .order_by(HostAuthEvent.occurred_at.desc(), HostAuthEvent.event_key)
        .offset(MAX_AUTH_EVENTS_KEPT)
    )
    expired += (
        session.execute(
            delete(HostAuthEvent).where(
                HostAuthEvent.asset_id == asset.id, HostAuthEvent.event_key.in_(overflow)
            )
        ).rowcount
        or 0
    )
    outcomes: dict[str, int] = {}
    for row in rows:
        outcomes[row["outcome"]] = outcomes.get(row["outcome"], 0) + 1
    malformed = batch.malformed + _int(report.get("malformed", 0), low=0, high=2**31)
    return {
        "auth_events": len(rows),
        "auth_events_new": inserted,
        "auth_events_expired": expired,
        "outcomes": outcomes,
        "malformed": malformed,
        "complete": not malformed and not report.get("truncated") and not batch.capped,
    }
