from __future__ import annotations

import pathlib
from typing import Any

import structlog

from athena.codefindings import record_code_scan
from athena.config import get_settings
from athena.db.base import session_scope
from athena.db.models import Asset
from athena.queue import UNCLAIMED, Claim, publish
from athena.scanners import startup_hooks, yarax
from athena.scanners.sandbox import SandboxError

log = structlog.get_logger(__name__)


def _record(
    asset_id: str,
    *,
    kind: str,
    tool: str,
    tool_version: str | None,
    status: str,
    observations,
    error: str | None,
    stats: dict[str, Any],
    claim: Claim,
) -> dict[str, int]:
    with session_scope() as session:
        claim.lock(session)
        asset = session.get(Asset, asset_id)
        if asset is None:
            return {}
        counts = record_code_scan(
            session,
            asset=asset,
            kind=kind,
            tool=tool,
            tool_version=tool_version,
            status=status,
            observations=observations,
            error=error,
            stats=stats,
        )
        publish(session, topic="assets", subject_id=str(asset_id))
    log.info("content.scanned", asset=asset_id, kind=kind, tool=tool, status=status, **counts)
    return counts


def _downgrade(status: str, error: str | None, incomplete: str | None) -> tuple[str, str | None]:
    if incomplete is None or status != "succeeded":
        return status, error
    return "partial", f"extraction incomplete: {incomplete}"[:500]


def scan_yara(
    asset_id: str,
    target: str,
    *,
    stats: dict[str, Any],
    incomplete: str | None = None,
    claim: Claim = UNCLAIMED,
) -> str:
    stats = dict(stats)
    observations = None
    error = None
    version = yarax.engine_version_of_settings()
    try:
        rules = yarax.compiled_rules()
        version = rules.engine_version
        stats.update(rules_sha256=rules.rules_sha256, recompiled=rules.compiled_now)
        result = yarax.scan(target, rules=rules)
        found = yarax.parse(result.stdout, result.stderr, target=target, rules=rules)
        tree = pathlib.Path(get_settings().work_dir) / target
        matched = found.observations
        found.observations = [o for o in matched if not yarax.is_own_rule_file(tree / o.path)]
        stats.update(
            files_matched=found.files_matched,
            own_rule_matches=len(matched) - len(found.observations),
            scan_errors=found.error_count,
            error_sample=found.errors[:5],
            unreadable_lines=found.unreadable_lines,
        )
        if yarax.timed_out(result):
            status, error = "timeout", "yara-x ran out of time; matches so far are kept"
            observations = found.observations
        elif result.exit_code != 0 or result.truncated:
            status = "failed"
            error = f"yara-x failed ({result.diagnosis}): {result.stderr.strip()[-300:]}"
        else:
            observations = found.observations
            if found.error_count or found.unreadable_lines:
                status = "partial"
                error = (
                    f"{found.error_count} file(s) could not be scanned; "
                    f"{found.unreadable_lines} result line(s) unreadable"
                )
            else:
                status = "succeeded"
    except (SandboxError, yarax.CompileFailed, OSError) as exc:
        status, error = "failed", f"{yarax.TOOL}: {exc}"[:500]
    except Exception as exc:  # noqa: BLE001
        status, error = "failed", f"{yarax.TOOL}: {type(exc).__name__}: {exc}"[:500]
        observations = None
    status, error = _downgrade(status, error, incomplete)
    _record(
        asset_id,
        kind=yarax.KIND,
        tool=yarax.TOOL,
        tool_version=version,
        status=status,
        observations=observations,
        error=error,
        stats=stats,
        claim=claim,
    )
    return status


def scan_startup_hooks(
    asset_id: str,
    root: pathlib.Path,
    *,
    stats: dict[str, Any],
    incomplete: str | None = None,
    claim: Claim = UNCLAIMED,
) -> str:
    stats = dict(stats)
    observations = None
    error = None
    try:
        found = startup_hooks.scan_tree(root)
        observations = found.observations
        stats.update(
            pth_files=found.files,
            allowlisted=found.allowlisted[:20],
            unread=found.unread[:20],
            truncated=found.truncated,
        )
        if found.unread or found.truncated:
            status = "partial"
            error = f"{len(found.unread)} .pth file(s) not read" + (
                "; file limit reached" if found.truncated else ""
            )
        else:
            status = "succeeded"
    except Exception as exc:  # noqa: BLE001
        status, error = "failed", f"{startup_hooks.TOOL}: {type(exc).__name__}: {exc}"[:500]
        observations = None
    status, error = _downgrade(status, error, incomplete)
    _record(
        asset_id,
        kind=startup_hooks.KIND,
        tool=startup_hooks.TOOL,
        tool_version=startup_hooks.TOOL_VERSION,
        status=status,
        observations=observations,
        error=error,
        stats=stats,
        claim=claim,
    )
    return status


def record_unscanned(
    asset_id: str, error: str, *, stats: dict[str, Any], claim: Claim = UNCLAIMED
) -> None:
    for kind, tool, version in (
        (startup_hooks.KIND, startup_hooks.TOOL, startup_hooks.TOOL_VERSION),
        (yarax.KIND, yarax.TOOL, yarax.engine_version_of_settings()),
    ):
        _record(
            asset_id,
            kind=kind,
            tool=tool,
            tool_version=version,
            status="failed",
            observations=None,
            error=error[:500],
            stats=stats,
            claim=claim,
        )
