from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import re
import shutil
import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import structlog

from athena.codefindings.model import CodeObservation
from athena.config import get_settings
from athena.scanners.sandbox import Mount, SandboxResult, SandboxSpec, run_sandboxed

log = structlog.get_logger(__name__)

TIMEOUT = 300
HISTORY_TIMEOUT = 900
ROOT = "/scan"
RULES_FILE = pathlib.Path(__file__).parent / "rules" / "gitleaks.toml"
RULES_SOURCE = "betterleaks v1.10.1 AI-provider rules over gitleaks defaults"
HISTORY_SAMPLE = 10
_RULES_SCRATCH = re.compile(r"secretrules-[0-9a-f]{12}")

_CRITICAL_HINTS = (
    "private-key",
    "aws",
    "gcp",
    "azure",
    "github",
    "gitlab",
    "slack-bot",
    "stripe",
    "npm",
    "pypi",
    "jwt",
    "hashicorp",
    "vault",
)


def stage_rules(work_dir: str) -> str:
    scratch = f"secretrules-{uuid.uuid4().hex[:12]}"
    target = pathlib.Path(work_dir) / scratch
    target.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(RULES_FILE, target / RULES_FILE.name)
    return scratch


def remove_rules(scratch: str, *, work_dir: str) -> None:
    if not _RULES_SCRATCH.fullmatch(scratch):
        log.warning("secrets.refused_rules_removal", scratch=scratch)
        return
    shutil.rmtree(pathlib.Path(work_dir) / scratch, ignore_errors=True)


def _command(mode: str, target: str, rules: str | None) -> list[str]:
    command = [
        mode,
        target,
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--no-banner",
        "--exit-code",
        "0",
    ]
    if rules:
        command += ["--config", f"{ROOT}/{rules}/{RULES_FILE.name}"]
    return command


def _spec(command: list[str], *, work_volume: str, timeout: int) -> SandboxSpec:
    return SandboxSpec(
        image=get_settings().gitleaks_image,
        command=command,
        mounts=[Mount(volume=work_volume, target=ROOT, read_only=True)],
        network="none",
        timeout=timeout,
        env={"HOME": "/tmp", "GIT_CONFIG_NOSYSTEM": "1"},  # noqa: S108
    )


def scan(path_in_volume: str, *, work_volume: str, rules: str | None = None) -> SandboxResult:
    return run_sandboxed(
        _spec(_command("dir", f"{ROOT}/{path_in_volume}", rules),
              work_volume=work_volume, timeout=TIMEOUT)
    )


def scan_history(
    path_in_volume: str, *, work_volume: str, rules: str | None = None
) -> SandboxResult:
    return run_sandboxed(
        _spec(_command("git", f"{ROOT}/{path_in_volume}", rules),
              work_volume=work_volume, timeout=HISTORY_TIMEOUT)
    )


def _relative(path: str, checkout: str) -> str:
    prefix = f"{ROOT}/{checkout}/"
    if path.startswith(prefix):
        return path[len(prefix) :]
    return path.lstrip("/")


def _severity(rule_id: str) -> str:
    rule = rule_id.lower()
    if any(hint in rule for hint in _CRITICAL_HINTS):
        return "critical"
    if "generic" in rule:
        return "medium"
    return "high"


def _entropy_key(value: Any) -> str:
    try:
        return f"{float(value):.4f}"
    except (TypeError, ValueError):
        return "-"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _secret_value(entry: dict[str, Any]) -> str | None:
    value = entry.get("Secret")
    if not isinstance(value, str) or value in ("", "REDACTED"):
        return None
    return value


def secret_hash(value: str) -> str:
    key = (get_settings().master_key or "").encode()
    digest = hmac.new(b"athena-secret-fingerprint\0" + key, value.encode(), hashlib.sha256)
    return digest.hexdigest()


def preview(value: str) -> str:
    if len(value) < 16:
        return f"… ({len(value)} chars)"
    return f"{value[:4]}… ({len(value)} chars)"


def _secret_detail(entry: dict[str, Any]) -> dict[str, Any]:
    value = _secret_value(entry)
    if value is None:
        return {}
    return {"secret_hash": secret_hash(value), "preview": preview(value)}


def _report(stdout: str) -> list[dict[str, Any]]:
    report = json.loads(stdout or "null")
    if not isinstance(report, list):
        raise ValueError("gitleaks did not produce a JSON array")
    return [e for e in report if isinstance(e, dict)]


def _line(entry: dict[str, Any]) -> int | None:
    line = entry.get("StartLine")
    return line if isinstance(line, int) else None


def parse(stdout: str, *, checkout: str) -> list[CodeObservation]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for entry in _report(stdout):
        rule = str(entry.get("RuleID") or "unknown-rule")
        path = _relative(str(entry.get("File") or ""), checkout)
        groups[(rule, path, _entropy_key(entry.get("Entropy")))].append(entry)

    out: list[CodeObservation] = []
    for (rule, path, entropy), hits in groups.items():
        hits.sort(key=lambda e: (int(e.get("StartLine") or 0), int(e.get("StartColumn") or 0)))
        group = _sha(f"secret:{rule}:{path}:{entropy}")
        for ordinal, entry in enumerate(hits):
            identity = group if ordinal == 0 else _sha(f"secret:{rule}:{path}:{entropy}:{ordinal}")
            out.append(
                CodeObservation(
                    kind="secret",
                    rule_id=rule,
                    title=str(entry.get("Description") or rule)[:300],
                    severity=_severity(rule),
                    path=path,
                    line=_line(entry),
                    fingerprint=identity,
                    detail={
                        "entropy": entry.get("Entropy"),
                        "end_line": entry.get("EndLine"),
                        "tags": entry.get("Tags") or [],
                        "redacted": True,
                        "in_history": False,
                        "identity_group": group,
                        **_secret_detail(entry),
                    },
                )
            )
    return out


def _history_key(rule: str, path: str, entry: dict[str, Any]) -> tuple[str, ...]:
    value = _secret_value(entry)
    if value is not None:
        return ("hash", rule, secret_hash(value))
    return ("loose", rule, path, _entropy_key(entry.get("Entropy")))


def _occurrence(entry: dict[str, Any], path: str) -> dict[str, Any]:
    return {
        "commit": str(entry.get("Commit") or ""),
        "author_time": str(entry.get("Date") or "") or None,
        "path": path,
        "line": _line(entry),
    }


def parse_history(
    stdout: str, *, checkout: str, working_tree: Iterable[CodeObservation] = ()
) -> list[CodeObservation]:
    known_hashes: set[tuple[str, ...]] = set()
    known_loose: set[tuple[str, ...]] = set()
    redacted_loose: set[tuple[str, ...]] = set()
    for obs in working_tree:
        loose = ("loose", obs.rule_id, obs.path, _entropy_key(obs.detail.get("entropy")))
        known_loose.add(loose)
        if hashed := obs.detail.get("secret_hash"):
            known_hashes.add(("hash", obs.rule_id, hashed))
        else:
            redacted_loose.add(loose)

    groups: dict[tuple[str, ...], list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for entry in _report(stdout):
        if not str(entry.get("Commit") or ""):
            continue
        rule = str(entry.get("RuleID") or "unknown-rule")
        path = _relative(str(entry.get("File") or ""), checkout)
        key = _history_key(rule, path, entry)
        loose = ("loose", rule, path, _entropy_key(entry.get("Entropy")))
        # Equal entropy does not make two secrets equal, so rule, path and entropy decide only when
        # one side has no hash to compare.
        if key in known_hashes or loose in (redacted_loose if key[0] == "hash" else known_loose):
            continue
        groups[key].append((entry, path))

    out: list[CodeObservation] = []
    for key, hits in groups.items():
        hits.sort(key=lambda hit: (str(hit[0].get("Date") or ""), str(hit[0].get("Commit"))))
        first, path = hits[0]
        rule = key[1]
        commit = str(first.get("Commit"))
        source = f"secret-history:{rule}:{path}:{commit}:{_entropy_key(first.get('Entropy'))}"
        # Two secrets can enter in one commit, file and entropy; only the hash tells them apart.
        identity = _sha(f"{source}:{key[2]}" if key[0] == "hash" else source)
        out.append(
            CodeObservation(
                kind="secret",
                rule_id=rule,
                title=f"{str(first.get('Description') or rule)[:270]} (in git history)",
                severity=_severity(rule),
                path=path,
                line=_line(first),
                fingerprint=identity,
                detail={
                    "entropy": first.get("Entropy"),
                    "tags": first.get("Tags") or [],
                    "redacted": True,
                    "in_history": True,
                    "commit": commit,
                    "author_time": str(first.get("Date") or "") or None,
                    "commits": len({str(e.get("Commit")) for e, _ in hits}),
                    "occurrences": [_occurrence(e, p) for e, p in hits[:HISTORY_SAMPLE]],
                    "identity_group": identity,
                    **_secret_detail(first),
                },
            )
        )
    return out


@dataclass
class SecretScan:
    status: str
    observations: list[CodeObservation] | None
    error: str | None = None
    stats: dict[str, Any] = field(default_factory=dict)


def _failure(tool: str, result: SandboxResult) -> str:
    return f"{tool}: {result.diagnosis}: {result.stderr.strip()[-300:]}"


def run(
    checkout: str, *, work_volume: str, work_dir: str, history_complete: bool
) -> SecretScan:
    rules = stage_rules(work_dir)
    try:
        tree = scan(checkout, work_volume=work_volume, rules=rules)
        if not tree.ok:
            return SecretScan(
                status="timeout" if tree.timed_out else "failed",
                observations=None,
                error=f"gitleaks failed: {_failure('working tree', tree)}",
            )
        observations = parse(tree.stdout, checkout=checkout)
        stats: dict[str, Any] = {"rules": RULES_SOURCE, "working_tree": len(observations)}
        history = scan_history(checkout, work_volume=work_volume, rules=rules)
    finally:
        remove_rules(rules, work_dir=work_dir)

    if not history.ok:
        stats.update(history="failed", scope="working tree only; history scan failed")
        return SecretScan(
            status="partial",
            observations=observations,
            error=f"gitleaks history scan failed: {_failure('history', history)}"[:500],
            stats=stats,
        )
    found = parse_history(history.stdout, checkout=checkout, working_tree=observations)
    stats["history_only"] = len(found)
    if not history_complete:
        stats.update(history="partial", scope="working tree and shallow history")
        return SecretScan(
            status="partial",
            observations=observations + found,
            error="history incomplete: the shallow clone could not be deepened",
            stats=stats,
        )
    stats.update(history="complete", scope="working tree and full history of the cloned branch")
    return SecretScan(status="succeeded", observations=observations + found, stats=stats)
