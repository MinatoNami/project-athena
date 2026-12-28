from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import uuid
from dataclasses import dataclass, field
from typing import Any

import structlog

from athena.codefindings.model import CodeObservation
from athena.config import get_settings
from athena.scanners.sandbox import Mount, SandboxResult, SandboxSpec, run_sandboxed

log = structlog.get_logger(__name__)

KIND = "malicious_package"
TOOL = "yara-x"
BINARY = "/usr/local/bin/yr"
ROOT = "/work"
CACHE = "yarax-cache"
RULES_DIR = pathlib.Path(__file__).with_name("yara_rules")
COMPILE_TIMEOUT = 300
SCAN_TIMEOUT = 900
TIMEOUT_EXIT = 124
SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_SEVERITY = "high"
META_LIMIT = 200
ERROR_SAMPLE = 20
_SAFE_KEY = re.compile(r"[^A-Za-z0-9._-]")


@dataclass(frozen=True)
class CompiledRules:
    path_in_volume: str
    engine_version: str
    rules_sha256: str
    compiled_now: bool


@dataclass
class YaraScan:
    observations: list[CodeObservation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    error_count: int = 0
    unreadable_lines: int = 0
    files_matched: int = 0


class CompileFailed(RuntimeError):
    pass


def rule_files(rules_dir: pathlib.Path | None = None) -> list[pathlib.Path]:
    return sorted((rules_dir or RULES_DIR).glob("*.yar"))


def is_own_rule_file(tree: pathlib.Path, relative: str) -> bool:
    """Whether this is a byte-for-byte copy of a rule shipped here, which always matches itself.

    The path comes from a scanner that read untrusted files, so it is opened one component at a
    time below `tree` and never through a link. Any path that cannot be is not ours.
    """
    parts = relative.split("/")
    if any(part in ("", ".", "..") or "\0" in part for part in parts):
        return False
    rules = [rule.read_bytes() for rule in rule_files()]
    inside = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    held: list[int] = []
    try:
        held.append(os.open(tree, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        for part in parts[:-1]:
            held.append(os.open(part, inside | os.O_DIRECTORY, dir_fd=held[-1]))
        held.append(os.open(parts[-1], inside, dir_fd=held[-1]))
        found = os.fstat(held[-1])
        if not stat.S_ISREG(found.st_mode) or found.st_size not in {len(r) for r in rules}:
            return False
        with os.fdopen(held.pop(), "rb") as file:
            return file.read(found.st_size + 1) in rules
    except (OSError, ValueError):
        return False
    finally:
        for descriptor in held:
            os.close(descriptor)


def rules_sha256(rules_dir: pathlib.Path | None = None) -> str:
    digest = hashlib.sha256()
    for path in rule_files(rules_dir):
        digest.update(path.name.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def engine_version(image: str) -> str:
    reference = image.split("@", 1)[0]
    tail = reference.rsplit("/", 1)[-1]
    return tail.split(":", 1)[1] if ":" in tail else "unversioned"


def cache_key(image: str, rules_hash: str) -> str:
    engine = hashlib.sha256(image.encode()).hexdigest()[:16]
    version = _SAFE_KEY.sub("_", engine_version(image))
    return f"{version}-{engine}-{rules_hash[:16]}"


def _cache_dir() -> pathlib.Path:
    return pathlib.Path(get_settings().work_dir) / CACHE


def compiled_rules(rules_dir: pathlib.Path | None = None) -> CompiledRules:
    settings = get_settings()
    image = settings.yarax_image
    rules_hash = rules_sha256(rules_dir)
    key = cache_key(image, rules_hash)
    cache = _cache_dir()
    target = cache / f"{key}.yarc"
    in_volume = f"{CACHE}/{key}.yarc"
    if target.is_file() and target.stat().st_size > 0:
        return CompiledRules(in_volume, engine_version(image), rules_hash, compiled_now=False)

    cache.mkdir(parents=True, exist_ok=True)
    staging = f"src-{uuid.uuid4().hex[:12]}"
    output = f"{key}.{uuid.uuid4().hex[:8]}.part"
    (cache / staging).mkdir()
    try:
        sources = []
        for path in rule_files(rules_dir):
            shutil.copyfile(path, cache / staging / path.name)
            sources.append(f"{ROOT}/{CACHE}/{staging}/{path.name}")
        if not sources:
            raise CompileFailed("no YARA rules are shipped")
        result = run_sandboxed(
            SandboxSpec(
                image=image,
                command=[BINARY, "compile", f"--output={ROOT}/{CACHE}/{output}", *sources],
                mounts=[Mount(volume=settings.work_volume, target=ROOT, read_only=False)],
                timeout=COMPILE_TIMEOUT,
            )
        )
        produced = cache / output
        if not result.ok or not produced.is_file() or produced.stat().st_size == 0:
            raise CompileFailed(
                f"yr compile failed ({result.diagnosis}): {result.stderr.strip()[-300:]}"
            )
        os.replace(produced, target)
    finally:
        shutil.rmtree(cache / staging, ignore_errors=True)
        with contextlib.suppress(OSError):
            (cache / output).unlink()
    _prune(cache, keep=target.name)
    log.info("yarax.compiled", engine=engine_version(image), rules=rules_hash[:12])
    return CompiledRules(in_volume, engine_version(image), rules_hash, compiled_now=True)


def _prune(cache: pathlib.Path, *, keep: str) -> None:
    for stale in cache.glob("*.yarc"):
        if stale.name != keep:
            with contextlib.suppress(OSError):
                stale.unlink()


def discard(rules: CompiledRules) -> None:
    with contextlib.suppress(OSError):
        (pathlib.Path(get_settings().work_dir) / rules.path_in_volume).unlink()


def scan(path_in_volume: str, *, rules: CompiledRules) -> SandboxResult:
    settings = get_settings()
    result = run_sandboxed(
        SandboxSpec(
            image=settings.yarax_image,
            command=[
                BINARY,
                "scan",
                "--compiled-rules",
                "--output-format=ndjson",
                "--recursive",
                "--print-meta",
                "--print-namespace",
                "--disable-console-logs",
                f"--skip-larger={settings.yarax_max_file_bytes}",
                f"--timeout={SCAN_TIMEOUT - 60}",
                "--threads=1",
                f"{ROOT}/{rules.path_in_volume}",
                f"{ROOT}/{path_in_volume}",
            ],
            mounts=[Mount(volume=settings.work_volume, target=ROOT, read_only=True)],
            timeout=SCAN_TIMEOUT,
        )
    )
    if result.exit_code not in (0, TIMEOUT_EXIT):
        discard(rules)
    return result


def timed_out(result: SandboxResult) -> bool:
    return result.timed_out or result.exit_code == TIMEOUT_EXIT


def _relative(path: str, target: str) -> str:
    prefix = f"{ROOT}/{target.strip('/')}/"
    if path.startswith(prefix):
        return path[len(prefix) :]
    return path.lstrip("/")


def _meta(raw: Any) -> dict[str, Any]:
    pairs: list[tuple[Any, Any]] = []
    if isinstance(raw, dict):
        pairs = list(raw.items())
    elif isinstance(raw, list):
        pairs = [tuple(item) for item in raw if isinstance(item, list | tuple) and len(item) == 2]
    out: dict[str, Any] = {}
    for key, value in pairs[:20]:
        if not isinstance(key, str):
            continue
        if isinstance(value, str):
            out[key[:64]] = value[:META_LIMIT]
        elif isinstance(value, bool | int | float):
            out[key[:64]] = value
    return out


def _observation(
    rule: dict[str, Any], path: str, *, engine: str, rules_hash: str
) -> CodeObservation | None:
    identifier = rule.get("identifier")
    if not isinstance(identifier, str) or not identifier:
        return None
    namespace = rule.get("namespace") if isinstance(rule.get("namespace"), str) else None
    rule_id = identifier if namespace in (None, "", "default") else f"{namespace}.{identifier}"
    meta = _meta(rule.get("meta"))
    severity = meta.get("severity") if meta.get("severity") in SEVERITIES else DEFAULT_SEVERITY
    description = meta.get("description")
    title = (
        description
        if isinstance(description, str) and description
        else (f"YARA rule {rule_id} matched")
    )
    tags = [tag[:64] for tag in rule.get("tags") or [] if isinstance(tag, str)][:20]
    identity = f"yara:{rule_id}:{path}"
    return CodeObservation(
        kind=KIND,
        rule_id=rule_id[:200],
        title=title[:META_LIMIT],
        severity=severity,
        path=path,
        line=None,
        fingerprint=hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest(),
        detail={
            "rule": identifier[:200],
            "namespace": namespace,
            "tags": tags,
            "meta": meta,
            "engine_version": engine,
            "rules_sha256": rules_hash,
        },
    )


def parse(stdout: str, stderr: str, *, target: str, rules: CompiledRules) -> YaraScan:
    found = YaraScan()
    for line in stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        if not text.startswith("{"):
            if text.lower().startswith("error"):
                _error(found, text)
            continue
        try:
            record = json.loads(text)
        except json.JSONDecodeError:
            found.unreadable_lines += 1
            continue
        path = record.get("path") if isinstance(record, dict) else None
        rules_hit = record.get("rules") if isinstance(record, dict) else None
        if not isinstance(path, str) or not isinstance(rules_hit, list):
            found.unreadable_lines += 1
            continue
        found.files_matched += 1
        relative = _relative(path, target)
        for rule in rules_hit:
            if not isinstance(rule, dict):
                continue
            observation = _observation(
                rule, relative, engine=rules.engine_version, rules_hash=rules.rules_sha256
            )
            if observation is not None:
                found.observations.append(observation)
    for line in stderr.splitlines():
        if line.strip().lower().startswith("error"):
            _error(found, line.strip())
    return found


def _error(found: YaraScan, text: str) -> None:
    found.error_count += 1
    if len(found.errors) < ERROR_SAMPLE:
        found.errors.append(text.encode("unicode_escape").decode("ascii")[:300])


def engine_version_of_settings() -> str:
    return engine_version(get_settings().yarax_image)
