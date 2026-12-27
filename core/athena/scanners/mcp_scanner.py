from __future__ import annotations

import json
import pathlib
import re
import shutil
import uuid
from dataclasses import dataclass, field
from typing import Any

import structlog

from athena.aiassets.configs import AGENT_INSTRUCTIONS, MCP_SERVER, AiAssetEntry
from athena.config import get_settings
from athena.scanners.sandbox import Mount, SandboxResult, SandboxSpec, run_sandboxed

log = structlog.get_logger(__name__)

TOOL = "mcp-scanner"
TIMEOUT = 300
ROOT = "/scan"
SCRATCH_PREFIX = "mcpscan-"
ANALYZER = "yara_analyzer"
MAX_THREATS = 16

SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "informational"}


class ScannerNotConfigured(RuntimeError):
    pass


@dataclass
class Hit:
    entry_key: tuple[str, str, str]
    severity: str
    threats: list[str]
    taxonomy: list[str]
    summary: str | None


@dataclass
class Outcome:
    hits: list[Hit] = field(default_factory=list)
    scanned: int = 0
    incomplete: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.incomplete


def _ref(prefix: str, index: int) -> str:
    return f"{prefix}{index:04d}"


def static_inputs(
    entries: list[AiAssetEntry],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, tuple[str, str, str]]]:
    tools: list[dict[str, Any]] = []
    prompts: list[dict[str, Any]] = []
    refs: dict[str, tuple[str, str, str]] = {}
    for entry in entries:
        if not entry.scan_text:
            continue
        if entry.asset_type == MCP_SERVER:
            ref = _ref("t", len(tools))
            tools.append(
                {
                    "name": ref,
                    "description": entry.scan_text,
                    "inputSchema": {"type": "object", "properties": {}},
                }
            )
        elif entry.asset_type == AGENT_INSTRUCTIONS:
            ref = _ref("p", len(prompts))
            prompts.append({"name": ref, "description": entry.scan_text, "arguments": []})
        else:
            continue
        refs[ref] = entry.key()
    return {"tools": tools}, {"prompts": prompts}, refs


def command(tools_path: str | None, prompts_path: str | None) -> list[str]:
    args = ["--analyzers", "yara", "--format", "raw", "static"]
    if tools_path:
        args += ["--tools", tools_path]
    if prompts_path:
        args += ["--prompts", prompts_path]
    return args


def image() -> str:
    configured = get_settings().mcp_scanner_image
    if not configured:
        raise ScannerNotConfigured(
            "no MCP Scanner image is configured (ATHENA_MCP_SCANNER_IMAGE); "
            "the configs were inventoried but not scanned"
        )
    return configured


def version_of(reference: str) -> str | None:
    tail = reference.split("@", 1)[0].rsplit("/", 1)[-1]
    return tail.split(":", 1)[1] if ":" in tail else None


def scan(entries: list[AiAssetEntry]) -> tuple[SandboxResult | None, dict[str, tuple]]:
    settings = get_settings()
    reference = image()
    tools, prompts, refs = static_inputs(entries)
    if not refs:
        return None, refs
    scratch = f"{SCRATCH_PREFIX}{uuid.uuid4().hex[:12]}"
    local = pathlib.Path(settings.work_dir) / scratch
    local.mkdir(parents=True, exist_ok=False)
    try:
        tools_path = prompts_path = None
        if tools["tools"]:
            (local / "tools.json").write_text(json.dumps(tools), encoding="utf-8")
            tools_path = f"{ROOT}/{scratch}/tools.json"
        if prompts["prompts"]:
            (local / "prompts.json").write_text(json.dumps(prompts), encoding="utf-8")
            prompts_path = f"{ROOT}/{scratch}/prompts.json"
        result = run_sandboxed(
            SandboxSpec(
                image=reference,
                command=command(tools_path, prompts_path),
                mounts=[Mount(volume=settings.work_volume, target=ROOT, read_only=True)],
                timeout=TIMEOUT,
                env={
                    "HOME": "/tmp",  # noqa: S108
                    "XDG_CACHE_HOME": "/tmp",  # noqa: S108
                    "LITELLM_LOCAL_MODEL_COST_MAP": "True",
                    "MCP_SCANNER_LLM_API_KEY": "",
                    "MCP_SCANNER_API_KEY": "",
                },
            )
        )
    finally:
        remove_scratch(scratch, work_dir=settings.work_dir)
    return result, refs


def remove_scratch(scratch: str, *, work_dir: str) -> None:
    if not re.fullmatch(rf"{SCRATCH_PREFIX}[0-9a-f]{{12}}", scratch):
        log.warning("mcpscan.refused_removal", scratch=scratch)
        return
    shutil.rmtree(pathlib.Path(work_dir) / scratch, ignore_errors=True)


def _document(stdout: str) -> dict[str, Any]:
    text = stdout.strip()
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        start = text.find("{")
        if start < 0:
            raise ValueError("mcp-scanner printed no JSON") from None
        try:
            document = json.loads(text[start:])
        except json.JSONDecodeError as exc:
            raise ValueError(f"mcp-scanner did not print valid JSON: {exc.msg}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("scan_results"), list):
        raise ValueError("mcp-scanner output has no scan_results list")
    return document


def _strings(value: Any, limit: int = 120) -> list[str]:
    if not isinstance(value, list):
        return []
    return [v[:limit] for v in value if isinstance(v, str)][:MAX_THREATS]


def parse(stdout: str, refs: dict[str, tuple[str, str, str]]) -> Outcome:
    document = _document(stdout)
    outcome = Outcome()
    seen: set[str] = set()
    for result in document["scan_results"]:
        if not isinstance(result, dict):
            outcome.incomplete.append("malformed result")
            continue
        ref = result.get("tool_name") or result.get("prompt_name")
        if not isinstance(ref, str) or ref not in refs:
            outcome.incomplete.append("result for an item that was not submitted")
            continue
        seen.add(ref)
        outcome.scanned += 1
        if result.get("status") != "completed":
            outcome.incomplete.append(f"{ref}: status {str(result.get('status'))[:32]}")
        analyzer = (result.get("findings") or {}).get(ANALYZER)
        if not isinstance(analyzer, dict):
            if result.get("is_safe") is not True:
                outcome.incomplete.append(f"{ref}: no YARA result")
            continue
        if analyzer.get("status") in ("error", "partial"):
            outcome.incomplete.append(f"{ref}: YARA {analyzer.get('status')}")
        severity = SEVERITY.get(str(analyzer.get("severity") or "").upper())
        total = analyzer.get("total_findings")
        if severity is None or not isinstance(total, int) or total <= 0:
            continue
        taxonomy = [
            f"{t.get('aitech')}/{t.get('aisubtech')}"[:64]
            for t in analyzer.get("mcp_taxonomies") or []
            if isinstance(t, dict) and t.get("aitech")
        ][:MAX_THREATS]
        summary = analyzer.get("threat_summary")
        outcome.hits.append(
            Hit(
                entry_key=refs[ref],
                severity=severity,
                threats=sorted(set(_strings(analyzer.get("threat_names")))),
                taxonomy=sorted(set(taxonomy)),
                summary=summary[:300] if isinstance(summary, str) else None,
            )
        )
    missing = set(refs) - seen
    if missing:
        outcome.incomplete.append(f"{len(missing)} submitted item(s) missing from the output")
    return outcome
