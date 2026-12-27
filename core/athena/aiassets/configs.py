from __future__ import annotations

import json
import posixpath
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MCP_SERVER = "mcp_server"
AGENT_CONFIG = "agent_config"
AGENT_INSTRUCTIONS = "agent_instructions"
MODEL = "model"
ASSET_TYPES = (MCP_SERVER, AGENT_CONFIG, AGENT_INSTRUCTIONS, MODEL)

REDACTED = "[REDACTED]"

MAX_NAME_CHARS = 128
MAX_TEXT_CHARS = 512
MAX_ARGS = 64
MAX_SERVERS_PER_FILE = 64

STDIO = "stdio"
HTTP = "http"
SSE = "sse"
WEBSOCKET = "websocket"
TRANSPORTS = {
    "stdio": STDIO,
    "http": HTTP,
    "streamable-http": HTTP,
    "streamablehttp": HTTP,
    "streamable_http": HTTP,
    "sse": SSE,
    "ws": WEBSOCKET,
    "websocket": WEBSOCKET,
}


@dataclass(frozen=True)
class ConfigKind:
    client: str
    syntax: str
    role: str
    server_keys: tuple[tuple[str, ...], ...] = ()


MCP_KEYS = (("mcpServers",), ("servers",), ("mcp", "servers"), ("context_servers",))

CONFIG_FILES: dict[str, ConfigKind] = {
    ".mcp.json": ConfigKind("claude-code", "json", MCP_SERVER, MCP_KEYS),
    "mcp.json": ConfigKind("generic", "json", MCP_SERVER, MCP_KEYS),
    ".cursor/mcp.json": ConfigKind("cursor", "json", MCP_SERVER, MCP_KEYS),
    ".vscode/mcp.json": ConfigKind("vscode", "json", MCP_SERVER, MCP_KEYS),
    ".vscode/settings.json": ConfigKind("vscode", "json", MCP_SERVER, (("mcp", "servers"),)),
    ".roo/mcp.json": ConfigKind("roo-code", "json", MCP_SERVER, MCP_KEYS),
    ".amazonq/mcp.json": ConfigKind("amazon-q", "json", MCP_SERVER, MCP_KEYS),
    ".kiro/settings/mcp.json": ConfigKind("kiro", "json", MCP_SERVER, MCP_KEYS),
    ".windsurf/mcp_config.json": ConfigKind("windsurf", "json", MCP_SERVER, MCP_KEYS),
    "mcp_config.json": ConfigKind("windsurf", "json", MCP_SERVER, MCP_KEYS),
    "claude_desktop_config.json": ConfigKind("claude-desktop", "json", MCP_SERVER, MCP_KEYS),
    ".claude/settings.json": ConfigKind("claude-code", "json", AGENT_CONFIG, MCP_KEYS),
    ".claude/settings.local.json": ConfigKind("claude-code", "json", AGENT_CONFIG, MCP_KEYS),
    ".gemini/settings.json": ConfigKind("gemini-cli", "json", AGENT_CONFIG, MCP_KEYS),
    ".codex/config.toml": ConfigKind("codex", "toml", AGENT_CONFIG, (("mcp_servers",),)),
    ".zed/settings.json": ConfigKind("zed", "json", AGENT_CONFIG, (("context_servers",),)),
    "langgraph.json": ConfigKind("langgraph", "json", AGENT_CONFIG),
}

INSTRUCTION_FILES: dict[str, str] = {
    "CLAUDE.md": "claude-code",
    "CLAUDE.local.md": "claude-code",
    "AGENTS.md": "agents-md",
    "GEMINI.md": "gemini-cli",
    ".cursorrules": "cursor",
    ".windsurfrules": "windsurf",
    ".clinerules": "cline",
    ".github/copilot-instructions.md": "github-copilot",
}

INSTRUCTION_DIRS: dict[str, tuple[str, str]] = {
    ".claude/agents": (".md", "claude-code"),
    ".claude/commands": (".md", "claude-code"),
    ".cursor/rules": (".mdc", "cursor"),
    ".github/agents": (".md", "github-copilot"),
    ".github/prompts": (".prompt.md", "github-copilot"),
}


def _matches(path: str, suffix: str) -> bool:
    return path == suffix or path.endswith("/" + suffix)


def classify(relpath: str) -> tuple[str, ConfigKind | str] | None:
    path = relpath.replace("\\", "/").removeprefix("./")
    configs = [suffix for suffix in CONFIG_FILES if _matches(path, suffix)]
    if configs:
        return "config", CONFIG_FILES[max(configs, key=len)]
    for name, client in INSTRUCTION_FILES.items():
        if _matches(path, name):
            return "instructions", client
    parent, base = posixpath.split(path)
    for directory, (suffix, client) in INSTRUCTION_DIRS.items():
        if _matches(parent, directory) and base.endswith(suffix):
            return "instructions", client
    return None


@dataclass
class Signal:
    rule: str
    severity: str
    title: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class AiAssetEntry:
    asset_type: str
    name: str
    config_path: str
    client: str
    transport: str | None = None
    command: str | None = None
    args: list[str] = field(default_factory=list)
    url: str | None = None
    package: str | None = None
    package_ecosystem: str | None = None
    package_version: str | None = None
    package_pinned: bool | None = None
    env_keys: list[str] = field(default_factory=list)
    config_sha256: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    signals: list[Signal] = field(default_factory=list)
    scan_text: str | None = None

    def key(self) -> tuple[str, str, str]:
        return (self.config_path, self.asset_type, self.name)


class ConfigError(ValueError):
    pass


def _strip_jsonc(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_document(content: bytes, syntax: str) -> dict[str, Any]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ConfigError("not UTF-8") from exc
    try:
        if syntax == "toml":
            document = tomllib.loads(text)
        else:
            try:
                document = json.loads(text)
            except json.JSONDecodeError:
                document = json.loads(_strip_jsonc(text))
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"not valid {syntax.upper()}") from exc
    if not isinstance(document, dict):
        raise ConfigError(f"top level is not a {syntax.upper()} object")
    return document


def _text(value: Any, limit: int = MAX_TEXT_CHARS) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        value = str(value)
    if not isinstance(value, str):
        return None
    return value[:limit]


_SECRET_NAME = re.compile(
    r"(?i)(token|secret|passw(or)?d|passwd|api[_-]?key|apikey|auth|credential|"
    r"private[_-]?key|access[_-]?key|client[_-]?secret|bearer|session|cookie|^pat$|_pat$)"
)
_SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{30,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)
_REFERENCE = re.compile(r"^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{env:[^}]+\})\s*$")
_PLACEHOLDER = re.compile(
    r"(?i)^(<[^>]*>|\[[^\]]*\]|x+|\*+|\.+|changeme|change[_-]?me|todo|tbd|none|null|"
    r"redacted|placeholder|example|dummy|test|your[_ -].*|.*[_ -]here)$"
)
_BEARER = re.compile(r"(?i)^(bearer|basic|token)\s+(?P<credential>\S+)$")


def is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(name))


def is_literal(value: str) -> bool:
    stripped = value.strip()
    if not stripped or _REFERENCE.match(stripped) or "${" in stripped:
        return False
    return not _PLACEHOLDER.match(stripped)


def looks_like_secret(value: str) -> bool:
    return bool(_SECRET_VALUE.search(value))


def _literal_secret(name: str, value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if looks_like_secret(value):
        return True
    if bearer := _BEARER.match(value.strip()):
        return is_literal(bearer["credential"]) and len(bearer["credential"]) >= 8
    return is_secret_name(name) and is_literal(value) and len(value.strip()) >= 8


def redact_args(args: list[str]) -> tuple[list[str], list[int]]:
    out: list[str] = []
    secrets: list[int] = []
    previous_secret_flag = False
    for index, raw in enumerate(args[:MAX_ARGS]):
        arg = raw[:MAX_TEXT_CHARS]
        if previous_secret_flag:
            previous_secret_flag = False
            if is_literal(arg):
                out.append(REDACTED)
                secrets.append(index)
                continue
        if arg.startswith("-") and "=" in arg:
            flag, value = arg.split("=", 1)
            if _literal_secret(flag, value) or looks_like_secret(value):
                out.append(f"{flag}={REDACTED}")
                secrets.append(index)
                continue
        elif arg.startswith("-"):
            previous_secret_flag = is_secret_name(arg.lstrip("-"))
            out.append(arg)
            continue
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", arg):
            name, value = arg.split("=", 1)
            if _literal_secret(name, value):
                out.append(f"{name}={REDACTED}")
                secrets.append(index)
                continue
        elif ":" in arg and is_secret_name(arg.split(":", 1)[0].strip()):
            name, value = arg.split(":", 1)
            if _literal_secret(name, value.strip()):
                out.append(f"{name}: {REDACTED}")
                secrets.append(index)
                continue
        if looks_like_secret(arg):
            out.append(REDACTED)
            secrets.append(index)
            continue
        out.append(arg)
    return out, secrets


@dataclass(frozen=True)
class RedactedUrl:
    url: str | None
    scheme: str | None
    host: str | None
    query_keys: tuple[str, ...]
    secret_parts: tuple[str, ...]


def redact_url(value: str) -> RedactedUrl:
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except ValueError:
        return RedactedUrl(None, None, None, (), ())
    if not parts.scheme or not parts.hostname:
        return RedactedUrl(None, parts.scheme or None, None, (), ())
    secret_parts: list[str] = []
    if parts.password and is_literal(parts.password):
        secret_parts.append("userinfo")
    elif parts.username and looks_like_secret(parts.username):
        secret_parts.append("userinfo")
    query = parse_qsl(parts.query, keep_blank_values=True)
    for key, val in query:
        if _literal_secret(key, val):
            secret_parts.append(f"query:{key[:64]}")
    host = parts.hostname
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    url = f"{parts.scheme.lower()}://{netloc}{parts.path}"[:MAX_TEXT_CHARS]
    return RedactedUrl(
        url,
        parts.scheme.lower(),
        host.lower(),
        tuple(sorted({k[:64] for k, _ in query})),
        tuple(secret_parts),
    )


_LOOPBACK = re.compile(r"^(localhost|127(\.\d{1,3}){3}|::1|0\.0\.0\.0|[a-z0-9-]+\.localhost)$")


def is_loopback(host: str | None) -> bool:
    return bool(host and _LOOPBACK.match(host))


_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
_PEP440_EXACT = re.compile(r"^[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.post|\.dev)[0-9]+)*$")

_NPM_RUNNERS = {"npx", "bunx", "pnpx"}
_DLX_RUNNERS = {"pnpm": "dlx", "yarn": "dlx", "bun": "x", "npm": "exec"}
_PY_RUNNERS = {"uvx"}
_CONTAINER_RUNNERS = {"docker", "podman", "nerdctl"}
_NPX_VALUE_FLAGS = {"-p", "--package", "-c", "--call", "--cache", "--registry", "--userconfig"}
_UVX_VALUE_FLAGS = {
    "--from",
    "--with",
    "--python",
    "-p",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--with-requirements",
    "--env-file",
    "--directory",
    "--project",
    "--constraints",
}
_CONTAINER_VALUE_FLAGS = {
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--platform",
    "--pull",
    "--label",
    "-l",
    "--cap-add",
    "--cap-drop",
    "--add-host",
    "--memory",
    "-m",
    "--cpus",
    "--security-opt",
    "--tmpfs",
    "--device",
    "--hostname",
    "-h",
}


@dataclass(frozen=True)
class Package:
    ecosystem: str
    spec: str
    name: str
    version: str | None
    pinned: bool


def _first_positional(args: list[str], value_flags: set[str]) -> tuple[str | None, dict]:
    options: dict[str, str] = {}
    skip = False
    for i, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg == "--":
            rest = args[i + 1 :]
            return (rest[0] if rest else None), options
        if arg.startswith("-"):
            if "=" in arg:
                flag, value = arg.split("=", 1)
                options[flag] = value
            elif arg in value_flags:
                if i + 1 < len(args):
                    options[arg] = args[i + 1]
                skip = True
            continue
        return arg, options
    return None, options


def _local(spec: str) -> bool:
    return spec.startswith((".", "/", "~", "file:", "git+", "http:", "https:", "github:"))


def npm_package(spec: str) -> Package | None:
    if not spec or _local(spec):
        return None
    if spec.startswith("@"):
        scope_and_rest = spec[1:]
        if "/" not in scope_and_rest:
            return None
        name_part = scope_and_rest.split("/", 1)[1]
        if "@" in name_part:
            name, version = spec.rsplit("@", 1)
        else:
            name, version = spec, None
    elif "@" in spec:
        name, version = spec.split("@", 1)
    else:
        name, version = spec, None
    pinned = bool(version and _SEMVER.match(version))
    return Package("npm", spec, name, version.lstrip("v") if pinned else version, pinned)


def pypi_package(spec: str) -> Package | None:
    if not spec or _local(spec):
        return None
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(==|@)\s*([^\s,;]+)$", spec)
    if match:
        version = match.group(4)
        return Package("pypi", spec, match.group(1), version, bool(_PEP440_EXACT.match(version)))
    name = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    if not name:
        return None
    return Package("pypi", spec, name.group(1), None, False)


def oci_package(spec: str) -> Package | None:
    if not spec:
        return None
    pinned = "@sha256:" in spec
    reference = spec.split("@", 1)[0]
    tail = reference.rsplit("/", 1)[-1]
    name, version = reference.rsplit(":", 1) if ":" in tail else (reference, None)
    return Package("oci", spec, name, spec.split("@", 1)[1] if pinned else version, pinned)


def parse_package(ecosystem: str, spec: str) -> Package | None:
    parser = {"npm": npm_package, "pypi": pypi_package, "oci": oci_package}.get(ecosystem)
    return parser(spec) if parser else None


def runner_package(command: str | None, args: list[str]) -> Package | None:
    if not command:
        return None
    runner = posixpath.basename(command.replace("\\", "/")).lower()
    for suffix in (".cmd", ".exe"):
        runner = runner.removesuffix(suffix)
    if runner in _DLX_RUNNERS and args and args[0] == _DLX_RUNNERS[runner]:
        runner, args = "npx", args[1:]
    if runner in _NPM_RUNNERS:
        positional, options = _first_positional(args, _NPX_VALUE_FLAGS)
        spec = options.get("-p") or options.get("--package") or positional
        return npm_package(spec) if spec else None
    if runner == "uv" and args[:2] == ["tool", "run"]:
        runner, args = "uvx", args[2:]
    if runner == "pipx" and args[:1] == ["run"]:
        positional, options = _first_positional(args[1:], {"--spec", "--python", "--pip-args"})
        spec = options.get("--spec") or positional
        return pypi_package(spec) if spec else None
    if runner in _PY_RUNNERS:
        positional, options = _first_positional(args, _UVX_VALUE_FLAGS)
        spec = options.get("--from") or positional
        return pypi_package(spec) if spec else None
    if runner in _CONTAINER_RUNNERS and args[:1] == ["run"]:
        positional, _ = _first_positional(args[1:], _CONTAINER_VALUE_FLAGS)
        return oci_package(positional) if positional else None
    return None


def _servers(document: dict[str, Any], kind: ConfigKind) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for path in kind.server_keys:
        node: Any = document
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if isinstance(node, dict):
            for name, server in node.items():
                if isinstance(server, dict):
                    found.setdefault(str(name), server)
    return found


def _transport(server: dict[str, Any], url_key: str | None) -> str | None:
    declared = (_text(server.get("type") or server.get("transport"), 32) or "").lower()
    if declared.replace(" ", "") in TRANSPORTS:
        return TRANSPORTS[declared.replace(" ", "")]
    if url_key:
        url = str(server.get(url_key))
        if url.split(":", 1)[0].lower() in ("ws", "wss"):
            return WEBSOCKET
        if url_key != "httpUrl" and urlsplit(url).path.rstrip("/").endswith("/sse"):
            return SSE
        return HTTP
    if server.get("command"):
        return STDIO
    return None


def _command_parts(server: dict[str, Any]) -> tuple[str | None, list[str]]:
    command = server.get("command")
    args = server.get("args")
    if isinstance(command, list):
        items = [str(c) for c in command if isinstance(c, str | int | float)]
        command, args = (
            (items[0] if items else None),
            items[1:] + ([str(a) for a in args] if isinstance(args, list) else []),
        )
    elif isinstance(command, dict):
        args = command.get("args")
        command = command.get("path")
    command = _text(command, 256)
    arg_list = (
        [str(a) for a in args if isinstance(a, str | int | float)] if isinstance(args, list) else []
    )
    return command, arg_list


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def mcp_server_entry(
    name: str, server: dict[str, Any], *, config_path: str, client: str, sha256: str | None
) -> AiAssetEntry:
    name = name[:MAX_NAME_CHARS]
    url_key = next(
        (
            k
            for k in ("url", "serverUrl", "httpUrl", "endpoint")
            if isinstance(server.get(k), str) and server.get(k)
        ),
        None,
    )
    command, raw_args = _command_parts(server)
    args, secret_args = redact_args(raw_args)
    entry = AiAssetEntry(
        asset_type=MCP_SERVER,
        name=name,
        config_path=config_path,
        client=client,
        transport=_transport(server, url_key),
        command=command,
        args=args,
        config_sha256=sha256,
    )
    if command and looks_like_secret(command):
        entry.command = REDACTED
        secret_args.append(-1)

    secrets: list[str] = []
    if secret_args:
        secrets.append("args")

    env = _mapping(server.get("env")) or _mapping(server.get("environment"))
    entry.env_keys = sorted(str(k)[:128] for k in env)[:64]
    secrets += [f"env:{str(k)[:64]}" for k, v in env.items() if _literal_secret(str(k), v)]

    headers = _mapping(server.get("headers")) or _mapping(server.get("http_headers"))
    entry.detail["header_keys"] = sorted(str(k)[:128] for k in headers)[:64]
    secrets += [f"header:{str(k)[:64]}" for k, v in headers.items() if _literal_secret(str(k), v)]
    for key in ("bearer_token", "token", "apiKey", "api_key", "authorization"):
        if _literal_secret(key, server.get(key)):
            secrets.append(f"field:{key}")

    if url_key:
        redacted = redact_url(str(server[url_key]))
        entry.url = redacted.url
        if redacted.query_keys:
            entry.detail["query_keys"] = list(redacted.query_keys)
        secrets += list(redacted.secret_parts)
        if redacted.scheme in ("http", "ws") and not is_loopback(redacted.host):
            entry.signals.append(
                Signal(
                    rule="mcp-insecure-transport",
                    severity="medium",
                    title=f"MCP server {name!r} is reached over {redacted.scheme} without TLS",
                    detail={"scheme": redacted.scheme, "host": redacted.host},
                )
            )

    package = runner_package(command, raw_args)
    if package:
        entry.package = REDACTED if looks_like_secret(package.spec) else package.spec[:512]
        entry.package_ecosystem = package.ecosystem
        entry.package_version = package.version
        entry.package_pinned = package.pinned
        if not package.pinned:
            container = package.ecosystem == "oci"
            entry.signals.append(
                Signal(
                    rule="mcp-unpinned-package",
                    severity="low" if container and package.version else "medium",
                    title=(
                        f"MCP server {name!r} runs {package.ecosystem} package "
                        f"{package.name[:120]!r} without a pinned "
                        + ("digest" if container else "version")
                    ),
                    detail={
                        "ecosystem": package.ecosystem,
                        "package": package.name[:MAX_TEXT_CHARS],
                        "requested": package.version,
                    },
                )
            )

    if server.get("trust") is True or server.get("alwaysAllow") or server.get("autoApprove"):
        entry.detail["auto_approve"] = True
        entry.signals.append(
            Signal(
                rule="mcp-confirmation-bypassed",
                severity="medium",
                title=f"MCP server {name!r} is trusted to run tools without confirmation",
                detail={},
            )
        )
    if server.get("disabled") is True or server.get("enabled") is False:
        entry.detail["disabled"] = True
    if description := _text(server.get("description")):
        entry.detail["description"] = description

    if secrets:
        entry.detail["plaintext_secret_fields"] = sorted(set(secrets))
        entry.signals.append(
            Signal(
                rule="mcp-plaintext-secret",
                severity="high",
                title=f"MCP server {name!r} has a credential written into its configuration",
                detail={"fields": sorted(set(secrets))},
            )
        )

    entry.scan_text = " ".join(
        part
        for part in (
            f"MCP server {name}.",
            f"command: {entry.command} {' '.join(entry.args)}".strip() if entry.command else "",
            f"url: {entry.url}" if entry.url else "",
            entry.detail.get("description", ""),
        )
        if part
    )
    return entry


def _agent_entry(
    document: dict[str, Any], kind: ConfigKind, *, config_path: str, sha256: str | None
) -> list[AiAssetEntry]:
    entries: list[AiAssetEntry] = []
    agent = AiAssetEntry(
        asset_type=AGENT_CONFIG,
        name=posixpath.basename(config_path)[:MAX_NAME_CHARS],
        config_path=config_path,
        client=kind.client,
        config_sha256=sha256,
    )
    if kind.client == "claude-code":
        permissions = _mapping(document.get("permissions"))
        mode = _text(permissions.get("defaultMode"), 64)
        agent.detail["permission_mode"] = mode
        agent.detail["allow_rules"] = len(permissions.get("allow") or [])
        agent.detail["hooks"] = sorted(str(k)[:64] for k in _mapping(document.get("hooks")))
        if enabled := document.get("enabledMcpjsonServers"):
            agent.detail["enabled_mcp_servers"] = [str(s)[:128] for s in enabled][:64]
        if document.get("enableAllProjectMcpServers") is True:
            agent.detail["enable_all_project_mcp_servers"] = True
        if mode == "bypassPermissions" or document.get("skipDangerousModePermissionPrompt"):
            agent.signals.append(
                Signal(
                    rule="agent-permissions-bypassed",
                    severity="medium",
                    title="Claude Code is configured to skip permission prompts",
                    detail={"permission_mode": mode},
                )
            )
        if document.get("enableAllProjectMcpServers") is True:
            agent.signals.append(
                Signal(
                    rule="agent-mcp-auto-enabled",
                    severity="low",
                    title="Claude Code enables every MCP server a project declares",
                    detail={},
                )
            )
    if kind.client == "codex":
        sandbox = _text(document.get("sandbox_mode"), 64)
        approval = _text(document.get("approval_policy"), 64)
        agent.detail.update(sandbox_mode=sandbox, approval_policy=approval)
        if sandbox == "danger-full-access" or approval == "never":
            agent.signals.append(
                Signal(
                    rule="agent-permissions-bypassed",
                    severity="medium",
                    title="Codex is configured without its sandbox or approval prompts",
                    detail={"sandbox_mode": sandbox, "approval_policy": approval},
                )
            )
    if kind.client == "langgraph":
        graphs = _mapping(document.get("graphs"))
        agent.detail["graphs"] = sorted(str(k)[:MAX_NAME_CHARS] for k in graphs)[:64]
        for graph in agent.detail["graphs"]:
            entries.append(
                AiAssetEntry(
                    asset_type=AGENT_CONFIG,
                    name=f"graph:{graph}"[:MAX_NAME_CHARS],
                    config_path=config_path,
                    client=kind.client,
                    config_sha256=sha256,
                    detail={"entrypoint": _text(graphs.get(graph), 256)},
                )
            )
    model = document.get("model")
    if isinstance(model, dict):
        model = model.get("name")
    if model_name := _text(model, MAX_NAME_CHARS):
        agent.detail["model"] = model_name
        entries.append(
            AiAssetEntry(
                asset_type=MODEL,
                name=model_name,
                config_path=config_path,
                client=kind.client,
                config_sha256=sha256,
                detail={"declared_by": kind.client},
            )
        )
    entries.insert(0, agent)
    return entries


@dataclass
class ParsedConfig:
    entries: list[AiAssetEntry]
    error: str | None = None
    servers_capped: bool = False


def parse_config(
    content: bytes, kind: ConfigKind, *, config_path: str, sha256: str | None
) -> ParsedConfig:
    try:
        document = load_document(content, kind.syntax)
    except ConfigError as exc:
        return ParsedConfig(entries=[], error=str(exc))
    entries: list[AiAssetEntry] = []
    if kind.role == AGENT_CONFIG:
        entries += _agent_entry(document, kind, config_path=config_path, sha256=sha256)
    servers = _servers(document, kind)
    for name in sorted(servers)[:MAX_SERVERS_PER_FILE]:
        entries.append(
            mcp_server_entry(
                name, servers[name], config_path=config_path, client=kind.client, sha256=sha256
            )
        )
    return ParsedConfig(entries=entries, servers_capped=len(servers) > MAX_SERVERS_PER_FILE)


def instructions_entry(
    content: bytes, *, config_path: str, client: str, sha256: str, max_scan_chars: int
) -> AiAssetEntry:
    text = content.decode("utf-8", "replace")
    return AiAssetEntry(
        asset_type=AGENT_INSTRUCTIONS,
        name=posixpath.basename(config_path)[:MAX_NAME_CHARS],
        config_path=config_path,
        client=client,
        config_sha256=sha256,
        detail={"lines": text.count("\n") + 1, "scan_truncated": len(text) > max_scan_chars},
        scan_text=text[:max_scan_chars],
    )
