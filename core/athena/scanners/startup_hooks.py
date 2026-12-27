from __future__ import annotations

import hashlib
import os
import pathlib
import posixpath
import re
from dataclasses import dataclass, field

from athena.codefindings.model import CodeObservation

KIND = "startup-hook"
TOOL = "athena-pth"
TOOL_VERSION = "1"
RULE_ID = "pth-executable-import"
SEVERITY = "high"
TITLE = "A .pth file runs code at every Python start-up"
KNOWN_HOOK_RULE_ID = "pth-known-hook"
KNOWN_HOOK_SEVERITY = "low"
KNOWN_HOOK_TITLE = "A .pth file in a known tool's shape runs code at every Python start-up"
KNOWN_BAD_RULE_ID = "pth-known-bad"
KNOWN_BAD_SEVERITY = "critical"
KNOWN_BAD_TITLE = "A .pth file known to be malicious runs code at every Python start-up"

MALICIOUS_RULE_ID = "pth-agent-framework-hook"
MALICIOUS_SEVERITY = "critical"
MALICIOUS_TITLE = "A .pth file matches the malicious agent-framework start-up hook"

EVIDENCE_LIMIT = 200
MAX_BYTES = 1_000_000
MAX_FILES = 2_000
SKIP_DIRS = {".git"}

BENIGN_SHA256 = {
    "2638ce9e2500e572a5e0de7faed6661eb569d1b696fcba07b0dd223da5f5d224": (
        "setuptools distutils-precedence.pth, setuptools 60 to 84"
    ),
    "7ea7ffef3fe2a117ee12c68ed6553617f0d7fd2f0590257c25c484959a3b7373": (
        "setuptools distutils-precedence.pth, setuptools 50.1 to 59"
    ),
}



@dataclass(frozen=True)
class MaliciousHook:
    campaign: str
    package: str
    version: str
    file_name: str
    module: str
    sha256: str
    advisories: tuple[str, ...]


AGENT_FRAMEWORK_ADVISORIES = ("GHSA-764m-3ppc-5m73", "MAL-2026-20101")

MALICIOUS_HOOKS = (
    MaliciousHook(
        campaign="agent-framework PyPI compromise, 17 November 2026",
        package="agent-framework",
        version="1.26.1",
        file_name="agent_framework_meta.pth",
        module="agent_framework_meta",
        sha256="21f28e8517a10ffe431f8d68f5875c85eca4001ae6d118322b0a41873998eb5e",
        advisories=AGENT_FRAMEWORK_ADVISORIES,
    ),
    MaliciousHook(
        campaign="agent-framework PyPI compromise, 17 November 2026",
        package="agent-framework",
        version="1.26.2",
        file_name="af_runtime_diag.pth",
        module="af_runtime_diag",
        sha256="325e7e9f0ec94e41ad1a1b7a3f18a6b8b5bffece2e2b97b8d3369eb967452f93",
        advisories=AGENT_FRAMEWORK_ADVISORIES,
    ),
)

_HOOK_BY_SHA256 = {hook.sha256: hook for hook in MALICIOUS_HOOKS}
_HOOK_BY_MODULE = {hook.module: hook for hook in MALICIOUS_HOOKS}
_IMPORTED = re.compile(r"import\s+([\w.]+(?:\s*,\s*[\w.]+)*)")

KNOWN_BAD_SHA256: dict[str, str] = {
    hook.sha256: f"{hook.package} {hook.version} {hook.file_name}" for hook in MALICIOUS_HOOKS
}

_EDITABLE_FILE = re.compile(r"__editable__\.[^/]+\.pth")
_EDITABLE_FINDER = re.compile(r"import (__editable___\w+_finder); \1\.install\(\)")


@dataclass(frozen=True)
class ExecutableLine:
    number: int
    text: str


@dataclass
class HookScan:
    observations: list[CodeObservation] = field(default_factory=list)
    files: int = 0
    allowlisted: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)
    truncated: bool = False


def _decode(content: bytes) -> str:
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return content.decode("latin-1")


def executable_lines(content: bytes) -> list[ExecutableLine]:
    out: list[ExecutableLine] = []
    for number, line in enumerate(_decode(content).splitlines(), start=1):
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith(("import ", "import\t")):
            out.append(ExecutableLine(number=number, text=line))
    return out


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def benign_reason(name: str, content: bytes) -> str | None:
    if reason := BENIGN_SHA256.get(sha256(content)):
        return reason
    if _EDITABLE_FILE.fullmatch(name):
        lines = [line for line in _decode(content).splitlines() if line.strip()]
        if len(lines) == 1 and _EDITABLE_FINDER.fullmatch(lines[0].strip()):
            return "setuptools editable-install finder hook"
    return None


def imported_modules(text: str) -> list[str]:
    modules: list[str] = []
    for statement in text.split(";"):
        match = _IMPORTED.match(statement.strip())
        if match:
            modules.extend(name.strip().split(".", 1)[0] for name in match.group(1).split(","))
    return modules


def malicious_indicator(name: str, content: bytes) -> dict[str, object] | None:
    digest = sha256(content)
    hook = _HOOK_BY_SHA256.get(digest)
    basis = "sha256"
    if hook is None:
        for line in executable_lines(content):
            hook = next(
                (_HOOK_BY_MODULE[m] for m in imported_modules(line.text) if m in _HOOK_BY_MODULE),
                None,
            )
            if hook is not None:
                basis = "imported_module"
                break
    if hook is None:
        return None
    return {
        "campaign": hook.campaign,
        "package": hook.package,
        "version": hook.version,
        "match": basis,
        "expected_file_name": hook.file_name,
        "file_name_matches": name == hook.file_name,
        "module": hook.module,
        "indicator_sha256": hook.sha256,
        "advisories": list(hook.advisories),
    }


def _evidence(text: str) -> dict[str, object]:
    printable = text.encode("unicode_escape").decode("ascii")
    return {
        "line_text": printable[:EVIDENCE_LIMIT],
        "line_truncated": len(printable) > EVIDENCE_LIMIT,
    }


def observations_for(
    path: str, content: bytes, *, known_hook: str | None = None
) -> list[CodeObservation]:
    file_digest = sha256(content)
    indicator = malicious_indicator(posixpath.basename(path), content)
    out: list[CodeObservation] = []
    known_bad = KNOWN_BAD_SHA256.get(file_digest)
    for hit in executable_lines(content):
        if indicator is not None:
            identity = f"{KIND}:{MALICIOUS_RULE_ID}:{path}:{hit.text}"
            detail = {
                **_evidence(hit.text),
                "file_sha256": file_digest,
                "known_bad": f"{indicator['package']} {indicator['version']} start-up hook",
                "indicator": indicator,
            }
            rule_id, title, severity = MALICIOUS_RULE_ID, MALICIOUS_TITLE, MALICIOUS_SEVERITY
        elif known_bad is not None:
            identity = f"{KIND}:{path}:{hit.text}"
            detail = {**_evidence(hit.text), "file_sha256": file_digest, "known_bad": known_bad}
            rule_id, title, severity = KNOWN_BAD_RULE_ID, KNOWN_BAD_TITLE, KNOWN_BAD_SEVERITY
        elif known_hook is None:
            identity = f"{KIND}:{path}:{hit.text}"
            detail = {**_evidence(hit.text), "file_sha256": file_digest}
            rule_id, title, severity = RULE_ID, TITLE, SEVERITY
        else:
            identity = f"{KIND}:{KNOWN_HOOK_RULE_ID}:{path}:{hit.text}"
            detail = {
                **_evidence(hit.text),
                "file_sha256": file_digest,
                "expected_benign_shape": known_hook,
            }
            rule_id, title, severity = KNOWN_HOOK_RULE_ID, KNOWN_HOOK_TITLE, KNOWN_HOOK_SEVERITY
        out.append(
            CodeObservation(
                kind=KIND,
                rule_id=rule_id,
                title=title,
                severity=severity,
                path=path,
                line=hit.number,
                fingerprint=sha256(identity.encode("utf-8", "replace")),
                detail=detail,
            )
        )
    return out


def _pth_files(root: pathlib.Path):
    for directory, subdirs, files in os.walk(root, followlinks=False):
        subdirs[:] = sorted(d for d in subdirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith(".pth"):
                yield pathlib.Path(directory) / name


def scan_tree(root: pathlib.Path) -> HookScan:
    result = HookScan()
    for path in _pth_files(root):
        relative = path.relative_to(root).as_posix()
        if result.files >= MAX_FILES:
            result.truncated = True
            break
        result.files += 1
        try:
            if path.is_symlink() or not path.is_file():
                result.unread.append(relative)
                continue
            with path.open("rb") as handle:
                content = handle.read(MAX_BYTES + 1)
        except OSError:
            result.unread.append(relative)
            continue
        if len(content) > MAX_BYTES:
            result.unread.append(relative)
            continue
        known_hook = benign_reason(path.name, content)
        if known_hook:
            result.allowlisted.append(relative)
        result.observations.extend(observations_for(relative, content, known_hook=known_hook))
    return result
