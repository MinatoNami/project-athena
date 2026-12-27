from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from athena.runtime import tetragon as t


@dataclass(frozen=True)
class ValidationReport:
    errors: tuple[str, ...]
    content_hash: str | None

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "errors": list(self.errors), "content_hash": self.content_hash}


class _Checker:
    def __init__(self, *, enforce: bool) -> None:
        self.enforce = enforce
        self.errors: list[str] = []

    def fail(self, where: str, message: str) -> None:
        self.errors.append(f"{where}: {message}")

    def mapping(self, value: Any, where: str) -> Mapping[str, Any] | None:
        if not isinstance(value, Mapping):
            self.fail(where, "must be a mapping")
            return None
        for key in value:
            if not isinstance(key, str):
                self.fail(where, "keys must be strings")
                return None
        return value

    def items(self, value: Any, where: str, *, required: bool = False) -> list[Any]:
        if value is None:
            if required:
                self.fail(where, "is required")
            return []
        if not isinstance(value, list):
            self.fail(where, "must be a list")
            return []
        if required and not value:
            self.fail(where, "must not be empty")
        return value

    def unknown(self, value: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
        for key in sorted(set(value) - allowed):
            self.fail(where, f"unknown field {key!r}")

    def strings(self, values: Any, where: str) -> list[str]:
        out: list[str] = []
        for i, value in enumerate(self.items(values, where, required=True)):
            if isinstance(value, bool) or not isinstance(value, str | int):
                self.fail(f"{where}[{i}]", "must be a string or an integer")
                continue
            out.append(str(value))
        return out

    def document(self, doc: Any) -> None:
        root = self.mapping(doc, "document")
        if root is None:
            return
        self.unknown(root, frozenset({"apiVersion", "kind", "metadata", "spec"}), "document")
        if root.get("apiVersion") != t.API_VERSION:
            self.fail("apiVersion", f"must be {t.API_VERSION}")
        kind = root.get("kind")
        if kind not in t.KINDS:
            self.fail("kind", f"must be one of {', '.join(t.KINDS)}")
        self.metadata(root.get("metadata"), kind)
        spec = self.mapping(root.get("spec"), "spec")
        if spec is not None:
            self.spec(spec)

    def metadata(self, value: Any, kind: Any) -> None:
        meta = self.mapping(value, "metadata")
        if meta is None:
            return
        name = meta.get("name")
        if not isinstance(name, str) or len(name) > 253 or not t.DNS1123_SUBDOMAIN.match(name):
            self.fail("metadata.name", "must be a DNS-1123 subdomain of at most 253 characters")
        namespace = meta.get("namespace")
        if kind == t.NAMESPACED_KIND:
            if (
                not isinstance(namespace, str)
                or len(namespace) > 63
                or not t.DNS1123_LABEL.match(namespace)
            ):
                self.fail("metadata.namespace", "must be a DNS-1123 label for a namespaced policy")
        elif namespace is not None:
            self.fail("metadata.namespace", "only a TracingPolicyNamespaced has a namespace")
        for field in ("labels", "annotations"):
            if field in meta:
                block = self.mapping(meta[field], f"metadata.{field}")
                for key, item in (block or {}).items():
                    if not isinstance(item, str):
                        self.fail(f"metadata.{field}.{key}", "must be a string")

    def spec(self, spec: Mapping[str, Any]) -> None:
        self.unknown(spec, t.SPEC_KEYS, "spec")
        if not any(spec.get(key) for key in t.HOOK_KEYS):
            self.fail("spec", "declares no kprobes, tracepoints, uprobes or lsmhooks")
        if spec.get("enforcers") and not self.enforce:
            self.fail("spec.enforcers", "enforcers are refused in observe mode")
        for i, hook in enumerate(self.items(spec.get("kprobes"), "spec.kprobes")):
            self.kprobe(hook, f"spec.kprobes[{i}]")
        for i, hook in enumerate(self.items(spec.get("tracepoints"), "spec.tracepoints")):
            self.tracepoint(hook, f"spec.tracepoints[{i}]")
        for i, hook in enumerate(self.items(spec.get("uprobes"), "spec.uprobes")):
            self.uprobe(hook, f"spec.uprobes[{i}]")
        for i, hook in enumerate(self.items(spec.get("lsmhooks"), "spec.lsmhooks")):
            self.lsmhook(hook, f"spec.lsmhooks[{i}]")

    def args(self, value: Any, where: str) -> dict[int, str]:
        declared: dict[int, str] = {}
        for i, arg in enumerate(self.items(value, where)):
            here = f"{where}[{i}]"
            entry = self.mapping(arg, here)
            if entry is None:
                continue
            self.unknown(
                entry,
                frozenset(
                    {"index", "type", "label", "maxData", "returnCopy", "sizeArgIndex", "resolve"}
                ),
                here,
            )
            index = entry.get("index")
            if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 31:
                self.fail(f"{here}.index", "must be an integer from 0 to 31")
                continue
            if index in declared:
                self.fail(f"{here}.index", f"argument {index} is declared twice")
            kind = entry.get("type")
            if kind not in t.ARG_TYPES:
                self.fail(f"{here}.type", f"unknown argument type {kind!r}")
                continue
            declared[index] = kind
        return declared

    def kprobe(self, value: Any, where: str) -> None:
        hook = self.mapping(value, where)
        if hook is None:
            return
        self.unknown(
            hook,
            frozenset(
                {
                    "call",
                    "syscall",
                    "return",
                    "args",
                    "returnArg",
                    "returnArgAction",
                    "selectors",
                    "message",
                    "tags",
                    "ignore",
                }
            ),
            where,
        )
        call = hook.get("call")
        if not isinstance(call, str) or not t.KERNEL_SYMBOL.match(call):
            self.fail(f"{where}.call", "must be a kernel symbol name")
        for flag in ("syscall", "return"):
            if flag in hook and not isinstance(hook[flag], bool):
                self.fail(f"{where}.{flag}", "must be a boolean")
        declared = self.args(hook.get("args"), f"{where}.args")
        self.selectors(hook.get("selectors"), where, declared, uprobe=False)

    def tracepoint(self, value: Any, where: str) -> None:
        hook = self.mapping(value, where)
        if hook is None:
            return
        self.unknown(
            hook,
            frozenset({"subsystem", "event", "args", "selectors", "message", "tags", "raw"}),
            where,
        )
        for field in ("subsystem", "event"):
            if not isinstance(hook.get(field), str) or not t.KERNEL_SYMBOL.match(hook[field]):
                self.fail(f"{where}.{field}", "must be a tracepoint identifier")
        declared = self.args(hook.get("args"), f"{where}.args")
        self.selectors(hook.get("selectors"), where, declared, uprobe=False)

    def uprobe(self, value: Any, where: str) -> None:
        hook = self.mapping(value, where)
        if hook is None:
            return
        self.unknown(
            hook,
            frozenset(
                {
                    "path",
                    "symbols",
                    "offsets",
                    "refCtrOffsets",
                    "args",
                    "selectors",
                    "message",
                    "tags",
                    "btfPath",
                }
            ),
            where,
        )
        path = hook.get("path")
        if not isinstance(path, str) or not path.startswith("/") or t.WILDCARD.search(path):
            self.fail(f"{where}.path", "must be an absolute path without wildcards")
        symbols = hook.get("symbols")
        offsets = hook.get("offsets")
        if not symbols and not offsets:
            self.fail(where, "needs symbols or offsets")
        for i, symbol in enumerate(self.items(symbols, f"{where}.symbols")):
            if not isinstance(symbol, str) or not symbol or t.WILDCARD.search(symbol):
                self.fail(f"{where}.symbols[{i}]", "must be a symbol name without wildcards")
        declared = self.args(hook.get("args"), f"{where}.args")
        self.selectors(hook.get("selectors"), where, declared, uprobe=True)

    def lsmhook(self, value: Any, where: str) -> None:
        hook = self.mapping(value, where)
        if hook is None:
            return
        self.unknown(hook, frozenset({"hook", "args", "selectors", "message", "tags"}), where)
        if not isinstance(hook.get("hook"), str) or not t.KERNEL_SYMBOL.match(hook["hook"]):
            self.fail(f"{where}.hook", "must be an LSM hook name")
        declared = self.args(hook.get("args"), f"{where}.args")
        self.selectors(hook.get("selectors"), where, declared, uprobe=False)

    def selectors(self, value: Any, where: str, declared: dict[int, str], *, uprobe: bool) -> None:
        listed = self.items(value, f"{where}.selectors")
        if len(listed) > t.MAX_SELECTORS_PER_HOOK:
            self.fail(f"{where}.selectors", f"at most {t.MAX_SELECTORS_PER_HOOK} selectors")
        for i, selector in enumerate(listed):
            here = f"{where}.selectors[{i}]"
            entry = self.mapping(selector, here)
            if entry is None:
                continue
            self.unknown(entry, t.SELECTOR_KEYS, here)
            self.match_args(entry.get("matchArgs"), f"{here}.matchArgs", declared)
            self.match_args(entry.get("matchReturnArgs"), f"{here}.matchReturnArgs", None)
            self.match_pids(entry.get("matchPIDs"), f"{here}.matchPIDs")
            self.match_namespaces(entry.get("matchNamespaces"), f"{here}.matchNamespaces")
            self.match_capabilities(entry.get("matchCapabilities"), f"{here}.matchCapabilities")
            for key in ("matchBinaries", "matchParentBinaries"):
                self.match_binaries(entry.get(key), f"{here}.{key}")
            for key in ("matchActions", "matchReturnActions"):
                self.actions(entry.get(key), f"{here}.{key}", uprobe=uprobe)

    def match_args(self, value: Any, where: str, declared: dict[int, str] | None) -> None:
        listed = self.items(value, where)
        if len(listed) > t.MAX_MATCH_ARGS_PER_SELECTOR:
            self.fail(where, f"at most {t.MAX_MATCH_ARGS_PER_SELECTOR} matchArgs per selector")
        seen: set[int] = set()
        for i, match in enumerate(listed):
            here = f"{where}[{i}]"
            entry = self.mapping(match, here)
            if entry is None:
                continue
            self.unknown(entry, frozenset({"index", "operator", "values", "args"}), here)
            index = entry.get("index", 0)
            if isinstance(index, bool) or not isinstance(index, int) or index < 0:
                self.fail(f"{here}.index", "must be a non-negative integer")
                continue
            if index in seen:
                self.fail(f"{here}.index", "matchArgs allow one entry per argument index")
            seen.add(index)
            arg_type = None
            if declared is not None:
                if index not in declared:
                    self.fail(f"{here}.index", f"argument {index} is not declared in args")
                arg_type = declared.get(index)
            operator = entry.get("operator")
            if operator not in t.MATCH_ARG_OPERATORS:
                self.fail(f"{here}.operator", f"unknown operator {operator!r}")
                continue
            values = self.strings(entry.get("values"), f"{here}.values")
            self.value_limits(operator, values, arg_type, here)

    def value_limits(
        self, operator: str, values: list[str], arg_type: str | None, where: str
    ) -> None:
        if operator in t.MAP_OPERATORS:
            return
        limit = t.MAX_MATCH_ARG_VALUES
        if arg_type in t.FILE_ARG_TYPES and operator not in t.NUMERIC_OPERATORS:
            limit = t.MAX_FILE_MATCH_VALUES
        if len(values) > limit:
            self.fail(f"{where}.values", f"at most {limit} values for {operator}")
        for value in values:
            if operator in t.PREFIX_OPERATORS and len(value) > t.MAX_PREFIX_LENGTH:
                self.fail(f"{where}.values", f"prefix longer than {t.MAX_PREFIX_LENGTH}")
            if operator in t.POSTFIX_OPERATORS and len(value) > t.MAX_POSTFIX_LENGTH:
                self.fail(f"{where}.values", f"postfix longer than {t.MAX_POSTFIX_LENGTH}")
            if operator in t.PREFIX_OPERATORS | t.POSTFIX_OPERATORS and value in ("", "/"):
                self.fail(f"{where}.values", "a prefix or postfix must not match everything")

    def match_pids(self, value: Any, where: str) -> None:
        for i, match in enumerate(self.items(value, where)):
            here = f"{where}[{i}]"
            entry = self.mapping(match, here)
            if entry is None:
                continue
            self.unknown(
                entry, frozenset({"operator", "values", "followForks", "isNamespacePID"}), here
            )
            if entry.get("operator") not in t.SET_OPERATORS:
                self.fail(f"{here}.operator", "must be In or NotIn")
            values = self.strings(entry.get("values"), f"{here}.values")
            if len(values) > t.MAX_PID_VALUES:
                self.fail(f"{here}.values", f"at most {t.MAX_PID_VALUES} PIDs")

    def match_namespaces(self, value: Any, where: str) -> None:
        listed = self.items(value, where)
        if len(listed) > t.MAX_NAMESPACE_ENTRIES:
            self.fail(where, f"at most {t.MAX_NAMESPACE_ENTRIES} namespace entries")
        for i, match in enumerate(listed):
            here = f"{where}[{i}]"
            entry = self.mapping(match, here)
            if entry is None:
                continue
            self.unknown(entry, frozenset({"namespace", "operator", "values"}), here)
            if entry.get("namespace") not in t.NAMESPACES:
                self.fail(f"{here}.namespace", f"unknown namespace {entry.get('namespace')!r}")
            if entry.get("operator") not in t.SET_OPERATORS:
                self.fail(f"{here}.operator", "must be In or NotIn")
            values = self.strings(entry.get("values"), f"{here}.values")
            if len(values) > t.MAX_NAMESPACE_VALUES:
                self.fail(f"{here}.values", f"at most {t.MAX_NAMESPACE_VALUES} values")

    def match_capabilities(self, value: Any, where: str) -> None:
        for i, match in enumerate(self.items(value, where)):
            here = f"{where}[{i}]"
            entry = self.mapping(match, here)
            if entry is None:
                continue
            self.unknown(
                entry, frozenset({"type", "operator", "values", "isNamespaceCapability"}), here
            )
            if entry.get("type", "Effective") not in t.CAPABILITY_TYPES:
                self.fail(f"{here}.type", "must be Effective, Inheritable or Permitted")
            if entry.get("operator") not in t.SET_OPERATORS:
                self.fail(f"{here}.operator", "must be In or NotIn")
            self.strings(entry.get("values"), f"{here}.values")

    def match_binaries(self, value: Any, where: str) -> None:
        for i, match in enumerate(self.items(value, where)):
            here = f"{where}[{i}]"
            entry = self.mapping(match, here)
            if entry is None:
                continue
            self.unknown(entry, frozenset({"operator", "values", "followChildren"}), here)
            operator = entry.get("operator")
            if operator not in t.BINARY_OPERATORS:
                self.fail(f"{here}.operator", f"unknown binary operator {operator!r}")
            for value_ in self.strings(entry.get("values"), f"{here}.values"):
                if t.WILDCARD.search(value_) or value_ in ("", "/"):
                    self.fail(f"{here}.values", f"wildcard binary {value_!r} is refused")
                elif operator in t.SET_OPERATORS and not value_.startswith("/"):
                    self.fail(f"{here}.values", f"binary {value_!r} must be an absolute path")

    def actions(self, value: Any, where: str, *, uprobe: bool) -> None:
        for i, action in enumerate(self.items(value, where)):
            here = f"{where}[{i}]"
            entry = self.mapping(action, here)
            if entry is None:
                continue
            name = entry.get("action")
            if name not in t.KNOWN_ACTIONS:
                self.fail(f"{here}.action", f"unknown action {name!r}")
            elif uprobe and name == "Override":
                self.fail(f"{here}.action", "uprobe Override is always refused")
            elif name in t.ENFORCING_ACTIONS:
                if not self.enforce:
                    self.fail(f"{here}.action", f"{name} is refused in observe mode")
            elif name not in t.OBSERVE_ACTIONS:
                self.fail(f"{here}.action", f"{name} is not supported by Athena")


def validate_policy(document: Any, *, enforce: bool = False) -> ValidationReport:
    checker = _Checker(enforce=enforce)
    checker.document(document)
    digest: str | None
    try:
        digest = t.content_hash(document)
    except (TypeError, ValueError):
        digest = None
        checker.fail("document", "is not JSON-serialisable")
    return ValidationReport(errors=tuple(checker.errors), content_hash=digest)
