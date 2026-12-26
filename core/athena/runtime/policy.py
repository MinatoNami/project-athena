from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

from athena.runtime import tetragon as t
from athena.runtime import yamltext
from athena.runtime.validate import ValidationReport, validate_policy

MAY_WRITE = "2"
MANAGED_BY = "athena"


class PolicyRefused(ValueError):
    pass


def _absolute_path(value: str) -> str:
    if not value.startswith("/") or t.WILDCARD.search(value) or value == "/":
        raise ValueError("must be an absolute path without wildcards")
    if "\x00" in value or len(value) > 4096:
        raise ValueError("must be a plain path of at most 4096 characters")
    return value


class _Spec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None = Field(default=None, max_length=253)
    namespace: str | None = Field(default=None, max_length=63)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str | None) -> str | None:
        if value is not None and not t.DNS1123_SUBDOMAIN.match(value):
            raise ValueError("must be a DNS-1123 subdomain")
        return value

    @field_validator("namespace")
    @classmethod
    def _namespace(cls, value: str | None) -> str | None:
        if value is not None and not t.DNS1123_LABEL.match(value):
            raise ValueError("must be a DNS-1123 label")
        return value


class HookArg(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int = Field(ge=0, le=31)
    type: str

    @field_validator("type")
    @classmethod
    def _type(cls, value: str) -> str:
        if value not in t.ARG_TYPES:
            raise ValueError(f"unknown argument type {value!r}")
        return value


class ArgMatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    index: int = Field(ge=0, le=31)
    operator: str
    values: list[str] = Field(min_length=1)

    @field_validator("operator")
    @classmethod
    def _operator(cls, value: str) -> str:
        if value not in t.MATCH_ARG_OPERATORS:
            raise ValueError(f"unknown operator {value!r}")
        return value


class BinaryMatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    operator: Literal["In", "NotIn", "Prefix", "NotPrefix", "Postfix", "NotPostfix"] = "In"
    values: list[str] = Field(min_length=1)


class NamespaceMatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    namespace: str
    operator: Literal["In", "NotIn"] = "In"
    values: list[str] = Field(min_length=1)

    @field_validator("namespace")
    @classmethod
    def _namespace(cls, value: str) -> str:
        if value not in t.NAMESPACES:
            raise ValueError(f"unknown namespace {value!r}")
        return value


ActionName = Literal["Post", "Sigkill", "Signal", "Override", "NotifyEnforcer"]


class BlockExec(_Spec):
    type: Literal["block_exec"] = "block_exec"
    path: str

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _absolute_path(value)


class DenyConnect(_Spec):
    type: Literal["deny_connect"] = "deny_connect"
    address: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)

    @field_validator("address")
    @classmethod
    def _address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_network(value, strict=False))

    @model_validator(mode="after")
    def _one_target(self) -> DenyConnect:
        if (self.address is None) == (self.port is None):
            raise ValueError(
                "give exactly one of address or port: Tetragon allows one matchArgs entry per "
                "argument index, so an address and a port need two policies"
            )
        return self


class ProtectFile(_Spec):
    type: Literal["protect_file"] = "protect_file"
    path: str
    prefix: bool = False

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _absolute_path(value)


class SyscallKprobe(_Spec):
    type: Literal["kprobe"] = "kprobe"
    call: str
    syscall: bool = True
    args: list[HookArg] = Field(default_factory=list, max_length=6)
    match_args: list[ArgMatch] = Field(default_factory=list)
    match_binaries: list[BinaryMatch] = Field(default_factory=list)
    match_namespaces: list[NamespaceMatch] = Field(default_factory=list)
    actions: list[ActionName] = Field(default_factory=lambda: ["Post"], min_length=1)

    @field_validator("call")
    @classmethod
    def _call(cls, value: str) -> str:
        if not t.KERNEL_SYMBOL.match(value):
            raise ValueError("must be a kernel symbol name")
        return value


class UprobeHook(_Spec):
    type: Literal["uprobe"] = "uprobe"
    path: str
    symbols: list[str] = Field(min_length=1, max_length=16)
    match_binaries: list[BinaryMatch] = Field(default_factory=list)
    actions: list[ActionName] = Field(default_factory=lambda: ["Post"], min_length=1)

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _absolute_path(value)


PolicySpec = Annotated[
    BlockExec | DenyConnect | ProtectFile | SyscallKprobe | UprobeHook,
    Field(discriminator="type"),
]
SPEC_ADAPTER: TypeAdapter[Any] = TypeAdapter(PolicySpec)


def parse_spec(raw: Any) -> BlockExec | DenyConnect | ProtectFile | SyscallKprobe | UprobeHook:
    return SPEC_ADAPTER.validate_python(raw)


@dataclass(frozen=True)
class GeneratedPolicy:
    document: dict[str, Any]
    content_hash: str
    report: ValidationReport

    @property
    def name(self) -> str:
        return self.document["metadata"]["name"]

    @property
    def kind(self) -> str:
        return self.document["kind"]

    def to_json(self) -> str:
        return json.dumps(self.document, indent=2, ensure_ascii=False) + "\n"

    def to_yaml(self) -> str:
        return yamltext.dump(self.document, t.YAML_KEY_ORDER)


def spec_fingerprint(spec: _Spec) -> str:
    body = spec.model_dump(mode="json", exclude={"name"})
    return t.content_hash(body)


def _action(name: str) -> dict[str, Any]:
    if name == "Override":
        return {"action": "Override", "argError": -1}
    if name == "Signal":
        return {"action": "Signal", "argSig": 9}
    return {"action": name}


def _actions(names: list[str], *, enforce: bool, uprobe: bool) -> list[dict[str, Any]]:
    for name in names:
        if uprobe and name == "Override":
            raise PolicyRefused("uprobe Override is always refused")
        if name in t.ENFORCING_ACTIONS and not enforce:
            raise PolicyRefused(f"{name} is refused in observe mode")
    return [_action(name) for name in names]


def _typed_action(enforce: bool) -> list[dict[str, Any]]:
    return [_action("Sigkill")] if enforce else [_action("Post")]


def _selector(
    *,
    match_args: list[dict[str, Any]] | None = None,
    match_binaries: list[BinaryMatch] | None = None,
    match_namespaces: list[NamespaceMatch] | None = None,
    actions: list[dict[str, Any]],
) -> dict[str, Any]:
    selector: dict[str, Any] = {}
    if match_args:
        selector["matchArgs"] = match_args
    if match_binaries:
        selector["matchBinaries"] = [
            {"operator": m.operator, "values": list(m.values)} for m in match_binaries
        ]
    if match_namespaces:
        selector["matchNamespaces"] = [
            {"namespace": m.namespace, "operator": m.operator, "values": list(m.values)}
            for m in match_namespaces
        ]
    selector["matchActions"] = actions
    return selector


def _hooks(spec: _Spec, enforce: bool) -> dict[str, list[dict[str, Any]]]:
    if isinstance(spec, BlockExec):
        return {
            "kprobes": [
                {
                    "call": "security_bprm_creds_for_exec",
                    "syscall": False,
                    "args": [{"index": 0, "type": "linux_binprm"}],
                    "selectors": [
                        _selector(
                            match_args=[{"index": 0, "operator": "Equal", "values": [spec.path]}],
                            actions=_typed_action(enforce),
                        )
                    ],
                }
            ]
        }
    if isinstance(spec, DenyConnect):
        if spec.address is not None:
            match = {"index": 0, "operator": "DAddr", "values": [spec.address]}
        else:
            match = {"index": 0, "operator": "DPort", "values": [str(spec.port)]}
        return {
            "kprobes": [
                {
                    "call": "tcp_connect",
                    "syscall": False,
                    "args": [{"index": 0, "type": "sock"}],
                    "selectors": [_selector(match_args=[match], actions=_typed_action(enforce))],
                }
            ]
        }
    if isinstance(spec, ProtectFile):
        operator = "Prefix" if spec.prefix else "Equal"
        return {
            "kprobes": [
                {
                    "call": "security_file_permission",
                    "syscall": False,
                    "args": [{"index": 0, "type": "file"}, {"index": 1, "type": "int"}],
                    "selectors": [
                        _selector(
                            match_args=[
                                {"index": 0, "operator": operator, "values": [spec.path]},
                                {"index": 1, "operator": "Equal", "values": [MAY_WRITE]},
                            ],
                            actions=_typed_action(enforce),
                        )
                    ],
                }
            ]
        }
    if isinstance(spec, SyscallKprobe):
        hook: dict[str, Any] = {"call": spec.call, "syscall": spec.syscall}
        if spec.args:
            hook["args"] = [
                {"index": a.index, "type": a.type} for a in sorted(spec.args, key=lambda a: a.index)
            ]
        hook["selectors"] = [
            _selector(
                match_args=[
                    {"index": m.index, "operator": m.operator, "values": list(m.values)}
                    for m in spec.match_args
                ],
                match_binaries=spec.match_binaries,
                match_namespaces=spec.match_namespaces,
                actions=_actions(list(spec.actions), enforce=enforce, uprobe=False),
            )
        ]
        return {"kprobes": [hook]}
    if isinstance(spec, UprobeHook):
        return {
            "uprobes": [
                {
                    "path": spec.path,
                    "symbols": list(spec.symbols),
                    "selectors": [
                        _selector(
                            match_binaries=spec.match_binaries,
                            actions=_actions(list(spec.actions), enforce=enforce, uprobe=True),
                        )
                    ],
                }
            ]
        }
    raise PolicyRefused(f"unsupported spec {type(spec).__name__}")


def generate(spec: _Spec, *, enforce: bool = False) -> GeneratedPolicy:
    hooks = _hooks(spec, enforce)
    kind_slug = spec.type.replace("_", "-")
    name = spec.name or f"athena-{kind_slug}-{spec_fingerprint(spec)[:12]}"
    metadata: dict[str, Any] = {"name": name}
    if spec.namespace is not None:
        metadata["namespace"] = spec.namespace
    metadata["labels"] = {
        "app.kubernetes.io/managed-by": MANAGED_BY,
        "athena.io/mode": "enforce" if enforce else "observe",
    }
    document = {
        "apiVersion": t.API_VERSION,
        "kind": t.NAMESPACED_KIND if spec.namespace is not None else t.CLUSTER_KIND,
        "metadata": metadata,
        "spec": hooks,
    }
    report = validate_policy(document, enforce=enforce)
    if not report.ok:
        raise PolicyRefused("; ".join(report.errors))
    return GeneratedPolicy(document=document, content_hash=str(report.content_hash), report=report)
