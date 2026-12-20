from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class DataClass(StrEnum):
    PACKAGE_METADATA = "package_metadata"
    ADVISORY_TEXT = "advisory_text"
    CONFIG_SHAPE = "config_shape"
    FILE_PATHS = "file_paths"
    HOSTNAMES = "hostnames"
    CONFIG_VALUES = "config_values"
    SOURCE_CODE = "source_code"
    SECRETS = "secrets"


NEVER_SEND = {DataClass.SECRETS}

LOCAL_ALLOWED = {c for c in DataClass if c not in NEVER_SEND}

HOSTED_DEFAULT_ALLOWED = {
    DataClass.PACKAGE_METADATA,
    DataClass.ADVISORY_TEXT,
    DataClass.CONFIG_SHAPE,
}


class EgressBlocked(RuntimeError):
    pass


_LOOPBACK = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\]|host\.docker\.internal)(:|/|$)")
_PRIVATE = re.compile(
    r"^https?://("
    r"10\.\d+\.\d+\.\d+|"
    r"192\.168\.\d+\.\d+|"
    r"172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|"
    r"100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|"
    r"(?:[a-z0-9-]+\.)+ts\.net|"
    r"[a-z0-9-]+"
    r")(:|/|$)"
)


def is_local_endpoint(base_url: str) -> bool:
    url = (base_url or "").strip().lower()
    return bool(_LOOPBACK.match(url) or _PRIVATE.match(url))


def allowed_classes(
    *, base_url: str, mode: str, extra: set[DataClass] | None = None
) -> set[DataClass]:
    if mode == "local_only" and not is_local_endpoint(base_url):
        raise EgressBlocked(
            f"AI mode is local_only but {base_url!r} is not a local endpoint. "
            "Refusing to send anything rather than silently downgrading the policy."
        )
    base = LOCAL_ALLOWED if is_local_endpoint(base_url) else HOSTED_DEFAULT_ALLOWED
    return (base | (extra or set())) - NEVER_SEND


ARGUMENT_SCOPE: dict[str, str] = {
    "asset_id": "asset",
    "component_id": "component",
    "vulnerability_id": "vulnerability",
}

MAX_ARGUMENT_CHARS = 200


@dataclass(frozen=True)
class InvestigationScope:
    asset_ids: frozenset[str]
    component_ids: frozenset[str]
    vulnerability_ids: frozenset[str]
    allowed_tools: frozenset[str]
    max_calls: int
    max_calls_per_tool: int
    evidence_ids: frozenset[str] = frozenset()
    max_evidence_requests: int = 0
    mandate_id: str | None = None

    @classmethod
    def for_finding(
        cls,
        *,
        asset_id: str,
        component_id: str,
        vulnerability_id: str,
        allowed_tools: Iterable[str],
        max_calls: int,
        max_calls_per_tool: int = 3,
        evidence_ids: Iterable[str] = (),
        max_evidence_requests: int = 0,
        mandate_id: str | None = None,
    ) -> InvestigationScope:
        return cls(
            asset_ids=frozenset({str(asset_id)}),
            component_ids=frozenset({str(component_id)}),
            vulnerability_ids=frozenset({str(vulnerability_id)}),
            allowed_tools=frozenset(allowed_tools),
            max_calls=max_calls,
            max_calls_per_tool=max_calls_per_tool,
            evidence_ids=frozenset(str(i) for i in evidence_ids),
            max_evidence_requests=max_evidence_requests,
            mandate_id=mandate_id,
        )

    def ids_for(self, kind: str) -> frozenset[str]:
        return {
            "asset": self.asset_ids,
            "component": self.component_ids,
            "vulnerability": self.vulnerability_ids,
        }.get(kind, frozenset())


@dataclass(frozen=True)
class ToolCallRequest:
    name: Any
    arguments: Any


@dataclass
class CallLedger:
    total: int = 0
    per_tool: dict[str, int] = field(default_factory=dict)
    evidence_requests: int = 0

    def record(self, name: str) -> None:
        self.total += 1
        self.per_tool[name] = self.per_tool.get(name, 0) + 1

    def record_evidence_request(self) -> None:
        self.evidence_requests += 1


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule: str
    reason: str
    policy_version: str = ""
    policy_sha256: str = ""

    def as_refusal(self, name: Any) -> str:
        return (
            f"Policy refused the call to {name!r} and did not run it "
            f"(rule {self.rule}): {self.reason}"
        )


PolicyRule = Callable[[ToolCallRequest, InvestigationScope, CallLedger], str | None]


def tool_is_allowed(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if not isinstance(call.name, str) or call.name not in scope.allowed_tools:
        return (
            f"{call.name!r} is not a tool this investigation may use. "
            f"Allowed: {', '.join(sorted(scope.allowed_tools))}"
        )
    return None


def arguments_are_well_formed(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if not isinstance(call.arguments, dict):
        return "arguments must be an object of named identifiers"
    for key, value in call.arguments.items():
        if not isinstance(key, str) or not isinstance(value, str):
            return "every argument must be a named string identifier"
        if len(value) > MAX_ARGUMENT_CHARS:
            return f"argument {key} is longer than any identifier in scope"
    return None


def arguments_are_known(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    unknown = sorted(set(call.arguments) - set(ARGUMENT_SCOPE))
    if unknown:
        return f"unknown argument(s) {', '.join(unknown)}"
    return None


def arguments_are_in_scope(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    for key, value in sorted(call.arguments.items()):
        if value not in scope.ids_for(ARGUMENT_SCOPE[key]):
            return (
                f"{key}={value!r} is outside this investigation's scope; only the "
                "identifiers given in the question may be passed"
            )
    return None


def within_call_budget(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if ledger.total >= scope.max_calls:
        return f"the investigation has used all {scope.max_calls} tool calls"
    return None


def within_per_tool_budget(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if ledger.per_tool.get(call.name, 0) >= scope.max_calls_per_tool:
        return (
            f"{call.name} has already been called {scope.max_calls_per_tool} times; "
            "use the output you have"
        )
    return None


TOOL_CALL_RULES: tuple[tuple[str, PolicyRule], ...] = (
    ("tool_allowed", tool_is_allowed),
    ("arguments_well_formed", arguments_are_well_formed),
    ("arguments_known", arguments_are_known),
    ("arguments_in_scope", arguments_are_in_scope),
    ("call_budget", within_call_budget),
    ("per_tool_budget", within_per_tool_budget),
)

ALLOWED = PolicyDecision(allowed=True, rule="", reason="")


def check_tool_call(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> PolicyDecision:
    for rule_name, rule in TOOL_CALL_RULES:
        reason = rule(call, scope, ledger)
        if reason is not None:
            return PolicyDecision(allowed=False, rule=rule_name, reason=reason)
    return ALLOWED


MAX_EVIDENCE_ID_CHARS = 64


@dataclass(frozen=True)
class EvidenceRequest:
    query_id: Any
    asset_id: Any


EvidenceRule = Callable[[EvidenceRequest, InvestigationScope, CallLedger], str | None]


def evidence_is_well_formed(
    request: EvidenceRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if not isinstance(request.query_id, str) or not isinstance(request.asset_id, str):
        return "query_id and asset_id must both be string identifiers"
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", request.query_id):
        return "query_id must be an allowlisted evidence query id, not a query"
    if len(request.asset_id) > MAX_ARGUMENT_CHARS:
        return "asset_id is longer than any identifier in scope"
    return None


def evidence_is_allowed(
    request: EvidenceRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if request.query_id not in scope.evidence_ids:
        allowed = ", ".join(sorted(scope.evidence_ids)) or "none"
        return (
            f"{request.query_id!r} is not an evidence query this investigation may request. "
            f"Allowed: {allowed}"
        )
    return None


def evidence_asset_is_in_scope(
    request: EvidenceRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if request.asset_id not in scope.asset_ids:
        return (
            f"asset_id={request.asset_id!r} is outside this investigation's scope; only the "
            "asset given in the question may be named"
        )
    return None


def within_evidence_budget(
    request: EvidenceRequest, scope: InvestigationScope, ledger: CallLedger
) -> str | None:
    if ledger.evidence_requests >= scope.max_evidence_requests:
        return (
            f"the investigation may file {scope.max_evidence_requests} evidence request(s) "
            "and has none left"
        )
    return None


EVIDENCE_RULES: tuple[tuple[str, EvidenceRule], ...] = (
    ("evidence_well_formed", evidence_is_well_formed),
    ("evidence_allowed", evidence_is_allowed),
    ("evidence_asset_in_scope", evidence_asset_is_in_scope),
    ("evidence_budget", within_evidence_budget),
)


def check_evidence_request(
    request: EvidenceRequest, scope: InvestigationScope, ledger: CallLedger
) -> PolicyDecision:
    for rule_name, rule in EVIDENCE_RULES:
        reason = rule(request, scope, ledger)
        if reason is not None:
            return PolicyDecision(allowed=False, rule=rule_name, reason=reason)
    return ALLOWED
