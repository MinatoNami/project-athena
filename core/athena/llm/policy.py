from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from athena.llm.cel_policy import CompiledRule, Policy, Verdict, load_policy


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


TOOL_CALL_POLICY = "tool_call"
EVIDENCE_REQUEST_POLICY = "evidence_request"


def tool_call_policy() -> Policy:
    return load_policy(TOOL_CALL_POLICY)


def evidence_request_policy() -> Policy:
    return load_policy(EVIDENCE_REQUEST_POLICY)


ARGUMENT_SCOPE: dict[str, str] = dict(tool_call_policy().constants["argument_kinds"])

MAX_ARGUMENT_CHARS: int = tool_call_policy().constants["max_argument_chars"]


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
            mandate_id=None if mandate_id is None else str(mandate_id),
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


@dataclass(frozen=True)
class EvidenceRequest:
    query_id: Any
    asset_id: Any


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

    def audit_detail(self) -> dict[str, str]:
        return {"policy_version": self.policy_version, "policy_sha256": self.policy_sha256}


TOOL_CALL_RULES: tuple[tuple[str, CompiledRule], ...] = tuple(
    (rule.name, rule) for rule in tool_call_policy().rules
)

EVIDENCE_REQUEST_RULES: tuple[tuple[str, CompiledRule], ...] = tuple(
    (rule.name, rule) for rule in evidence_request_policy().rules
)

ALLOWED = PolicyDecision(allowed=True, rule="", reason="")


def _decide(policy: Policy, inputs: dict[str, Any]) -> PolicyDecision:
    verdict: Verdict = policy.evaluate(inputs)
    return PolicyDecision(
        allowed=verdict.allowed,
        rule=verdict.rule,
        reason=verdict.reason,
        policy_version=f"{policy.name}@{policy.version}",
        policy_sha256=policy.sha256,
    )


def _repr(value: Any) -> str:
    try:
        return repr(value)[:MAX_ARGUMENT_CHARS]
    except Exception:  # noqa: BLE001
        return f"<{type(value).__name__}>"


def tool_call_inputs(
    call: ToolCallRequest, scope: InvestigationScope, ledger: CallLedger
) -> dict[str, Any]:
    return {
        "tool": call.name,
        "tool_repr": _repr(call.name),
        "arguments": call.arguments,
        "allowed_tools": sorted(scope.allowed_tools),
        "scope_ids": {
            kind: sorted(scope.ids_for(kind)) for kind in ("asset", "component", "vulnerability")
        },
        "calls_total": ledger.total,
        "tool_calls": dict(ledger.per_tool),
        "max_calls": scope.max_calls,
        "max_calls_per_tool": scope.max_calls_per_tool,
        "mandate_id": scope.mandate_id,
    }


def evidence_request_inputs(
    request: EvidenceRequest, scope: InvestigationScope, ledger: CallLedger
) -> dict[str, Any]:
    return {
        "query_id": request.query_id,
        "asset_id": request.asset_id,
        "evidence_ids": sorted(scope.evidence_ids),
        "asset_ids": sorted(scope.asset_ids),
        "evidence_requests": ledger.evidence_requests,
        "max_evidence_requests": scope.max_evidence_requests,
        "mandate_id": scope.mandate_id,
    }


def check_tool_call(
    call: ToolCallRequest,
    scope: InvestigationScope,
    ledger: CallLedger,
    *,
    policy: Policy | None = None,
) -> PolicyDecision:
    return _decide(policy or tool_call_policy(), tool_call_inputs(call, scope, ledger))


def check_evidence_request(
    request: EvidenceRequest,
    scope: InvestigationScope,
    ledger: CallLedger,
    *,
    policy: Policy | None = None,
) -> PolicyDecision:
    return _decide(
        policy or evidence_request_policy(), evidence_request_inputs(request, scope, ledger)
    )
