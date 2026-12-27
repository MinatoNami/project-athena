from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")

STARTUP_HOOK = "startup-hook"
SCAN_KIND_TO_FINDING_KIND = {
    "secret": "secret",
    "misconfiguration": "misconfiguration",
    STARTUP_HOOK: "misconfiguration",
    "malicious_package": "malicious_package",
    "ai-asset": "ai_asset",
    "ai-asset-scan": "ai_asset",
    "supply-chain": "misconfiguration",
}


@dataclass(frozen=True)
class CodeObservation:
    kind: str
    rule_id: str
    title: str
    severity: str
    path: str
    line: int | None
    fingerprint: str
    detail: dict[str, Any] = field(default_factory=dict)


def normalise_severity(value: Any, *, default: str = "medium") -> str:
    word = str(value or "").strip().lower()
    word = {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "informational": "info",
        "moderate": "medium",
        "none": "info",
    }.get(word, word)
    return word if word in SEVERITIES else default


def finding_kind_for(obs: CodeObservation) -> str:
    if obs.kind == STARTUP_HOOK and obs.detail.get("known_bad"):
        return "malicious_package"
    if obs.kind in SCAN_KIND_TO_FINDING_KIND:
        return SCAN_KIND_TO_FINDING_KIND[obs.kind]
    from athena.findings.kinds import RECORDABLE_KINDS

    if obs.kind in RECORDABLE_KINDS:
        return obs.kind
    raise ValueError(f"No finding kind for code observations of kind {obs.kind!r}")


def finding_severity(value: Any) -> str:
    word = normalise_severity(value)
    return "informational" if word == "info" else word
