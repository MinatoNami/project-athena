from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SIGNAL_NAMES = [
    "component_present",
    "version_in_range",
    "service_running",
    "vulnerable_feature_enabled",
    "network_reachable",
    "authentication_required",
    "compensating_controls",
    "reachable_in_code",
    "untrusted_instructions",
    "indicator_match",
    "exploitation_events",
]

SYSTEM_SIGNALS = frozenset({"untrusted_instructions", "indicator_match", "exploitation_events"})

MODEL_SIGNAL_NAMES = [name for name in SIGNAL_NAMES if name not in SYSTEM_SIGNALS]

_SIGNAL_SCHEMA = {
    "type": "object",
    "properties": {
        "value": {
            "description": "true, false, or 'unknown' when it could not be determined",
            "anyOf": [{"type": "boolean"}, {"type": "string"}],
        },
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "evidence": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Names of the tools whose output supports this value",
        },
    },
    "required": ["value", "confidence", "evidence"],
    "additionalProperties": False,
}

VERDICT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "signals": {
            "type": "object",
            "properties": {name: _SIGNAL_SCHEMA for name in MODEL_SIGNAL_NAMES},
            "required": MODEL_SIGNAL_NAMES,
            "additionalProperties": False,
        },
        "verdict": {"type": "string", "enum": ["applicable", "not_applicable", "uncertain"]},
        "verdict_confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "rationale": {"type": "string"},
        "uncertainties": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["signals", "verdict", "verdict_confidence", "rationale", "uncertainties"],
    "additionalProperties": False,
}

GROUNDING_THRESHOLD = 0.5

MECHANISM_SIGNALS = frozenset({
    "vulnerable_feature_enabled",
    "reachable_in_code",
    "authentication_required",
})

ABSENCE_SOURCES: dict[str, frozenset[str]] = {
    "component_present": frozenset({"get_component"}),
    "version_in_range": frozenset({"get_component", "get_advisory"}),
    "vulnerable_feature_enabled": frozenset(
        {
            "get_component",
            "evidence:process_loaded_libraries",
            "evidence:listening_sockets_by_process",
            "evidence:running_process_binaries",
            "evidence:non_vendor_systemd_units",
            "evidence:loaded_kernel_modules",
            "evidence:setuid_binaries",
        }
    ),
}

DISMISSING: dict[str, Any] = {
    "component_present": (False,),
    "version_in_range": (False,),
    "vulnerable_feature_enabled": (False,),
    "compensating_controls": (True,),
}


@dataclass
class Signal:
    value: Any
    confidence: float
    evidence: list[str] = field(default_factory=list)
    downgraded: bool = False


@dataclass
class Verdict:
    signals: dict[str, Signal]
    verdict: str
    verdict_confidence: float
    rationale: str
    uncertainties: list[str] = field(default_factory=list)
    corrections: list[str] = field(default_factory=list)

    def signal_value(self, name: str) -> Any:
        signal = self.signals.get(name)
        return None if signal is None else signal.value


class MalformedVerdict(ValueError):
    pass


def parse_verdict(
    payload: dict[str, Any],
    *,
    tools_called: set[str],
    established: dict[str, Any] | None = None,
    advisory_describes_flaw: bool = True,
    incomplete_evidence: frozenset[str] = frozenset(),
) -> Verdict:
    established = established or {}
    if not isinstance(payload, dict):
        raise MalformedVerdict("Verdict was not an object")

    verdict = payload.get("verdict")
    if verdict not in ("applicable", "not_applicable", "uncertain"):
        raise MalformedVerdict(f"Unknown verdict {verdict!r}")

    corrections: list[str] = []
    signals: dict[str, Signal] = {}

    for name in SIGNAL_NAMES:
        if name in SYSTEM_SIGNALS:
            signals[name] = _system_signal(established, name)
            continue
        raw = (payload.get("signals") or {}).get(name) or {}
        try:
            confidence = float(raw.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0
        confidence = max(0.0, min(confidence, 1.0))
        cited = [e for e in (raw.get("evidence") or []) if isinstance(e, str)]
        value = raw.get("value", "unknown")

        if name in established:
            fact = established[name]
            if value != fact:
                corrections.append(
                    f"{name}: model said {value!r}, but this is not its question to "
                    f"answer — the system determined {fact!r}"
                )
            signals[name] = Signal(
                value=fact, confidence=1.0, evidence=["system of record"],
                downgraded=value != fact,
            )
            continue

        if name in MECHANISM_SIGNALS and not advisory_describes_flaw and value != "unknown":
            corrections.append(
                f"{name}: the advisory carries no rating, weakness class or detail, so "
                "nothing available describes how this flaw works — downgraded to unknown"
            )
            signals[name] = Signal(value="unknown", confidence=0.0, evidence=[],
                                   downgraded=True)
            continue

        uncited = [c for c in cited if c not in tools_called]
        if uncited:
            corrections.append(
                f"{name}: cited {', '.join(uncited)}, which was never called — "
                "downgraded to unknown"
            )
            value, confidence, cited = "unknown", 0.0, []
        elif confidence > GROUNDING_THRESHOLD and not cited:
            corrections.append(
                f"{name}: asserted at {confidence:.2f} with no supporting tool output — "
                "downgraded to unknown"
            )
            value, confidence = "unknown", 0.0

        signals[name] = Signal(
            value=value, confidence=confidence, evidence=cited,
            downgraded=bool(uncited) or (confidence == 0.0 and raw.get("confidence", 0)),
        )

    try:
        verdict_confidence = max(0.0, min(float(payload.get("verdict_confidence", 0.0)), 1.0))
    except (TypeError, ValueError):
        verdict_confidence = 0.0

    uncertainties = [str(u)[:500] for u in (payload.get("uncertainties") or [])][:10]

    if len(corrections) >= len(MODEL_SIGNAL_NAMES) / 2 and verdict != "uncertain":
        corrections.append(
            f"{len(corrections)} of {len(MODEL_SIGNAL_NAMES)} signals were unfounded — "
            "verdict forced to uncertain"
        )
        verdict, verdict_confidence = "uncertain", min(verdict_confidence, 0.3)

    if verdict == "not_applicable" and not _supports_dismissal(signals, incomplete_evidence):
        corrections.append(
            "verdict was not_applicable, but no signal survived that establishes it — "
            "forced to uncertain"
        )
        verdict, verdict_confidence = "uncertain", min(verdict_confidence, 0.3)
        uncertainties.append(
            "Nothing available established that this does not apply; it was neither "
            "confirmed nor ruled out."
        )

    return Verdict(
        signals=signals,
        verdict=verdict,
        verdict_confidence=verdict_confidence,
        rationale=str(payload.get("rationale") or "")[:4000],
        uncertainties=uncertainties[:10],
        corrections=corrections,
    )


def _system_signal(established: dict[str, Any], name: str) -> Signal:
    if established.get(name, "unknown") == "unknown":
        return Signal(value="unknown", confidence=0.0, evidence=[])
    return Signal(value=established[name], confidence=1.0, evidence=["system of record"])


def _supports_dismissal(
    signals: dict[str, Signal], incomplete_evidence: frozenset[str] = frozenset()
) -> bool:
    def supported(name: str, signal: Signal) -> bool:
        if name not in ABSENCE_SOURCES:
            return bool(signal.evidence)
        cited = set(signal.evidence)
        return not cited & incomplete_evidence and bool(cited & ABSENCE_SOURCES[name])

    return any(
        (signal := signals.get(name)) is not None
        and signal.confidence > 0.0
        and signal.value in accepted
        and supported(name, signal)
        for name, accepted in DISMISSING.items()
    )
