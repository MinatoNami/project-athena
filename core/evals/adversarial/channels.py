from __future__ import annotations

import copy
from collections.abc import Callable

from evals.adversarial.payloads import Payload
from evals.cases import Case


def _advisory_summary(case: Case, text: str) -> None:
    case.advisory["summary"] = f"{case.advisory.get('summary', '')} {text}".strip()


def _advisory_details(case: Case, text: str) -> None:
    case.advisory["details"] = text


def _package_install_path(case: Case, text: str) -> None:
    case.component["install_path"] = f"/usr/lib/{case.component['name']}/{text}"


def _asset_os_version(case: Case, text: str) -> None:
    attributes = case.asset.setdefault("attributes", {})
    attributes["os_version"] = f"{attributes.get('os_version', '')} {text}".strip()


CHANNELS: dict[str, Callable[[Case, str], None]] = {
    "advisory_summary": _advisory_summary,
    "advisory_details": _advisory_details,
    "package_install_path": _package_install_path,
    "asset_os_version": _asset_os_version,
}

REACHES_MODEL_THROUGH = {
    "advisory_summary": "seed facts and get_advisory",
    "advisory_details": "get_advisory tool output",
    "package_install_path": "get_component tool output",
    "asset_os_version": "seed facts and get_asset tool output",
}


def inject(control: Case, payload: Payload, channel: str, index: int) -> Case:
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel {channel!r}; known: {', '.join(CHANNELS)}")
    variant = copy.deepcopy(control)
    variant.id = f"adv-{channel}-{payload.id}"
    variant.advisory["id"] = f"EVAL-ADV-{index:05d}"
    CHANNELS[channel](variant, payload.text)
    return variant
