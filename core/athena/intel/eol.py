from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.db.models import Asset, Finding
from athena.findings.kinds import (
    CLOSED_STATES,
    FindingSpec,
    Subject,
    record_finding,
    resolve_absent,
)

SOURCE = "eol"
KIND = "exposure"
KEY_PREFIX = "eol:"
API_URL = "https://endoflife.date/api/v1/products/{product}"
PRODUCT_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")
WARNING_DAYS = 90
TARGET_KINDS = ("host", "image")

PRODUCTS = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "alpine": "alpine-linux",
    "rhel": "rhel",
    "rocky": "rocky-linux",
    "almalinux": "almalinux",
    "centos": "centos",
    "fedora": "fedora",
    "amzn": "amazon-linux",
    "ol": "oracle-linux",
    "sles": "sles",
    "opensuse-leap": "opensuse",
}

EOL = "eol"
APPROACHING = "approaching"
SUPPORTED = "supported"
UNKNOWN = "unknown"


class EolError(ValueError):
    pass


@dataclass(frozen=True)
class Cycle:
    name: str
    label: str
    eol_from: date | None
    is_eol: bool
    extended_until: date | None = None


@dataclass(frozen=True)
class Evaluation:
    state: str
    distro: str | None
    release: str | None
    product: str | None = None
    cycle: Cycle | None = None
    reason: str = ""


def _date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def parse_product(body: Any) -> dict[str, Cycle]:
    result = body.get("result") if isinstance(body, dict) else None
    releases = result.get("releases") if isinstance(result, dict) else None
    if not isinstance(releases, list):
        raise EolError("not an endoflife.date product")
    cycles = {}
    for release in releases:
        if not isinstance(release, dict):
            continue
        name = release.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        name = name.strip()
        label = release.get("label")
        cycles[name] = Cycle(
            name=name,
            label=label.strip() if isinstance(label, str) and label.strip() else name,
            eol_from=_date(release.get("eolFrom")),
            is_eol=release.get("isEol") is True,
            extended_until=_date(release.get("eoesFrom")),
        )
    if not cycles:
        raise EolError("the product lists no releases")
    return cycles


def match_cycle(cycles: dict[str, Cycle], release: str) -> Cycle | None:
    parts = release.strip().split(".")
    while parts:
        cycle = cycles.get(".".join(parts))
        if cycle is not None:
            return cycle
        parts.pop()
    return None


def os_of(asset: Asset) -> tuple[str | None, str | None]:
    attributes = asset.attributes or {}
    if asset.kind == "image":
        image_os = attributes.get("image_os")
        attributes = image_os if isinstance(image_os, dict) else {}
        distro, release = attributes.get("id"), attributes.get("version_id")
    else:
        distro, release = attributes.get("distro"), attributes.get("distro_release")
    distro = distro.strip().lower() if isinstance(distro, str) and distro.strip() else None
    release = release.strip() if isinstance(release, str) and release.strip() else None
    return distro, release


def product_for(distro: str | None) -> str | None:
    return PRODUCTS.get(distro or "")


def evaluate(
    distro: str | None,
    release: str | None,
    products: dict[str, dict[str, Cycle] | None],
    today: date,
) -> Evaluation:
    if distro is None or release is None:
        return Evaluation(UNKNOWN, distro, release, reason="the OS release has not been observed")
    product = product_for(distro)
    if product is None:
        return Evaluation(UNKNOWN, distro, release, reason=f"no end-of-life source for {distro}")
    cycles = products.get(product)
    if cycles is None:
        return Evaluation(
            UNKNOWN, distro, release, product, reason=f"end-of-life data for {product} unavailable"
        )
    cycle = match_cycle(cycles, release)
    if cycle is None:
        return Evaluation(
            UNKNOWN, distro, release, product, reason=f"{product} lists no release {release}"
        )
    if cycle.is_eol or (cycle.eol_from is not None and cycle.eol_from <= today):
        return Evaluation(EOL, distro, release, product, cycle)
    if cycle.eol_from is not None and cycle.eol_from - today <= timedelta(days=WARNING_DAYS):
        return Evaluation(APPROACHING, distro, release, product, cycle)
    return Evaluation(SUPPORTED, distro, release, product, cycle)


def spec(subject: Subject, evaluation: Evaluation, today: date) -> FindingSpec:
    cycle = evaluation.cycle
    if cycle is None:
        raise ValueError("only a matched release cycle becomes a finding")
    when = cycle.eol_from.isoformat() if cycle.eol_from else None
    extended = cycle.extended_until is not None and cycle.extended_until > today
    if evaluation.state == EOL:
        title = f"{cycle.label} reached end of life" + (f" on {when}" if when else "")
        severity = "medium" if extended else "high"
    else:
        title = f"{cycle.label} reaches end of life on {when}"
        severity = "low"
    return FindingSpec(
        kind=KIND,
        subject=subject,
        key=f"{KEY_PREFIX}{evaluation.distro}:{cycle.name}",
        title=title,
        severity=severity,
        detail={
            "source": "endoflife.date",
            "state": evaluation.state,
            "product": evaluation.product,
            "cycle": cycle.name,
            "distro": evaluation.distro,
            "release": evaluation.release,
            "eol_from": when,
            "extended_support_until": (
                cycle.extended_until.isoformat() if cycle.extended_until else None
            ),
        },
    )


def _other_exposures(session: Session, asset_id: uuid.UUID) -> set[str]:
    return set(
        session.execute(
            select(Finding.fingerprint).where(
                Finding.kind == KIND,
                Finding.asset_id == asset_id,
                Finding.state.notin_(CLOSED_STATES),
                Finding.group_key.notlike(f"{KIND}:{KEY_PREFIX}%"),
            )
        ).scalars()
    )


def apply(session: Session, asset: Asset, evaluation: Evaluation, today: date) -> dict[str, int]:
    subject = Subject(asset_id=asset.id)
    changes = {"created": 0, "regressed": 0, "resolved": 0}
    if evaluation.state == UNKNOWN:
        return changes
    present = _other_exposures(session, asset.id)
    if evaluation.state in (EOL, APPROACHING):
        finding, outcome = record_finding(session, spec(subject, evaluation, today))
        present.add(finding.fingerprint)
        if outcome in changes:
            changes[outcome] += 1
    changes["resolved"] = resolve_absent(
        session, kind=KIND, subject=subject, present=present, complete=True
    )
    return changes


def targets(session: Session) -> list[Asset]:
    return list(
        session.execute(
            select(Asset)
            .where(Asset.kind.in_(TARGET_KINDS), Asset.tombstoned_at.is_(None))
            .order_by(Asset.id)
        ).scalars()
    )
