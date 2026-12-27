"""Installed software, one row per program, for the people who only need to know what to update."""

from __future__ import annotations

from collections import Counter, defaultdict
from functools import cmp_to_key
from typing import Any

from sqlalchemy import Integer, and_, case, func, select, tuple_
from sqlalchemy.orm import Session

from athena.db.models import (
    Asset,
    AssetComponent,
    Component,
    Finding,
    IntelSource,
    Vulnerability,
)
from athena.findings.query import (
    _BAND_RANK,
    _SEVERITY_RANK,
    FindingQuery,
    _base,
    _is_new,
    _suppressed_exists,
)
from athena.intel.authority import is_distro_ecosystem
from athena.intel.osv import DISTRO_OF, ECOSYSTEM_MAP
from athena.versions.compare import UncomparableVersions, UnknownEcosystem, compare

STATUSES = ("needs_update", "no_fix", "set_aside", "clear", "not_checked")
LEVELS = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unrated"}
DEFAULT_PROGRAMS = 50

# A finding assessed as informational still counts as low: it was looked at, not left unrated.
_LEVEL = case(
    (Finding.risk_band.is_not(None), func.greatest(_BAND_RANK, 1)), else_=_SEVERITY_RANK
)


def _covered(session: Session) -> tuple[set[str], set[tuple[str, str]]]:
    """Ecosystems, and (ecosystem, distro) pairs, whose own feed has been read at least once."""
    names = session.execute(
        select(IntelSource.name).where(IntelSource.last_success_at.is_not(None))
    ).scalars()
    languages: set[str] = set()
    distros: set[tuple[str, str]] = set()
    for name in names:
        kind, _, feed = name.partition(":")
        ecosystem = ECOSYSTEM_MAP.get(feed) if kind == "osv" else None
        if ecosystem is None:
            continue
        if is_distro_ecosystem(ecosystem):
            distros.add((ecosystem, DISTRO_OF.get(feed, feed)))
        else:
            languages.add(ecosystem)
    return languages, distros


def _highest(ecosystem: str, versions: set[str]) -> str | None:
    try:
        return max(versions, key=cmp_to_key(lambda a, b: compare(ecosystem, a, b)))
    except (UnknownEcosystem, UncomparableVersions, ValueError):
        return None


def _problems(session: Session) -> dict[tuple[str, str], list[Any]]:
    everything = FindingQuery(include_no_fix=True, include_suppressed=True, include_baseline=True)
    shown = and_(~_suppressed_exists(), _is_new())
    rows = session.execute(
        _base(everything)
        .where(Asset.tombstoned_at.is_(None))
        .join(Component, Component.id == Finding.component_id)
        .with_only_columns(
            Component.ecosystem,
            Component.name,
            Finding.group_key,
            func.max(_LEVEL).label("level"),
            func.max(func.cast(Vulnerability.kev, Integer)).label("kev"),
            func.max(func.cast(Vulnerability.malicious, Integer)).label("malicious"),
            func.max(case((shown, 1), else_=0)).label("shown"),
            func.array_agg(func.distinct(Finding.fixed_version)).label("fixes"),
        )
        .group_by(Component.ecosystem, Component.name, Finding.group_key)
    ).all()
    out: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for row in rows:
        out[(row.ecosystem, row.name)].append(row)
    return out


def _installed(session: Session, keys: list[tuple[str, str]]) -> dict[tuple[str, str], Any]:
    if not keys:
        return {}
    rows = session.execute(
        select(
            Component.ecosystem,
            Component.name,
            func.array_agg(func.distinct(Component.version)).label("versions"),
            func.count(func.distinct(Asset.id)).label("devices"),
        )
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .join(Asset, Asset.id == AssetComponent.asset_id)
        .where(
            Asset.tombstoned_at.is_(None),
            tuple_(Component.ecosystem, Component.name).in_(keys),
        )
        .group_by(Component.ecosystem, Component.name)
    ).all()
    return {(r.ecosystem, r.name): r for r in rows}


def software(session: Session, *, limit: int = DEFAULT_PROGRAMS) -> dict[str, Any]:
    languages, distros = _covered(session)
    distro = Asset.attributes["distro"].astext
    release = Asset.attributes["distro_release"].astext
    checked: dict[tuple[str, str], bool] = {}
    for ecosystem, name, on, known_release in session.execute(
        select(
            Component.ecosystem, Component.name, func.lower(distro),
            func.bool_and(release.is_not(None)),
        )
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .join(Asset, Asset.id == AssetComponent.asset_id)
        .where(Asset.tombstoned_at.is_(None))
        .group_by(Component.ecosystem, Component.name, func.lower(distro))
    ):
        covered = (
            bool(known_release) and (ecosystem, on) in distros
            if is_distro_ecosystem(ecosystem)
            else ecosystem in languages
        )
        key = (ecosystem, name)
        # Unchecked on one device is unchecked: the other device's answer does not cover it.
        checked[key] = checked.get(key, True) and covered

    problems = _problems(session)
    counts = dict.fromkeys(STATUSES, 0)
    levels = dict.fromkeys(LEVELS.values(), 0)
    unchecked: Counter[str] = Counter()
    seen: dict[str, Any] = {}
    listed: list[dict[str, Any]] = []

    for key in checked.keys() | problems.keys():
        ecosystem, name = key
        found = problems.get(key, [])
        rows = [r for r in found if r.shown]
        if not rows:
            status = (
                "set_aside" if found else "clear" if checked.get(key) else "not_checked"
            )
            counts[status] += 1
            if status == "not_checked":
                unchecked[ecosystem] += 1
            continue

        fixes = [{v for v in r.fixes if v} for r in rows]
        malicious = any(r.malicious for r in rows)
        status = "needs_update" if malicious or any(fixes) else "no_fix"
        counts[status] += 1
        by_level = dict.fromkeys(LEVELS.values(), 0)
        for r in rows:
            by_level[LEVELS[r.level]] += 1
            seen[r.group_key] = max(seen.get(r.group_key, (0, 0)), (r.level, r.kev))
        listed.append({
            "ecosystem": ecosystem,
            "name": name,
            "status": status,
            "malicious": malicious,
            "problems": len(rows),
            "levels": by_level,
            "known_exploited": sum(1 for r in rows if r.kev),
            "without_fix": sum(1 for f in fixes if not f),
            # A distribution's fixed version depends on its release, so no single one is right.
            "update_to": (
                None
                if malicious or is_distro_ecosystem(ecosystem)
                else _highest(ecosystem, set().union(*fixes))
            ),
            "_order": (
                not malicious, -max(r.kev for r in rows), -max(r.level for r in rows),
                -len(rows), name, ecosystem,
            ),
        })

    for level, _ in seen.values():
        levels[LEVELS[level]] += 1

    listed.sort(key=lambda p: p.pop("_order"))
    top = listed[:limit]
    where = _installed(session, [(p["ecosystem"], p["name"]) for p in top])
    for p in top:
        row = where.get((p["ecosystem"], p["name"]))
        p["versions"] = sorted(row.versions) if row else []
        p["devices"] = row.devices if row else 0

    return {
        "total": sum(counts.values()),
        "counts": counts,
        "problems": len(seen),
        "levels": levels,
        "known_exploited": sum(1 for _, kev in seen.values() if kev),
        "malicious": sum(1 for p in listed if p["malicious"]),
        "not_checked": [
            {"ecosystem": e, "programs": n} for e, n in unchecked.most_common()
        ],
        "programs": top,
        "programs_total": len(listed),
    }
