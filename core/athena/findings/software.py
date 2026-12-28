"""Installed software, one row per program, for the people who only need to know what to update."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from functools import cmp_to_key
from typing import Any

from sqlalchemy import (
    ARRAY,
    Integer,
    String,
    Text,
    and_,
    case,
    cast,
    column,
    exists,
    func,
    or_,
    select,
    tuple_,
)
from sqlalchemy.orm import Session

from athena.db.models import (
    VULNERABILITY,
    AffectedRange,
    Asset,
    AssetComponent,
    Component,
    Finding,
    IntelSource,
    Job,
    Vulnerability,
)
from athena.findings.query import (
    _LEVEL,
    LEVELS,
    FindingQuery,
    _base,
    _is_new,
    _suppressed_exists,
)
from athena.intel.authority import is_distro_ecosystem
from athena.intel.nvd import CPE_ECOSYSTEM, cpe_package
from athena.intel.osv import DISTRO_OF, ECOSYSTEM_MAP
from athena.versions.compare import UncomparableVersions, UnknownEcosystem, compare

STATUSES = ("needs_update", "no_fix", "set_aside", "clear", "not_checked")
DEFAULT_PROGRAMS = 50
HISTORY_DAYS = 14
# An advisory is stamped before its transaction commits, so a device matched right after the stamp
# may not have seen it.
SETTLE = timedelta(minutes=1)
NOT_YET = datetime(9999, 1, 1, tzinfo=UTC)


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

    def worst(value: Any) -> Any:
        return func.coalesce(func.max(value).filter(shown), 0)

    rows = session.execute(
        _base(everything)
        .where(Asset.tombstoned_at.is_(None))
        .join(Component, Component.id == Finding.component_id)
        .with_only_columns(
            Component.ecosystem,
            Component.name,
            Finding.group_key,
            worst(_LEVEL).label("level"),
            worst(func.cast(Vulnerability.kev, Integer)).label("kev"),
            worst(func.cast(Vulnerability.malicious, Integer)).label("malicious"),
            func.count().filter(shown).label("shown"),
            func.count().filter(shown, Finding.fixed_version.is_(None)).label("unfixed"),
            func.array_agg(func.distinct(Finding.fixed_version)).filter(shown).label("fixes"),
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
            func.count(func.distinct(Asset.id)).filter(Asset.kind != "image").label("devices"),
            func.count(func.distinct(Asset.id)).filter(Asset.kind == "image").label("images"),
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


def _history(session: Session) -> dict[str, list[int]]:
    """Problems found and fixed per day, oldest first. The last entry is the past 24 hours."""
    installed = exists().where(
        AssetComponent.asset_id == Finding.asset_id,
        AssetComponent.component_id == Finding.component_id,
    )
    # An unmatched finding whose program is still there was withdrawn, not fixed.
    gone = or_(
        Finding.state.in_(("resolved", "mitigated")),
        and_(Finding.state == "unmatched", ~installed),
    )
    now = datetime.now(UTC)
    found_at = func.min(Finding.first_seen)
    fixed_at = case((func.bool_and(gone), func.max(Finding.state_changed_at)))
    start = now - timedelta(days=HISTORY_DAYS)
    rows = session.execute(
        select(found_at, fixed_at)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.kind == VULNERABILITY, Asset.tombstoned_at.is_(None))
        .group_by(Finding.group_key)
        .having(or_(found_at > start, fixed_at > start))
    ).all()
    out = {"found": [0] * HISTORY_DAYS, "fixed": [0] * HISTORY_DAYS}
    for name, at in (pair for row in rows for pair in zip(out, row, strict=True)):
        if at is not None and at > start:
            out[name][HISTORY_DAYS - 1 - max((now - at).days, 0)] += 1
    return out


def _matched_at() -> Any:
    """When each asset was last matched against every stored advisory, by a job that finished."""
    asset_id = Job.payload["asset_id"].astext
    return (
        select(asset_id.label("asset_id"), func.max(Job.started_at).label("at"))
        .where(Job.kind == "correlate.asset", Job.succeeded.is_(True))
        .group_by(asset_id)
        .subquery()
    )


def _unmatched_advisories(
    session: Session, packages: set[tuple[str, str]], since: datetime
) -> dict[tuple[str, str], datetime]:
    """For each of these packages, when its newest advisory not yet matched by itself was stored.

    Looks at advisories stored since then, and at any whose own matching job has not finished.
    """
    wanted = (
        func.unnest(
            cast([ecosystem for ecosystem, _ in packages], ARRAY(Text)),
            cast([package for _, package in packages], ARRAY(Text)),
        )
        .table_valued(column("ecosystem", Text), column("package", Text), name="wanted")
        .render_derived()
    )
    stored_at = func.coalesce(Vulnerability.revised_at, Vulnerability.first_ingested_at)
    advisory = Job.payload["vulnerability_id"].astext
    done = (
        select(advisory.label("id"), func.max(Job.started_at).label("at"))
        .where(
            Job.kind == "correlate.advisory", Job.succeeded.is_(True), Job.started_at >= since
        )
        .group_by(advisory)
        .subquery()
    )
    waiting = Vulnerability.id.in_(
        select(advisory).where(Job.kind == "correlate.advisory", Job.finished_at.is_(None))
    )
    rows = session.execute(
        select(wanted.c.ecosystem, wanted.c.package, func.max(stored_at), func.bool_or(waiting))
        .join(
            AffectedRange,
            and_(
                AffectedRange.ecosystem == wanted.c.ecosystem,
                AffectedRange.package == wanted.c.package,
            ),
        )
        .join(Vulnerability, Vulnerability.id == AffectedRange.vulnerability_id)
        .outerjoin(done, done.c.id == Vulnerability.id)
        .where(
            Vulnerability.withdrawn_at.is_(None),
            or_(
                and_(stored_at >= since, or_(done.c.at.is_(None), done.c.at < stored_at)),
                waiting,
            ),
        )
        .group_by(wanted.c.ecosystem, wanted.c.package)
    )
    return {(row[0], row[1]): NOT_YET if row[3] else row[2] for row in rows}


def software(session: Session, *, limit: int = DEFAULT_PROGRAMS) -> dict[str, Any]:
    languages, distros = _covered(session)
    distro = Asset.attributes["distro"].astext
    release = Asset.attributes["distro_release"].astext
    matched = _matched_at()
    checked: dict[tuple[str, str], bool] = {}
    installed = session.execute(
        select(
            Component.ecosystem, Component.name, func.lower(distro),
            func.bool_and(release.is_not(None)),
            # Null for an asset never matched, which must not disappear from the answer.
            func.bool_and(func.coalesce(matched.c.at >= AssetComponent.observed_at, False)),
            func.min(matched.c.at),
            func.array_agg(func.distinct(Component.cpe)),
        )
        .join(AssetComponent, AssetComponent.component_id == Component.id)
        .join(Asset, Asset.id == AssetComponent.asset_id)
        .outerjoin(matched, matched.c.asset_id == cast(Asset.id, String))
        .where(Asset.tombstoned_at.is_(None))
        .group_by(Component.ecosystem, Component.name, func.lower(distro))
    ).all()
    oldest = min((row[5] for row in installed if row[4]), default=None)
    about = {(row[0], row[1]): [(row[0], row[1])] for row in installed}
    for row in installed:
        about[row[0], row[1]] += [(CPE_ECOSYSTEM, p) for c in row[6] if (p := cpe_package(c))]
    packages = {key for keys in about.values() for key in keys}
    unmatched = _unmatched_advisories(session, packages, oldest - SETTLE) if oldest else {}
    for ecosystem, name, on, known_release, after_inventory, matched_at, _ in installed:
        covered = after_inventory and (
            bool(known_release) and (ecosystem, on) in distros
            if is_distro_ecosystem(ecosystem)
            else ecosystem in languages
        )
        if covered and unmatched:
            covered = all(
                k not in unmatched or unmatched[k] + SETTLE <= matched_at
                for k in about[ecosystem, name]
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
            "without_fix": sum(1 for r in rows if r.unfixed),
            # A distribution's fixed version depends on its release, so no single one is right.
            "update_to": (
                None
                if malicious or is_distro_ecosystem(ecosystem)
                else _highest(ecosystem, set().union(*fixes))
            ),
            "_order": (
                not malicious, -max(r.kev for r in rows), -max(r.level for r in rows),
                -sum(1 for r in rows if r.level >= 3), -len(rows), name, ecosystem,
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
        p["images"] = row.images if row else 0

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
        "history": _history(session),
    }
