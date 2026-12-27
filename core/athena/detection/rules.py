from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from importlib import resources

from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from athena.db.models import DETECTION_RULE_STATUSES, DetectionRule, DetectionRuleVersion
from athena.detection.pipeline import CATEGORIES
from athena.intel import attack

RULES_PACKAGE = "athena.detection"
RULES_DIRECTORY = "rules"
SYNC_LOCK_KEY = 0x0A7E_DE7C
SYNC_ACTOR = "system:detection-sync"
TECHNIQUE_TAG = re.compile(r"^t\d{4}(?:\.\d{3})?$")
LEVELS = ("informational", "low", "medium", "high", "critical")
TEST_STATUSES = frozenset({"experimental", "unsupported"})
RETIRED_STATUSES = frozenset({"deprecated"})


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class RuleSource:
    id: uuid.UUID
    title: str
    yaml: str
    content_hash: str
    attack_ids: tuple[str, ...]
    level: str
    sigma_status: str | None
    logsource: dict[str, str]
    source_path: str

    @property
    def initial_status(self) -> str:
        if self.sigma_status in RETIRED_STATUSES:
            return "disabled"
        if self.sigma_status in TEST_STATUSES:
            return "test"
        return "enabled"


def content_hash(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def attack_ids_of(rule: SigmaRule) -> tuple[str, ...]:
    ids = [
        tag.name.upper()
        for tag in rule.tags
        if tag.namespace == "attack" and TECHNIQUE_TAG.match(tag.name)
    ]
    return tuple(dict.fromkeys(ids))


def parse_rule(body: str, source_path: str) -> RuleSource:
    try:
        collection = SigmaCollection.from_yaml(body)
    except Exception as exc:
        raise RuleError(f"{source_path}: not a valid Sigma rule ({type(exc).__name__})") from exc
    if collection.errors:
        raise RuleError(f"{source_path}: {collection.errors[0]}")
    rules = [r for r in collection.rules if isinstance(r, SigmaRule)]
    if len(rules) != 1 or len(collection.rules) != 1:
        raise RuleError(f"{source_path}: a rule file holds exactly one Sigma rule")
    rule = rules[0]
    if rule.id is None:
        raise RuleError(f"{source_path}: a rule needs a stable id")
    if rule.logsource.category not in CATEGORIES:
        raise RuleError(
            f"{source_path}: log source category must be one of {', '.join(CATEGORIES)}"
        )
    level = rule.level.name.lower() if rule.level is not None else "medium"
    if level not in LEVELS:
        raise RuleError(f"{source_path}: unknown level {level!r}")
    ids = attack_ids_of(rule)
    if not ids:
        raise RuleError(f"{source_path}: a rule needs at least one ATT&CK technique tag")
    validation = attack.validate(ids)
    if not validation.ok:
        bad = [*validation.unknown, *validation.retired]
        raise RuleError(f"{source_path}: ATT&CK ids not in the catalogue: {', '.join(bad)}")
    logsource = {
        k: v
        for k, v in {
            "category": rule.logsource.category,
            "product": rule.logsource.product,
            "service": rule.logsource.service,
        }.items()
        if v
    }
    return RuleSource(
        id=rule.id,
        title=rule.title,
        yaml=body,
        content_hash=content_hash(body),
        attack_ids=validation.valid,
        level=level,
        sigma_status=rule.status.name.lower() if rule.status is not None else None,
        logsource=logsource,
        source_path=source_path,
    )


@cache
def bundled_rules() -> tuple[RuleSource, ...]:
    root = resources.files(RULES_PACKAGE).joinpath(RULES_DIRECTORY)
    found: dict[uuid.UUID, RuleSource] = {}
    for entry in sorted(root.iterdir(), key=lambda e: e.name):
        if not entry.name.endswith((".yml", ".yaml")):
            continue
        parsed = parse_rule(entry.read_text(encoding="utf-8"), f"{RULES_DIRECTORY}/{entry.name}")
        if parsed.id in found:
            raise RuleError(f"{parsed.source_path}: duplicate rule id {parsed.id}")
        found[parsed.id] = parsed
    return tuple(found.values())


def bundle_hash(sources: tuple[RuleSource, ...]) -> str:
    joined = "\n".join(f"{s.id}:{s.content_hash}" for s in sorted(sources, key=lambda s: str(s.id)))
    return content_hash(joined)


@dataclass
class SyncResult:
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    retired: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "created": self.created,
            "updated": self.updated,
            "unchanged": self.unchanged,
            "retired": self.retired,
        }


def sync_rules(
    session: Session,
    sources: tuple[RuleSource, ...] | None = None,
    *,
    now: datetime | None = None,
) -> SyncResult:
    from athena.audit import record

    sources = bundled_rules() if sources is None else sources
    moment = now or datetime.now(UTC)
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": SYNC_LOCK_KEY})
    existing = {
        row.id: row for row in session.execute(select(DetectionRule).with_for_update()).scalars()
    }
    result = SyncResult()
    seen: set[uuid.UUID] = set()
    for source in sources:
        seen.add(source.id)
        row = existing.get(source.id)
        if row is None:
            row = DetectionRule(
                id=source.id,
                title=source.title,
                version=1,
                yaml=source.yaml,
                content_hash=source.content_hash,
                attack_ids=list(source.attack_ids),
                level=source.level,
                status=source.initial_status,
                logsource=source.logsource,
                source_path=source.source_path,
                status_changed_at=moment,
                created_at=moment,
                updated_at=moment,
            )
            session.add(row)
            session.flush()
            _version(session, row, moment)
            result.created += 1
            record(
                session,
                actor=SYNC_ACTOR,
                action="DETECTION_RULE_ADDED",
                subject=f"detection_rule:{row.id}",
                detail={"version": 1, "content_hash": row.content_hash, "status": row.status},
            )
            continue
        if row.content_hash == source.content_hash and row.retired_at is None:
            result.unchanged += 1
            continue
        changed = row.content_hash != source.content_hash
        row.title = source.title
        row.yaml = source.yaml
        row.attack_ids = list(source.attack_ids)
        row.level = source.level
        row.logsource = source.logsource
        row.source_path = source.source_path
        row.retired_at = None
        row.updated_at = moment
        if changed:
            row.version += 1
            row.content_hash = source.content_hash
            _version(session, row, moment)
        if row.status_set_by is None:
            row.status = source.initial_status
        result.updated += 1
        record(
            session,
            actor=SYNC_ACTOR,
            action="DETECTION_RULE_UPDATED",
            subject=f"detection_rule:{row.id}",
            detail={"version": row.version, "content_hash": row.content_hash},
        )
    for rule_id, row in existing.items():
        if rule_id in seen or row.retired_at is not None:
            continue
        row.retired_at = moment
        row.updated_at = moment
        result.retired += 1
        record(
            session,
            actor=SYNC_ACTOR,
            action="DETECTION_RULE_RETIRED",
            subject=f"detection_rule:{row.id}",
            detail={"version": row.version},
        )
    session.flush()
    return result


def _version(session: Session, row: DetectionRule, moment: datetime) -> None:
    session.add(
        DetectionRuleVersion(
            rule_id=row.id,
            version=row.version,
            yaml=row.yaml,
            content_hash=row.content_hash,
            attack_ids=list(row.attack_ids),
            synced_at=moment,
        )
    )
    session.flush()


def set_status(session: Session, rule_id: uuid.UUID, status: str, *, actor: str) -> DetectionRule:
    from athena.audit import record

    if status not in DETECTION_RULE_STATUSES:
        raise RuleError(f"status must be one of {', '.join(DETECTION_RULE_STATUSES)}")
    row = session.execute(
        select(DetectionRule).where(DetectionRule.id == rule_id).with_for_update()
    ).scalar_one_or_none()
    if row is None:
        raise LookupError("no such detection rule")
    previous = row.status
    now = datetime.now(UTC)
    row.status = status
    row.status_set_by = actor
    row.status_changed_at = now
    row.updated_at = now
    record(
        session,
        actor=actor,
        action="DETECTION_RULE_STATUS_SET",
        subject=f"detection_rule:{row.id}",
        detail={"from": previous, "to": status, "version": row.version},
    )
    return row


def active_rules(session: Session) -> list[DetectionRule]:
    return list(
        session.execute(
            select(DetectionRule)
            .where(
                DetectionRule.status.in_(("enabled", "test")), DetectionRule.retired_at.is_(None)
            )
            .order_by(DetectionRule.id)
        ).scalars()
    )
