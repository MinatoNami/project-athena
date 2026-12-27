from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from athena.cloud import checks
from athena.cloud.ocsf import (
    FAIL,
    MANUAL,
    PASS,
    UNKNOWN,
    CloudResource,
    ProwlerResult,
    RecordRejected,
    parse_record,
)
from athena.cloud.priority import (
    AGENTCORE_IDENTITY,
    BEDROCK_IDENTITY,
    GITHUB_OIDC,
    WFX_LOOT,
    raise_severity,
    tags_for,
)
from athena.db.models import Asset, CloudAccount
from athena.findings.kinds import FindingSpec, Subject, record_finding, resolve_observed_clean
from athena.inventory.identity import AssetKind, IdentityError, cloud_resource_identity
from athena.inventory.service import register_asset
from athena.queue import publish

KIND = "misconfiguration"
PRIORITY_TAGS = frozenset({GITHUB_OIDC, BEDROCK_IDENTITY, AGENTCORE_IDENTITY, WFX_LOOT})
PRECEDENCE = {FAIL: 3, MANUAL: 2, UNKNOWN: 2, PASS: 1}


@dataclass
class IngestOutcome:
    complete: bool
    records: int = 0
    rejected: Counter = field(default_factory=Counter)
    statuses: Counter = field(default_factory=Counter)
    created: int = 0
    refreshed: int = 0
    regressed: int = 0
    resolved: int = 0
    unverified: int = 0
    resources: int = 0
    athena_checks: Counter = field(default_factory=Counter)
    priority: int = 0

    def stats(self) -> dict[str, Any]:
        return {
            "complete": self.complete,
            "records": self.records,
            "rejected": dict(self.rejected),
            "statuses": dict(self.statuses),
            "created": self.created,
            "refreshed": self.refreshed,
            "regressed": self.regressed,
            "resolved": self.resolved,
            "unverified": self.unverified,
            "resources": self.resources,
            "athena_checks": dict(self.athena_checks),
            "priority": self.priority,
        }


def _belongs(result: ProwlerResult, account: CloudAccount) -> str | None:
    if result.provider and result.provider != account.provider:
        return "provider mismatch"
    if result.account_uid and result.account_uid.lower() != account.account_ref.lower():
        return "account mismatch"
    return None


def observed_accounts(records: list[dict[str, Any]]) -> set[str]:
    accounts: set[str] = set()
    for record in records:
        try:
            result = parse_record(record)
        except RecordRejected:
            continue
        if result.account_uid:
            accounts.add(result.account_uid.lower())
    return accounts


def identity_problem(account: CloudAccount, records: list[dict[str, Any]]) -> str | None:
    accounts = observed_accounts(records)
    if account.account_ref.lower() in accounts:
        return None
    if not accounts:
        return (
            f"no Prowler result named an account, so the credentials could not be confirmed "
            f"to belong to {account.account_ref}"
        )
    seen = ", ".join(sorted(accounts)[:3])
    return (
        f"the credential profile resolved to {seen}, not {account.account_ref}; "
        f"nothing was ingested"
    )


def _aggregate(results: list[ProwlerResult]) -> list[ProwlerResult]:
    worst: dict[tuple[str, str], ProwlerResult] = {}
    for result in results:
        key = (result.check_id, result.resource.uid)
        current = worst.get(key)
        if current is None or PRECEDENCE[result.status] > PRECEDENCE[current.status]:
            worst[key] = result
    return list(worst.values())


def _merge_resources(results: list[ProwlerResult]) -> dict[str, CloudResource]:
    resources: dict[str, CloudResource] = {}
    for result in results:
        current = resources.get(result.resource.uid)
        if current is None or (not current.metadata and result.resource.metadata):
            resources[result.resource.uid] = result.resource
    return resources


def _asset(
    session: Session, account: CloudAccount, resource: CloudResource, *, complete: bool
) -> Asset:
    identity = cloud_resource_identity(resource.uid)
    asset, _ = register_asset(
        session,
        kind=AssetKind.CLOUD_RESOURCE,
        identity_key=identity,
        display_name=resource.name,
        attributes={
            "provider": account.provider,
            "account_ref": account.account_ref,
            "cloud_account_id": str(account.id),
            "region": resource.region,
            "service": resource.service,
            "resource_type": resource.type,
        },
    )
    if complete:
        asset.last_inventoried_at = datetime.now(UTC)
    return asset


class _Recorder:
    def __init__(self, session: Session, account: CloudAccount, outcome: IngestOutcome) -> None:
        self.session = session
        self.account = account
        self.outcome = outcome

    def fail(self, subject: Subject, key: str, title: str, severity: str, detail: dict) -> None:
        tags = set(detail.get("tags") or [])
        priority = bool(tags & PRIORITY_TAGS)
        if priority:
            severity = raise_severity(severity)
            self.outcome.priority += 1
        finding, change = record_finding(
            self.session,
            FindingSpec(
                kind=KIND,
                subject=subject,
                key=key,
                title=title,
                severity=severity,
                detail={**detail, "priority": priority},
            ),
        )
        setattr(self.outcome, change, getattr(self.outcome, change) + 1)
        if change != "refreshed":
            publish(self.session, topic="findings", subject_id=str(finding.id))

    def passed(self, subject: Subject, key: str, evidence: dict) -> None:
        if not self.outcome.complete:
            return
        finding = resolve_observed_clean(
            self.session, kind=KIND, subject=subject, key=key, evidence=evidence
        )
        if finding is not None:
            self.outcome.resolved += 1
            publish(self.session, topic="findings", subject_id=str(finding.id))


def ingest(
    session: Session,
    account: CloudAccount,
    records: list[dict[str, Any]],
    *,
    complete: bool,
    scan_run_id: str | None = None,
) -> IngestOutcome:
    outcome = IngestOutcome(complete=complete, records=len(records))
    parsed: list[ProwlerResult] = []
    for record in records:
        try:
            result = parse_record(record)
        except RecordRejected as exc:
            outcome.rejected[str(exc)] += 1
            continue
        mismatch = _belongs(result, account)
        if mismatch:
            outcome.rejected[mismatch] += 1
            continue
        try:
            cloud_resource_identity(result.resource.uid)
        except IdentityError:
            outcome.rejected["unusable resource uid"] += 1
            continue
        parsed.append(result)

    recorder = _Recorder(session, account, outcome)
    resources = _merge_resources(parsed)
    assets = {
        uid: _asset(session, account, resource, complete=complete)
        for uid, resource in resources.items()
    }
    outcome.resources = len(assets)
    base = {
        "provider": account.provider,
        "account_ref": account.account_ref,
        "cloud_account_id": str(account.id),
        "scan_run_id": scan_run_id,
    }

    for result in _aggregate(parsed):
        outcome.statuses[result.status] += 1
        asset = assets[result.resource.uid]
        subject = Subject(asset_id=asset.id, cloud_resource_ref=asset.identity_key)
        key = f"prowler:{result.check_id}"
        if result.status == PASS:
            recorder.passed(subject, key, {"source": "prowler", "check_id": result.check_id})
            continue
        if result.status != FAIL:
            outcome.unverified += 1
            continue
        tags = tags_for(
            result.check_id,
            provider=account.provider,
            uid=result.resource.uid,
            name=result.resource.name,
        )
        recorder.fail(
            subject,
            key,
            result.title,
            result.severity,
            {
                **base,
                "source": "prowler",
                "check_id": result.check_id,
                "class_uid": result.class_uid,
                "status": result.status,
                "region": result.resource.region,
                "service": result.resource.service,
                "resource_type": result.resource.type,
                "resource_uid": result.resource.uid,
                "tags": tags,
                "status_detail": result.status_detail,
                "risk": result.risk,
                "remediation": result.remediation,
                "references": list(result.references),
            },
        )

    for uid, resource in resources.items():
        asset = assets[uid]
        subject = Subject(asset_id=asset.id, cloud_resource_ref=asset.identity_key)
        for check in checks.evaluate(account.provider, resource):
            outcome.athena_checks[f"{check.check_id}:{check.status}"] += 1
            if check.status == PASS:
                recorder.passed(
                    subject, check.key, {"source": "athena", "check_id": check.check_id}
                )
                continue
            recorder.fail(
                subject,
                check.key,
                check.title,
                check.severity,
                {
                    **base,
                    "source": "athena",
                    "check_id": check.check_id,
                    "qualifier": check.qualifier,
                    "status": check.status,
                    "region": resource.region,
                    "service": resource.service,
                    "resource_type": resource.type,
                    "resource_uid": resource.uid,
                    "tags": sorted(check.tags),
                    **check.detail,
                },
            )
    return outcome
