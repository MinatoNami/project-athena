from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from athena.config import get_settings

GENERIC_KIND = "notification"
TEST_KIND = "channel.test"
TICKET_KIND = "finding.ticket"
DIGEST_KIND = "notification.digest"
APPROVAL_KIND = "change.pending_approval"
NEEDS_HUMAN_KIND = "change.needs_human"
VERIFY_FAILED_KIND = "change.verify_failed"
STUCK_KIND = "change.stuck_applying"
NODE_OFFLINE_KIND = "node.offline"
NODE_BACK_ONLINE_KIND = "node.back_online"
NODE_COLLECTION_FAILING_KIND = "node.collection_failing"

KIND_HEADLINES: dict[str, str] = {
    "finding.assessed": "A finding was assessed and needs attention",
    "finding.compromise_assessment": "A possible compromise needs assessing",
    "finding.compromise_evidence": "Evidence of compromise was found",
    "suppression.invalidated": "A finding you set aside is back",
    "selfwatch.drift": "Athena's own agents behaved unusually",
    TEST_KIND: "Test message: this channel is connected to Athena",
    TICKET_KIND: "Athena asks for a ticket for a finding",
    DIGEST_KIND: "Athena held routine notifications for a digest",
    APPROVAL_KIND: "A change is waiting for an approver",
    NEEDS_HUMAN_KIND: "A change needs a person to reconcile it",
    VERIFY_FAILED_KIND: "A change did not fix its finding",
    STUCK_KIND: "A change is stuck applying with no executor working on it",
    NODE_OFFLINE_KIND: "A node has stopped reporting",
    NODE_BACK_ONLINE_KIND: "A node that stopped reporting is back",
    NODE_COLLECTION_FAILING_KIND: "A node's collector keeps failing",
    GENERIC_KIND: "Athena has a new notification",
}

URGENCIES = ("urgent", "routine")
RISK_BANDS = ("critical", "high", "medium", "low", "informational", "unscored")
SEVERITIES = URGENCIES + RISK_BANDS

_SAFE_LINK = re.compile(r"^https://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._~/-]*)?$")


class UnsafeMessage(ValueError):
    pass


@dataclass(frozen=True)
class MessageFacts:
    reference: str
    kind: str
    severity: str
    occurrences: int
    link: str | None

    def __post_init__(self) -> None:
        if str(uuid.UUID(self.reference)) != self.reference:
            raise UnsafeMessage("reference must be a canonical uuid")
        if self.kind not in KIND_HEADLINES:
            raise UnsafeMessage("kind is not one Athena defines")
        if self.severity not in SEVERITIES:
            raise UnsafeMessage("severity is not one Athena defines")
        if type(self.occurrences) is not int or self.occurrences < 0:
            raise UnsafeMessage("occurrences must be a non-negative integer")
        if self.link is not None and not _within_dashboard(self.link):
            raise UnsafeMessage("link must point at the dashboard")

    @property
    def headline(self) -> str:
        return KIND_HEADLINES[self.kind]


def _dashboard_base() -> str | None:
    raw = (get_settings().notify_dashboard_url or "").strip().rstrip("/")
    if not raw or not _SAFE_LINK.match(raw):
        return None
    parts = urlsplit(raw)
    if parts.query or parts.fragment or parts.username or parts.password:
        return None
    return raw


def _within_dashboard(link: str) -> bool:
    base = _dashboard_base()
    if base is None:
        return False
    return link == base or link.startswith(f"{base}/")


def dashboard_link(reference: str) -> str | None:
    base = _dashboard_base()
    if base is None:
        return None
    return f"{base}/?notification={uuid.UUID(reference)}"


def facts_for_notification(notification) -> MessageFacts:
    reference = str(uuid.UUID(str(notification.id)))
    kind = notification.kind if notification.kind in KIND_HEADLINES else GENERIC_KIND
    severity = notification.urgency if notification.urgency in URGENCIES else "routine"
    count = notification.occurrence_count
    occurrences = count if type(count) is int and count >= 0 else 0
    return MessageFacts(
        reference=reference,
        kind=kind,
        severity=severity,
        occurrences=occurrences,
        link=dashboard_link(reference),
    )


def facts_for_finding(finding) -> MessageFacts:
    reference = str(uuid.UUID(str(finding.id)))
    band = finding.risk_band if finding.risk_band in RISK_BANDS else "unscored"
    base = _dashboard_base()
    return MessageFacts(
        reference=reference,
        kind=TICKET_KIND,
        severity=band,
        occurrences=1,
        link=f"{base}/findings/{reference}" if base else None,
    )


def facts_for_test(delivery_id) -> MessageFacts:
    reference = str(uuid.UUID(str(delivery_id)))
    return MessageFacts(
        reference=reference,
        kind=TEST_KIND,
        severity="routine",
        occurrences=0,
        link=_dashboard_base(),
    )


def facts_for_digest(digest_id, count: int) -> MessageFacts:
    reference = str(uuid.UUID(str(digest_id)))
    return MessageFacts(
        reference=reference,
        kind=DIGEST_KIND,
        severity="routine",
        occurrences=count if type(count) is int and count >= 0 else 0,
        link=_dashboard_base(),
    )


def render_subject(facts: MessageFacts) -> str:
    return f"[Athena {facts.severity}] {facts.headline}"


def render_text(facts: MessageFacts) -> str:
    lines = [
        render_subject(facts),
        f"Reference: {facts.reference}",
        f"Kind: {facts.kind}",
        f"Severity: {facts.severity}",
        f"Occurrences: {facts.occurrences}",
    ]
    if facts.link:
        lines.append(f"Open in Athena: {facts.link}")
    else:
        lines.append("Open Athena to see the details.")
    return "\n".join(lines)


def render_payload(facts: MessageFacts) -> dict:
    return {
        "reference": facts.reference,
        "kind": facts.kind,
        "severity": facts.severity,
        "occurrences": facts.occurrences,
        "headline": facts.headline,
        "link": facts.link,
    }
