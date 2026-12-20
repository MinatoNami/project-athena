from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from sqlalchemy.orm import Session

from athena.audit import record, record_isolated
from athena.config import get_settings
from athena.db.models import Finding, InvestigationMandate
from athena.investigation.loop import MAX_CALLS_PER_TOOL, MAX_TOOL_CALLS
from athena.investigation.tools import TOOL_DESCRIPTIONS
from athena.llm.policy import InvestigationScope

Clock = Callable[[], datetime]

DEFAULT_CLOCK_SKEW = timedelta(seconds=30)
DEFAULT_MAX_LIFETIME = timedelta(hours=1)
DEFAULT_LIFETIME = timedelta(minutes=15)

MANDATE_ISSUED = "MANDATE_ISSUED"
MANDATE_NARROWED = "MANDATE_NARROWED"
MANDATE_REJECTED = "MANDATE_REJECTED"

SET_FIELDS = ("asset_ids", "component_ids", "vulnerability_ids", "allowed_tools", "evidence_ids")
BUDGET_FIELDS = ("max_calls", "max_calls_per_tool", "max_evidence_requests")
BODY_FIELDS = frozenset(
    {
        "mandate_id",
        "finding_id",
        *SET_FIELDS,
        *BUDGET_FIELDS,
        "issued_at",
        "expires_at",
        "parent_mandate_id",
        "key_id",
    }
)
NARROWABLE_FIELDS = frozenset({*SET_FIELDS, *BUDGET_FIELDS, "expires_at"})
MAX_IDENTIFIER_CHARS = 200
RAW_PUBLIC_KEY_BYTES = 32


class MandateRejected(Exception):
    def __init__(self, reason: str, *, cause: BaseException | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.cause = cause


class MandateWidened(MandateRejected):
    pass


class MandateKeyUnavailable(MandateRejected):
    pass


class MandateSigner(Protocol):
    def sign(self, body: bytes) -> tuple[bytes, str]: ...


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def key_fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        raise MandateRejected("mandate times must carry a timezone")
    return moment.astimezone(UTC).isoformat()


@dataclass(frozen=True)
class Mandate:
    mandate_id: str
    finding_id: str
    asset_ids: frozenset[str]
    component_ids: frozenset[str]
    vulnerability_ids: frozenset[str]
    allowed_tools: frozenset[str]
    evidence_ids: frozenset[str]
    max_calls: int
    max_calls_per_tool: int
    max_evidence_requests: int
    issued_at: datetime
    expires_at: datetime
    key_id: str
    parent_mandate_id: str | None = None
    signature: bytes | None = field(default=None, compare=False, repr=False)

    def body(self) -> dict[str, Any]:
        return {
            "mandate_id": self.mandate_id,
            "finding_id": self.finding_id,
            **{name: sorted(getattr(self, name)) for name in SET_FIELDS},
            **{name: getattr(self, name) for name in BUDGET_FIELDS},
            "issued_at": _iso(self.issued_at),
            "expires_at": _iso(self.expires_at),
            "parent_mandate_id": self.parent_mandate_id,
            "key_id": self.key_id,
        }

    def canonical_body(self) -> bytes:
        return canonical_json(self.body())

    def body_sha256(self) -> str:
        return hashlib.sha256(self.canonical_body()).hexdigest()

    def signed(self, signature: bytes) -> Mandate:
        return replace(self, signature=bytes(signature))

    def to_scope(self) -> InvestigationScope:
        return InvestigationScope(
            asset_ids=self.asset_ids,
            component_ids=self.component_ids,
            vulnerability_ids=self.vulnerability_ids,
            allowed_tools=self.allowed_tools,
            max_calls=self.max_calls,
            max_calls_per_tool=self.max_calls_per_tool,
            evidence_ids=self.evidence_ids,
            max_evidence_requests=self.max_evidence_requests,
            mandate_id=self.mandate_id,
        )

    @classmethod
    def from_body(cls, body: Mapping[str, Any], signature: bytes | None = None) -> Mandate:
        if not isinstance(body, Mapping):
            raise MandateRejected("mandate body must be an object")
        missing = sorted(BODY_FIELDS - set(body))
        if missing:
            raise MandateRejected(f"mandate body is missing {', '.join(missing)}")
        unknown = sorted(str(name) for name in set(body) - BODY_FIELDS)
        if unknown:
            raise MandateRejected(f"mandate body has unknown field(s) {', '.join(unknown)}")
        parent = body["parent_mandate_id"]
        mandate = cls(
            mandate_id=_uuid_text(body, "mandate_id"),
            finding_id=_uuid_text(body, "finding_id"),
            asset_ids=_identifier_set(body, "asset_ids"),
            component_ids=_identifier_set(body, "component_ids"),
            vulnerability_ids=_identifier_set(body, "vulnerability_ids"),
            allowed_tools=_identifier_set(body, "allowed_tools"),
            evidence_ids=_identifier_set(body, "evidence_ids"),
            max_calls=_budget(body, "max_calls"),
            max_calls_per_tool=_budget(body, "max_calls_per_tool"),
            max_evidence_requests=_budget(body, "max_evidence_requests"),
            issued_at=_timestamp(body, "issued_at"),
            expires_at=_timestamp(body, "expires_at"),
            key_id=_identifier(body, "key_id"),
            parent_mandate_id=None if parent is None else _uuid_text(body, "parent_mandate_id"),
            signature=None if signature is None else bytes(signature),
        )
        try:
            given = canonical_json(dict(body))
        except (TypeError, ValueError):
            raise MandateRejected("mandate body is not canonical JSON") from None
        if given != mandate.canonical_body():
            raise MandateRejected("mandate body is not in canonical form")
        return mandate

    @classmethod
    def from_canonical(cls, body: bytes | str, signature: bytes | None = None) -> Mandate:
        try:
            parsed = json.loads(body)
        except ValueError:
            raise MandateRejected("mandate body is not JSON") from None
        mandate = cls.from_body(parsed, signature)
        raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        if raw != mandate.canonical_body():
            raise MandateRejected("mandate body is not in canonical form")
        return mandate


def _identifier(body: Mapping[str, Any], name: str) -> str:
    value = body.get(name)
    if not isinstance(value, str) or not value or len(value) > MAX_IDENTIFIER_CHARS:
        raise MandateRejected(f"mandate field {name} must be a short non-empty string")
    return value


def _uuid_text(body: Mapping[str, Any], name: str) -> str:
    value = _identifier(body, name)
    try:
        canonical = str(uuid.UUID(value))
    except ValueError:
        raise MandateRejected(f"mandate field {name} must be a UUID") from None
    if canonical != value:
        raise MandateRejected(f"mandate field {name} must be a lowercase hyphenated UUID")
    return value


def _identifier_set(body: Mapping[str, Any], name: str) -> frozenset[str]:
    values = body.get(name)
    if not isinstance(values, list):
        raise MandateRejected(f"mandate field {name} must be a list")
    for value in values:
        if not isinstance(value, str) or not value or len(value) > MAX_IDENTIFIER_CHARS:
            raise MandateRejected(f"mandate field {name} must hold short non-empty strings")
    if values != sorted(set(values)):
        raise MandateRejected(f"mandate field {name} must be sorted without duplicates")
    return frozenset(values)


def _budget(body: Mapping[str, Any], name: str) -> int:
    value = body.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MandateRejected(f"mandate field {name} must be a non-negative integer")
    return value


def _timestamp(body: Mapping[str, Any], name: str) -> datetime:
    raw = body.get(name)
    if not isinstance(raw, str):
        raise MandateRejected(f"mandate field {name} must be an ISO-8601 time")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        raise MandateRejected(f"mandate field {name} is not an ISO-8601 time") from None
    if parsed.tzinfo is None:
        raise MandateRejected(f"mandate field {name} has no timezone")
    return parsed.astimezone(UTC)


def _load_public_key(path: str | None) -> bytes:
    if not path or not Path(path).is_file():
        raise MandateKeyUnavailable(
            "No mandate public key. Set ATHENA_MANDATE_PUBLIC_KEY_FILE to the signer's "
            "Ed25519 mandate public key."
        )
    data = Path(path).read_bytes()
    if len(data) == RAW_PUBLIC_KEY_BYTES:
        return data
    try:
        key = load_pem_public_key(data)
    except ValueError:
        raise MandateKeyUnavailable("the mandate public key is not a public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise MandateKeyUnavailable("the mandate public key must be Ed25519")
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


class MandateVerifier:
    def __init__(
        self,
        public_key: bytes,
        *,
        key_id: str | None = None,
        clock: Clock = utc_now,
        clock_skew: timedelta = DEFAULT_CLOCK_SKEW,
        max_lifetime: timedelta = DEFAULT_MAX_LIFETIME,
    ) -> None:
        if max_lifetime <= timedelta(0):
            raise ValueError("max_lifetime must be positive")
        self._key = Ed25519PublicKey.from_public_bytes(public_key)
        self.key_id = key_id or key_fingerprint(public_key)
        self._clock = clock
        self._clock_skew = clock_skew
        self._max_lifetime = max_lifetime

    @classmethod
    def from_settings(cls, **options: Any) -> MandateVerifier:
        return cls(_load_public_key(get_settings().mandate_public_key_file), **options)

    def now(self) -> datetime:
        moment = self._clock()
        if moment.tzinfo is None:
            raise MandateRejected("the clock returned a time without a timezone")
        return moment.astimezone(UTC)

    def verify(self, mandate: Mandate) -> Mandate:
        if mandate.signature is None:
            raise MandateRejected("mandate is not signed")
        try:
            self._key.verify(mandate.signature, mandate.canonical_body())
        except (InvalidSignature, TypeError, ValueError):
            raise MandateRejected("mandate signature does not verify") from None
        if not hmac.compare_digest(mandate.key_id.encode(), self.key_id.encode()):
            raise MandateRejected("mandate names a key this service does not trust")
        if mandate.expires_at <= mandate.issued_at:
            raise MandateRejected("mandate expires before it is issued")
        if mandate.expires_at - mandate.issued_at > self._max_lifetime:
            raise MandateRejected("mandate lifetime exceeds the maximum")
        now = self.now()
        if mandate.issued_at > now + self._clock_skew:
            raise MandateRejected("mandate is issued in the future")
        if now >= mandate.expires_at:
            raise MandateRejected("mandate has expired")
        return mandate


def narrow(parent: Mandate, *, now: datetime | None = None, **changes: Any) -> Mandate:
    fixed = sorted(set(changes) - NARROWABLE_FIELDS)
    if fixed:
        raise MandateWidened(f"narrowing cannot change {', '.join(fixed)}")
    body = parent.body()
    for name in SET_FIELDS:
        if name not in changes:
            continue
        wanted = changes[name]
        if isinstance(wanted, str) or not isinstance(wanted, Iterable):
            raise MandateWidened(f"{name} must be a collection of identifiers")
        narrowed = frozenset(wanted)
        if not all(isinstance(value, str) for value in narrowed):
            raise MandateWidened(f"{name} must hold string identifiers")
        extra = narrowed - getattr(parent, name)
        if extra:
            raise MandateWidened(
                f"{name} may only narrow; {', '.join(sorted(map(str, extra)))} "
                "is outside the parent mandate"
            )
        body[name] = sorted(narrowed)
    for name in BUDGET_FIELDS:
        if name not in changes:
            continue
        wanted = changes[name]
        if isinstance(wanted, bool) or not isinstance(wanted, int) or wanted < 0:
            raise MandateWidened(f"{name} must be a non-negative integer")
        if wanted > getattr(parent, name):
            raise MandateWidened(
                f"{name} may only narrow; {wanted} exceeds the parent's {getattr(parent, name)}"
            )
        body[name] = wanted
    expires_at = changes.get("expires_at", parent.expires_at)
    if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
        raise MandateWidened("expires_at must be a time with a timezone")
    if expires_at > parent.expires_at:
        raise MandateWidened("expires_at may only move earlier than the parent's expiry")
    issued_at = (now or utc_now()).astimezone(UTC).replace(microsecond=0)
    if issued_at >= expires_at:
        raise MandateWidened("the narrowed mandate would already have expired")
    body.update(
        mandate_id=str(uuid.uuid4()),
        parent_mandate_id=parent.mandate_id,
        issued_at=_iso(issued_at),
        expires_at=_iso(expires_at),
    )
    return Mandate.from_body(body)


def _subject(finding_id: str) -> str:
    return f"finding:{finding_id}"


def _audit_detail(mandate: Mandate) -> dict[str, Any]:
    return {
        "mandate_id": mandate.mandate_id,
        "parent_mandate_id": mandate.parent_mandate_id,
        "key_id": mandate.key_id,
        "body_sha256": mandate.body_sha256(),
        "body": mandate.body(),
    }


def record_rejection(*, actor: str, finding_id: str, reason: str, mandate: Mandate | None) -> None:
    detail: dict[str, Any] = {"reason": reason}
    if mandate is not None:
        detail.update(_audit_detail(mandate))
    record_isolated(
        actor=actor, action=MANDATE_REJECTED, subject=_subject(finding_id), detail=detail
    )


def store(session: Session, mandate: Mandate) -> InvestigationMandate:
    if mandate.signature is None:
        raise MandateRejected("only a signed mandate can be stored")
    row = InvestigationMandate(
        mandate_id=uuid.UUID(mandate.mandate_id),
        finding_id=uuid.UUID(mandate.finding_id),
        parent_mandate_id=(
            uuid.UUID(mandate.parent_mandate_id) if mandate.parent_mandate_id else None
        ),
        key_id=mandate.key_id,
        canonical_body=mandate.canonical_body().decode("utf-8"),
        signature=mandate.signature,
        issued_at=mandate.issued_at,
        expires_at=mandate.expires_at,
    )
    session.add(row)
    session.flush()
    return row


def load(session: Session, mandate_id: str) -> Mandate | None:
    try:
        key = uuid.UUID(str(mandate_id))
    except ValueError:
        return None
    row = session.get(InvestigationMandate, key)
    if row is None:
        return None
    return Mandate.from_canonical(row.canonical_body, bytes(row.signature))


def _is_recorded(session: Session, mandate: Mandate) -> bool:
    stored = load(session, mandate.mandate_id)
    return (
        stored is not None
        and stored.signature is not None
        and mandate.signature is not None
        and stored.canonical_body() == mandate.canonical_body()
        and hmac.compare_digest(stored.signature, mandate.signature)
    )


def _issue(
    session: Session,
    mandate: Mandate,
    *,
    signer: MandateSigner,
    verifier: MandateVerifier,
    actor: str,
    action: str,
) -> Mandate:
    try:
        try:
            signature, key_id = signer.sign(mandate.canonical_body())
        except MandateRejected:
            raise
        except Exception as exc:
            raise MandateRejected(
                f"the signer refused: {type(exc).__name__}: {exc}", cause=exc
            ) from None
        if key_id != mandate.key_id:
            raise MandateRejected("the signer signed with a key other than the pinned one")
        signed = verifier.verify(mandate.signed(signature))
    except MandateRejected as exc:
        record_rejection(
            actor=actor, finding_id=mandate.finding_id, reason=exc.reason, mandate=mandate
        )
        raise
    store(session, signed)
    record(
        session,
        actor=actor,
        action=action,
        subject=_subject(signed.finding_id),
        detail=_audit_detail(signed),
    )
    return signed


def _ids(value: Any) -> list[str]:
    return [str(value)] if value else []


def request_mandate(
    session: Session,
    finding: Finding,
    *,
    signer: MandateSigner,
    verifier: MandateVerifier,
    actor: str = "system:investigation",
    lifetime: timedelta = DEFAULT_LIFETIME,
    evidence_ids: Iterable[str] = (),
    max_evidence_requests: int = 0,
) -> Mandate:
    issued_at = verifier.now().replace(microsecond=0)
    body = {
        "mandate_id": str(uuid.uuid4()),
        "finding_id": str(finding.id),
        "asset_ids": _ids(finding.asset_id),
        "component_ids": _ids(finding.component_id),
        "vulnerability_ids": _ids(finding.vulnerability_id),
        "allowed_tools": sorted(TOOL_DESCRIPTIONS),
        "evidence_ids": sorted(set(evidence_ids)),
        "max_calls": MAX_TOOL_CALLS,
        "max_calls_per_tool": MAX_CALLS_PER_TOOL,
        "max_evidence_requests": max_evidence_requests,
        "issued_at": _iso(issued_at),
        "expires_at": _iso(issued_at + lifetime),
        "parent_mandate_id": None,
        "key_id": verifier.key_id,
    }
    try:
        mandate = Mandate.from_body(body)
    except MandateRejected as exc:
        record_rejection(actor=actor, finding_id=str(finding.id), reason=exc.reason, mandate=None)
        raise
    return _issue(
        session, mandate, signer=signer, verifier=verifier, actor=actor, action=MANDATE_ISSUED
    )


def issue_narrowed(
    session: Session,
    parent: Mandate,
    *,
    signer: MandateSigner,
    verifier: MandateVerifier,
    actor: str,
    **changes: Any,
) -> Mandate:
    try:
        verifier.verify(parent)
        if not _is_recorded(session, parent):
            raise MandateRejected("the parent mandate was never recorded")
        child = narrow(parent, now=verifier.now(), **changes)
    except MandateRejected as exc:
        record_rejection(
            actor=actor, finding_id=parent.finding_id, reason=exc.reason, mandate=parent
        )
        raise
    return _issue(
        session, child, signer=signer, verifier=verifier, actor=actor, action=MANDATE_NARROWED
    )


@dataclass(frozen=True)
class ScopeDecision:
    scope: InvestigationScope | None
    mandate_id: str | None = None
    refused: str | None = None

    @property
    def allowed(self) -> bool:
        return self.scope is not None


def default_scope(finding: Finding) -> InvestigationScope:
    return InvestigationScope.for_finding(
        asset_id=str(finding.asset_id),
        component_id=str(finding.component_id),
        vulnerability_id=str(finding.vulnerability_id),
        allowed_tools=TOOL_DESCRIPTIONS,
        max_calls=MAX_TOOL_CALLS,
        max_calls_per_tool=MAX_CALLS_PER_TOOL,
    )


def scope_for_investigation(
    session: Session,
    finding: Finding,
    *,
    mandate: Mandate | None,
    verifier: MandateVerifier | None = None,
    actor: str = "system:investigation",
) -> ScopeDecision:
    if mandate is None:
        return ScopeDecision(scope=default_scope(finding))
    try:
        if mandate.finding_id != str(finding.id):
            raise MandateRejected("the mandate was issued for a different finding")
        checker = verifier or MandateVerifier.from_settings()
        checker.verify(mandate)
        if not _is_recorded(session, mandate):
            raise MandateRejected("the mandate was never recorded")
    except MandateRejected as exc:
        record_rejection(
            actor=actor, finding_id=str(finding.id), reason=exc.reason, mandate=mandate
        )
        return ScopeDecision(scope=None, mandate_id=mandate.mandate_id, refused=exc.reason)
    return ScopeDecision(scope=mandate.to_scope(), mandate_id=mandate.mandate_id)
