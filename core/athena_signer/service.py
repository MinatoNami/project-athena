from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from athena.audit import record
from athena.control import halt_state, lock_controls
from athena_signer.canonical import b64url_encode, canonical_json, sha256_hex
from athena_signer.keys import GrantKey, MandateKey, distinct_keys
from athena_signer.mandates import (
    Mandate,
    MandateInvalid,
    MandatePolicy,
    check_finding_scope,
    check_narrows,
    check_policy,
    parse_mandate,
)
from athena_signer.webauthn import (
    RelyingParty,
    WebAuthnError,
    parse_assertion,
    parse_registration,
    verify_assertion,
)

Clock = Callable[[], datetime]
T = TypeVar("T")

SIGNER_ACTOR = "signer"
HOST_ACTOR = "host:athena-signer"
APPROVER_ROLES = ("approver", "admin")
CREDENTIAL_ROLES = frozenset(APPROVER_ROLES)
OPEN_STATES = ("proposed", "approved")
ENROLMENT_LOCK = "athena.signer.enrolment"
MAX_MANDATE_BYTES = 65536
MAX_REASON_CHARS = 500
DEFAULT_MANDATE_POLICY = MandatePolicy(
    allowed_tools=frozenset(
        {
            "get_asset",
            "list_listening_ports",
            "get_component",
            "get_advisory",
            "count_affected_assets",
            "get_related_findings",
        }
    ),
    evidence_ids=frozenset(),
    max_calls=8,
    max_calls_per_tool=3,
    max_ttl=timedelta(hours=1),
)
_CHANGE_RECORD = (
    "SELECT id, action, target, parameters, finding_id, advisory_revision, dry_run_output, "
    "dry_run_digest, requester_id, state, claimed_by_grant FROM change_record WHERE id = :id"
)
_LOCKED_CHANGE_RECORD = _CHANGE_RECORD + " FOR UPDATE"


def utc_now() -> datetime:
    return datetime.now(UTC)


class SignerRefusal(Exception):
    def __init__(self, reason: str, status: int = 409, detail: dict[str, Any] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status
        self.detail = detail or {}


def approval_binding(change_record: Any, approver_id: uuid.UUID) -> dict[str, Any]:
    return {
        "purpose": "approve",
        "change_record_id": str(change_record.id),
        "action": change_record.action,
        "target": change_record.target,
        "parameters": change_record.parameters,
        "finding_id": str(change_record.finding_id) if change_record.finding_id else None,
        "advisory_revision": change_record.advisory_revision,
        "dry_run_digest": change_record.dry_run_digest,
        "approver_id": str(approver_id),
    }


def challenge_bytes(nonce: bytes, binding_hash: str) -> bytes:
    return hashlib.sha256(nonce + bytes.fromhex(binding_hash)).digest()


class SignerService:
    def __init__(
        self,
        *,
        key: GrantKey,
        relying_party: RelyingParty,
        session_factory: sessionmaker[Session],
        clock: Clock = utc_now,
        challenge_ttl: timedelta = timedelta(minutes=2),
        grant_ttl: timedelta = timedelta(minutes=5),
        mandate_key: MandateKey | None = None,
        mandate_policy: MandatePolicy = DEFAULT_MANDATE_POLICY,
    ) -> None:
        if grant_ttl <= timedelta(0) or challenge_ttl <= timedelta(0):
            raise ValueError("lifetimes must be positive")
        distinct_keys(key, mandate_key)
        self.key = key
        self.mandate_key = mandate_key
        self.mandate_policy = mandate_policy
        self.rp = relying_party
        self._sessions = session_factory
        self._clock = clock
        self._challenge_ttl = challenge_ttl
        self._grant_ttl = grant_ttl

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            raise RuntimeError("the signer clock must be timezone aware")
        return now

    def _transaction(
        self, refusal_action: str, actor: str, subject: str, work: Callable[[Session], T]
    ) -> T:
        try:
            with self._sessions() as session, session.begin():
                return work(session)
        except SignerRefusal as refusal:
            self._audit_refusal(refusal_action, actor, subject, refusal)
            raise

    def _audit_refusal(self, action: str, actor: str, subject: str, refusal: SignerRefusal) -> None:
        self.audit(
            actor=actor,
            action=action,
            subject=subject,
            detail={"reason": refusal.reason, **refusal.detail},
        )

    def audit(self, *, actor: str, action: str, subject: str, detail: dict[str, Any]) -> None:
        with self._sessions() as session, session.begin():
            record(session, actor=actor, action=action, subject=subject, detail=detail)

    def _change_record(self, session: Session, record_id: uuid.UUID, *, lock: bool) -> Any:
        statement = _LOCKED_CHANGE_RECORD if lock else _CHANGE_RECORD
        row = session.execute(text(statement), {"id": record_id}).first()
        if row is None:
            raise SignerRefusal("change record not found", 404)
        return row

    def _credentials(self, session: Session, user_id: uuid.UUID, roles: tuple[str, ...]) -> list:
        return list(
            session.execute(
                text(
                    "SELECT credential_id FROM approver_credential "
                    "WHERE user_id = :u AND revoked_at IS NULL AND role = ANY(:roles) "
                    "ORDER BY created_at"
                ),
                {"u": user_id, "roles": list(roles)},
            ).scalars()
        )

    def _issue_challenge(
        self,
        session: Session,
        *,
        purpose: str,
        binding: dict[str, Any],
        subject_user_id: uuid.UUID,
        change_record_id: uuid.UUID | None,
        allow: list[str],
    ) -> dict[str, Any]:
        now = self._now()
        nonce = os.urandom(32)
        binding_hash = sha256_hex(binding)
        challenge = challenge_bytes(nonce, binding_hash)
        expires_at = now + self._challenge_ttl
        challenge_id = session.execute(
            text(
                "INSERT INTO signer_challenge (purpose, nonce, challenge, binding_hash, binding, "
                "change_record_id, subject_user_id, created_at, expires_at) VALUES (:purpose, "
                ":nonce, :challenge, :hash, CAST(:binding AS jsonb), :record, :subject, :now, "
                ":expires) RETURNING id"
            ),
            {
                "purpose": purpose,
                "nonce": nonce,
                "challenge": challenge,
                "hash": binding_hash,
                "binding": _json(binding),
                "record": change_record_id,
                "subject": subject_user_id,
                "now": now,
                "expires": expires_at,
            },
        ).scalar_one()
        return {
            "challenge_id": str(challenge_id),
            "challenge": b64url_encode(challenge),
            "binding_hash": binding_hash,
            "rp_id": self.rp.rp_id,
            "allow_credentials": allow,
            "user_verification": "required" if self.rp.require_user_verification else "preferred",
            "expires_at": expires_at.isoformat(),
        }

    def _locked_challenge(self, session: Session, challenge_id: uuid.UUID, purpose: str) -> Any:
        row = session.execute(
            text(
                "SELECT id, purpose, nonce, challenge, binding_hash, binding, change_record_id, "
                "subject_user_id, expires_at, consumed_at FROM signer_challenge "
                "WHERE id = :id FOR UPDATE"
            ),
            {"id": challenge_id},
        ).first()
        if row is None or row.purpose != purpose:
            raise SignerRefusal("challenge not found", 404)
        if row.consumed_at is not None:
            raise SignerRefusal("the challenge was already used", 409)
        if self._now() >= row.expires_at:
            raise SignerRefusal("the challenge has expired", 410)
        return row

    def _check_binding(self, challenge: Any, binding: dict[str, Any]) -> str:
        binding_hash = sha256_hex(binding)
        stored = challenge.binding_hash.strip()
        if not hmac.compare_digest(binding_hash, stored):
            raise SignerRefusal("the proof is bound to a different change", 409)
        if not hmac.compare_digest(
            challenge_bytes(bytes(challenge.nonce), binding_hash), bytes(challenge.challenge)
        ):
            raise SignerRefusal("the challenge does not match its binding", 409)
        return binding_hash

    def _verified_credential(
        self,
        session: Session,
        challenge: Any,
        credential: Mapping[str, Any],
        roles: tuple[str, ...],
    ) -> Any:
        try:
            assertion = parse_assertion(credential)
        except WebAuthnError as exc:
            raise SignerRefusal(f"malformed assertion: {exc}", 400) from None
        row = session.execute(
            text(
                "SELECT id, user_id, role, credential_id, public_key, algorithm, sign_count "
                "FROM approver_credential WHERE credential_id = :cid AND revoked_at IS NULL "
                "FOR UPDATE"
            ),
            {"cid": assertion.credential_id},
        ).first()
        if row is None:
            raise SignerRefusal("the credential is not enrolled", 403)
        if row.user_id != challenge.subject_user_id:
            raise SignerRefusal("the credential belongs to another user", 403)
        if row.role not in roles:
            raise SignerRefusal("the credential does not hold the required role", 403)
        try:
            verified = verify_assertion(
                assertion,
                rp=self.rp,
                challenge=bytes(challenge.challenge),
                public_key=bytes(row.public_key),
                algorithm=row.algorithm,
                stored_sign_count=row.sign_count,
                allowed_credentials=[row.credential_id],
            )
        except WebAuthnError as exc:
            raise SignerRefusal(f"the assertion does not verify: {exc}", 403) from None
        self._ensure_user_active(session, row.user_id)
        session.execute(
            text(
                "UPDATE approver_credential SET sign_count = :count, last_used_at = :now "
                "WHERE id = :id"
            ),
            {"count": max(verified.sign_count, row.sign_count), "now": self._now(), "id": row.id},
        )
        return row

    def _ensure_user_active(self, session: Session, user_id: uuid.UUID) -> Any:
        user = session.execute(
            text("SELECT id, role, disabled_at FROM app_user WHERE id = :id"), {"id": user_id}
        ).first()
        if user is None:
            raise SignerRefusal("the user does not exist", 404)
        if user.disabled_at is not None:
            raise SignerRefusal("the user is disabled", 403)
        return user

    def _consume(self, session: Session, challenge_id: uuid.UUID) -> None:
        consumed = session.execute(
            text(
                "UPDATE signer_challenge SET consumed_at = :now "
                "WHERE id = :id AND consumed_at IS NULL"
            ),
            {"now": self._now(), "id": challenge_id},
        ).rowcount
        if consumed != 1:
            raise SignerRefusal("the challenge was already used", 409)

    def request_approval_challenge(
        self, change_record_id: uuid.UUID, approver_id: uuid.UUID
    ) -> dict[str, Any]:
        def work(session: Session) -> dict[str, Any]:
            change = self._change_record(session, change_record_id, lock=False)
            if change.state not in OPEN_STATES:
                raise SignerRefusal(f"the change record is {change.state}", 409)
            if change.requester_id == approver_id:
                raise SignerRefusal("the requester cannot approve their own change", 403)
            allow = self._credentials(session, approver_id, APPROVER_ROLES)
            if not allow:
                raise SignerRefusal("no approver credential is enrolled for this user", 403)
            issued = self._issue_challenge(
                session,
                purpose="approve",
                binding=approval_binding(change, approver_id),
                subject_user_id=approver_id,
                change_record_id=change.id,
                allow=allow,
            )
            record(
                session,
                actor=SIGNER_ACTOR,
                action="APPROVAL_CHALLENGE_ISSUED",
                subject=f"change_record:{change.id}",
                detail={
                    "challenge_id": issued["challenge_id"],
                    "approver": f"user:{approver_id}",
                    "binding_hash": issued["binding_hash"],
                    "expires_at": issued["expires_at"],
                },
            )
            return issued

        return self._transaction(
            "APPROVAL_CHALLENGE_REFUSED",
            f"user:{approver_id}",
            f"change_record:{change_record_id}",
            work,
        )

    def submit_approval(
        self,
        challenge_id: uuid.UUID,
        change_record_id: uuid.UUID,
        credential: Mapping[str, Any],
    ) -> dict[str, Any]:
        def work(session: Session) -> dict[str, Any]:
            challenge = self._locked_challenge(session, challenge_id, "approve")
            if challenge.change_record_id != change_record_id:
                raise SignerRefusal("the challenge was issued for another change record", 409)
            lock_controls(session, exclusive=False)
            if halt_state(session).halted:
                raise SignerRefusal("Athena is halted; the signer issues no grants", 423)
            change = self._change_record(session, change_record_id, lock=True)
            self._check_binding(challenge, approval_binding(change, challenge.subject_user_id))
            approver = self._verified_credential(session, challenge, credential, APPROVER_ROLES)
            if approver.user_id == change.requester_id:
                raise SignerRefusal("the requester cannot approve their own change", 403)
            if change.state not in OPEN_STATES:
                raise SignerRefusal(f"the change record is {change.state}", 409)
            if sha256_hex(change.dry_run_output) != change.dry_run_digest.strip():
                raise SignerRefusal("the dry-run output does not match its digest", 409)
            self._check_revision(session, change)
            issued = self._issue_grant(session, change, challenge, approver)
            self._consume(session, challenge.id)
            session.execute(
                text(
                    "UPDATE change_record SET state = 'approved' "
                    "WHERE id = :id AND state = 'proposed'"
                ),
                {"id": change.id},
            )
            record(
                session,
                actor=f"user:{approver.user_id}",
                action="GRANT_ISSUED",
                subject=f"change_record:{change.id}",
                detail={
                    "grant_id": issued["grant_id"],
                    "challenge_id": str(challenge.id),
                    "credential": str(approver.id),
                    "action": change.action,
                    "target": change.target,
                    "dry_run_hash": change.dry_run_digest,
                    "key_id": self.key.key_id,
                    "expires_at": issued["expires_at"],
                    "issued_by": SIGNER_ACTOR,
                },
            )
            return issued

        return self._transaction(
            "GRANT_REFUSED", SIGNER_ACTOR, f"change_record:{change_record_id}", work
        )

    def _check_revision(self, session: Session, change: Any) -> None:
        if change.finding_id is None:
            return
        finding = session.execute(
            text("SELECT advisory_revision, vulnerability_id FROM finding WHERE id = :id"),
            {"id": change.finding_id},
        ).first()
        if finding is None:
            raise SignerRefusal("the finding no longer exists", 409)
        current = session.execute(
            text("SELECT revision FROM vulnerability WHERE id = :id"),
            {"id": finding.vulnerability_id},
        ).scalar_one_or_none()
        if finding.advisory_revision != change.advisory_revision or (
            current is not None and current != change.advisory_revision
        ):
            raise SignerRefusal("the finding or advisory was revised since the dry run", 409)

    def _issue_grant(
        self, session: Session, change: Any, challenge: Any, approver: Any
    ) -> dict[str, Any]:
        grant_id = uuid.uuid4()
        issued_at = self._now()
        expires_at = issued_at + self._grant_ttl
        body = {
            "grant_id": str(grant_id),
            "change_record_id": str(change.id),
            "action": change.action,
            "target": change.target,
            "parameters": change.parameters,
            "approver": f"user:{approver.user_id}",
            "dry_run_hash": change.dry_run_digest.strip(),
            "issued_at": issued_at.isoformat(),
            "expires_at": expires_at.isoformat(),
            "nonce": secrets.token_hex(16),
            "key_id": self.key.key_id,
        }
        signed = self.key.sign(body)
        session.execute(
            text(
                "INSERT INTO approval_grant (id, change_record_id, challenge_id, credential_id, "
                "approver_id, action, target, parameters, dry_run_hash, payload, signature, "
                "key_id, nonce, issued_at, expires_at) VALUES (:id, :record, :challenge, "
                ":credential, :approver, :action, :target, CAST(:parameters AS jsonb), :hash, "
                ":payload, :signature, :key_id, :nonce, :issued, :expires)"
            ),
            {
                "id": grant_id,
                "record": change.id,
                "challenge": challenge.id,
                "credential": approver.id,
                "approver": approver.user_id,
                "action": change.action,
                "target": change.target,
                "parameters": _json(change.parameters),
                "hash": body["dry_run_hash"],
                "payload": signed.payload,
                "signature": signed.signature,
                "key_id": self.key.key_id,
                "nonce": body["nonce"],
                "issued": issued_at,
                "expires": expires_at,
            },
        )
        return {
            "grant_id": str(grant_id),
            "change_record_id": str(change.id),
            "key_id": self.key.key_id,
            "issued_at": body["issued_at"],
            "expires_at": body["expires_at"],
            "payload": signed.payload,
            "signature": signed.signature,
        }

    def sign_mandate(self, body: bytes, *, caller: str = "worker") -> dict[str, Any]:
        digest = hashlib.sha256(body).hexdigest()

        def work(session: Session) -> dict[str, Any]:
            if self.mandate_key is None:
                raise SignerRefusal("no mandate key is configured", 503)
            if len(body) > MAX_MANDATE_BYTES:
                raise SignerRefusal("the mandate is too large", 413)
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise SignerRefusal("the mandate is not JSON", 400) from None
            if not isinstance(parsed, dict):
                raise SignerRefusal("the mandate must be a JSON object", 400)
            try:
                canonical = canonical_json(parsed)
            except ValueError:
                raise SignerRefusal("the mandate is not canonical JSON", 400) from None
            if canonical != body:
                raise SignerRefusal("the mandate is not canonical JSON", 400)
            try:
                mandate = parse_mandate(parsed)
            except MandateInvalid as exc:
                raise SignerRefusal(f"the mandate is malformed: {exc}", 400) from None
            lock_controls(session, exclusive=False)
            if halt_state(session).halted:
                raise SignerRefusal("Athena is halted; the signer signs no mandates", 423)
            now = self._now()
            self._check_mandate(session, mandate, now)
            signature = self.mandate_key.sign_bytes(body)
            inserted = session.execute(
                text(
                    "INSERT INTO signed_mandate (id, parent_id, finding_id, investigation_id, "
                    "body, digest, key_id, caller, expires_at, signed_at) VALUES (:id, :parent, "
                    ":finding, :investigation, :body, :digest, :key_id, :caller, :expires, :now) "
                    "ON CONFLICT DO NOTHING"
                ),
                {
                    "id": mandate.mandate_id,
                    "parent": mandate.parent_mandate_id,
                    "finding": mandate.finding_id,
                    "investigation": mandate.investigation_id,
                    "body": body.decode("utf-8"),
                    "digest": digest,
                    "key_id": self.mandate_key.key_id,
                    "caller": caller,
                    "expires": mandate.expires_at,
                    "now": now,
                },
            ).rowcount
            if inserted != 1:
                raise SignerRefusal("a mandate with this id was already signed", 409)
            detail: dict[str, Any] = {
                "sha256": digest,
                "key_id": self.mandate_key.key_id,
                "mandate_id": str(mandate.mandate_id),
                "finding_id": str(mandate.finding_id),
                "expires_at": mandate.expires_at.isoformat(),
                "allowed_tools": sorted(mandate.allowed_tools),
                "evidence_ids": sorted(mandate.evidence_ids),
                "caller": caller,
            }
            if mandate.investigation_id is not None:
                detail["investigation_id"] = str(mandate.investigation_id)
            if mandate.parent_mandate_id is not None:
                detail["parent_mandate_id"] = str(mandate.parent_mandate_id)
            record(
                session,
                actor=SIGNER_ACTOR,
                action="MANDATE_DELEGATED" if mandate.parent_mandate_id else "MANDATE_SIGNED",
                subject=f"finding:{mandate.finding_id}",
                detail=detail,
            )
            return {
                "signature": base64.b64encode(signature).decode("ascii"),
                "key_id": self.mandate_key.key_id,
            }

        return self._transaction(
            "MANDATE_REFUSED", f"service:{caller}", f"mandate:{digest[:16]}", work
        )

    def _check_mandate(self, session: Session, mandate: Mandate, now: datetime) -> None:
        try:
            check_policy(mandate, self.mandate_policy, now)
        except MandateInvalid as exc:
            raise SignerRefusal(f"the mandate exceeds the signer policy: {exc}", 403) from None
        finding = session.execute(
            text("SELECT id, asset_id, component_id FROM finding WHERE id = :id"),
            {"id": mandate.finding_id},
        ).first()
        if finding is None:
            raise SignerRefusal("the mandate names a finding that does not exist", 404)
        if session.execute(
            text("SELECT 1 FROM signed_mandate WHERE id = :id"), {"id": mandate.mandate_id}
        ).first():
            raise SignerRefusal("a mandate with this id was already signed", 409)
        try:
            if mandate.parent_mandate_id is None:
                check_finding_scope(mandate, finding.asset_id, finding.component_id)
                return
            parent_row = session.execute(
                text("SELECT body, key_id FROM signed_mandate WHERE id = :id"),
                {"id": mandate.parent_mandate_id},
            ).first()
            if parent_row is None:
                raise SignerRefusal("the parent mandate was not signed by this signer", 403)
            parent = parse_mandate(json.loads(parent_row.body))
            if parent.expires_at <= now:
                raise SignerRefusal("the parent mandate has expired", 403)
            check_narrows(mandate, parent)
        except MandateInvalid as exc:
            raise SignerRefusal(f"the mandate is out of scope: {exc}", 403) from None

    def revoke_grant(
        self, grant_id: uuid.UUID, revoker_id: uuid.UUID, reason: str
    ) -> dict[str, Any]:
        def work(session: Session) -> dict[str, Any]:
            cleaned = " ".join(reason.split())
            if not cleaned or len(cleaned) > MAX_REASON_CHARS:
                raise SignerRefusal(
                    f"a revocation needs a reason of at most {MAX_REASON_CHARS} characters", 400
                )
            user = self._ensure_user_active(session, revoker_id)
            if user.role not in APPROVER_ROLES:
                raise SignerRefusal("only an approver or admin may revoke a grant", 403)
            grant = session.execute(
                text(
                    "SELECT id, change_record_id, state, expires_at FROM approval_grant "
                    "WHERE id = :id FOR UPDATE"
                ),
                {"id": grant_id},
            ).first()
            if grant is None:
                raise SignerRefusal("grant not found", 404)
            if grant.state != "issued":
                raise SignerRefusal(f"the grant is {grant.state} and cannot be revoked", 409)
            now = self._now()
            session.execute(
                text(
                    "UPDATE approval_grant SET state = 'revoked', outcome = :outcome WHERE id = :id"
                ),
                {"id": grant.id, "outcome": f"revoked by user:{revoker_id}: {cleaned}"},
            )
            record(
                session,
                actor=f"user:{revoker_id}",
                action="GRANT_REVOKED",
                subject=f"change_record:{grant.change_record_id}",
                detail={
                    "grant_id": str(grant.id),
                    "reason": cleaned,
                    "revoked_at": now.isoformat(),
                    "expired": now >= grant.expires_at,
                    "revoked_by": SIGNER_ACTOR,
                },
            )
            return {
                "grant_id": str(grant.id),
                "change_record_id": str(grant.change_record_id),
                "state": "revoked",
                "revoked_at": now.isoformat(),
            }

        return self._transaction(
            "GRANT_REVOKE_REFUSED", f"user:{revoker_id}", f"approval_grant:{grant_id}", work
        )

    def request_enrolment_challenge(
        self,
        *,
        admin_id: uuid.UUID,
        user_id: uuid.UUID,
        role: str,
        registration: Mapping[str, Any],
        label: str | None = None,
    ) -> dict[str, Any]:
        def work(session: Session) -> dict[str, Any]:
            if role not in CREDENTIAL_ROLES:
                raise SignerRefusal("unknown credential role", 400)
            try:
                parsed = parse_registration(registration, self.rp)
            except WebAuthnError as exc:
                raise SignerRefusal(f"malformed registration: {exc}", 400) from None
            _lock_enrolment(session)
            if _credential_count(session) == 0:
                raise SignerRefusal(
                    "no credential exists; enrol the first admin on the signer host", 409
                )
            if _credential_exists(session, parsed.credential_id):
                raise SignerRefusal("the credential is already enrolled", 409)
            self._ensure_user_active(session, user_id)
            allow = self._credentials(session, admin_id, ("admin",))
            if not allow:
                raise SignerRefusal("an enrolled admin credential must approve enrolment", 403)
            binding = {
                "purpose": "enrol",
                "admin_id": str(admin_id),
                "user_id": str(user_id),
                "role": role,
                "credential_id": parsed.credential_id,
                "public_key": base64.b64encode(parsed.public_key).decode("ascii"),
                "algorithm": parsed.algorithm,
                "sign_count": parsed.sign_count,
                "label": label,
            }
            issued = self._issue_challenge(
                session,
                purpose="enrol",
                binding=binding,
                subject_user_id=admin_id,
                change_record_id=None,
                allow=allow,
            )
            record(
                session,
                actor=SIGNER_ACTOR,
                action="ENROLMENT_CHALLENGE_ISSUED",
                subject=f"user:{user_id}",
                detail={
                    "challenge_id": issued["challenge_id"],
                    "admin": f"user:{admin_id}",
                    "role": role,
                    "credential_id": parsed.credential_id,
                },
            )
            return issued

        return self._transaction("ENROLMENT_REFUSED", f"user:{admin_id}", f"user:{user_id}", work)

    def submit_enrolment(
        self, challenge_id: uuid.UUID, credential: Mapping[str, Any]
    ) -> dict[str, Any]:
        def work(session: Session) -> dict[str, Any]:
            challenge = self._locked_challenge(session, challenge_id, "enrol")
            binding = dict(challenge.binding)
            self._check_binding(challenge, binding)
            admin = self._verified_credential(session, challenge, credential, ("admin",))
            _lock_enrolment(session)
            if _credential_exists(session, binding["credential_id"]):
                raise SignerRefusal("the credential is already enrolled", 409)
            self._ensure_user_active(session, uuid.UUID(binding["user_id"]))
            enrolled = _insert_credential(
                session,
                user_id=uuid.UUID(binding["user_id"]),
                role=binding["role"],
                credential_id=binding["credential_id"],
                public_key=base64.b64decode(binding["public_key"]),
                algorithm=binding["algorithm"],
                sign_count=binding["sign_count"],
                label=binding["label"],
                enrolled_by=f"user:{admin.user_id}",
            )
            self._consume(session, challenge.id)
            record(
                session,
                actor=f"user:{admin.user_id}",
                action="APPROVER_CREDENTIAL_ENROLLED",
                subject=f"user:{binding['user_id']}",
                detail={
                    "credential": str(enrolled),
                    "credential_id": binding["credential_id"],
                    "role": binding["role"],
                    "challenge_id": str(challenge.id),
                },
            )
            return {
                "credential": str(enrolled),
                "user_id": binding["user_id"],
                "role": binding["role"],
            }

        return self._transaction(
            "ENROLMENT_REFUSED", SIGNER_ACTOR, f"signer_challenge:{challenge_id}", work
        )

    def enroll_first_admin(
        self, user_id: uuid.UUID, registration: Mapping[str, Any], label: str | None = None
    ) -> dict[str, Any]:
        def work(session: Session) -> dict[str, Any]:
            try:
                parsed = parse_registration(registration, self.rp)
            except WebAuthnError as exc:
                raise SignerRefusal(f"malformed registration: {exc}", 400) from None
            _lock_enrolment(session)
            if _credential_count(session) != 0:
                raise SignerRefusal(
                    "credentials already exist; enrolment needs an existing admin proof", 409
                )
            user = self._ensure_user_active(session, user_id)
            if user.role != "admin":
                raise SignerRefusal("the first credential must belong to an admin", 403)
            enrolled = _insert_credential(
                session,
                user_id=user_id,
                role="admin",
                credential_id=parsed.credential_id,
                public_key=parsed.public_key,
                algorithm=parsed.algorithm,
                sign_count=parsed.sign_count,
                label=label,
                enrolled_by=HOST_ACTOR,
            )
            record(
                session,
                actor=HOST_ACTOR,
                action="SIGNER_FIRST_ADMIN_ENROLLED",
                subject=f"user:{user_id}",
                detail={"credential": str(enrolled), "credential_id": parsed.credential_id},
            )
            return {"credential": str(enrolled), "user_id": str(user_id), "role": "admin"}

        return self._transaction("SIGNER_FIRST_ADMIN_REFUSED", HOST_ACTOR, f"user:{user_id}", work)


def _json(value: Any) -> str:
    return canonical_json(value).decode("utf-8")


def _lock_enrolment(session: Session) -> None:
    session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": ENROLMENT_LOCK})


def _credential_count(session: Session) -> int:
    return int(session.execute(text("SELECT count(*) FROM approver_credential")).scalar_one())


def _credential_exists(session: Session, credential_id: str) -> bool:
    return (
        session.execute(
            text("SELECT 1 FROM approver_credential WHERE credential_id = :cid"),
            {"cid": credential_id},
        ).first()
        is not None
    )


def _insert_credential(
    session: Session,
    *,
    user_id: uuid.UUID,
    role: str,
    credential_id: str,
    public_key: bytes,
    algorithm: int,
    sign_count: int,
    label: str | None,
    enrolled_by: str,
) -> uuid.UUID:
    return session.execute(
        text(
            "INSERT INTO approver_credential (user_id, role, credential_id, public_key, "
            "algorithm, sign_count, label, enrolled_by) VALUES (:user, :role, :cid, :key, "
            ":alg, :count, :label, :by) RETURNING id"
        ),
        {
            "user": user_id,
            "role": role,
            "cid": credential_id,
            "key": public_key,
            "alg": algorithm,
            "count": sign_count,
            "label": label,
            "by": enrolled_by,
        },
    ).scalar_one()
