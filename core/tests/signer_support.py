from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from sqlalchemy import text

from athena_signer import cbor
from athena_signer.canonical import b64url_encode, sha256_hex
from athena_signer.webauthn import EDDSA, ES256, RS256, RelyingParty

API_SECRET = b"a" * 48
WORKER_SECRET = b"w" * 48

RP_ID = "athena.test"
ORIGIN = "https://athena.test"
RELYING_PARTY = RelyingParty(rp_id=RP_ID, origins=frozenset({ORIGIN}))


class FakeAuthenticator:
    def __init__(
        self,
        algorithm: int = ES256,
        *,
        rp_id: str = RP_ID,
        origin: str = ORIGIN,
        rsa_bits: int = 2048,
        modulus_padding: int = 0,
        exponent_padding: int = 0,
    ):
        self.algorithm = algorithm
        self.rp_id = rp_id
        self.origin = origin
        self.raw_id = os.urandom(32)
        self.credential_id = b64url_encode(self.raw_id)
        self.counter = 0
        self.modulus_padding = modulus_padding
        self.exponent_padding = exponent_padding
        if algorithm == ES256:
            self._key = ec.generate_private_key(ec.SECP256R1())
        elif algorithm == EDDSA:
            self._key = ed25519.Ed25519PrivateKey.generate()
        elif algorithm == RS256:
            self._key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        else:
            raise ValueError("unsupported test algorithm")

    def _cose(self) -> dict:
        if self.algorithm == ES256:
            numbers = self._key.public_key().public_numbers()
            return {
                1: 2,
                3: ES256,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        if self.algorithm == RS256:
            public = self._key.public_key().public_numbers()
            modulus = public.n.to_bytes((public.n.bit_length() + 7) // 8, "big")
            return {
                1: 3,
                3: RS256,
                -1: b"\x00" * self.modulus_padding + modulus,
                -2: b"\x00" * self.exponent_padding + public.e.to_bytes(3, "big"),
            }
        raw = self._key.public_key().public_bytes_raw()
        return {1: 1, 3: EDDSA, -1: 6, -2: raw}

    def _auth_data(self, flags: int, *, attested: bool = False, rp_id: str | None = None) -> bytes:
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        body = rp_hash + bytes([flags | (0x40 if attested else 0)])
        body += self.counter.to_bytes(4, "big")
        if attested:
            body += b"\x00" * 16 + len(self.raw_id).to_bytes(2, "big") + self.raw_id
            body += cbor.encode(self._cose())
        return body

    def registration(self, *, flags: int = 0x05, fmt: str = "none") -> dict:
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": b64url_encode(os.urandom(32)),
                "origin": self.origin,
            }
        ).encode()
        attestation = cbor.encode(
            {"fmt": fmt, "attStmt": {}, "authData": self._auth_data(flags, attested=True)}
        )
        return {
            "id": self.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client_data),
                "attestationObject": b64url_encode(attestation),
            },
        }

    def assertion(
        self,
        challenge: str,
        *,
        flags: int = 0x05,
        origin: str | None = None,
        kind: str = "webauthn.get",
        rp_id: str | None = None,
        advance: bool = True,
    ) -> dict:
        if advance:
            self.counter += 1
        client_data = json.dumps(
            {"type": kind, "challenge": challenge, "origin": origin or self.origin}
        ).encode()
        auth_data = self._auth_data(flags, rp_id=rp_id)
        message = auth_data + hashlib.sha256(client_data).digest()
        if self.algorithm == ES256:
            signature = self._key.sign(message, ec.ECDSA(hashes.SHA256()))
        elif self.algorithm == RS256:
            signature = self._key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        else:
            signature = self._key.sign(message)
        return {
            "id": self.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client_data),
                "authenticatorData": b64url_encode(auth_data),
                "signature": b64url_encode(signature),
            },
        }


NOOP_TARGET = "asset:fixture"


def noop_plan(target: str = NOOP_TARGET) -> dict:
    return {"action": "noop", "target": target, "changes": []}


def make_user(connection, role: str) -> uuid.UUID:
    user_id = uuid.uuid4()
    connection.execute(
        text(
            "INSERT INTO app_user (id, email, password_hash, role) VALUES (:id, :email, 'x', :role)"
        ),
        {"id": user_id, "email": f"{role}-{user_id.hex[:10]}@example.test", "role": role},
    )
    return user_id


def make_change_record(
    connection,
    requester_id: uuid.UUID,
    *,
    target: str = NOOP_TARGET,
    finding_id: uuid.UUID | None = None,
    advisory_revision: int | None = None,
    plan: dict | None = None,
    action: str = "noop",
    parameters: dict | None = None,
) -> uuid.UUID:
    plan = plan or noop_plan(target)
    return connection.execute(
        text(
            "INSERT INTO change_record (action, target, parameters, finding_id, "
            "advisory_revision, dry_run_output, dry_run_digest, requester_id) VALUES (:action, "
            ":target, CAST(:parameters AS jsonb), :finding, :revision, CAST(:plan AS jsonb), "
            ":digest, :requester) RETURNING id"
        ),
        {
            "action": action,
            "target": target,
            "parameters": json.dumps(parameters or {}),
            "finding": finding_id,
            "revision": advisory_revision,
            "plan": json.dumps(plan),
            "digest": sha256_hex(plan),
            "requester": requester_id,
        },
    ).scalar_one()


def wipe_signer_state(connection) -> None:
    connection.execute(text("DELETE FROM verification_run"))
    connection.execute(text("DELETE FROM approval_proposal"))
    connection.execute(text("ALTER TABLE change_record DISABLE TRIGGER change_record_guard"))
    connection.execute(text("UPDATE change_record SET claimed_by_grant = NULL"))
    connection.execute(text("ALTER TABLE change_record ENABLE TRIGGER change_record_guard"))
    connection.execute(text("DELETE FROM approval_grant"))
    connection.execute(text("DELETE FROM signer_challenge"))
    connection.execute(text("DELETE FROM approver_credential"))
    connection.execute(text("DELETE FROM change_record"))
    connection.execute(text("TRUNCATE signed_mandate"))


def caller_authenticator(**overrides):
    from athena_signer.auth import CallerAuthenticator

    return CallerAuthenticator({"api": API_SECRET, "worker": WORKER_SECRET}, **overrides)


def drop_finding(engine, made: tuple[uuid.UUID, uuid.UUID, uuid.UUID]) -> None:
    finding_id, asset_id, component_id = made
    with engine.begin() as connection:
        vulnerability = connection.execute(
            text("SELECT vulnerability_id FROM finding WHERE id = :id"), {"id": finding_id}
        ).scalar_one_or_none()
        connection.execute(text("DELETE FROM finding WHERE id = :id"), {"id": finding_id})
        connection.execute(text("DELETE FROM asset WHERE id = :id"), {"id": asset_id})
        connection.execute(text("DELETE FROM component WHERE id = :id"), {"id": component_id})
        connection.execute(text("DELETE FROM vulnerability WHERE id = :id"), {"id": vulnerability})


def make_finding(engine) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    from sqlalchemy.orm import Session

    from athena.db.models import Asset, Component, Finding, Vulnerability

    with Session(engine) as session:
        vid = f"CVE-2098-{uuid.uuid4().int % 10**9}"
        session.add(Vulnerability(id=vid, content_hash=f"h{vid}", revision=1, cvss_score=7.5))
        asset = Asset(
            kind="host",
            identity_key=f"h-{uuid.uuid4().hex}",
            display_name="h",
            tier="production",
            exposure="internet",
        )
        component = Component(ecosystem="pypi", name=f"p-{uuid.uuid4().hex[:6]}", version="1.0")
        session.add_all([asset, component])
        session.flush()
        now = datetime.now(UTC)
        finding = Finding(
            group_key=vid,
            vulnerability_id=vid,
            asset_id=asset.id,
            component_id=component.id,
            state="discovered",
            match_method="purl_exact_range",
            match_confidence=0.95,
            advisory_revision=1,
            first_seen=now,
            state_changed_at=now,
        )
        session.add(finding)
        session.commit()
        return finding.id, asset.id, component.id


class MovableClock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta) -> None:
        self.now += timedelta(**delta)
