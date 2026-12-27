from __future__ import annotations

import base64
import binascii
import hashlib
import re
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import text
from sqlalchemy.orm import Session

VERSION = 1
KEY_BYTES = 32
KEY_ID_BYTES = 8
TAG_BYTES = 16
HEADER_BYTES = 1 + KEY_ID_BYTES + KEY_BYTES
MAX_PLAINTEXT_BYTES = 16 * 1024
MIN_SEALED_BYTES = HEADER_BYTES + TAG_BYTES + 1
MAX_SEALED_BYTES = HEADER_BYTES + TAG_BYTES + MAX_PLAINTEXT_BYTES
DOMAIN = b"athena-sealed-credential/v1"
NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")

INSERT = text(
    "INSERT INTO executor_credential (name, key_id, sealed, submitted_by) "
    "VALUES (:name, :key_id, :sealed, :submitted_by)"
)
LATEST_REVISION = text(
    "SELECT revision FROM executor_credential WHERE name = :name ORDER BY id DESC LIMIT 1"
)
KNOWN_REVISION = text(
    "SELECT 1 FROM executor_credential WHERE name = :name AND revision = :revision LIMIT 1"
)


class SealingError(ValueError):
    pass


def revision_of(sealed: bytes) -> str:
    return hashlib.sha256(sealed).hexdigest()


def pin_revisions(session: Session, parameters: Mapping[str, Any]) -> dict[str, Any]:
    """Name the sealed value each credential means now, so a later one cannot replace it."""
    names = parameters.get("credentials")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        return dict(parameters)
    given = parameters.get("credential_revisions", {})
    if not isinstance(given, Mapping):
        return dict(parameters)
    pinned = dict(given)
    for name in names:
        if name in pinned:
            known = session.execute(KNOWN_REVISION, {"name": name, "revision": str(pinned[name])})
            if known.first() is None:
                raise SealingError(f"credential {name} has no such revision")
            continue
        latest = session.execute(LATEST_REVISION, {"name": name}).scalar_one_or_none()
        if latest is None:
            raise SealingError(f"no credential named {name} has been submitted")
        pinned[name] = latest
    return {**parameters, "credential_revisions": pinned}


def key_id(public_key: bytes) -> bytes:
    return hashlib.sha256(DOMAIN + b"/key-id" + public_key).digest()[:KEY_ID_BYTES]


def parse_public_key(data: bytes) -> bytes:
    stripped = data.strip()
    if stripped.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_public_key(stripped)
        if not isinstance(loaded, X25519PublicKey):
            raise SealingError("the executor public key is not an X25519 key")
        return loaded.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if len(data) == KEY_BYTES:
        return data
    try:
        raw = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != KEY_BYTES:
        raise SealingError("the executor public key must be PEM, or 32 raw or base64 bytes")
    return raw


def read_public_key(path: str | None) -> bytes | None:
    if not path:
        return None
    source = Path(path)
    if not source.is_file():
        return None
    return parse_public_key(source.read_bytes())


def seal(recipient_public_key: bytes, name: str, plaintext: bytes) -> bytes:
    if not NAME.fullmatch(name or ""):
        raise SealingError("a credential name is 1 to 128 of a-z, 0-9, '_', '.', '-'")
    if len(recipient_public_key) != KEY_BYTES:
        raise SealingError("the executor public key must be 32 raw bytes")
    if not plaintext or len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise SealingError("a credential must be 1 to 16384 bytes")
    recipient = X25519PublicKey.from_public_bytes(recipient_public_key)
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    try:
        shared = ephemeral.exchange(recipient)
    except ValueError as exc:
        raise SealingError("the executor public key is not usable") from exc
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES + 12,
        salt=ephemeral_public + recipient_public_key,
        info=DOMAIN + b"/recipient:" + recipient_public_key,
    ).derive(shared)
    del shared
    body = ChaCha20Poly1305(material[:KEY_BYTES]).encrypt(
        material[KEY_BYTES:], plaintext, DOMAIN + b"\x00" + name.encode("utf-8")
    )
    return bytes([VERSION]) + key_id(recipient_public_key) + ephemeral_public + body


def check_sealed(sealed: bytes, recipient_public_key: bytes) -> str:
    if not MIN_SEALED_BYTES <= len(sealed) <= MAX_SEALED_BYTES:
        raise SealingError("a sealed credential has the wrong length")
    if sealed[0] != VERSION:
        raise SealingError("unknown sealed credential version")
    expected = key_id(recipient_public_key)
    if sealed[1 : 1 + KEY_ID_BYTES] != expected:
        raise SealingError("the credential is not sealed to the executor's current key")
    try:
        X25519PublicKey.from_public_bytes(sealed[1 + KEY_ID_BYTES : HEADER_BYTES])
    except ValueError as exc:
        raise SealingError("the sealed credential's ephemeral key is malformed") from exc
    return expected.hex()


def store_sealed(
    session: Session,
    *,
    name: str,
    sealed: bytes,
    recipient_public_key: bytes,
    submitted_by: uuid.UUID,
) -> str:
    if not NAME.fullmatch(name or ""):
        raise SealingError("a credential name is 1 to 128 of a-z, 0-9, '_', '.', '-'")
    fingerprint = check_sealed(sealed, recipient_public_key)
    session.execute(
        INSERT,
        {"name": name, "key_id": fingerprint, "sealed": sealed, "submitted_by": submitted_by},
    )
    return fingerprint
