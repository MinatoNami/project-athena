from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from athena_signer.canonical import canonical_json


class SigningKeyError(RuntimeError):
    pass


def key_fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


@dataclass(frozen=True)
class SignedGrant:
    body: dict[str, Any]
    payload: str
    signature: str


class Ed25519Key:
    purpose = "signing"

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self.public_key = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.key_id = key_fingerprint(self.public_key)

    @classmethod
    def from_pem_file(cls, path: str | Path) -> Self:
        source = Path(path)
        if not source.is_file():
            raise SigningKeyError(f"{cls.purpose} private key {source} is not readable")
        loaded = serialization.load_pem_private_key(source.read_bytes(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise SigningKeyError(f"the {cls.purpose} private key must be Ed25519")
        return cls(loaded)

    def sign_bytes(self, message: bytes) -> bytes:
        return self._private_key.sign(message)


class GrantKey(Ed25519Key):
    purpose = "grant"

    def sign(self, body: dict[str, Any]) -> SignedGrant:
        if body.get("key_id") != self.key_id:
            raise SigningKeyError("a grant must name the key that signs it")
        message = canonical_json(body)
        return SignedGrant(
            body=body,
            payload=message.decode("utf-8"),
            signature=base64.b64encode(self.sign_bytes(message)).decode("ascii"),
        )


class MandateKey(Ed25519Key):
    purpose = "mandate"


def distinct_keys(grant: GrantKey, mandate: MandateKey | None) -> None:
    if mandate is not None and mandate.public_key == grant.public_key:
        raise SigningKeyError("the grant and mandate keys must be distinct")
