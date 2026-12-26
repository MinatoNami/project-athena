from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from athena.investigation.mandate import MandateVerifier, key_fingerprint


class InMemoryMandateSigner:
    def __init__(self, *, key_id: str | None = None) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = key_id or key_fingerprint(self.public_key)
        self.bodies: list[bytes] = []

    def sign(self, body: bytes) -> tuple[bytes, str]:
        self.bodies.append(body)
        return self._key.sign(body), self.key_id

    def verifier(self, **options) -> MandateVerifier:
        return MandateVerifier(self.public_key, **options)
