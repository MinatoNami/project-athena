from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
KEY_BYTES = 32
KEY_ID_BYTES = 8
TAG_BYTES = 16
HEADER_BYTES = 1 + KEY_ID_BYTES + KEY_BYTES
MIN_SEALED_BYTES = HEADER_BYTES + TAG_BYTES
MAX_PLAINTEXT_BYTES = 16 * 1024
DOMAIN = b"athena-sealed-credential/v1"


class SealedCredentialError(Exception):
    pass


def public_bytes(public_key: X25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(public_key: bytes) -> bytes:
    return hashlib.sha256(DOMAIN + b"/key-id" + public_key).digest()[:KEY_ID_BYTES]


def _aad(name: str) -> bytes:
    return DOMAIN + b"\x00" + name.encode("utf-8")


def _derive(shared: bytes, ephemeral: bytes, recipient: bytes) -> tuple[bytes, bytes]:
    material = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES + 12,
        salt=ephemeral + recipient,
        info=DOMAIN + b"/recipient:" + recipient,
    ).derive(shared)
    return material[:KEY_BYTES], material[KEY_BYTES:]


def seal(recipient_public_key: bytes, name: str, plaintext: bytes) -> bytes:
    if len(recipient_public_key) != KEY_BYTES:
        raise SealedCredentialError("the recipient public key must be 32 raw bytes")
    if not plaintext or len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise SealedCredentialError("a credential must be 1 to 16384 bytes")
    recipient = X25519PublicKey.from_public_bytes(recipient_public_key)
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = public_bytes(ephemeral.public_key())
    try:
        shared = ephemeral.exchange(recipient)
    except ValueError as exc:
        raise SealedCredentialError("the recipient public key is not usable") from exc
    key, nonce = _derive(shared, ephemeral_public, recipient_public_key)
    body = ChaCha20Poly1305(key).encrypt(nonce, plaintext, _aad(name))
    return bytes([VERSION]) + key_id(recipient_public_key) + ephemeral_public + body


def open_sealed(private_key: X25519PrivateKey, name: str, sealed: bytes) -> bytes:
    if len(sealed) < MIN_SEALED_BYTES or sealed[0] != VERSION:
        raise SealedCredentialError("not a sealed credential")
    recipient = public_bytes(private_key.public_key())
    if not hmac.compare_digest(sealed[1 : 1 + KEY_ID_BYTES], key_id(recipient)):
        raise SealedCredentialError("the credential is sealed to another key")
    ephemeral_public = sealed[1 + KEY_ID_BYTES : HEADER_BYTES]
    try:
        shared = private_key.exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
    except ValueError as exc:
        raise SealedCredentialError("the credential's ephemeral key is not usable") from exc
    key, nonce = _derive(shared, ephemeral_public, recipient)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, sealed[HEADER_BYTES:], _aad(name))
    except InvalidTag:
        raise SealedCredentialError("the credential failed authentication") from None


def load_private_key(data: bytes) -> X25519PrivateKey:
    stripped = data.strip()
    if stripped.startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_private_key(stripped, password=None)
        if not isinstance(loaded, X25519PrivateKey):
            raise SealedCredentialError("the executor key is not an X25519 private key")
        return loaded
    raw = data if len(data) == KEY_BYTES else _b64(stripped)
    if len(raw) != KEY_BYTES:
        raise SealedCredentialError("the executor key must be PEM, or 32 raw or base64 bytes")
    return X25519PrivateKey.from_private_bytes(raw)


def _b64(data: bytes) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError):
        return b""


def generate_keypair() -> tuple[bytes, bytes]:
    private = X25519PrivateKey.generate()
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return pem, public_bytes(private.public_key())
