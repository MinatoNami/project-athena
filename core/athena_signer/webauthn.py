from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from athena_signer import cbor
from athena_signer.canonical import b64url_decode, b64url_encode

ES256 = -7
EDDSA = -8
RS256 = -257
ALGORITHMS = frozenset({ES256, EDDSA, RS256})

FLAG_USER_PRESENT = 0x01
FLAG_USER_VERIFIED = 0x04
FLAG_ATTESTED = 0x40
FLAG_EXTENSIONS = 0x80

MAX_CLIENT_DATA = 4096
MAX_AUTHENTICATOR_DATA = 4096
MAX_CREDENTIAL_ID = 1023
MIN_RSA_BITS = 2048


class WebAuthnError(ValueError):
    pass


@dataclass(frozen=True)
class RelyingParty:
    rp_id: str
    origins: frozenset[str]
    require_user_verification: bool = True

    @property
    def rp_id_hash(self) -> bytes:
        return hashlib.sha256(self.rp_id.encode("utf-8")).digest()


@dataclass(frozen=True)
class AuthenticatorData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    credential_id: bytes | None = None
    credential_key: Mapping[int, Any] | None = None


@dataclass(frozen=True)
class Registration:
    credential_id: str
    public_key: bytes
    algorithm: int
    sign_count: int


@dataclass(frozen=True)
class Assertion:
    credential_id: str
    client_data_json: bytes
    authenticator_data: bytes
    signature: bytes


@dataclass(frozen=True)
class VerifiedAssertion:
    credential_id: str
    sign_count: int
    user_verified: bool


def _decode_field(source: Mapping[str, Any], name: str, limit: int) -> bytes:
    value = source.get(name)
    if not isinstance(value, str) or not value:
        raise WebAuthnError(f"{name} must be base64url text")
    if len(value) > limit * 2:
        raise WebAuthnError(f"{name} is too long")
    try:
        raw = b64url_decode(value)
    except (ValueError, TypeError):
        raise WebAuthnError(f"{name} is not base64url") from None
    if len(raw) > limit:
        raise WebAuthnError(f"{name} is too long")
    return raw


def _response(credential: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    if not isinstance(credential, Mapping):
        raise WebAuthnError("the credential must be an object")
    credential_id = credential.get("id")
    response = credential.get("response")
    if not isinstance(credential_id, str) or not credential_id:
        raise WebAuthnError("the credential has no id")
    if credential.get("type", "public-key") != "public-key":
        raise WebAuthnError("the credential is not a public-key credential")
    if not isinstance(response, Mapping):
        raise WebAuthnError("the credential has no response")
    raw_id = _decode_field({"id": credential_id}, "id", MAX_CREDENTIAL_ID)
    return b64url_encode(raw_id), response


def parse_assertion(credential: Mapping[str, Any]) -> Assertion:
    credential_id, response = _response(credential)
    return Assertion(
        credential_id=credential_id,
        client_data_json=_decode_field(response, "clientDataJSON", MAX_CLIENT_DATA),
        authenticator_data=_decode_field(response, "authenticatorData", MAX_AUTHENTICATOR_DATA),
        signature=_decode_field(response, "signature", 1024),
    )


def parse_authenticator_data(raw: bytes) -> AuthenticatorData:
    if len(raw) < 37:
        raise WebAuthnError("authenticator data is too short")
    rp_id_hash = raw[:32]
    flags = raw[32]
    sign_count = int.from_bytes(raw[33:37], "big")
    offset = 37
    credential_id = None
    credential_key = None
    if flags & FLAG_ATTESTED:
        if len(raw) < offset + 18:
            raise WebAuthnError("attested credential data is truncated")
        offset += 16
        length = int.from_bytes(raw[offset : offset + 2], "big")
        offset += 2
        if length == 0 or length > MAX_CREDENTIAL_ID or len(raw) < offset + length:
            raise WebAuthnError("attested credential id is malformed")
        credential_id = raw[offset : offset + length]
        offset += length
        try:
            credential_key, offset = cbor.decode_prefix(raw, offset)
        except cbor.CBORError as exc:
            raise WebAuthnError(f"credential public key is malformed: {exc}") from None
        if not isinstance(credential_key, dict):
            raise WebAuthnError("credential public key is not a COSE map")
    if flags & FLAG_EXTENSIONS:
        try:
            _, offset = cbor.decode_prefix(raw, offset)
        except cbor.CBORError as exc:
            raise WebAuthnError(f"authenticator extensions are malformed: {exc}") from None
    if offset != len(raw):
        raise WebAuthnError("authenticator data has trailing bytes")
    return AuthenticatorData(rp_id_hash, flags, sign_count, credential_id, credential_key)


def cose_to_public_key(cose: Mapping[int, Any]) -> tuple[bytes, int]:
    kty = cose.get(1)
    algorithm = cose.get(3)
    if algorithm not in ALGORITHMS:
        raise WebAuthnError("the credential uses an algorithm the signer does not accept")
    try:
        if algorithm == ES256:
            if kty != 2 or cose.get(-1) != 1:
                raise WebAuthnError("ES256 keys must be EC2 on P-256")
            x, y = cose.get(-2), cose.get(-3)
            if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
                raise WebAuthnError("ES256 key coordinates are malformed")
            key: Any = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
            ).public_key()
        elif algorithm == EDDSA:
            x = cose.get(-2)
            if kty != 1 or cose.get(-1) != 6 or not isinstance(x, bytes) or len(x) != 32:
                raise WebAuthnError("EdDSA keys must be OKP Ed25519")
            key = ed25519.Ed25519PublicKey.from_public_bytes(x)
        else:
            n, e = cose.get(-1), cose.get(-2)
            if kty != 3 or not isinstance(n, bytes) or not isinstance(e, bytes):
                raise WebAuthnError("RS256 keys must be RSA")
            if n[:1] == b"\x00" or e[:1] == b"\x00":
                raise WebAuthnError("RS256 key integers must not have leading zeros")
            modulus = int.from_bytes(n, "big")
            if modulus.bit_length() < MIN_RSA_BITS:
                raise WebAuthnError(f"RS256 keys must be at least {MIN_RSA_BITS} bits")
            key = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), modulus).public_key()
    except ValueError as exc:
        if isinstance(exc, WebAuthnError):
            raise
        raise WebAuthnError("the credential public key is invalid") from None
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return spki, algorithm


def _client_data(raw: bytes, expected_type: str, rp: RelyingParty) -> Mapping[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise WebAuthnError("client data is not JSON") from None
    if not isinstance(data, dict):
        raise WebAuthnError("client data is not an object")
    if data.get("type") != expected_type:
        raise WebAuthnError(f"client data type is not {expected_type}")
    if data.get("origin") not in rp.origins:
        raise WebAuthnError("client data origin is not allowed")
    if data.get("crossOrigin") is True:
        raise WebAuthnError("cross-origin ceremonies are not accepted")
    if "tokenBinding" in data and isinstance(data["tokenBinding"], dict):
        if data["tokenBinding"].get("status") == "present":
            raise WebAuthnError("token binding is not supported")
    return data


def _check_flags(auth: AuthenticatorData, rp: RelyingParty) -> None:
    if not hmac.compare_digest(auth.rp_id_hash, rp.rp_id_hash):
        raise WebAuthnError("authenticator data names another relying party")
    if not auth.flags & FLAG_USER_PRESENT:
        raise WebAuthnError("the user was not present")
    if rp.require_user_verification and not auth.flags & FLAG_USER_VERIFIED:
        raise WebAuthnError("the user was not verified")


def parse_registration(credential: Mapping[str, Any], rp: RelyingParty) -> Registration:
    credential_id, response = _response(credential)
    client_data = _decode_field(response, "clientDataJSON", MAX_CLIENT_DATA)
    attestation = _decode_field(response, "attestationObject", 8192)
    _client_data(client_data, "webauthn.create", rp)
    try:
        statement = cbor.decode(attestation)
    except cbor.CBORError as exc:
        raise WebAuthnError(f"attestation object is malformed: {exc}") from None
    if not isinstance(statement, dict):
        raise WebAuthnError("attestation object is not a map")
    if statement.get("fmt") != "none" or statement.get("attStmt") not in ({}, None):
        raise WebAuthnError("only attestation format none is accepted")
    raw_auth = statement.get("authData")
    if not isinstance(raw_auth, bytes):
        raise WebAuthnError("attestation object has no authenticator data")
    auth = parse_authenticator_data(raw_auth)
    _check_flags(auth, rp)
    if auth.credential_id is None or auth.credential_key is None:
        raise WebAuthnError("registration carries no attested credential")
    if b64url_encode(auth.credential_id) != credential_id:
        raise WebAuthnError("registration credential id does not match its id")
    public_key, algorithm = cose_to_public_key(auth.credential_key)
    return Registration(credential_id, public_key, algorithm, auth.sign_count)


def verify_signature(public_key: bytes, algorithm: int, signature: bytes, message: bytes) -> None:
    try:
        key = serialization.load_der_public_key(public_key)
    except ValueError:
        raise WebAuthnError("the stored credential key is unreadable") from None
    try:
        if algorithm == ES256 and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        elif algorithm == EDDSA and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, message)
        elif algorithm == RS256 and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise WebAuthnError("the stored credential key does not match its algorithm")
    except InvalidSignature:
        raise WebAuthnError("the assertion signature does not verify") from None


def verify_assertion(
    assertion: Assertion,
    *,
    rp: RelyingParty,
    challenge: bytes,
    public_key: bytes,
    algorithm: int,
    stored_sign_count: int,
    allowed_credentials: Iterable[str],
) -> VerifiedAssertion:
    if assertion.credential_id not in set(allowed_credentials):
        raise WebAuthnError("the credential is not allowed for this challenge")
    data = _client_data(assertion.client_data_json, "webauthn.get", rp)
    offered = data.get("challenge")
    if not isinstance(offered, str):
        raise WebAuthnError("client data has no challenge")
    try:
        offered_raw = b64url_decode(offered)
    except (ValueError, TypeError):
        raise WebAuthnError("client data challenge is not base64url") from None
    if not hmac.compare_digest(offered_raw, challenge):
        raise WebAuthnError("the assertion was made over another challenge")
    auth = parse_authenticator_data(assertion.authenticator_data)
    _check_flags(auth, rp)
    message = assertion.authenticator_data + hashlib.sha256(assertion.client_data_json).digest()
    verify_signature(public_key, algorithm, assertion.signature, message)
    if (auth.sign_count or stored_sign_count) and auth.sign_count <= stored_sign_count:
        raise WebAuthnError("the authenticator signature counter did not advance")
    return VerifiedAssertion(
        credential_id=assertion.credential_id,
        sign_count=auth.sign_count,
        user_verified=bool(auth.flags & FLAG_USER_VERIFIED),
    )
