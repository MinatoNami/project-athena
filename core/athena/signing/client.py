from __future__ import annotations

import base64
import binascii
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from athena.config import get_settings
from athena.scanners.runner_auth import (
    NONCE_HEADER,
    RunnerAuthError,
    sign_request,
    verify_response,
)
from athena.signing.wire import CALLER_HEADER, RESPONSE_SIGNATURE_HEADER

MIN_CALLER_SECRET_BYTES = 32


class SignerError(RuntimeError):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def key_fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def load_mandate_public_key(path: str | None = None) -> bytes | None:
    source = path or get_settings().mandate_public_key_file
    if not source or not Path(source).is_file():
        return None
    raw = Path(source).read_bytes()
    if len(raw) != 32:
        raise ValueError("the mandate public key must be 32 raw Ed25519 bytes")
    return raw


def load_caller_secret(path: str | None) -> bytes | None:
    if not path or not Path(path).is_file():
        return None
    secret = Path(path).read_bytes().strip()
    if len(secret) < MIN_CALLER_SECRET_BYTES:
        raise ValueError(
            f"the signer caller secret must be at least {MIN_CALLER_SECRET_BYTES} bytes"
        )
    return secret


class SignerClient:
    def __init__(
        self,
        client: httpx.Client | None = None,
        *,
        caller: str | None = None,
        secret: bytes | None = None,
    ) -> None:
        settings = get_settings()
        if client is None:
            client = httpx.Client(
                base_url=settings.signer_url,
                timeout=settings.signer_timeout_seconds,
                follow_redirects=False,
                trust_env=False,
            )
        self._client = client
        self._caller = caller if caller is not None else settings.signer_caller
        self._secret = (
            secret if secret is not None else load_caller_secret(settings.signer_secret_file)
        )

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        if not self._caller or not self._secret:
            raise SignerError(503, "this service holds no signer caller credential")
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = sign_request(self._secret, "POST", path, raw)
        nonce = headers[NONCE_HEADER]
        headers[CALLER_HEADER] = self._caller
        headers["Content-Type"] = "application/json"
        try:
            response = self._client.post(path, content=raw, headers=headers)
        except httpx.HTTPError as exc:
            raise SignerError(502, f"the signer is unreachable: {type(exc).__name__}") from None
        try:
            verify_response(
                self._secret,
                nonce,
                response.status_code,
                response.content,
                response.headers.get(RESPONSE_SIGNATURE_HEADER),
            )
        except RunnerAuthError:
            if response.status_code == 401:
                raise SignerError(
                    502, "the signer did not accept this service's credential"
                ) from None
            raise SignerError(502, "the signer's answer is not authentic") from None
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        if response.status_code >= 400:
            detail = payload.get("detail") if isinstance(payload, dict) else None
            status = response.status_code if response.status_code < 500 else 502
            raise SignerError(status, str(detail or "the signer refused the request"))
        if not isinstance(payload, dict):
            raise SignerError(502, "the signer answered with something other than an object")
        return payload

    def request_approval_challenge(
        self, change_record_id: uuid.UUID, approver_id: uuid.UUID
    ) -> dict[str, Any]:
        return self._post(
            "/v1/approvals/challenge",
            {"change_record_id": str(change_record_id), "approver_id": str(approver_id)},
        )

    def submit_approval(
        self, challenge_id: uuid.UUID, change_record_id: uuid.UUID, credential: dict[str, Any]
    ) -> dict[str, Any]:
        return self._post(
            "/v1/approvals",
            {
                "challenge_id": str(challenge_id),
                "change_record_id": str(change_record_id),
                "credential": credential,
            },
        )

    def request_enrolment_challenge(
        self,
        *,
        admin_id: uuid.UUID,
        user_id: uuid.UUID,
        role: str,
        registration: dict[str, Any],
        label: str | None,
    ) -> dict[str, Any]:
        return self._post(
            "/v1/enrolments/challenge",
            {
                "admin_id": str(admin_id),
                "user_id": str(user_id),
                "role": role,
                "registration": registration,
                "label": label,
            },
        )

    def submit_enrolment(
        self, challenge_id: uuid.UUID, credential: dict[str, Any]
    ) -> dict[str, Any]:
        return self._post(
            "/v1/enrolments", {"challenge_id": str(challenge_id), "credential": credential}
        )

    def sign_mandate(self, body: bytes) -> dict[str, Any]:
        return self._post("/v1/mandates/sign", {"body": base64.b64encode(body).decode("ascii")})

    def revoke_grant(
        self, grant_id: uuid.UUID, revoker_id: uuid.UUID, reason: str
    ) -> dict[str, Any]:
        return self._post(
            "/v1/grants/revoke",
            {"grant_id": str(grant_id), "revoker_id": str(revoker_id), "reason": reason},
        )


class MandateSigner:
    def __init__(
        self, client: SignerClient | None = None, *, public_key: bytes | None = None
    ) -> None:
        self._client = client or SignerClient()
        self._public_key = public_key if public_key is not None else load_mandate_public_key()

    def sign(self, body: bytes) -> tuple[bytes, str]:
        answer = self._client.sign_mandate(body)
        try:
            signature = base64.b64decode(str(answer.get("signature", "")), validate=True)
        except (binascii.Error, ValueError):
            raise SignerError(502, "the signer returned a malformed signature") from None
        key_id = answer.get("key_id")
        if not isinstance(key_id, str) or not key_id or not signature:
            raise SignerError(502, "the signer returned an incomplete mandate signature")
        if self._public_key is not None:
            if key_id != key_fingerprint(self._public_key):
                raise SignerError(502, "the signer used a mandate key this service does not trust")
            try:
                Ed25519PublicKey.from_public_bytes(self._public_key).verify(signature, body)
            except InvalidSignature:
                raise SignerError(502, "the mandate signature does not verify") from None
        return signature, key_id
