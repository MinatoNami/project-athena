from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path

TIMESTAMP_HEADER = "X-Athena-Timestamp"
NONCE_HEADER = "X-Athena-Nonce"
SIGNATURE_HEADER = "X-Athena-Signature"

MIN_SECRET_BYTES = 32
MAX_NONCES = 100_000

_NONCE = re.compile(r"^[0-9a-f]{32}$")
_SIGNATURE = re.compile(r"^[0-9a-f]{64}$")
_TIMESTAMP = re.compile(r"^[0-9]{1,12}$")


class RunnerAuthError(RuntimeError):
    pass


def load_secret(path: str | None) -> bytes:
    if not path:
        raise RunnerAuthError("no sandbox runner secret is configured")
    file = Path(path)
    if not file.is_file():
        raise RunnerAuthError(f"sandbox runner secret {path} does not exist")
    secret = file.read_bytes().strip()
    if len(secret) < MIN_SECRET_BYTES:
        raise RunnerAuthError(f"sandbox runner secret must be at least {MIN_SECRET_BYTES} bytes")
    return secret


def _digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _mac(secret: bytes, message: str) -> str:
    return hmac.new(secret, message.encode("utf-8"), hashlib.sha256).hexdigest()


def request_message(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    return "\n".join(("request", method.upper(), path, timestamp, nonce, _digest(body)))


def response_message(nonce: str, status: int, body: bytes) -> str:
    return "\n".join(("response", nonce, str(status), _digest(body)))


def sign_request(
    secret: bytes,
    method: str,
    path: str,
    body: bytes,
    *,
    now: Callable[[], float] = time.time,
) -> dict[str, str]:
    timestamp = str(int(now()))
    nonce = secrets.token_hex(16)
    return {
        TIMESTAMP_HEADER: timestamp,
        NONCE_HEADER: nonce,
        SIGNATURE_HEADER: _mac(secret, request_message(method, path, timestamp, nonce, body)),
    }


def sign_response(secret: bytes, nonce: str, status: int, body: bytes) -> str:
    return _mac(secret, response_message(nonce, status, body))


def verify_response(
    secret: bytes, nonce: str, status: int, body: bytes, signature: str | None
) -> None:
    if not signature or not _SIGNATURE.fullmatch(signature):
        raise RunnerAuthError("sandbox runner response is unsigned")
    if not hmac.compare_digest(sign_response(secret, nonce, status, body), signature):
        raise RunnerAuthError("sandbox runner response signature does not match")


class NonceCache:
    def __init__(self, *, window: int, now: Callable[[], float] = time.time) -> None:
        self.window = window
        self.now = now
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def claim(self, nonce: str) -> bool:
        with self._lock:
            current = self.now()
            if len(self._seen) >= MAX_NONCES:
                self._seen = {n: exp for n, exp in self._seen.items() if exp > current}
            if len(self._seen) >= MAX_NONCES:
                return False
            expiry = self._seen.get(nonce)
            if expiry is not None and expiry > current:
                return False
            self._seen[nonce] = current + self.window
            return True


class RequestVerifier:
    def __init__(
        self,
        secret: bytes,
        *,
        max_skew: int,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.secret = secret
        self.max_skew = max_skew
        self.now = now
        self.nonces = NonceCache(window=2 * max_skew + 1, now=now)

    def verify(self, method: str, path: str, headers: Mapping[str, str], body: bytes) -> str:
        timestamp = headers.get(TIMESTAMP_HEADER) or ""
        nonce = headers.get(NONCE_HEADER) or ""
        signature = headers.get(SIGNATURE_HEADER) or ""
        if not (
            _TIMESTAMP.fullmatch(timestamp)
            and _NONCE.fullmatch(nonce)
            and _SIGNATURE.fullmatch(signature)
        ):
            raise RunnerAuthError("request is not signed")
        expected = _mac(self.secret, request_message(method, path, timestamp, nonce, body))
        if not hmac.compare_digest(expected, signature):
            raise RunnerAuthError("request signature does not match")
        if abs(self.now() - int(timestamp)) > self.max_skew:
            raise RunnerAuthError("request timestamp is outside the accepted window")
        if not self.nonces.claim(nonce):
            raise RunnerAuthError("request nonce was already used")
        return nonce
