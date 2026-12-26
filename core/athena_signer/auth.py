from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from athena.scanners.runner_auth import (
    MIN_SECRET_BYTES,
    RequestVerifier,
    RunnerAuthError,
    sign_response,
)
from athena.signing.wire import (
    API_CALLER,
    CALLER_HEADER,
    WORKER_CALLER,
)

CALLER_ROUTES: Mapping[str, frozenset[tuple[str, str]]] = {
    API_CALLER: frozenset(
        {
            ("POST", "/v1/approvals/challenge"),
            ("POST", "/v1/approvals"),
            ("POST", "/v1/enrolments/challenge"),
            ("POST", "/v1/enrolments"),
            ("POST", "/v1/grants/revoke"),
        }
    ),
    WORKER_CALLER: frozenset({("POST", "/v1/mandates/sign")}),
}

OPEN_ROUTES = frozenset({("GET", "/healthz")})

_CALLER = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


def load_caller_secret(path: str | Path) -> bytes:
    source = Path(path)
    if not source.is_file():
        raise ValueError(f"signer caller secret {source} does not exist")
    secret = source.read_bytes().strip()
    if len(secret) < MIN_SECRET_BYTES:
        raise ValueError(f"a signer caller secret must be at least {MIN_SECRET_BYTES} bytes")
    return secret


@dataclass(frozen=True)
class Caller:
    name: str
    secret: bytes
    nonce: str

    def sign(self, status: int, body: bytes) -> str:
        return sign_response(self.secret, self.nonce, status, body)


class CallerRejected(Exception):
    def __init__(
        self, reason: str, status: int, caller: str | None, authentic: Caller | None = None
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status
        self.caller = caller
        self.authentic = authentic


class CallerAuthenticator:
    def __init__(
        self,
        secrets: Mapping[str, bytes],
        *,
        max_skew: int = 60,
        now: Callable[[], float] = time.time,
        routes: Mapping[str, frozenset[tuple[str, str]]] = CALLER_ROUTES,
    ) -> None:
        unknown = set(secrets) - set(routes)
        if unknown:
            raise ValueError(f"no signer routes are defined for {sorted(unknown)}")
        if not secrets:
            raise ValueError("the signer needs at least one caller secret")
        distinct = {bytes(secret) for secret in secrets.values()}
        if len(distinct) != len(secrets):
            raise ValueError("every signer caller needs its own secret")
        self._secrets = dict(secrets)
        self._routes = routes
        self._verifiers = {
            name: RequestVerifier(secret, max_skew=max_skew, now=now)
            for name, secret in secrets.items()
        }

    @property
    def callers(self) -> frozenset[str]:
        return frozenset(self._secrets)

    def authenticate(
        self, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> Caller:
        claimed = headers.get(CALLER_HEADER) or ""
        if not _CALLER.fullmatch(claimed):
            raise CallerRejected("the request names no caller", 401, None)
        verifier = self._verifiers.get(claimed)
        if verifier is None:
            raise CallerRejected("the caller is not known to the signer", 401, claimed)
        try:
            nonce = verifier.verify(method, path, headers, body)
        except RunnerAuthError as exc:
            raise CallerRejected(str(exc), 401, claimed) from None
        caller = Caller(name=claimed, secret=self._secrets[claimed], nonce=nonce)
        if (method.upper(), path) not in self._routes[claimed]:
            raise CallerRejected(
                f"the {claimed} caller may not call {path}", 403, claimed, authentic=caller
            )
        return caller
