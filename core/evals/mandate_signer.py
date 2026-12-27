from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from athena.investigation.mandate import MandateVerifier
from athena.signing.client import MandateSigner, SignerClient
from athena.signing.wire import API_CALLER, WORKER_CALLER

SIGNER_BASE_URL = "http://signer.test"
MANDATE_PATH = "/v1/mandates/sign"


class InProcessSigner:
    def __init__(self, *, session_factory: Any = None) -> None:
        from fastapi.testclient import TestClient

        from athena.db.base import _get_factory
        from athena_signer.app import create_app
        from athena_signer.auth import CallerAuthenticator
        from athena_signer.keys import GrantKey, MandateKey
        from athena_signer.service import SignerService
        from athena_signer.webauthn import RelyingParty

        self.mandate_key = MandateKey(Ed25519PrivateKey.generate())
        self.worker_secret = secrets.token_bytes(48)
        self.service = SignerService(
            key=GrantKey(Ed25519PrivateKey.generate()),
            relying_party=RelyingParty(
                rp_id="athena.test", origins=frozenset({"https://athena.test"})
            ),
            session_factory=session_factory or _get_factory(),
            mandate_key=self.mandate_key,
        )
        authenticator = CallerAuthenticator(
            {API_CALLER: secrets.token_bytes(48), WORKER_CALLER: self.worker_secret}
        )
        self.http = TestClient(create_app(self.service, authenticator), base_url=SIGNER_BASE_URL)
        self.requests: list[bytes] = []
        real = self.service.sign_mandate

        def recording(body: bytes, **kwargs: Any) -> dict[str, Any]:
            self.requests.append(body)
            return real(body, **kwargs)

        self.service.sign_mandate = recording

    @property
    def public_key(self) -> bytes:
        return self.mandate_key.public_key

    def signer(self) -> MandateSigner:
        client = SignerClient(self.http, caller=WORKER_CALLER, secret=self.worker_secret)
        return MandateSigner(client, public_key=self.public_key)

    def verifier(self, **options: Any) -> MandateVerifier:
        return MandateVerifier(self.public_key, **options)


_installed: InProcessSigner | None = None


def install() -> InProcessSigner:
    global _installed
    import athena.workers.investigate as worker

    if _installed is None:
        _installed = InProcessSigner()
    signer = _installed
    worker.mandate_signer = signer.signer
    worker.mandate_verifier = signer.verifier
    return signer


@contextmanager
def installed(
    signer: InProcessSigner | None = None,
) -> Iterator[InProcessSigner]:
    import athena.workers.investigate as worker

    real: tuple[Callable[..., Any], Callable[..., Any]] = (
        worker.mandate_signer,
        worker.mandate_verifier,
    )
    signer = signer or InProcessSigner()
    worker.mandate_signer = signer.signer
    worker.mandate_verifier = signer.verifier
    try:
        yield signer
    finally:
        worker.mandate_signer, worker.mandate_verifier = real
