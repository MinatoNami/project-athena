from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from athena.investigation.mandate import MandateVerifier
from athena.signing.client import MandateSigner, SignerClient

SIGNER_BASE_URL = "http://signer.test"
MANDATE_PATH = "/v1/mandates/sign"


class InProcessSigner:
    def __init__(self, *, session_factory: Any = None) -> None:
        from athena.db.base import _get_factory
        from athena_signer.keys import GrantKey, MandateKey
        from athena_signer.service import SignerService
        from athena_signer.webauthn import RelyingParty

        self.mandate_key = MandateKey(Ed25519PrivateKey.generate())
        self.service = SignerService(
            key=GrantKey(Ed25519PrivateKey.generate()),
            relying_party=RelyingParty(
                rp_id="athena.test", origins=frozenset({"https://athena.test"})
            ),
            session_factory=session_factory or _get_factory(),
            mandate_key=self.mandate_key,
        )
        self.requests: list[bytes] = []
        self.transport = httpx.MockTransport(self._handle)

    @property
    def public_key(self) -> bytes:
        return self.mandate_key.public_key

    def _handle(self, request: httpx.Request) -> httpx.Response:
        from athena_signer.service import SignerRefusal

        if request.method != "POST" or request.url.path != MANDATE_PATH:
            return httpx.Response(404, json={"detail": "not found"})
        try:
            raw = base64.b64decode(json.loads(request.content)["body"], validate=True)
        except (KeyError, TypeError, ValueError, binascii.Error):
            return httpx.Response(400, json={"detail": "body must be base64"})
        self.requests.append(raw)
        try:
            return httpx.Response(200, json=self.service.sign_mandate(raw))
        except SignerRefusal as refusal:
            return httpx.Response(refusal.status, json={"detail": refusal.reason})

    def signer(self) -> MandateSigner:
        client = httpx.Client(base_url=SIGNER_BASE_URL, transport=self.transport)
        return MandateSigner(SignerClient(client), public_key=self.public_key)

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
