from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from athena.intel import csaf, feeds, openpgp

SIGNED = "signed"
HASHED = "hashed"
UNVERIFIED = "unverified"
REJECTED = "rejected"

Verifier = Callable[[bytes, bytes], openpgp.Verdict]


@dataclass(frozen=True)
class Integrity:
    status: str
    detail: str

    @property
    def accepted(self) -> bool:
        return self.status != REJECTED


def assess(
    document: bytes,
    hashes: list[tuple[str, bytes | None]],
    signature: bytes | None,
    verify: Verifier,
    *,
    require_signature: bool,
) -> Integrity:
    checked = []
    for algorithm, body in hashes:
        if body is None:
            continue
        published = csaf.published_digest(body, algorithm)
        if published is None:
            return Integrity(REJECTED, f"the published .{algorithm} file is not a {algorithm} hash")
        if not csaf.digest_matches(document, algorithm, published):
            return Integrity(REJECTED, f"{algorithm} mismatch against the published .{algorithm}")
        checked.append(algorithm)

    hashed = f"; {', '.join(checked)} matched" if checked else ""
    if signature is None:
        verdict = openpgp.Verdict(openpgp.UNVERIFIED, "no .asc signature is published")
    else:
        verdict = verify(document, signature)
    if verdict.status == openpgp.BAD:
        return Integrity(REJECTED, f"OpenPGP signature rejected: {verdict.reason}")
    if verdict.status == openpgp.VERIFIED:
        return Integrity(SIGNED, f"signed by {verdict.fingerprint}{hashed}")
    if require_signature:
        return Integrity(REJECTED, f"a verified signature is required: {verdict.reason}")
    if checked:
        return Integrity(HASHED, f"signature not verified ({verdict.reason}){hashed}")
    return Integrity(UNVERIFIED, f"signature not verified ({verdict.reason}); no hash published")


class ProviderKeys:
    def __init__(self, client: httpx.Client, metadata: dict[str, Any]) -> None:
        self._client = client
        self._pins = csaf.pinned_keys(metadata)
        self._keys: list[bytes] | None = None

    @property
    def fingerprints(self) -> set[str]:
        return {fingerprint for _, fingerprint in self._pins}

    def keys(self) -> list[bytes]:
        if self._keys is None:
            fetched = (feeds.fetch_csaf_optional(self._client, url) for url, _ in self._pins)
            self._keys = [key for key in fetched if key]
        return self._keys

    def verify(self, document: bytes, signature: bytes) -> openpgp.Verdict:
        if not self._pins:
            return openpgp.Verdict(
                openpgp.UNVERIFIED, "the provider publishes no pinned key fingerprint"
            )
        return openpgp.verify_detached(document, signature, self.keys(), self.fingerprints)


def check(
    client: httpx.Client,
    entry: csaf.IndexEntry,
    document: bytes,
    keys: ProviderKeys,
    *,
    require_signature: bool,
) -> Integrity:
    hashes = [
        (algorithm, feeds.fetch_csaf_optional(client, url))
        for algorithm, url in csaf.hash_urls(entry)
    ]
    signature = feeds.fetch_csaf_optional(client, csaf.signature_url(entry))
    return assess(document, hashes, signature, keys.verify, require_signature=require_signature)
