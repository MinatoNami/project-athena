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
        self._unusable: str | None = None
        self._unavailable: str | None = None

    @property
    def fingerprints(self) -> set[str]:
        return {fingerprint for _, fingerprint in self._pins}

    def keys(self) -> list[bytes]:
        if self._keys is None:
            self._keys = []
            for url, _ in self._pins:
                try:
                    key = feeds.fetch_csaf_key(self._client, url)
                except (feeds.RedirectRefused, feeds.DocumentError) as exc:
                    self._unusable = str(exc)
                    continue
                except feeds.IntegrityFileUnavailable as exc:
                    self._unavailable = str(exc)
                    continue
                if key is not None:
                    self._keys.append(key)
        return self._keys

    def verify(self, document: bytes, signature: bytes) -> openpgp.Verdict:
        """A key that could not be read matters only when no other key settles the signature."""
        if not self._pins:
            return openpgp.Verdict(
                openpgp.UNVERIFIED, "the provider publishes no pinned key fingerprint"
            )
        verdict = openpgp.verify_detached(document, signature, self.keys(), self.fingerprints)
        if verdict.status != openpgp.UNVERIFIED:
            return verdict
        if self._unavailable:
            raise feeds.IntegrityFileUnavailable(
                f"a provider key could not be fetched: {self._unavailable}"
            )
        if self._unusable:
            return openpgp.Verdict(openpgp.BAD, f"a provider key is unusable: {self._unusable}")
        return verdict


def check(
    client: httpx.Client,
    entry: csaf.IndexEntry,
    document: bytes,
    keys: ProviderKeys,
    *,
    require_signature: bool,
) -> Integrity:
    """Raises `IntegrityFileUnavailable` when a file needed to decide could not be fetched."""
    try:
        hashes = [
            (algorithm, feeds.fetch_csaf_companion(client, url))
            for algorithm, url in csaf.hash_urls(entry)
        ]
        signature = feeds.fetch_csaf_companion(client, csaf.signature_url(entry))
    except (feeds.RedirectRefused, feeds.DocumentError) as exc:
        return Integrity(REJECTED, f"a hash or signature file is unusable: {exc}")
    return assess(document, hashes, signature, keys.verify, require_signature=require_signature)
