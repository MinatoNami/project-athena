"""Which local image is the one an asset names.

An image asset is keyed by the digest `docker image ls --digests` reported: that of the manifest or
index it was pulled as. Docker's own ID is that same digest in the containerd image store, and the
digest of the image's config in the classic one. A tag can be moved to another image at any time, so
it only helps to find an image, never to decide which one it is.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from athena.scanners import layers

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class ImageNotFound(RuntimeError):
    pass


class IdentityUnconfirmed(RuntimeError):
    """What would be scanned is another image than the asset, or cannot be shown to be the same."""


@dataclass(frozen=True)
class LocalImage:
    id: str
    layers: tuple[str, ...]
    reference: str
    by_digest: bool


def usable_digest(*candidates: Any) -> str | None:
    for candidate in candidates:
        if isinstance(candidate, str) and DIGEST.fullmatch(value := candidate.strip().lower()):
            return value
    return None


def locate(repository: str, tag: str | None, digest: str | None) -> LocalImage:
    """The image to scan, named by an ID that no later tag move can change."""
    # Once its tag has moved, the containerd store knows an image by its bare digest only.
    by_digest = [f"{repository}@{digest}", digest] if digest else []
    by_tag = [f"{repository}:{tag}"] if tag and tag != "<none>" else []
    references = [*by_digest, *by_tag]
    if not references:
        raise ImageNotFound("Image has neither a usable tag nor a repository digest")
    found = layers.inspect(references)
    if not found:
        raise ImageNotFound(f"No such image on the scanning host: {references[-1]}")
    if digest is None:
        raise IdentityUnconfirmed(
            f"the asset has no digest to compare {references[-1]} ({found[-1]['id']}) with"
        )
    for image in found:
        known_as = {image["id"], *(name.rpartition("@")[2] for name in image["repo_digests"])}
        if digest in known_as and DIGEST.fullmatch(image["id"]):
            return LocalImage(
                id=image["id"],
                layers=tuple(image["layers"]),
                reference=image["reference"],
                by_digest=image["reference"] in by_digest,
            )
    raise IdentityUnconfirmed(
        f"{found[-1]['reference']} is now {found[-1]['id']}, not the inventoried {digest}"
    )


def confirm_syft(document: dict[str, Any], image: LocalImage) -> None:
    """Syft names an image by its config digest, which only the classic store uses as the ID.

    The digests of the uncompressed layers are the same in both stores.
    """
    source = document.get("source")
    metadata = source.get("metadata") if isinstance(source, dict) else None
    metadata = metadata if isinstance(metadata, dict) else {}
    if metadata.get("imageID") == image.id:
        return
    scanned = metadata.get("layers")
    if isinstance(scanned, list) and image.layers == tuple(
        layer.get("digest") if isinstance(layer, dict) else None for layer in scanned
    ):
        return
    raise IdentityUnconfirmed(
        f"syft reported image {metadata.get('imageID')}, which does not match {image.id}"
    )
