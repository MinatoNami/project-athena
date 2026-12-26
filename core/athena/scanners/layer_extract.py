from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

WHITEOUT = ".wh."
OPAQUE = ".wh..wh..opq"
REFUSED_SAMPLE = 20
CHUNK = 1024 * 1024
FILE_MODE = 0o644
DIR_MODE = 0o755
MAX_METADATA = 16 * 1024 * 1024
BAD_HOST = "docker host must be tcp://host:port"
SHA256 = re.compile(r"[0-9a-f]{64}")


class LimitReached(Exception):
    pass


@dataclass
class Extraction:
    complete: bool = True
    reason: str | None = None
    layers: int = 0
    files: int = 0
    bytes: int = 0
    symlinks: int = 0
    special: int = 0
    whiteouts: int = 0
    replaced: int = 0
    refused: list[str] = field(default_factory=list)
    image_ids: list[str] = field(default_factory=list)

    def refuse(self, name: str, why: str) -> None:
        self.complete = False
        self.reason = self.reason or why
        if len(self.refused) < REFUSED_SAMPLE:
            self.refused.append(f"{why}: {name!r}"[:300])

    def summary(self) -> dict:
        return {
            "complete": self.complete,
            "reason": self.reason,
            "layers": self.layers,
            "files": self.files,
            "bytes": self.bytes,
            "symlinks": self.symlinks,
            "special": self.special,
            "whiteouts": self.whiteouts,
            "replaced": self.replaced,
            "refused": self.refused,
            "image_ids": self.image_ids,
        }


def safe_relative(name: str) -> str | None:
    if "\x00" in name:
        return None
    if name.startswith("/"):
        return None
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _is_root(name: str) -> bool:
    return all(part in ("", ".") for part in name.split("/"))


def _inside(root: str, relative: str) -> str:
    return os.path.join(root, *relative.split("/"))


def _remove(path: str) -> None:
    try:
        info = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return
    if stat.S_ISDIR(info.st_mode):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def _make_parents(root: str, relative: str) -> None:
    current = root
    for part in relative.split("/")[:-1]:
        current = os.path.join(current, part)
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            os.mkdir(current, DIR_MODE)
            continue
        if not stat.S_ISDIR(info.st_mode):
            os.unlink(current)
            os.mkdir(current, DIR_MODE)


def _displace(root: str, relative: str, result: Extraction) -> None:
    """Remove what an entry that is never created replaces, so no lower-layer content outlives it.

    `replaced` counts these paths: the image holds something there that the tree does not show.
    """
    _make_parents(root, relative)
    target = _inside(root, relative)
    if os.path.lexists(target):
        _remove(target)
        result.replaced += 1


def _whiteout(root: str, relative: str, result: Extraction) -> None:
    directory, _, name = relative.rpartition("/")
    result.whiteouts += 1
    if name == OPAQUE:
        base = _inside(root, directory) if directory else root
        if os.path.isdir(base) and not os.path.islink(base):
            for entry in os.listdir(base):
                _remove(os.path.join(base, entry))
        return
    hidden = name[len(WHITEOUT) :]
    if not hidden or hidden in (".", ".."):
        result.refuse(relative, "malformed whiteout")
        return
    _remove(_inside(root, f"{directory}/{hidden}" if directory else hidden))


def _copy(source, target: str, size: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(target, flags, FILE_MODE)
    with os.fdopen(descriptor, "wb") as out:
        remaining = size
        while remaining > 0:
            chunk = source.read(min(CHUNK, remaining))
            if not chunk:
                raise LimitReached("layer entry shorter than its header")
            out.write(chunk)
            remaining -= len(chunk)


def apply_layer(
    layer: tarfile.TarFile,
    root: str,
    result: Extraction,
    *,
    max_files: int,
    max_bytes: int,
) -> None:
    entries = 0
    for member in layer:
        entries += 1
        if entries > 2 * max_files:
            raise LimitReached("entry-count limit reached")
        relative = safe_relative(member.name)
        if relative is not None and relative.rpartition("/")[2].startswith(WHITEOUT):
            _whiteout(root, relative, result)
    for member in layer.getmembers():
        relative = safe_relative(member.name)
        if relative is None and member.isdir() and _is_root(member.name):
            continue
        if relative is None:
            result.refuse(member.name, "path escapes the image root")
            continue
        if relative.rpartition("/")[2].startswith(WHITEOUT):
            continue
        if member.isdir():
            _make_parents(root, relative + "/x")
            continue
        if member.issym():
            result.symlinks += 1
            _displace(root, relative, result)
            continue
        if not (member.isreg() or member.islnk()):
            result.special += 1
            _displace(root, relative, result)
            continue
        _extract_file(
            layer, member, relative, root, result, max_files=max_files, max_bytes=max_bytes
        )


def _extract_file(
    layer: tarfile.TarFile,
    member: tarfile.TarInfo,
    relative: str,
    root: str,
    result: Extraction,
    *,
    max_files: int,
    max_bytes: int,
) -> None:
    source_path = None
    if member.islnk():
        linked = safe_relative(member.linkname)
        if linked is None:
            result.refuse(member.name, "hard link escapes the image root")
            return
        source_path = _inside(root, linked)
        try:
            info = os.lstat(source_path)
        except OSError:
            result.refuse(member.name, "hard link to a missing file")
            return
        if not stat.S_ISREG(info.st_mode):
            result.refuse(member.name, "hard link to a non-regular file")
            return
        size = info.st_size
    else:
        size = member.size
    if result.files + 1 > max_files:
        raise LimitReached("file-count limit reached")
    if result.bytes + size > max_bytes:
        raise LimitReached("size limit reached")
    target = _inside(root, relative)
    _make_parents(root, relative)
    _remove(target)
    if source_path is not None:
        with open(source_path, "rb") as source:
            _copy(source, target, size)
    else:
        source = layer.extractfile(member)
        if source is None:
            result.refuse(member.name, "unreadable layer entry")
            return
        _copy(source, target, size)
    result.files += 1
    result.bytes += size


def _metadata(archive: tarfile.TarFile, name: str):
    member = archive.getmember(name)
    handle = archive.extractfile(member)
    if handle is None or member.size > MAX_METADATA:
        raise ValueError(f"{name} is unreadable")
    return json.loads(handle.read())


def _manifest(archive: tarfile.TarFile) -> dict:
    manifest = _metadata(archive, "manifest.json")
    if not isinstance(manifest, list) or len(manifest) != 1 or not isinstance(manifest[0], dict):
        raise ValueError("the archive must hold exactly one image")
    return manifest[0]


def _image_ids(archive: tarfile.TarFile, manifest: dict) -> list[str]:
    """The IDs Docker can know this image by.

    The classic image store uses the digest of the config, the containerd store that of the
    manifest or index the image was pulled as.
    """
    config = os.path.basename(str(manifest.get("Config"))).removesuffix(".json")
    ids = [f"sha256:{config}"] if SHA256.fullmatch(config) else []
    if "index.json" in archive.getnames():
        index = _metadata(archive, "index.json")
        entries = index.get("manifests") if isinstance(index, dict) else None
        for entry in entries if isinstance(entries, list) else []:
            digest = entry.get("digest") if isinstance(entry, dict) else None
            if isinstance(digest, str) and SHA256.fullmatch(digest.removeprefix("sha256:")):
                ids.append(digest)
    return ids[:REFUSED_SAMPLE]


def _layer_names(manifest: dict) -> list[str]:
    layers = manifest.get("Layers")
    if not isinstance(layers, list) or not all(isinstance(name, str) for name in layers):
        raise ValueError("manifest.json names no layers")
    return layers


def extract(archive_path: str, root: str, *, max_files: int, max_bytes: int) -> Extraction:
    result = Extraction()
    os.makedirs(root, DIR_MODE, exist_ok=False)
    try:
        with tarfile.open(archive_path, "r:") as archive:
            manifest = _manifest(archive)
            result.image_ids = _image_ids(archive, manifest)
            for name in _layer_names(manifest):
                if safe_relative(name) is None:
                    result.refuse(name, "layer path escapes the archive")
                    return result
                handle = archive.extractfile(archive.getmember(name))
                if handle is None:
                    result.refuse(name, "layer is not a file")
                    return result
                with tarfile.open(fileobj=handle, mode="r:*") as layer:
                    apply_layer(layer, root, result, max_files=max_files, max_bytes=max_bytes)
                result.layers += 1
    except LimitReached as exc:
        result.complete = False
        result.reason = str(exc)
    except (tarfile.TarError, KeyError, ValueError, OSError, EOFError) as exc:
        result.complete = False
        result.reason = f"archive unreadable: {type(exc).__name__}: {exc}"[:300]
    return result


def _image_url(docker_host: str, reference: str, action: str) -> str | None:
    parts = urllib.parse.urlsplit(docker_host)
    if parts.scheme != "tcp" or not parts.hostname or not parts.port:
        return None
    name = urllib.parse.quote(reference, safe="")
    return f"http://{parts.hostname}:{parts.port}/images/{name}/{action}"


def inspect(docker_host: str, references: list[str]) -> dict:
    """What Docker holds under each reference; one it does not have is left out."""
    images = []
    for reference in references:
        url = _image_url(docker_host, reference, "json")
        if url is None:
            return {"complete": False, "reason": BAD_HOST, "images": []}
        try:
            with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
                body = response.read(MAX_METADATA + 1)
            if len(body) > MAX_METADATA:
                raise ValueError("the description is too large")
            image = json.loads(body)
            images.append(
                {
                    "reference": reference,
                    "id": image["Id"],
                    "repo_digests": image.get("RepoDigests") or [],
                    "layers": (image.get("RootFS") or {}).get("Layers") or [],
                }
            )
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                return {"complete": False, "reason": f"inspect failed: {exc}"[:300], "images": []}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            return {"complete": False, "reason": f"inspect failed: {exc}"[:300], "images": []}
    return {"complete": True, "reason": None, "images": images}


def fetch(docker_host: str, reference: str, out_path: str, *, max_bytes: int) -> dict:
    url = _image_url(docker_host, reference, "get")
    if url is None:
        return {"complete": False, "reason": BAD_HOST, "bytes": 0}
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(out_path, flags, FILE_MODE)
    with os.fdopen(descriptor, "wb") as out:
        try:
            with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
                while chunk := response.read(CHUNK):
                    written += len(chunk)
                    if written > max_bytes:
                        return {
                            "complete": False,
                            "reason": "archive size limit reached",
                            "bytes": written,
                        }
                    out.write(chunk)
        except OSError as exc:
            return {"complete": False, "reason": f"export failed: {exc}"[:300], "bytes": written}
    return {"complete": True, "reason": None, "bytes": written}


def main(argv: list[str]) -> int:
    if len(argv) == 5 and argv[0] == "fetch":
        summary = fetch(argv[1], argv[2], argv[3], max_bytes=int(argv[4]))
    elif len(argv) == 5 and argv[0] == "extract":
        result = extract(argv[1], argv[2], max_files=int(argv[3]), max_bytes=int(argv[4]))
        summary = result.summary()
    elif len(argv) >= 3 and argv[0] == "inspect":
        summary = inspect(argv[1], argv[2:])
    else:
        sys.stderr.write(
            "usage: inspect HOST REF... | fetch HOST REF OUT MAX"
            " | extract ARCHIVE ROOT FILES BYTES\n"
        )
        return 2
    sys.stdout.write(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
