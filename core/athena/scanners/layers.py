from __future__ import annotations

import contextlib
import json
import pathlib
import re
import shutil
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import structlog

from athena.config import get_settings
from athena.scanners import layer_extract
from athena.scanners.egress import EgressAllowlist, internal_destination_from_url
from athena.scanners.sandbox import Mount, SandboxResult, SandboxSpec, run_sandboxed

log = structlog.get_logger(__name__)

TOOL = "athena-layers"
PURPOSE = "layers.image"
ROOT = "/scratch"
INSPECT_TIMEOUT = 120
FETCH_TIMEOUT = 900
EXTRACT_TIMEOUT = 900
SCRATCH_PATTERN = re.compile(r"imagelayers-[0-9a-f]{12}")
SCRIPT = "tool/layer_extract.py"


@dataclass
class ImageTree:
    scratch: str
    local_root: pathlib.Path
    complete: bool
    reason: str | None
    summary: dict[str, Any] = field(default_factory=dict)

    @property
    def path_in_volume(self) -> str:
        return f"{self.scratch}/rootfs"


class ExtractionFailed(RuntimeError):
    pass


def image_version(image: str) -> str | None:
    reference = image.split("@", 1)[0]
    tail = reference.rsplit("/", 1)[-1]
    return tail.split(":", 1)[1] if ":" in tail else None


def layers_egress(reference: str) -> EgressAllowlist:
    return EgressAllowlist(
        purpose=PURPOSE,
        destinations=(internal_destination_from_url(get_settings().docker_proxy_host),),
        subject=reference,
    )


def _spec(scratch: str, command: list[str], *, timeout: int, egress=None) -> SandboxSpec:
    settings = get_settings()
    home = f"{ROOT}/{scratch}"
    return SandboxSpec(
        image=settings.layer_image,
        command=["python", "-I", f"{home}/{SCRIPT}", *command],
        mounts=[Mount(volume=settings.work_volume, target=ROOT, read_only=False)],
        egress=egress,
        timeout=timeout,
        env={"HOME": home, "TMPDIR": home, "PYTHONDONTWRITEBYTECODE": "1"},
    )


def _summary(result: SandboxResult, step: str) -> dict[str, Any]:
    if not result.ok:
        raise ExtractionFailed(
            f"image {step} failed ({result.diagnosis}): {result.stderr.strip()[-300:]}"
        )
    try:
        summary = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise ExtractionFailed(f"image {step} did not report a summary") from exc
    if not isinstance(summary, dict) or not isinstance(summary.get("complete"), bool):
        raise ExtractionFailed(f"image {step} reported an unreadable summary")
    return summary


@contextlib.contextmanager
def _scratch() -> Iterator[tuple[str, pathlib.Path]]:
    settings = get_settings()
    scratch = f"imagelayers-{uuid.uuid4().hex[:12]}"
    local = pathlib.Path(settings.work_dir) / scratch
    (local / "tool").mkdir(parents=True)
    try:
        shutil.copyfile(layer_extract.__file__, local / SCRIPT)
        yield scratch, local
    finally:
        remove_scratch(scratch, work_dir=settings.work_dir)


def inspect(references: list[str]) -> list[dict[str, Any]]:
    """What Docker holds under each reference, in order; one it does not have is left out."""
    with _scratch() as (scratch, _):
        summary = _summary(
            run_sandboxed(
                _spec(
                    scratch,
                    ["inspect", get_settings().docker_proxy_host, *references],
                    timeout=INSPECT_TIMEOUT,
                    egress=layers_egress(references[-1]),
                )
            ),
            "inspection",
        )
    if not summary["complete"]:
        raise ExtractionFailed(f"image inspection incomplete: {summary.get('reason')}")
    return summary["images"]


@contextlib.contextmanager
def extracted(image_id: str) -> Iterator[ImageTree]:
    """The files of the image with this ID; fails when the exported archive holds another one."""
    settings = get_settings()
    with _scratch() as (scratch, local):
        home = f"{ROOT}/{scratch}"
        fetched = _summary(
            run_sandboxed(
                _spec(
                    scratch,
                    [
                        "fetch",
                        settings.docker_proxy_host,
                        image_id,
                        f"{home}/image.tar",
                        str(settings.image_layer_max_archive_bytes),
                    ],
                    timeout=FETCH_TIMEOUT,
                    egress=layers_egress(image_id),
                )
            ),
            "export",
        )
        if not fetched["complete"]:
            raise ExtractionFailed(f"image export incomplete: {fetched.get('reason')}")
        summary = _summary(
            run_sandboxed(
                _spec(
                    scratch,
                    [
                        "extract",
                        f"{home}/image.tar",
                        f"{home}/rootfs",
                        str(settings.image_layer_max_files),
                        str(settings.image_layer_max_bytes),
                    ],
                    timeout=EXTRACT_TIMEOUT,
                )
            ),
            "extraction",
        )
        with contextlib.suppress(OSError):
            (local / "image.tar").unlink()
        if image_id not in (summary.get("image_ids") or []):
            raise ExtractionFailed(
                f"the exported archive is not confirmed to hold {image_id}"
                f" ({summary.get('reason') or 'it names another image'})"
            )
        yield ImageTree(
            scratch=scratch,
            local_root=local / "rootfs",
            complete=summary["complete"],
            reason=summary.get("reason"),
            summary={**summary, "archive_bytes": fetched.get("bytes")},
        )


def remove_scratch(scratch: str, *, work_dir: str) -> None:
    if not SCRATCH_PATTERN.fullmatch(scratch):
        log.warning("layers.refused_removal", scratch=scratch)
        return
    shutil.rmtree(pathlib.Path(work_dir) / scratch, ignore_errors=True)
