from __future__ import annotations

import posixpath
import re
import uuid
from typing import Any

from athena.cloud.accounts import MAX_REGIONS
from athena.config import Settings
from athena.scanners.egress import Destination, EgressAllowlist, EgressPolicyError
from athena.scanners.prowler import CloudScan, ProwlerSpecError, build_spec
from athena.scanners.sandbox import (
    NO_NETWORK,
    PROXY_ENV,
    Mount,
    SandboxError,
    SandboxResult,
    SandboxSpec,
)

SPEC_KEYS = frozenset(
    {
        "image",
        "command",
        "mounts",
        "network",
        "egress",
        "timeout",
        "memory",
        "pids",
        "workdir",
        "env",
        "tmpfs_size",
    }
)
MOUNT_KEYS = frozenset({"volume", "target", "read_only", "subpath"})
EGRESS_KEYS = frozenset({"purpose", "subject", "destinations"})
DESTINATION_KEYS = frozenset({"host", "port", "internal"})
PULL_KEYS = frozenset({"image"})
CLOUD_SCAN_KEYS = frozenset({"provider", "account_ref", "regions", "profile", "scratch"})

MAX_COMMAND_ARGS = 64
MAX_ARG_LENGTH = 4096
MAX_MOUNTS = 4
MAX_ENV = 32
MAX_TIMEOUT = 3600
MAX_PIDS = 4096
MAX_MEMORY_MB = 8 * 1024
MAX_TMPFS_MB = 2 * 1024
MAX_DESTINATIONS = 16

PINNED_IMAGE = re.compile(
    r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}@sha256:[0-9a-f]{64}$"
)
_SIZE = re.compile(r"^([1-9][0-9]{0,6})([mg])$")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_MOUNT_TARGET = re.compile(r"^/[a-z][a-z0-9_-]{0,31}$")
_JOB_DIRECTORY = re.compile(r"^checkout-[0-9a-f]{12}(?:-deps)?$")
_VOLUME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
RESERVED_TARGETS = frozenset(
    {
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",  # noqa: S108
        "/usr",
        "/var",
    }
)


class SpecRefused(SandboxError):
    pass


def allowed_images(settings: Settings) -> frozenset[str]:
    images = {
        settings.gitleaks_image,
        settings.trivy_image,
        settings.syft_image,
        settings.git_image,
        settings.osv_scanner_image,
        settings.layer_image,
        settings.yarax_image,
        settings.mcp_scanner_image,
        settings.prowler_image,
        settings.node_image,
        settings.python_image,
        settings.golang_image,
    }
    return frozenset(image for image in images if image)


def declared_network(spec: SandboxSpec, settings: Settings) -> str:
    return NO_NETWORK if spec.egress is None else settings.sandbox_network


def spec_to_wire(spec: SandboxSpec, settings: Settings) -> dict[str, Any]:
    if spec.credential_profile is not None:
        raise SpecRefused("a cloud credential profile is used only by a cloud scan")
    return {
        "image": spec.image,
        "command": list(spec.command),
        "mounts": [
            {
                "volume": m.volume,
                "target": m.target,
                "read_only": m.read_only,
                "subpath": m.subpath,
            }
            for m in spec.mounts
        ],
        "network": declared_network(spec, settings),
        "egress": None
        if spec.egress is None
        else {
            "purpose": spec.egress.purpose,
            "subject": spec.egress.subject,
            "destinations": [d.as_record() for d in spec.egress.destinations],
        },
        "timeout": spec.timeout,
        "memory": spec.memory,
        "pids": spec.pids,
        "workdir": spec.workdir,
        "env": dict(spec.env),
        "tmpfs_size": spec.tmpfs_size,
    }


def result_to_wire(result: SandboxResult) -> dict[str, Any]:
    return {
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "egress_run": result.egress_run.hex if result.egress_run else None,
    }


def result_from_wire(payload: Any) -> SandboxResult:
    if not isinstance(payload, dict):
        raise SandboxError("sandbox runner returned a malformed result")
    try:
        egress_run = payload.get("egress_run")
        result = SandboxResult(
            exit_code=_int(payload["exit_code"], "exit_code", low=-(2**31), high=2**31),
            stdout=_text(payload["stdout"], "stdout", limit=None),
            stderr=_text(payload["stderr"], "stderr", limit=None),
            timed_out=_bool(payload["timed_out"], "timed_out"),
            truncated=_bool(payload["truncated"], "truncated"),
            egress_run=uuid.UUID(hex=egress_run) if egress_run is not None else None,
        )
    except (KeyError, ValueError, TypeError, SpecRefused) as exc:
        raise SandboxError(f"sandbox runner returned a malformed result: {exc}") from exc
    return result


def _keys(value: Any, allowed: frozenset[str], what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SpecRefused(f"{what} must be an object")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise SpecRefused(f"{what} has fields the runner never accepts: {', '.join(unknown)}")
    return value


def _text(value: Any, what: str, *, limit: int | None = MAX_ARG_LENGTH) -> str:
    if not isinstance(value, str):
        raise SpecRefused(f"{what} must be a string")
    if limit is not None and len(value) > limit:
        raise SpecRefused(f"{what} is longer than {limit} characters")
    if "\x00" in value:
        raise SpecRefused(f"{what} contains a NUL byte")
    return value


def _int(value: Any, what: str, *, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SpecRefused(f"{what} must be an integer")
    if not low <= value <= high:
        raise SpecRefused(f"{what} must be between {low} and {high}")
    return value


def _bool(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise SpecRefused(f"{what} must be true or false")
    return value


def _size(value: Any, what: str, *, max_mb: int) -> str:
    text = _text(value, what, limit=16)
    match = _SIZE.fullmatch(text)
    if not match:
        raise SpecRefused(f"{what} must look like 512m or 2g")
    megabytes = int(match.group(1)) * (1024 if match.group(2) == "g" else 1)
    if megabytes > max_mb:
        raise SpecRefused(f"{what} exceeds the runner's limit of {max_mb}m")
    return text


def _path(value: Any, what: str) -> str:
    text = _text(value, what, limit=255)
    if not text.startswith("/") or posixpath.normpath(text) != text or ":" in text:
        raise SpecRefused(f"{what} must be a normalised absolute path")
    return text


def check_image(value: Any, settings: Settings) -> str:
    image = _text(value, "image", limit=512)
    if not PINNED_IMAGE.fullmatch(image):
        raise SpecRefused(f"image {image!r} is not pinned by version and sha256 digest")
    if image not in allowed_images(settings):
        raise SpecRefused(f"image {image!r} is not one of the configured scanner images")
    return image


def _mounts(value: Any, settings: Settings) -> list[Mount]:
    if not isinstance(value, list):
        raise SpecRefused("mounts must be a list")
    if len(value) > MAX_MOUNTS:
        raise SpecRefused(f"at most {MAX_MOUNTS} mounts are allowed")
    mounts: list[Mount] = []
    targets: set[str] = set()
    for raw in value:
        entry = _keys(raw, MOUNT_KEYS, "mount")
        if set(entry) != MOUNT_KEYS:
            raise SpecRefused("a mount names its volume, target, read_only and subpath")
        volume = _text(entry["volume"], "mount volume", limit=64)
        if not _VOLUME.fullmatch(volume) or volume != settings.work_volume:
            raise SpecRefused(
                f"mount {volume!r} is not the scan work volume; host paths and other "
                "volumes are never mounted"
            )
        subpath = entry["subpath"]
        target = _text(entry["target"], "mount target", limit=64)
        if subpath is not None:
            subpath = _text(subpath, "mount subpath", limit=64)
            if not _JOB_DIRECTORY.fullmatch(subpath):
                raise SpecRefused(f"mount subpath {subpath!r} is not one job's directory")
            if target != f"/work/{subpath}":
                raise SpecRefused(f"mount target {target!r} is not allowed for a job directory")
        elif not _MOUNT_TARGET.fullmatch(target) or target in RESERVED_TARGETS:
            raise SpecRefused(f"mount target {target!r} is not allowed")
        if target in targets:
            raise SpecRefused(f"mount target {target} is used twice")
        targets.add(target)
        mounts.append(
            Mount(
                volume=volume,
                target=target,
                read_only=_bool(entry["read_only"], "read_only"),
                subpath=subpath,
            )
        )
    return mounts


def _env(value: Any, settings: Settings) -> dict[str, str]:
    if not isinstance(value, dict):
        raise SpecRefused("env must be an object")
    if len(value) > MAX_ENV:
        raise SpecRefused(f"at most {MAX_ENV} environment variables are allowed")
    env: dict[str, str] = {}
    for key, raw in value.items():
        if not isinstance(key, str) or not _ENV_KEY.fullmatch(key):
            raise SpecRefused(f"environment variable name {key!r} is not allowed")
        if key in PROXY_ENV:
            raise SpecRefused(f"{key} is set by the runner from the declared allowlist")
        text = _text(raw, f"env {key}")
        if key == "DOCKER_HOST" and text != settings.docker_proxy_host:
            raise SpecRefused("DOCKER_HOST may only name the read-only docker proxy")
        env[key] = text
    return env


def _egress(value: Any) -> EgressAllowlist | None:
    if value is None:
        return None
    entry = _keys(value, EGRESS_KEYS, "egress")
    raw = entry.get("destinations")
    if not isinstance(raw, list) or not raw or len(raw) > MAX_DESTINATIONS:
        raise SpecRefused(f"egress names between 1 and {MAX_DESTINATIONS} destinations")
    destinations = []
    for item in raw:
        record = _keys(item, DESTINATION_KEYS, "destination")
        try:
            destinations.append(
                Destination(
                    host=_text(record.get("host"), "destination host", limit=253),
                    port=_int(record.get("port"), "destination port", low=1, high=65535),
                    internal=_bool(record.get("internal", False), "destination internal"),
                )
            )
        except EgressPolicyError as exc:
            raise SpecRefused(str(exc)) from exc
    try:
        return EgressAllowlist(
            purpose=_text(entry.get("purpose"), "egress purpose", limit=64),
            subject=_text(entry.get("subject", ""), "egress subject"),
            destinations=tuple(destinations),
        )
    except EgressPolicyError as exc:
        raise SpecRefused(str(exc)) from exc


def spec_from_wire(payload: Any, settings: Settings) -> SandboxSpec:
    entry = _keys(payload, SPEC_KEYS, "sandbox spec")
    missing = sorted(SPEC_KEYS - set(entry))
    if missing:
        raise SpecRefused(f"sandbox spec is missing {', '.join(missing)}")

    image = check_image(entry["image"], settings)
    command = entry["command"]
    if not isinstance(command, list) or not 1 <= len(command) <= MAX_COMMAND_ARGS:
        raise SpecRefused(f"command must be a list of 1 to {MAX_COMMAND_ARGS} strings")
    command = [_text(arg, "command argument") for arg in command]

    egress = _egress(entry["egress"])
    network = _text(entry["network"], "network", limit=64)
    expected = NO_NETWORK if egress is None else settings.sandbox_network
    if network != expected:
        raise SpecRefused(
            f"network {network!r} is not allowed: a sandbox runs with network none, or on "
            f"{settings.sandbox_network} only with a declared egress allowlist"
        )

    workdir = entry["workdir"]
    return SandboxSpec(
        image=image,
        command=command,
        mounts=_mounts(entry["mounts"], settings),
        egress=egress,
        timeout=_int(entry["timeout"], "timeout", low=1, high=MAX_TIMEOUT),
        memory=_size(entry["memory"], "memory", max_mb=MAX_MEMORY_MB),
        pids=_int(entry["pids"], "pids", low=1, high=MAX_PIDS),
        workdir=None if workdir is None else _path(workdir, "workdir"),
        env=_env(entry["env"], settings),
        tmpfs_size=_size(entry["tmpfs_size"], "tmpfs_size", max_mb=MAX_TMPFS_MB),
    )


def cloud_scan_to_wire(scan: CloudScan) -> dict[str, Any]:
    return {
        "provider": scan.provider,
        "account_ref": scan.account_ref,
        "regions": list(scan.regions),
        "profile": scan.profile,
        "scratch": scan.scratch,
    }


def cloud_scan_from_wire(payload: Any, settings: Settings) -> SandboxSpec:
    entry = _keys(payload, CLOUD_SCAN_KEYS, "cloud scan")
    missing = sorted(CLOUD_SCAN_KEYS - set(entry))
    if missing:
        raise SpecRefused(f"cloud scan is missing {', '.join(missing)}")
    regions = entry["regions"]
    if not isinstance(regions, list) or len(regions) > MAX_REGIONS:
        raise SpecRefused(f"regions must be a list of at most {MAX_REGIONS} names")
    check_image(settings.prowler_image, settings)
    scan = CloudScan(
        provider=_text(entry["provider"], "provider", limit=16),
        account_ref=_text(entry["account_ref"], "account_ref", limit=64),
        regions=tuple(_text(region, "region", limit=64) for region in regions),
        profile=_text(entry["profile"], "profile", limit=64),
        scratch=_text(entry["scratch"], "scratch", limit=64),
    )
    try:
        return build_spec(scan, settings)
    except ProwlerSpecError as exc:
        raise SpecRefused(str(exc)) from exc


def pull_from_wire(payload: Any, settings: Settings) -> str:
    entry = _keys(payload, PULL_KEYS, "pull request")
    if "image" not in entry:
        raise SpecRefused("pull request names no image")
    return check_image(entry["image"], settings)
