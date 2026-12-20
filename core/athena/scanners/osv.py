from __future__ import annotations

import dataclasses
from dataclasses import dataclass

from athena.codefindings.reachability import (
    STATUSES,
    UNKNOWN,
    ReachabilityObservation,
    parse_osv_scanner,
)
from athena.config import get_settings
from athena.scanners.egress import HTTPS_PORT, Destination, EgressAllowlist
from athena.scanners.sandbox import Mount, SandboxError, SandboxSpec, run_sandboxed

TOOL = "osv-scanner"
PURPOSE = "osv-scanner.reachability"
TIMEOUT = 900
MEMORY = "2g"
TMPFS = "1g"
ROOT = "/scan"
SCRATCH = "/tmp"  # noqa: S108

OSV_API = "api.osv.dev"
GO_MODULE_PROXY = "proxy.golang.org"
GO_CHECKSUM_DB = "sum.golang.org"
HOSTS = (OSV_API, GO_MODULE_PROXY, GO_CHECKSUM_DB)
CALL_ANALYSIS = "go"

VULNERABILITIES_FOUND = 1
NO_PACKAGES = 128
ANALYSIS_FAILED = "Failed to run code analysis"
MAX_OBSERVATIONS = 5000

SUCCEEDED = "succeeded"
PARTIAL = "partial"
FAILED = "failed"
TIMEOUT_STATUS = "timeout"


@dataclass(frozen=True)
class ReachabilityScan:
    status: str
    observations: tuple[ReachabilityObservation, ...] = ()
    tool_version: str | None = None
    error: str | None = None

    @property
    def complete(self) -> bool:
        return self.status == SUCCEEDED


def image_version(image: str) -> str | None:
    reference = image.split("@", 1)[0]
    tail = reference.rsplit("/", 1)[-1]
    return tail.split(":", 1)[1] if ":" in tail else None


def egress(subject: str) -> EgressAllowlist:
    return EgressAllowlist(
        purpose=PURPOSE,
        destinations=tuple(Destination(host=host, port=HTTPS_PORT) for host in HOSTS),
        subject=subject,
    )


def environment() -> dict[str, str]:
    return {
        "HOME": SCRATCH,
        "XDG_CACHE_HOME": f"{SCRATCH}/.cache",
        "GOPATH": f"{SCRATCH}/go",
        "GOMODCACHE": f"{SCRATCH}/go/pkg/mod",
        "GOCACHE": f"{SCRATCH}/go-build",
        "GOTOOLCHAIN": "local",
        "GOPROXY": f"https://{GO_MODULE_PROXY}",
        "GOSUMDB": GO_CHECKSUM_DB,
        "GOVCS": "*:off",
        "GOFLAGS": "-mod=readonly",
        "GIT_TERMINAL_PROMPT": "0",
    }


def spec(path_in_volume: str, *, work_volume: str, subject: str) -> SandboxSpec:
    return SandboxSpec(
        image=get_settings().osv_scanner_image,
        command=[
            "scan",
            "source",
            "--recursive",
            "--format=json",
            f"--call-analysis={CALL_ANALYSIS}",
            "--no-resolve",
            "--verbosity=error",
            f"{ROOT}/{path_in_volume}",
        ],
        mounts=[Mount(volume=work_volume, target=ROOT, read_only=True)],
        egress=egress(subject),
        timeout=TIMEOUT,
        memory=MEMORY,
        tmpfs_size=TMPFS,
        env=environment(),
    )


def _relative(observation: ReachabilityObservation, checkout: str) -> ReachabilityObservation:
    path = observation.source_path
    if not path:
        return observation
    prefix = f"{ROOT}/{checkout}/"
    relative = path[len(prefix) :] if path.startswith(prefix) else path.lstrip("/")
    return dataclasses.replace(observation, source_path=relative)


def analysed(observations: tuple[ReachabilityObservation, ...]) -> list[ReachabilityObservation]:
    return [o for o in observations if o.analysed]


def scan(path_in_volume: str, *, work_volume: str, subject: str) -> ReachabilityScan:
    version = image_version(get_settings().osv_scanner_image)
    try:
        result = run_sandboxed(spec(path_in_volume, work_volume=work_volume, subject=subject))
    except SandboxError as exc:
        return ReachabilityScan(FAILED, tool_version=version, error=f"{TOOL}: {exc}"[:500])
    if result.timed_out:
        return ReachabilityScan(TIMEOUT_STATUS, tool_version=version, error=f"{TOOL}: timeout")
    if result.truncated:
        return ReachabilityScan(FAILED, tool_version=version, error=f"{TOOL}: {result.diagnosis}")
    if result.exit_code == NO_PACKAGES:
        return ReachabilityScan(SUCCEEDED, tool_version=version)
    if result.exit_code not in (0, VULNERABILITIES_FOUND):
        detail = result.stderr.strip()[-300:]
        return ReachabilityScan(
            FAILED, tool_version=version, error=f"{TOOL}: {result.diagnosis}: {detail}"[:500]
        )
    try:
        report = result.json()
    except SandboxError as exc:
        return ReachabilityScan(FAILED, tool_version=version, error=f"{TOOL}: {exc}"[:500])
    if not isinstance(report, dict) or not isinstance(report.get("results", []), list):
        return ReachabilityScan(FAILED, tool_version=version, error=f"{TOOL}: unexpected report")
    if ANALYSIS_FAILED in result.stderr:
        return ReachabilityScan(
            PARTIAL,
            tool_version=version,
            error=f"{TOOL}: call analysis did not finish: {result.stderr.strip()[-300:]}"[:500],
        )
    observations = tuple(_relative(o, path_in_volume) for o in parse_osv_scanner(report))
    if len(observations) > MAX_OBSERVATIONS:
        return ReachabilityScan(
            PARTIAL,
            tool_version=version,
            error=f"{TOOL}: {len(observations)} results exceed the {MAX_OBSERVATIONS} limit",
        )
    return ReachabilityScan(SUCCEEDED, observations=observations, tool_version=version)


def to_payload(observations: list[ReachabilityObservation]) -> list[dict]:
    return [dataclasses.asdict(o) for o in observations]


def from_payload(items: list[dict]) -> list[ReachabilityObservation]:
    observations = []
    for item in items or []:
        observations.append(
            ReachabilityObservation(
                ecosystem=item["ecosystem"],
                package=item["package"],
                version=item["version"],
                ids=tuple(item["ids"]),
                status=item["status"] if item.get("status") in STATUSES else UNKNOWN,
                source=item["source"],
                analysed=tuple(item.get("analysed") or ()),
                source_path=item.get("source_path"),
            )
        )
    return observations
