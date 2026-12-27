from __future__ import annotations

import json
import pathlib
import re
import shutil
import uuid
from dataclasses import dataclass
from typing import Any

import structlog

from athena.cloud.accounts import (
    InvalidCloudAccount,
    validate_account_ref,
    validate_profile,
    validate_regions,
)
from athena.config import Settings, get_settings
from athena.scanners.egress import HTTPS_PORT, Destination, EgressAllowlist
from athena.scanners.sandbox import (
    Mount,
    SandboxError,
    SandboxResult,
    SandboxSpec,
)

log = structlog.get_logger(__name__)

PURPOSE = "prowler.cloud"
TIMEOUT = 3600
MEMORY = "2g"
SCRATCH_ROOT = "/scratch"
SCRATCH_NAME = re.compile(r"^cloudscan-[0-9a-f]{12}$")
PRIVATE_HOME = "/tmp"  # noqa: S108
OUTPUT_NAME = "athena"
OUTPUT_SUFFIX = ".ocsf.json"
CREDENTIALS_FILE = "gcp-credentials.json"
MAX_OUTPUT_BYTES = 256 * 1024 * 1024

FORBIDDEN_FLAGS = ("--fixer", "--fix", "--fixers", "--list-fixer", "--list-fixers")

AWS_GLOBAL_HOSTS = (
    "sts.amazonaws.com",
    "iam.amazonaws.com",
    "organizations.us-east-1.amazonaws.com",
)
AWS_REGIONAL_HOSTS = ("sts.{region}.amazonaws.com",)
AWS_SERVICES: dict[str, tuple[str, ...]] = {
    "iam": (),
    "ec2": ("ec2.{region}.amazonaws.com",),
    "kms": ("kms.{region}.amazonaws.com",),
    "cloudtrail": ("cloudtrail.{region}.amazonaws.com",),
    "awslambda": ("lambda.{region}.amazonaws.com",),
    "bedrock": (
        "bedrock.{region}.amazonaws.com",
        "bedrock-agent.{region}.amazonaws.com",
        "bedrock-agentcore-control.{region}.amazonaws.com",
    ),
}
AZURE_HOSTS = ("login.microsoftonline.com", "management.azure.com", "graph.microsoft.com")
GCP_HOSTS = (
    "oauth2.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "serviceusage.googleapis.com",
    "iam.googleapis.com",
    "compute.googleapis.com",
    "cloudkms.googleapis.com",
    "logging.googleapis.com",
)

_ERROR_LINE = re.compile(r"\b(?:ERROR|CRITICAL)\b")


class ProwlerSpecError(SandboxError):
    pass


@dataclass(frozen=True)
class CloudScan:
    provider: str
    account_ref: str
    regions: tuple[str, ...]
    profile: str
    scratch: str


@dataclass
class ProwlerRun:
    result: SandboxResult
    records: list[dict[str, Any]] | None
    version: str | None
    complete: bool
    problem: str | None


def refuse_fixers(command: list[str]) -> None:
    for arg in command:
        flag = str(arg).split("=", 1)[0].lower()
        if flag in FORBIDDEN_FLAGS or flag.startswith("--fix"):
            raise ProwlerSpecError(
                f"Prowler's fixers change cloud resources; Athena never passes {flag!r}"
            )


def cloud_egress(provider: str, account_ref: str, regions: list[str]) -> EgressAllowlist:
    if provider == "aws":
        hosts = list(AWS_GLOBAL_HOSTS)
        for region in regions:
            hosts += [h.format(region=region) for h in AWS_REGIONAL_HOSTS]
            for templates in AWS_SERVICES.values():
                hosts += [t.format(region=region) for t in templates]
    elif provider == "azure":
        hosts = list(AZURE_HOSTS)
    elif provider == "gcp":
        hosts = list(GCP_HOSTS)
    else:
        raise ProwlerSpecError(f"Unknown cloud provider {provider!r}")
    return EgressAllowlist(
        purpose=PURPOSE,
        destinations=tuple(Destination(host=h, port=HTTPS_PORT) for h in hosts),
        subject=f"{provider}:{account_ref}",
    )


def build_command(
    provider: str,
    account_ref: str,
    regions: list[str],
    *,
    output_dir: str,
    credentials_file: str | None = None,
) -> list[str]:
    if provider == "aws":
        command = ["aws", "--region", *regions, "--service", *AWS_SERVICES]
    elif provider == "azure":
        command = ["azure", "--sp-env-auth", "--subscription-ids", account_ref]
    elif provider == "gcp":
        if not credentials_file:
            raise ProwlerSpecError("A gcp scan needs its credentials file")
        command = ["gcp", "--credentials-file", credentials_file, "--project-ids", account_ref]
    else:
        raise ProwlerSpecError(f"Unknown cloud provider {provider!r}")
    command += [
        "--output-formats",
        "json-ocsf",
        "--output-directory",
        output_dir,
        "--output-filename",
        OUTPUT_NAME,
        "--no-banner",
        "--ignore-exit-code-3",
        "--log-level",
        "ERROR",
    ]
    refuse_fixers(command)
    return command


RUNNER_PROVIDERS = ("aws", "azure")


def credential_profile(provider: str, profile: str) -> str:
    return f"cloud:{provider}:{profile}"


def checked(scan: CloudScan) -> CloudScan:
    try:
        account_ref = validate_account_ref(scan.provider, scan.account_ref)
        regions = tuple(validate_regions(scan.provider, list(scan.regions)))
        profile = validate_profile(scan.profile)
    except InvalidCloudAccount as exc:
        raise ProwlerSpecError(str(exc)) from exc
    if scan.provider not in RUNNER_PROVIDERS:
        raise ProwlerSpecError(
            f"{scan.provider} scans need a credential file the sandbox runner cannot deliver yet"
        )
    if not SCRATCH_NAME.fullmatch(scan.scratch):
        raise ProwlerSpecError(f"{scan.scratch!r} is not a cloud scan output directory")
    return CloudScan(scan.provider, account_ref, regions, profile, scan.scratch)


def build_spec(scan: CloudScan, settings: Settings | None = None) -> SandboxSpec:
    settings = settings or get_settings()
    scan = checked(scan)
    provider, account_ref, regions = scan.provider, scan.account_ref, list(scan.regions)
    env = {
        "HOME": PRIVATE_HOME,
        "TMPDIR": PRIVATE_HOME,
        "XDG_CACHE_HOME": PRIVATE_HOME,
    }
    if provider == "aws":
        env["AWS_EC2_METADATA_DISABLED"] = "true"
        env["AWS_DEFAULT_REGION"] = regions[0]
    return SandboxSpec(
        image=settings.prowler_image,
        command=build_command(provider, account_ref, regions, output_dir=SCRATCH_ROOT),
        mounts=[
            Mount(
                volume=settings.work_volume,
                target=SCRATCH_ROOT,
                read_only=False,
                subpath=scan.scratch,
            )
        ],
        egress=cloud_egress(provider, account_ref, regions),
        timeout=TIMEOUT,
        memory=MEMORY,
        env=env,
        credential_profile=credential_profile(provider, scan.profile),
    )


def run_prowler(scan: CloudScan) -> SandboxResult:
    from athena.scanners.runner_client import RunnerClient

    scan = checked(scan)
    settings = get_settings()
    if not settings.sandbox_runner_url:
        raise SandboxError(
            f"credential profile {credential_profile(scan.provider, scan.profile)} is held only "
            "by the sandbox runner; set ATHENA_SANDBOX_RUNNER_URL"
        )
    return RunnerClient.from_settings(settings).cloud_scan(scan)


def stderr_errors(stderr: str) -> list[str]:
    return [line.strip()[:300] for line in stderr.splitlines() if _ERROR_LINE.search(line)]


def parse_output(text: str) -> list[dict[str, Any]]:
    document = json.loads(text or "null")
    if not isinstance(document, list):
        raise ValueError("Prowler OCSF output is not a JSON array")
    return [record for record in document if isinstance(record, dict)]


def version_of(records: list[dict[str, Any]]) -> str | None:
    for record in records:
        product = ((record.get("metadata") or {}).get("product")) or {}
        version = product.get("version") if isinstance(product, dict) else None
        if isinstance(version, str) and version:
            return version[:32]
    return None


def scan(*, provider: str, account_ref: str, regions: list[str], profile: str) -> ProwlerRun:
    settings = get_settings()
    scratch = f"cloudscan-{uuid.uuid4().hex[:12]}"
    local = pathlib.Path(settings.work_dir) / scratch
    local.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        result = run_prowler(
            CloudScan(
                provider=provider,
                account_ref=account_ref,
                regions=tuple(regions),
                profile=profile,
                scratch=scratch,
            )
        )
        return _collect(result, local / f"{OUTPUT_NAME}{OUTPUT_SUFFIX}")
    finally:
        shutil.rmtree(local, ignore_errors=True)


def _collect(result: SandboxResult, output: pathlib.Path) -> ProwlerRun:
    errors = stderr_errors(result.stderr)
    if not output.is_file():
        return ProwlerRun(result, None, None, False, f"no OCSF output ({result.diagnosis})")
    if output.stat().st_size > MAX_OUTPUT_BYTES:
        return ProwlerRun(result, None, None, False, "OCSF output exceeded the size limit")
    try:
        records = parse_output(output.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, json.JSONDecodeError) as exc:
        return ProwlerRun(result, None, None, False, f"unreadable OCSF output: {exc}"[:300])
    problem = None
    if not result.ok:
        problem = f"prowler did not finish cleanly ({result.diagnosis})"
    elif errors:
        problem = f"prowler reported {len(errors)} error(s): {errors[0]}"
    return ProwlerRun(result, records, version_of(records), problem is None, problem)
