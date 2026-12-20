from __future__ import annotations

import json
import pathlib
import re
import shutil
import uuid
from dataclasses import dataclass
from typing import Any

import structlog

from athena.config import get_settings
from athena.scanners.egress import HTTPS_PORT, Destination, EgressAllowlist
from athena.scanners.sandbox import (
    Mount,
    SandboxError,
    SandboxResult,
    SandboxSpec,
    run_sandboxed,
)

log = structlog.get_logger(__name__)

PURPOSE = "prowler.cloud"
TIMEOUT = 3600
MEMORY = "2g"
SCRATCH_ROOT = "/scratch"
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


def build_spec(
    *,
    provider: str,
    account_ref: str,
    regions: list[str],
    profile: str,
    scratch: str,
) -> SandboxSpec:
    if provider not in RUNNER_PROVIDERS:
        raise ProwlerSpecError(
            f"{provider} scans need a credential file the sandbox runner cannot deliver yet"
        )
    sandbox_path = f"{SCRATCH_ROOT}/{scratch}"
    env = {
        "HOME": sandbox_path,
        "TMPDIR": sandbox_path,
        "XDG_CACHE_HOME": sandbox_path,
    }
    if provider == "aws":
        env["AWS_EC2_METADATA_DISABLED"] = "true"
        env["AWS_DEFAULT_REGION"] = regions[0]
    return SandboxSpec(
        image=get_settings().prowler_image,
        command=build_command(provider, account_ref, regions, output_dir=sandbox_path),
        mounts=[Mount(volume=get_settings().work_volume, target=SCRATCH_ROOT, read_only=False)],
        egress=cloud_egress(provider, account_ref, regions),
        timeout=TIMEOUT,
        memory=MEMORY,
        env=env,
        credential_profile=credential_profile(provider, profile),
    )


def run_prowler(spec: SandboxSpec) -> SandboxResult:
    refuse_fixers(spec.command)
    if spec.egress is None or spec.egress.purpose != PURPOSE:
        raise ProwlerSpecError("A Prowler sandbox must declare the cloud egress allowlist")
    if spec.secret_env:
        raise ProwlerSpecError("The worker never carries cloud credentials; name a profile")
    return run_sandboxed(spec)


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
        spec = build_spec(
            provider=provider,
            account_ref=account_ref,
            regions=regions,
            profile=profile,
            scratch=scratch,
        )
        result = run_prowler(spec)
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
