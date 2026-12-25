from __future__ import annotations

import pathlib
import uuid

import pytest

from athena.config import Settings, get_settings
from athena.scanners import prowler, sandbox
from athena.scanners.prowler import ProwlerSpecError
from athena.scanners.sandbox import SandboxResult
from tests.test_sandbox_egress import MemoryLedger
from tests.test_scanner_images import PINNED_IMAGE

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "prowler"
AZURE_SUB = "8f14e45f-ceea-467f-a8f5-1b3c4d5e6f70"


def _cloud_scan(
    provider="aws",
    account="123456789012",
    regions=None,
    profile="default",
    scratch="cloudscan-0123456789ab",
):
    return prowler.CloudScan(
        provider=provider,
        account_ref=account,
        regions=tuple(["eu-west-1", "us-east-1"] if regions is None else regions),
        profile=profile,
        scratch=scratch,
    )


def _spec(*args, **kwargs):
    return prowler.build_spec(_cloud_scan(*args, **kwargs))


def test_the_prowler_image_is_pinned_by_version_and_digest():
    image = Settings.model_fields["prowler_image"].default
    pinned = PINNED_IMAGE.fullmatch(image)
    assert pinned and pinned["tag"].startswith("5.")
    assert _spec().image == get_settings().prowler_image


@pytest.mark.parametrize(
    ("provider", "account", "regions", "head"),
    [
        ("aws", "123456789012", ["eu-west-1"], ["aws", "--region", "eu-west-1"]),
        ("azure", AZURE_SUB, [], ["azure", "--sp-env-auth", "--subscription-ids", AZURE_SUB]),
    ],
)
def test_the_command_scans_one_account_and_writes_ocsf(provider, account, regions, head):
    spec = _spec(provider, account, regions)
    command = spec.command
    assert command[: len(head)] == head
    assert command[command.index("--output-formats") + 1] == "json-ocsf"
    assert command[command.index("--output-directory") + 1] == "/scratch"
    assert "--no-banner" in command
    assert spec.network == "none"
    (mount,) = spec.mounts
    assert mount.target == "/scratch" and mount.subpath == "cloudscan-0123456789ab"


def test_the_container_sees_only_its_output_directory_and_a_private_home():
    spec = _spec()
    args = sandbox.docker_arguments(spec, name="athena-sandbox-x", network="none")
    assert "-v" not in args
    mount = args[args.index("--mount") + 1]
    assert mount == (
        f"type=volume,source={get_settings().work_volume},target=/scratch,"
        "volume-subpath=cloudscan-0123456789ab"
    )
    assert {spec.env[key] for key in ("HOME", "TMPDIR", "XDG_CACHE_HOME")} == {"/tmp"}  # noqa: S108


def test_the_gcp_command_still_names_its_key_file_but_no_spec_is_built_for_it():
    command = prowler.build_command(
        "gcp", "acme-prod", [], output_dir="/scratch/x", credentials_file="/scratch/x/k.json"
    )
    assert command[:3] == ["gcp", "--credentials-file", "/scratch/x/k.json"]
    with pytest.raises(ProwlerSpecError, match="runner cannot deliver"):
        _spec("gcp", "acme-prod", [])


@pytest.mark.parametrize("provider", ["aws", "azure"])
def test_the_built_command_never_carries_a_fixer(provider):
    account = {"aws": "123456789012", "azure": str(uuid.uuid4())}[provider]
    spec = _spec(provider, account, ["us-east-1"] if provider == "aws" else [])
    assert not [a for a in spec.command if a.lower().startswith("--fix")]
    assert "--list-fixer" not in spec.command


@pytest.mark.parametrize("flag", ["--fixer", "--fix", "--fixer=iam", "--FIXER", "--list-fixers"])
def test_a_fixer_flag_is_refused(flag):
    with pytest.raises(ProwlerSpecError):
        prowler.refuse_fixers(["aws", flag])


@pytest.mark.parametrize(
    "bad",
    [
        {"account": "--fixer"},
        {"account": "12345"},
        {"regions": ["us-east-1", "--fixer"]},
        {"regions": []},
        {"provider": "oracle"},
        {"profile": "Prod/../x"},
        {"scratch": "../other"},
        {"scratch": "cloudscan-0123456789ab,readonly"},
        {"scratch": "checkout-0123456789ab"},
    ],
)
def test_a_cloud_scan_with_an_invalid_input_builds_no_spec(bad):
    with pytest.raises(ProwlerSpecError):
        _spec(**bad)


def test_aws_egress_names_only_the_provider_endpoints_for_the_declared_regions():
    allowlist = _spec().egress
    assert allowlist.purpose == "prowler.cloud"
    assert allowlist.subject == "aws:123456789012"
    hosts = {d.host for d in allowlist.destinations}
    assert {d.port for d in allowlist.destinations} == {443}
    assert all(h.endswith(".amazonaws.com") for h in hosts)
    assert {"sts.amazonaws.com", "iam.amazonaws.com", "sts.eu-west-1.amazonaws.com"} <= hosts
    assert "bedrock-agentcore-control.us-east-1.amazonaws.com" in hosts
    assert not [h for h in hosts if "*" in h]
    assert not [h for h in hosts if "ap-southeast-2" in h]
    assert not any(d.internal for d in allowlist.destinations)


def test_other_providers_reach_only_their_own_apis():
    allowlist = _spec("azure", str(uuid.uuid4()), []).egress
    suffixes = (".microsoftonline.com", ".azure.com", ".microsoft.com")
    assert all(d.host.endswith(suffixes) for d in allowlist.destinations)
    gcp = prowler.cloud_egress("gcp", "acme-prod", [])
    assert all(d.host.endswith(".googleapis.com") for d in gcp.destinations)


def test_the_worker_names_a_profile_and_never_carries_a_credential():
    spec = _spec(profile="prod")
    assert spec.credential_profile == "cloud:aws:prod"
    assert spec.secret_env == {}
    assert spec.env["AWS_EC2_METADATA_DISABLED"] == "true"
    assert _spec("azure", str(uuid.uuid4()), []).credential_profile == "cloud:azure:default"
    with pytest.raises(sandbox.SandboxError):
        _spec(profile="Prod/../x")


def test_without_a_runner_a_profile_never_starts_locally(monkeypatch):
    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: pytest.fail("ran"))
    monkeypatch.setattr(get_settings(), "sandbox_runner_url", None, raising=False)
    with pytest.raises(sandbox.SandboxError, match="held only by the sandbox runner"):
        prowler.run_prowler(_cloud_scan())
    with pytest.raises(sandbox.SandboxError, match="held only by the sandbox runner"):
        sandbox.run_sandboxed(_spec())
    with pytest.raises(sandbox.SandboxError, match="not resolved"):
        sandbox.run_locally(_spec(), ledger=MemoryLedger())


@pytest.fixture
def fake_prowler(monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "work_dir", str(tmp_path), raising=False)
    seen: dict = {}

    def install(*, output: str | None, exit_code: int = 0, stderr: str = "", timed_out=False):
        def run(scan):
            local = tmp_path / scan.scratch
            seen["scan"] = scan
            seen["local"] = local
            seen["files"] = sorted(p.name for p in local.iterdir())
            if output is not None:
                (local / f"{prowler.OUTPUT_NAME}{prowler.OUTPUT_SUFFIX}").write_text(output)
            return SandboxResult(exit_code=exit_code, stdout="", stderr=stderr, timed_out=timed_out)

        monkeypatch.setattr(prowler, "run_prowler", run)
        return seen

    return install


def _scan(provider="aws", account="123456789012", regions=("us-east-1",)):
    return prowler.scan(
        provider=provider, account_ref=account, regions=list(regions), profile="default"
    )


def test_a_clean_run_returns_complete_ocsf_and_cleans_up(fake_prowler):
    seen = fake_prowler(output=(FIXTURES / "aws_scan.ocsf.json").read_text())
    run = _scan()
    assert run.complete and run.problem is None
    assert run.version == "5.53.0"
    assert len(run.records) == 10
    assert not seen["local"].exists()


def test_errors_on_stderr_make_the_run_partial(fake_prowler):
    fake_prowler(
        output="[]",
        stderr="2026-12-21 10:00:00 [Module: iam] ERROR: AccessDenied listing roles\n",
    )
    run = _scan()
    assert run.records == []
    assert run.complete is False
    assert "AccessDenied" in run.problem


@pytest.mark.parametrize(
    ("output", "exit_code", "timed_out"),
    [(None, 1, False), ("{not json", 0, False), ('{"a": 1}', 0, False), (None, -1, True)],
)
def test_no_usable_output_is_a_failed_run(fake_prowler, output, exit_code, timed_out):
    fake_prowler(output=output, exit_code=exit_code, timed_out=timed_out)
    run = _scan()
    assert run.records is None
    assert run.complete is False


def test_a_nonzero_exit_with_output_is_partial(fake_prowler):
    fake_prowler(output="[]", exit_code=1)
    run = _scan()
    assert run.records == [] and run.complete is False


def test_no_credential_is_written_to_the_shared_work_volume(fake_prowler):
    seen = fake_prowler(output="[]")
    _scan()
    assert seen["files"] == []
    assert seen["scan"].profile == "default"
    assert not seen["local"].exists()
