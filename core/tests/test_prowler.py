from __future__ import annotations

import json
import pathlib
import stat
import uuid
from types import SimpleNamespace

import pytest

from athena.cloud.accounts import CloudSecret
from athena.config import Settings, get_settings
from athena.scanners import prowler, sandbox
from athena.scanners.egress import Destination
from athena.scanners.prowler import ProwlerSpecError
from athena.scanners.sandbox import SandboxResult, SandboxSpec, run_sandboxed
from tests.test_sandbox_egress import MemoryLedger
from tests.test_scanner_images import PINNED_IMAGE

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "prowler"
AWS_SECRET = CloudSecret(
    "aws",
    {
        "access_key_id": "AKIAABCDEFGHIJKLMNOP",
        "secret_access_key": "aws-secret-not-real-0123456789abcdef",
    },
)
AZURE_SECRET = CloudSecret(
    "azure",
    {
        "tenant_id": "11111111-2222-3333-4444-555555555555",
        "client_id": "66666666-7777-8888-9999-000000000000",
        "client_secret": "azure-secret-not-real",
    },
)
GCP_SECRET = CloudSecret(
    "gcp",
    {
        "service_account": {
            "type": "service_account",
            "client_email": "athena@acme-prod.iam.gserviceaccount.com",
            "private_key": "-----BEGIN PRIVATE KEY-----\nnot-real\n-----END PRIVATE KEY-----\n",
        }
    },
)


def _spec(provider="aws", secret=AWS_SECRET, account="123456789012", regions=None):
    return prowler.build_spec(
        provider=provider,
        account_ref=account,
        regions=["eu-west-1", "us-east-1"] if regions is None else regions,
        secret=secret,
        scratch="cloudscan-0123456789ab",
    )


def test_the_prowler_image_is_pinned_by_version_and_digest():
    image = Settings.model_fields["prowler_image"].default
    pinned = PINNED_IMAGE.fullmatch(image)
    assert pinned and pinned["tag"].startswith("5.")
    assert _spec().image == get_settings().prowler_image


@pytest.mark.parametrize(
    ("provider", "secret", "account", "regions", "head"),
    [
        ("aws", AWS_SECRET, "123456789012", ["eu-west-1"], ["aws", "--region", "eu-west-1"]),
        (
            "azure",
            AZURE_SECRET,
            "8f14e45f-ceea-467f-a8f5-1b3c4d5e6f70",
            [],
            [
                "azure",
                "--sp-env-auth",
                "--subscription-ids",
                "8f14e45f-ceea-467f-a8f5-1b3c4d5e6f70",
            ],
        ),
        (
            "gcp",
            GCP_SECRET,
            "acme-prod",
            [],
            [
                "gcp",
                "--credentials-file",
                "/scratch/cloudscan-0123456789ab/gcp-credentials.json",
                "--project-ids",
                "acme-prod",
            ],
        ),
    ],
)
def test_the_command_scans_one_account_and_writes_ocsf(provider, secret, account, regions, head):
    spec = _spec(provider, secret, account, regions)
    command = spec.command
    assert command[: len(head)] == head
    assert command[command.index("--output-formats") + 1] == "json-ocsf"
    assert command[command.index("--output-directory") + 1] == "/scratch/cloudscan-0123456789ab"
    assert "--no-banner" in command
    assert spec.network == "none"
    assert spec.mounts[0].target == "/scratch"


@pytest.mark.parametrize("provider", ["aws", "azure", "gcp"])
def test_the_built_command_never_carries_a_fixer(provider):
    secret = {"aws": AWS_SECRET, "azure": AZURE_SECRET, "gcp": GCP_SECRET}[provider]
    account = {"aws": "123456789012", "azure": str(uuid.uuid4()), "gcp": "acme-prod"}[provider]
    spec = _spec(provider, secret, account, ["us-east-1"] if provider == "aws" else [])
    assert not [a for a in spec.command if a.lower().startswith("--fix")]
    assert "--list-fixer" not in spec.command


@pytest.mark.parametrize("flag", ["--fixer", "--fix", "--fixer=iam", "--FIXER", "--list-fixers"])
def test_a_spec_with_a_fixer_is_refused_before_anything_runs(flag, monkeypatch):
    ran = []
    monkeypatch.setattr(prowler, "run_sandboxed", lambda spec: ran.append(spec))
    spec = _spec()
    spec.command = [*spec.command, flag]
    with pytest.raises(ProwlerSpecError):
        prowler.run_prowler(spec)
    with pytest.raises(ProwlerSpecError):
        prowler.refuse_fixers(["aws", flag])
    assert ran == []


def test_a_prowler_spec_without_the_cloud_allowlist_is_refused(monkeypatch):
    monkeypatch.setattr(prowler, "run_sandboxed", lambda spec: pytest.fail("ran"))
    bare = SandboxSpec(image=get_settings().prowler_image, command=["aws"])
    with pytest.raises(ProwlerSpecError):
        prowler.run_prowler(bare)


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


@pytest.mark.parametrize(
    ("provider", "secret", "account", "suffixes"),
    [
        (
            "azure",
            AZURE_SECRET,
            str(uuid.uuid4()),
            (".microsoftonline.com", ".azure.com", ".microsoft.com"),
        ),
        ("gcp", GCP_SECRET, "acme-prod", (".googleapis.com",)),
    ],
)
def test_other_providers_reach_only_their_own_apis(provider, secret, account, suffixes):
    allowlist = _spec(provider, secret, account, []).egress
    assert all(d.host.endswith(suffixes) for d in allowlist.destinations)


def test_credentials_are_secrets_not_arguments_or_plain_environment():
    spec = _spec()
    assert spec.secret_env == {
        "AWS_ACCESS_KEY_ID": "AKIAABCDEFGHIJKLMNOP",
        "AWS_SECRET_ACCESS_KEY": "aws-secret-not-real-0123456789abcdef",
    }
    assert not set(spec.secret_env) & set(spec.env)
    assert spec.env["AWS_EC2_METADATA_DISABLED"] == "true"
    flat = " ".join(spec.command) + repr(spec)
    assert "aws-secret-not-real" not in flat
    azure = _spec("azure", AZURE_SECRET, str(uuid.uuid4()), [])
    assert set(azure.secret_env) == {"AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"}
    assert _spec("gcp", GCP_SECRET, "acme-prod", []).secret_env == {}


def test_a_credential_for_another_provider_is_refused():
    with pytest.raises(ProwlerSpecError):
        _spec("azure", AWS_SECRET, str(uuid.uuid4()), [])


def test_the_sandboxed_run_hides_the_credential_and_records_the_grant(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append((list(args), kwargs.get("env")))
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    allow = ",".join(sorted({d.host for d in _spec().egress.destinations}))
    monkeypatch.setattr(get_settings(), "sandbox_egress_allow", allow)
    ledger = MemoryLedger()
    monkeypatch.setattr(prowler, "run_sandboxed", lambda spec: run_sandboxed(spec, ledger=ledger))

    prowler.run_prowler(_spec())

    docker_run = next(args for args, _ in calls if args[:2] == ["docker", "run"])
    env = next(env for args, env in calls if args[:2] == ["docker", "run"])
    assert "aws-secret-not-real-0123456789abcdef" not in " ".join(docker_run)
    assert docker_run[docker_run.index("AWS_SECRET_ACCESS_KEY") - 1] == "-e"
    assert env["AWS_SECRET_ACCESS_KEY"] == AWS_SECRET.values["secret_access_key"]
    assert docker_run[docker_run.index("--network") + 1] == get_settings().sandbox_network
    (run,) = ledger.runs.values()
    assert run["allowlist"].purpose == "prowler.cloud"
    assert Destination("iam.amazonaws.com", 443) in run["allowlist"].destinations


def test_providers_not_in_the_operator_allowlist_never_start(monkeypatch):
    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: pytest.fail("ran"))
    ledger = MemoryLedger()
    monkeypatch.setattr(prowler, "run_sandboxed", lambda spec: run_sandboxed(spec, ledger=ledger))
    with pytest.raises(sandbox.EgressNotPermitted):
        prowler.run_prowler(_spec())
    assert ledger.runs == {}


@pytest.fixture
def fake_prowler(monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "work_dir", str(tmp_path), raising=False)
    seen: dict = {}

    def install(*, output: str | None, exit_code: int = 0, stderr: str = "", timed_out=False):
        def run(spec):
            local = tmp_path / spec.env["HOME"].rsplit("/", 1)[-1]
            seen["spec"] = spec
            seen["local"] = local
            key = local / prowler.CREDENTIALS_FILE
            if key.exists():
                seen["key_mode"] = stat.S_IMODE(key.stat().st_mode)
                seen["key"] = json.loads(key.read_text())
            if output is not None:
                (local / f"{prowler.OUTPUT_NAME}{prowler.OUTPUT_SUFFIX}").write_text(output)
            return SandboxResult(exit_code=exit_code, stdout="", stderr=stderr, timed_out=timed_out)

        monkeypatch.setattr(prowler, "run_prowler", run)
        return seen

    return install


def _scan(provider="aws", secret=AWS_SECRET, account="123456789012", regions=("us-east-1",)):
    return prowler.scan(
        provider=provider, account_ref=account, regions=list(regions), secret=secret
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


def test_a_gcp_key_is_a_private_file_removed_after_the_run(fake_prowler):
    seen = fake_prowler(output="[]")
    _scan("gcp", GCP_SECRET, "acme-prod", ())
    assert seen["key_mode"] == 0o600
    assert seen["key"]["client_email"] == "athena@acme-prod.iam.gserviceaccount.com"
    assert not seen["local"].exists()
