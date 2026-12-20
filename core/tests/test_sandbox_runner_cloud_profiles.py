from __future__ import annotations

import json
import pathlib
import uuid
from types import SimpleNamespace

import pytest
import yaml

from athena.config import Settings
from athena.scanners import prowler, sandbox
from athena.scanners.cloud_profiles import ProfileUnavailable, environment, file_name
from athena.scanners.runner_wire import CLOUD_PURPOSE, SpecRefused, spec_from_wire, spec_to_wire
from athena.scanners.sandbox_runner import Refusal, SandboxRunner, _execute_locally
from tests.test_sandbox_runner import MemoryAuditor, MemoryLedger, RecordingExecutor

AWS_SECRET = "aws-secret-not-real-0123456789abcdef"  # noqa: S105
AWS_PROFILE = {"access_key_id": "AKIAABCDEFGHIJKLMNOP", "secret_access_key": AWS_SECRET}
REPO = pathlib.Path(__file__).resolve().parents[2]
CORE = REPO / "core" / "athena"


def _spec(provider: str = "aws", account: str = "123456789012", profile: str = "default"):
    regions = ["us-east-1"] if provider == "aws" else []
    return prowler.build_spec(
        provider=provider,
        account_ref=account,
        regions=regions,
        profile=profile,
        scratch="cloudscan-0123456789ab",
    )


def _settings(tmp_path: pathlib.Path, spec=None) -> Settings:
    spec = spec or _spec()
    hosts = ",".join(sorted({d.host for d in spec.egress.destinations}))
    return Settings().model_copy(
        update={"cloud_credentials_dir": str(tmp_path), "sandbox_egress_allow": hosts}
    )


def _write(tmp_path: pathlib.Path, name: str, body) -> None:
    text = body if isinstance(body, str) else json.dumps(body)
    (tmp_path / name).write_text(text)


def test_cloud_purpose_matches_prowler():
    assert CLOUD_PURPOSE == prowler.PURPOSE


def test_the_wire_carries_the_profile_name_and_no_secret(tmp_path):
    spec = _spec(profile="prod")
    wire = spec_to_wire(spec, _settings(tmp_path))
    assert wire["credential_profile"] == "cloud:aws:prod"
    assert "secret_env" not in wire
    assert AWS_SECRET not in json.dumps(wire)
    assert spec_from_wire(wire, _settings(tmp_path)).credential_profile == "cloud:aws:prod"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"image": Settings().git_image}, "only the Prowler image"),
        ({"credential_profile": "cloud:aws:../etc"}, "cloud:<provider>:<name>"),
        ({"credential_profile": "cloud:azure:default"}, "does not match"),
        ({"credential_profile": "aws:default"}, "cloud:<provider>:<name>"),
    ],
)
def test_the_runner_refuses_a_profile_outside_the_prowler_cloud_run(tmp_path, change, reason):
    wire = {**spec_to_wire(_spec(), _settings(tmp_path)), **change}
    with pytest.raises(SpecRefused, match=reason):
        spec_from_wire(wire, _settings(tmp_path))


def test_a_profile_needs_the_prowler_cloud_egress(tmp_path):
    wire = spec_to_wire(_spec(), _settings(tmp_path))
    wire["egress"] = {**wire["egress"], "purpose": "git.clone"}
    with pytest.raises(SpecRefused, match="prowler.cloud"):
        spec_from_wire(wire, _settings(tmp_path))


def test_the_runner_reads_aws_and_azure_profiles_from_its_own_files(tmp_path):
    _write(tmp_path, "cloud_aws_default", AWS_PROFILE)
    assert environment("cloud:aws:default", str(tmp_path)) == {
        "AWS_ACCESS_KEY_ID": "AKIAABCDEFGHIJKLMNOP",
        "AWS_SECRET_ACCESS_KEY": AWS_SECRET,
    }
    tenant, client = str(uuid.uuid4()), str(uuid.uuid4())
    _write(
        tmp_path,
        "cloud_azure_prod",
        {"tenant_id": tenant, "client_id": client, "client_secret": "azure-not-real"},
    )
    assert environment("cloud:azure:prod", str(tmp_path))["AZURE_TENANT_ID"] == tenant
    assert file_name("cloud:gcp:default") == "cloud_gcp_default"


@pytest.mark.parametrize(
    ("profile", "body", "reason"),
    [
        ("cloud:aws:default", "", "not configured"),
        ("cloud:aws:default", None, "no file"),
        ("cloud:aws:default", "[1]", "JSON object"),
        (
            "cloud:aws:default",
            {"access_key_id": "nope", "secret_access_key": "x" * 20},
            "malformed",
        ),
        ("cloud:aws:default", {**AWS_PROFILE, "role": "x"}, "unexpected fields"),
        ("cloud:gcp:default", {"type": "service_account"}, "not supported"),
    ],
)
def test_an_unusable_profile_file_is_refused_without_echoing_it(tmp_path, profile, body, reason):
    if body is not None:
        _write(tmp_path, file_name(profile), body)
    with pytest.raises(ProfileUnavailable, match=reason) as caught:
        environment(profile, str(tmp_path))
    assert AWS_SECRET not in str(caught.value)


def test_the_runner_injects_the_profile_and_audits_only_its_name(tmp_path):
    _write(tmp_path, "cloud_aws_default", AWS_PROFILE)
    settings = _settings(tmp_path)
    auditor, executor = MemoryAuditor(), RecordingExecutor()
    runner = SandboxRunner(settings, ledger=MemoryLedger(), auditor=auditor, executor=executor)

    runner.run(spec_to_wire(_spec(), settings))

    (spec,) = executor.specs
    assert spec.secret_env["AWS_SECRET_ACCESS_KEY"] == AWS_SECRET
    assert auditor.events[0]["detail"]["credential_profile"] == "cloud:aws:default"
    assert AWS_SECRET not in json.dumps(auditor.events)


def test_an_unconfigured_profile_is_refused_audited_and_never_runs(tmp_path):
    _write(tmp_path, "cloud_aws_default", "")
    settings = _settings(tmp_path)
    auditor, executor = MemoryAuditor(), RecordingExecutor()
    runner = SandboxRunner(settings, ledger=MemoryLedger(), auditor=auditor, executor=executor)
    with pytest.raises(Refusal) as refused:
        runner.run(spec_to_wire(_spec(), settings))
    assert refused.value.kind == "credential_profile"
    assert auditor.actions() == ["SANDBOX_REFUSED"]
    assert executor.specs == []


def test_egress_outside_the_operator_allowlist_never_reads_the_profile(tmp_path):
    settings = _settings(tmp_path).model_copy(update={"sandbox_egress_allow": "github.com"})
    read = []
    runner = SandboxRunner(
        settings,
        ledger=MemoryLedger(),
        auditor=MemoryAuditor(),
        executor=RecordingExecutor(),
        profiles=lambda profile: read.append(profile) or {},
    )
    with pytest.raises(Refusal) as refused:
        runner.run(spec_to_wire(_spec(), settings))
    assert refused.value.kind == "egress_not_permitted"
    assert read == []


def test_through_the_fake_docker_boundary_the_value_stays_out_of_argv(tmp_path, monkeypatch):
    _write(tmp_path, "cloud_aws_default", AWS_PROFILE)
    settings = _settings(tmp_path)
    calls = []

    def fake_run(args, **kwargs):
        calls.append((list(args), kwargs.get("env")))
        out = f"leaked {AWS_SECRET}".encode() if args[:2] == ["docker", "run"] else b""
        return SimpleNamespace(returncode=0, stdout=out, stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    ledger = MemoryLedger()
    runner = SandboxRunner(
        settings, ledger=ledger, auditor=MemoryAuditor(), executor=_execute_locally
    )

    result = runner.run(spec_to_wire(_spec(), settings))

    args, env = next((a, e) for a, e in calls if a[:2] == ["docker", "run"])
    assert AWS_SECRET not in " ".join(args)
    assert args[args.index("AWS_SECRET_ACCESS_KEY") - 1] == "-e"
    assert env["AWS_SECRET_ACCESS_KEY"] == AWS_SECRET
    assert AWS_SECRET not in result["stdout"]
    (run,) = ledger.runs.values()
    assert run["allowlist"].purpose == CLOUD_PURPOSE


def _compose() -> dict:
    return yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text())


def test_only_the_sandbox_runner_mounts_cloud_credential_secrets():
    compose = _compose()
    declared = {name for name in compose["secrets"] if name.startswith("cloud_")}
    assert {"cloud_aws_default", "cloud_azure_default", "cloud_gcp_default"} <= declared
    holders = {
        service
        for service, body in compose["services"].items()
        if any(str(s).startswith("cloud_") for s in body.get("secrets") or [])
    }
    assert holders == {"sandbox-runner"}
    for service, body in compose["services"].items():
        env = body.get("environment") or {}
        if service != "sandbox-runner":
            assert "ATHENA_CLOUD_CREDENTIALS_DIR" not in env


def test_gen_secrets_creates_the_cloud_files_empty():
    script = (REPO / "deploy" / "scripts" / "gen-secrets.sh").read_text()
    for name in ("cloud_aws_default", "cloud_azure_default", "cloud_gcp_default"):
        assert name in script


def test_no_core_module_but_the_runner_reads_cloud_credential_paths():
    readers = set()
    for path in CORE.rglob("*.py"):
        text = path.read_text()
        if "cloud_credentials_dir" in text or "cloud_profiles" in text:
            readers.add(str(path.relative_to(CORE)))
    assert readers == {"config.py", "scanners/sandbox_runner.py"}
