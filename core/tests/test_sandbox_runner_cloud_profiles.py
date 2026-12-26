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
from athena.scanners.runner_client import CLOUD_SCAN_PATH, RUN_PATH, RunnerClient
from athena.scanners.runner_wire import (
    SpecRefused,
    cloud_scan_from_wire,
    cloud_scan_to_wire,
    spec_from_wire,
    spec_to_wire,
)
from athena.scanners.sandbox import Mount, SandboxResult, SandboxSpec
from athena.scanners.sandbox_runner import Refusal, SandboxRunner, _execute_locally
from tests.test_sandbox_runner import SECRET, MemoryAuditor, MemoryLedger, RecordingExecutor

AWS_SECRET = "aws-secret-not-real-0123456789abcdef"  # noqa: S105
AWS_PROFILE = {"access_key_id": "AKIAABCDEFGHIJKLMNOP", "secret_access_key": AWS_SECRET}
REPO = pathlib.Path(__file__).resolve().parents[2]
CORE = REPO / "core" / "athena"


def _scan(regions=("us-east-1",), profile: str = "default") -> prowler.CloudScan:
    return prowler.CloudScan(
        provider="aws",
        account_ref="123456789012",
        regions=tuple(regions),
        profile=profile,
        scratch="cloudscan-0123456789ab",
    )


def _wire(**changes) -> dict:
    return {**cloud_scan_to_wire(_scan()), **changes}


def _settings(tmp_path: pathlib.Path, scan=None) -> Settings:
    spec = prowler.build_spec(scan or _scan())
    hosts = ",".join(sorted({d.host for d in spec.egress.destinations}))
    return Settings().model_copy(
        update={"cloud_credentials_dir": str(tmp_path), "sandbox_egress_allow": hosts}
    )


def _write(tmp_path: pathlib.Path, name: str, body) -> None:
    text = body if isinstance(body, str) else json.dumps(body)
    (tmp_path / name).write_text(text)


def test_the_wire_carries_typed_inputs_and_the_runner_builds_the_spec(tmp_path):
    wire = json.loads(json.dumps(cloud_scan_to_wire(_scan(profile="prod"))))
    assert set(wire) == {"provider", "account_ref", "regions", "profile", "scratch"}
    spec = cloud_scan_from_wire(wire, _settings(tmp_path))
    assert spec == prowler.build_spec(_scan(profile="prod"))
    assert spec.credential_profile == "cloud:aws:prod" and spec.secret_env == {}


@pytest.mark.parametrize(
    "extra",
    [
        {"env": {"PYTHONPATH": "/scratch/evil"}},
        {"env": {"AWS_CONFIG_FILE": "/scratch/evil"}},
        {"command": ["aws", "--checks-folder", "/scratch/evil"]},
        {"mounts": [{"volume": "athena-work", "target": "/scratch", "read_only": False}]},
        {"egress": {"purpose": "prowler.cloud", "subject": "aws:x", "destinations": []}},
        {"image": Settings().git_image},
        {"workdir": "/scratch"},
    ],
)
def test_a_cloud_scan_accepts_nothing_the_worker_could_run_code_with(tmp_path, extra):
    settings = _settings(tmp_path)
    auditor, executor, read = MemoryAuditor(), RecordingExecutor(), []
    runner = SandboxRunner(
        settings,
        ledger=MemoryLedger(),
        auditor=auditor,
        executor=executor,
        profiles=lambda profile: read.append(profile) or {},
    )
    with pytest.raises(Refusal, match="never accepts"):
        runner.handle(CLOUD_SCAN_PATH, _wire(**extra))
    assert executor.specs == [] and read == []
    assert auditor.actions() == ["SANDBOX_REFUSED"]


@pytest.mark.parametrize(
    "change",
    [
        {"account_ref": "--config-file=/scratch/evil"},
        {"regions": ["us-east-1", "--checks-folder"]},
        {"regions": "us-east-1"},
        {"regions": [1]},
        {"profile": "../etc"},
        {"scratch": "."},
        {"scratch": "../cloudscan-0123456789ab"},
        {"scratch": "cloudscan-0123456789ab\n"},
        {"provider": "azure"},
        {"provider": "gcp", "account_ref": "acme-prod", "regions": []},
        {"provider": None},
    ],
)
def test_a_cloud_scan_with_an_invalid_input_is_refused(tmp_path, change):
    with pytest.raises(SpecRefused):
        cloud_scan_from_wire(_wire(**change), _settings(tmp_path))


def test_a_cloud_scan_missing_a_field_is_refused(tmp_path):
    wire = _wire()
    del wire["scratch"]
    with pytest.raises(SpecRefused, match="missing scratch"):
        cloud_scan_from_wire(wire, _settings(tmp_path))


def test_the_generic_run_can_no_longer_name_a_profile(tmp_path):
    settings = _settings(tmp_path)
    with pytest.raises(SpecRefused, match="only by a cloud scan"):
        spec_to_wire(prowler.build_spec(_scan()), settings)
    crafted = spec_to_wire(
        SandboxSpec(
            image=settings.prowler_image,
            command=["aws"],
            mounts=[Mount(volume=settings.work_volume, target="/scratch", read_only=False)],
            env={"PYTHONPATH": "/scratch/evil"},
        ),
        settings,
    )
    crafted["credential_profile"] = "cloud:aws:default"
    with pytest.raises(SpecRefused, match="never accepts: credential_profile"):
        spec_from_wire(crafted, settings)
    runner = SandboxRunner(
        settings,
        ledger=MemoryLedger(),
        auditor=MemoryAuditor(),
        executor=RecordingExecutor(),
        profiles=lambda _profile: pytest.fail("a generic run read a profile"),
    )
    with pytest.raises(Refusal):
        runner.handle(RUN_PATH, crafted)


def test_the_runner_admits_a_scan_of_several_regions(tmp_path):
    _write(tmp_path, "cloud_aws_default", AWS_PROFILE)
    scan = _scan(regions=("eu-west-1", "us-east-1"))
    settings = _settings(tmp_path, scan)
    executor = RecordingExecutor()
    runner = SandboxRunner(
        settings, ledger=MemoryLedger(), auditor=MemoryAuditor(), executor=executor
    )
    runner.cloud_scan(cloud_scan_to_wire(scan))
    (spec,) = executor.specs
    assert spec.command[:4] == ["aws", "--region", "eu-west-1", "us-east-1"]


def test_the_worker_sends_its_scan_to_the_cloud_scan_endpoint(monkeypatch, tmp_path):
    sent = []

    def post(self, path, payload, *, timeout):
        sent.append((path, payload, timeout))
        return {
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "timed_out": False,
            "truncated": False,
            "egress_run": None,
        }

    monkeypatch.setattr(RunnerClient, "_post", post)
    secret = tmp_path / "secret"
    secret.write_bytes(SECRET)
    settings = prowler.get_settings()
    monkeypatch.setattr(settings, "sandbox_runner_url", "http://runner:8700", raising=False)
    monkeypatch.setattr(settings, "sandbox_runner_secret_file", str(secret), raising=False)

    assert prowler.run_prowler(_scan()) == SandboxResult(exit_code=0, stdout="", stderr="")
    ((path, payload, timeout),) = sent
    assert path == CLOUD_SCAN_PATH and payload == _wire() and timeout > prowler.TIMEOUT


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

    runner.cloud_scan(_wire())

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
        runner.cloud_scan(_wire())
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
        runner.cloud_scan(_wire())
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

    result = runner.cloud_scan(_wire())

    args, env = next((a, e) for a, e in calls if a[:2] == ["docker", "run"])
    assert AWS_SECRET not in " ".join(args)
    assert args[args.index("AWS_SECRET_ACCESS_KEY") - 1] == "-e"
    assert env["AWS_SECRET_ACCESS_KEY"] == AWS_SECRET
    assert AWS_SECRET not in result["stdout"]
    (run,) = ledger.runs.values()
    assert run["allowlist"].purpose == prowler.PURPOSE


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
