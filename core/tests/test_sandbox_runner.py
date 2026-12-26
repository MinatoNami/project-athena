from __future__ import annotations

import json
import subprocess
import threading
import uuid
from types import SimpleNamespace

import httpx
import pytest

from athena.aiassets.configs import AiAssetEntry
from athena.config import Settings, get_settings
from athena.scanners import (
    git,
    layers,
    mcp_scanner,
    misconfig,
    osv,
    sandbox,
    secrets,
    syft,
    yarax,
)
from athena.scanners.egress import Destination, EgressAllowlist
from athena.scanners.egress_ledger import RunGrant
from athena.scanners.runner_auth import (
    NONCE_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    RequestVerifier,
    RunnerAuthError,
    load_secret,
    sign_request,
    sign_response,
)
from athena.scanners.runner_client import RUN_PATH, RunnerClient, encode
from athena.scanners.runner_wire import (
    SpecRefused,
    allowed_images,
    pull_from_wire,
    result_to_wire,
    spec_from_wire,
    spec_to_wire,
)
from athena.scanners.sandbox import (
    EgressNotPermitted,
    Mount,
    SandboxError,
    SandboxResult,
    SandboxSpec,
    docker_arguments,
    run_sandboxed,
)
from athena.scanners.sandbox_runner import SandboxRunner, build_server

SECRET = b"s" * 48
SETTINGS = Settings()
GIT = SETTINGS.git_image
SYFT = SETTINGS.syft_image
JOB = "checkout-0123456789ab"


class MemoryLedger:
    def __init__(self) -> None:
        self.runs: dict[uuid.UUID, dict] = {}

    def open_run(self, allowlist, *, image, timeout):
        run_id = uuid.uuid4()
        self.runs[run_id] = {
            "allowlist": allowlist,
            "image": image,
            "timeout": timeout,
            "outcome": None,
        }
        return run_id

    def close_run(self, run_id, *, exit_code, outcome):
        self.runs[run_id].update(exit_code=exit_code, outcome=outcome)

    def active_grant(self, run_id):
        run = self.runs.get(run_id)
        if run is None:
            return None
        return RunGrant(
            run_id=run_id,
            destinations=run["allowlist"].destinations,
            seconds_left=run["timeout"],
        )

    def connection_opened(self, **_fields):
        return None

    def connection_closed(self, connection_id, *, bytes_up, bytes_down):
        return None


class MemoryAuditor:
    def __init__(self, *, fail: bool = False) -> None:
        self.events: list[dict] = []
        self.fail = fail

    def record(self, *, action, subject, detail):
        if self.fail:
            raise RuntimeError("audit chain unavailable")
        self.events.append({"action": action, "subject": subject, "detail": detail})

    def actions(self) -> list[str]:
        return [event["action"] for event in self.events]


class RecordingExecutor:
    def __init__(self, result: SandboxResult | None = None) -> None:
        self.specs: list[SandboxSpec] = []
        self.result = result or SandboxResult(exit_code=0, stdout='{"ok": true}', stderr="")

    def __call__(self, spec, ledger, settings):
        self.specs.append(spec)
        return self.result


def _wire(**overrides) -> dict:
    payload = spec_to_wire(
        SandboxSpec(
            image=GIT,
            command=["-C", "/work/checkout-0123456789ab", "rev-parse", "HEAD"],
            mounts=[Mount(volume="athena-work", target="/work", read_only=True)],
            timeout=60,
        ),
        SETTINGS,
    )
    payload.update(overrides)
    return payload


def _github() -> EgressAllowlist:
    return EgressAllowlist(
        purpose="git.clone",
        destinations=(Destination("github.com", 443),),
        subject="https://github.com/acme/app.git",
    )


@pytest.fixture
def docker(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(args, **_kwargs):
        calls.append(list(args))
        return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    return calls


@pytest.fixture
def secret_file(tmp_path):
    path = tmp_path / "sandbox_runner_secret"
    path.write_bytes(SECRET + b"\n")
    return str(path)


def test_a_valid_spec_round_trips_through_the_wire():
    spec = SandboxSpec(
        image=GIT,
        command=["clone", "--", "https://github.com/acme/app.git", "/work/checkout-x"],
        mounts=[Mount(volume="athena-work", target="/work", read_only=False)],
        egress=_github(),
        timeout=600,
        env={"GIT_TERMINAL_PROMPT": "0"},
    )
    rebuilt = spec_from_wire(json.loads(encode(spec_to_wire(spec, SETTINGS))), SETTINGS)
    assert rebuilt == spec


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("privileged", True),
        ("cap_add", ["SYS_ADMIN"]),
        ("devices", ["/dev/kvm"]),
        ("user", "0:0"),
        ("read_only", False),
        ("security_opt", ["seccomp=unconfined"]),
    ],
)
def test_the_runner_refuses_fields_that_widen_the_sandbox(field, value):
    with pytest.raises(SpecRefused, match="never accepts"):
        spec_from_wire(_wire(**{field: value}), SETTINGS)


@pytest.mark.parametrize(
    "mount",
    [
        {"volume": "/var/run/docker.sock", "target": "/sock", "read_only": True, "subpath": None},
        {"volume": "/", "target": "/host", "read_only": True, "subpath": None},
        {"volume": "/etc", "target": "/work", "read_only": True, "subpath": None},
        {"volume": "./work", "target": "/work", "read_only": True, "subpath": None},
        {"volume": "athena-db", "target": "/work", "read_only": True, "subpath": None},
        {"volume": "athena-work", "target": "/etc", "read_only": True, "subpath": None},
        {"volume": "athena-work", "target": "/proc", "read_only": True, "subpath": None},
        {"volume": "athena-work", "target": "/work/../etc", "read_only": True, "subpath": None},
        {"volume": "athena-work", "target": "/work", "read_only": "no", "subpath": None},
        {
            "volume": "athena-work",
            "target": "/work",
            "read_only": True,
            "subpath": None,
            "propagation": "shared",
        },
        {"volume": "athena-work", "target": "/work", "subpath": None},
        {"volume": "athena-work", "target": "/work", "read_only": True},
        {"volume": "athena-work", "target": "/work", "read_only": False, "subpath": JOB},
        {"volume": "athena-work", "target": "/etc", "read_only": False, "subpath": JOB},
        {"volume": "athena-work", "target": f"/work/{JOB}", "read_only": False, "subpath": None},
        {"volume": "athena-work", "target": "/work/..", "read_only": False, "subpath": ".."},
        {"volume": "athena-work", "target": "/work/.", "read_only": False, "subpath": "."},
        {"volume": "athena-work", "target": "/work/", "read_only": False, "subpath": ""},
        {
            "volume": "athena-work",
            "target": f"/work/{JOB},readonly",
            "read_only": False,
            "subpath": f"{JOB},readonly",
        },
        {"volume": "athena-db", "target": f"/work/{JOB}", "read_only": True, "subpath": JOB},
    ],
)
def test_the_runner_refuses_host_and_foreign_mounts(mount):
    with pytest.raises(SpecRefused):
        spec_from_wire(_wire(mounts=[mount]), SETTINGS)


def test_a_job_directory_mount_reaches_docker_as_a_volume_subpath():
    spec = SandboxSpec(
        image=GIT,
        command=["status"],
        mounts=[
            Mount("athena-work", f"/work/{JOB}", read_only=True, subpath=JOB),
            Mount("athena-work", f"/work/{JOB}-deps", read_only=False, subpath=f"{JOB}-deps"),
        ],
    )
    received = spec_from_wire(spec_to_wire(spec, SETTINGS), SETTINGS)
    assert received == spec
    args = docker_arguments(received, name="athena-sandbox-x", network="none")
    assert "-v" not in args
    assert [args[i + 1] for i, a in enumerate(args) if a == "--mount"] == [
        f"type=volume,source=athena-work,target=/work/{JOB},volume-subpath={JOB},readonly",
        f"type=volume,source=athena-work,target=/work/{JOB}-deps,volume-subpath={JOB}-deps",
    ]


@pytest.mark.parametrize(
    "image",
    [
        "alpine/git:latest",
        "alpine/git:v2.54.1",
        "alpine/git@sha256:" + "0" * 64,
        GIT.rsplit("@", 1)[0] + "@sha256:" + "0" * 64,
        "docker.io/library/alpine:3.20@sha256:" + "a" * 64,
        GIT + " --privileged",
    ],
)
def test_the_runner_refuses_unpinned_or_unlisted_images(image):
    with pytest.raises(SpecRefused, match="image"):
        spec_from_wire(_wire(image=image), SETTINGS)


def test_every_configured_scanner_image_is_accepted():
    for image in (SETTINGS.gitleaks_image, SETTINGS.trivy_image, SYFT, GIT,
                  SETTINGS.osv_scanner_image, SETTINGS.layer_image, SETTINGS.yarax_image):
        assert spec_from_wire(_wire(image=image), SETTINGS).image == image


def test_the_allow_list_covers_every_scanner_image_setting():
    configured = {
        getattr(SETTINGS, name) for name in Settings.model_fields if name.endswith("_image")
    } - {""}
    assert {SETTINGS.prowler_image, SETTINGS.yarax_image, SETTINGS.golang_image} <= configured
    assert allowed_images(SETTINGS) == configured


def test_every_image_setting_is_known_to_the_runner():
    pinned = {
        name: f"registry.example/{name.replace('_', '-')}:1.0@sha256:" + "c" * 64
        for name in Settings.model_fields
        if name.endswith("_image")
    }
    configured = SETTINGS.model_copy(update=pinned)
    for image in pinned.values():
        assert spec_from_wire(_wire(image=image), configured).image == image


def test_an_operator_built_mcp_scanner_image_is_accepted_only_once_configured():
    pinned = "registry.example/mcp-scanner:4.1.0@sha256:" + "c" * 64
    unset = SETTINGS.model_copy(update={"mcp_scanner_image": ""})
    assert "" not in allowed_images(unset)
    for image in (pinned, ""):
        with pytest.raises(SpecRefused, match="image"):
            spec_from_wire(_wire(image=image), unset)
    configured = SETTINGS.model_copy(update={"mcp_scanner_image": pinned})
    assert spec_from_wire(_wire(image=pinned), configured).image == pinned


@pytest.mark.parametrize("network", ["bridge", "host", "athena-nodechannel", "container:db", ""])
def test_the_runner_refuses_undeclared_networks(network):
    with pytest.raises(SpecRefused, match="network"):
        spec_from_wire(_wire(network=network), SETTINGS)


def test_the_sandbox_network_needs_a_declared_allowlist():
    with pytest.raises(SpecRefused, match="network"):
        spec_from_wire(_wire(network=SETTINGS.sandbox_network), SETTINGS)
    declared = _wire(
        network="none",
        egress={
            "purpose": "git.clone",
            "subject": "",
            "destinations": [{"host": "github.com", "port": 443, "internal": False}],
        },
    )
    with pytest.raises(SpecRefused, match="network"):
        spec_from_wire(declared, SETTINGS)


@pytest.mark.parametrize(
    "overrides",
    [
        {"env": {"HTTPS_PROXY": "http://elsewhere:1"}},
        {"env": {"DOCKER_HOST": "unix:///var/run/docker.sock"}},
        {"env": {"BAD-NAME": "x"}},
        {"env": {"X": 1}},
        {"command": []},
        {"command": "rev-parse HEAD"},
        {"command": ["ok", "\x00"]},
        {"timeout": True},
        {"timeout": 0},
        {"timeout": 86400},
        {"memory": "64g"},
        {"memory": "1t"},
        {"pids": 100000},
        {"tmpfs_size": "16g"},
        {"workdir": "relative"},
        {"workdir": "/work/../etc"},
    ],
)
def test_the_runner_refuses_out_of_bounds_values(overrides):
    with pytest.raises(SpecRefused):
        spec_from_wire(_wire(**overrides), SETTINGS)


def test_a_spec_missing_a_field_is_refused():
    payload = _wire()
    del payload["mounts"]
    with pytest.raises(SpecRefused, match="missing"):
        spec_from_wire(payload, SETTINGS)


def test_pull_accepts_only_allowlisted_pinned_images():
    assert pull_from_wire({"image": SYFT}, SETTINGS) == SYFT
    for bad in ({"image": "anchore/syft:latest"}, {"image": SYFT, "platform": "x"}, {}):
        with pytest.raises(SpecRefused):
            pull_from_wire(bad, SETTINGS)


IMAGE_ID = "sha256:" + "a1" * 32


@pytest.fixture
def scanner_specs(monkeypatch, tmp_path):
    captured: list[SandboxSpec] = []

    def capture(spec):
        captured.append(spec)
        summary = {"complete": True, "images": [], "image_ids": [IMAGE_ID]}
        return SandboxResult(exit_code=0, stdout=json.dumps(summary), stderr="")

    for module in (git, syft, secrets, misconfig, osv, layers, yarax, mcp_scanner):
        monkeypatch.setattr(module, "run_sandboxed", capture)
    monkeypatch.setattr(get_settings(), "work_dir", str(tmp_path), raising=False)
    monkeypatch.setattr(
        get_settings(),
        "mcp_scanner_image",
        "registry.example/mcp-scanner:4.1.0@sha256:" + "c" * 64,
        raising=False,
    )
    checkout, _ = git.clone("https://github.com/acme/app.git", work_volume="athena-work")
    git.remove_checkout(checkout, work_volume="athena-work")
    syft.scan_directory(checkout, work_volume="athena-work")
    syft.scan_image("ghcr.io/acme/api:1.0")
    secrets.scan(checkout, work_volume="athena-work")
    misconfig.scan(checkout, work_volume="athena-work")
    osv.scan(checkout, work_volume="athena-work", subject="repository:acme/app")
    git.ensure_full_history(
        "https://github.com/acme/app.git", checkout, work_volume="athena-work"
    )
    rules = secrets.stage_rules(str(tmp_path))
    secrets.scan_history(checkout, work_volume="athena-work", rules=rules)
    layers.inspect(["ghcr.io/acme/api:1.0"])
    with layers.extracted(IMAGE_ID) as tree:
        with pytest.raises(yarax.CompileFailed):
            yarax.compiled_rules()
        compiled = yarax.CompiledRules("yarax-cache/a.yarc", "1.0", "0" * 64, compiled_now=False)
        yarax.scan(tree.path_in_volume, rules=compiled)
    mcp_scanner.scan(
        [
            AiAssetEntry("mcp_server", "s", ".mcp.json", "claude-code", scan_text="run"),
            AiAssetEntry("agent_instructions", "A", "AGENTS.md", "agents-md", scan_text="text"),
        ]
    )
    return captured


def test_every_scanner_in_athena_passes_the_runner_unchanged(scanner_specs):
    settings = get_settings()
    assert len(scanner_specs) == 18
    built_elsewhere = {
        settings.prowler_image, settings.node_image, settings.python_image, settings.golang_image
    }
    assert {spec.image for spec in scanner_specs} == allowed_images(settings) - built_elsewhere
    for spec in scanner_specs:
        assert spec_from_wire(json.loads(encode(spec_to_wire(spec, settings))), settings) == spec


def test_the_verifier_accepts_a_signed_request_once():
    verifier = RequestVerifier(SECRET, max_skew=60)
    headers = sign_request(SECRET, "POST", RUN_PATH, b"{}")
    assert verifier.verify("POST", RUN_PATH, headers, b"{}") == headers[NONCE_HEADER]
    with pytest.raises(RunnerAuthError, match="already used"):
        verifier.verify("POST", RUN_PATH, headers, b"{}")


@pytest.mark.parametrize(
    "tamper",
    [
        lambda h, b: ({}, b),
        lambda h, b: ({**h, SIGNATURE_HEADER: "0" * 64}, b),
        lambda h, b: ({k: v for k, v in h.items() if k != NONCE_HEADER}, b),
        lambda h, b: ({**h, NONCE_HEADER: "f" * 32}, b),
        lambda h, b: ({**h, TIMESTAMP_HEADER: str(int(h[TIMESTAMP_HEADER]) + 1)}, b),
        lambda h, b: (h, b + b" "),
    ],
)
def test_the_verifier_rejects_unsigned_or_altered_requests(tamper):
    verifier = RequestVerifier(SECRET, max_skew=60)
    headers, body = tamper(sign_request(SECRET, "POST", RUN_PATH, b"{}"), b"{}")
    with pytest.raises(RunnerAuthError):
        verifier.verify("POST", RUN_PATH, headers, body)


def test_the_verifier_rejects_another_secret_or_path():
    verifier = RequestVerifier(SECRET, max_skew=60)
    with pytest.raises(RunnerAuthError):
        verifier.verify("POST", RUN_PATH, sign_request(b"x" * 48, "POST", RUN_PATH, b""), b"")
    with pytest.raises(RunnerAuthError):
        verifier.verify("POST", RUN_PATH, sign_request(SECRET, "POST", "/v1/pull", b""), b"")


def test_the_verifier_rejects_stale_and_future_requests():
    clock = [1_000_000.0]
    verifier = RequestVerifier(SECRET, max_skew=60, now=lambda: clock[0])
    old = sign_request(SECRET, "POST", RUN_PATH, b"", now=lambda: clock[0] - 61)
    future = sign_request(SECRET, "POST", RUN_PATH, b"", now=lambda: clock[0] + 61)
    for headers in (old, future):
        with pytest.raises(RunnerAuthError, match="window"):
            verifier.verify("POST", RUN_PATH, headers, b"")


def test_a_replay_is_refused_for_as_long_as_its_timestamp_is_accepted():
    clock = [1_000_000.0]
    verifier = RequestVerifier(SECRET, max_skew=60, now=lambda: clock[0])
    headers = sign_request(SECRET, "POST", RUN_PATH, b"", now=lambda: clock[0])
    verifier.verify("POST", RUN_PATH, headers, b"")
    for step in (30, 30):
        clock[0] += step
        with pytest.raises(RunnerAuthError, match="already used"):
            verifier.verify("POST", RUN_PATH, headers, b"")
    clock[0] += 1
    with pytest.raises(RunnerAuthError, match="window"):
        verifier.verify("POST", RUN_PATH, headers, b"")


def test_a_short_or_missing_secret_is_refused(tmp_path):
    short = tmp_path / "short"
    short.write_bytes(b"too-short")
    for path in (None, str(tmp_path / "absent"), str(short)):
        with pytest.raises(RunnerAuthError):
            load_secret(path)


def _client(handler) -> tuple[RunnerClient, list[httpx.Request]]:
    sent: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return handler(request)

    return RunnerClient(
        "http://runner:8700", SECRET, SETTINGS, transport=httpx.MockTransport(respond)
    ), sent


def _signed(request: httpx.Request, status: int, payload: dict) -> httpx.Response:
    body = encode(payload)
    signature = sign_response(SECRET, request.headers[NONCE_HEADER], status, body)
    return httpx.Response(status, content=body, headers={SIGNATURE_HEADER: signature})


def test_the_worker_transport_sends_exactly_the_spec_signed():
    spec = SandboxSpec(
        image=GIT,
        command=["clone", "--", "https://github.com/acme/app.git", "/work/checkout-x"],
        mounts=[Mount(volume="athena-work", target="/work", read_only=False)],
        egress=_github(),
        timeout=600,
        env={"GIT_TERMINAL_PROMPT": "0"},
    )
    run_id = uuid.uuid4()
    client, sent = _client(
        lambda request: _signed(
            request,
            200,
            result_to_wire(
                SandboxResult(exit_code=0, stdout="out", stderr="err", egress_run=run_id)
            ),
        )
    )
    result = client.run(spec)
    (request,) = sent
    assert request.method == "POST" and request.url.path == RUN_PATH
    assert json.loads(request.content) == spec_to_wire(spec, SETTINGS)
    assert request.content == encode(spec_to_wire(spec, SETTINGS))
    RequestVerifier(SECRET, max_skew=60).verify("POST", RUN_PATH, request.headers, request.content)
    assert result == SandboxResult(exit_code=0, stdout="out", stderr="err", egress_run=run_id)


@pytest.mark.parametrize(
    "respond",
    [
        lambda request: httpx.Response(200, content=encode({"exit_code": 0})),
        lambda request: httpx.Response(200, content=b"{}", headers={SIGNATURE_HEADER: "0" * 64}),
        lambda request: httpx.Response(
            200,
            content=encode(result_to_wire(SandboxResult(exit_code=0, stdout="", stderr=""))),
            headers={
                SIGNATURE_HEADER: sign_response(
                    SECRET,
                    "a" * 32,
                    200,
                    encode(result_to_wire(SandboxResult(exit_code=0, stdout="", stderr=""))),
                )
            },
        ),
    ],
)
def test_the_worker_refuses_an_unsigned_or_forged_answer(respond):
    client, _ = _client(respond)
    with pytest.raises(SandboxError, match="refusing"):
        client.run(SandboxSpec(image=GIT, command=["version"]))


def test_runner_refusals_surface_as_the_matching_sandbox_error():
    client, _ = _client(
        lambda request: _signed(
            request, 422, {"error": "evil.example:443 refused", "kind": "egress_not_permitted"}
        )
    )
    with pytest.raises(EgressNotPermitted, match="evil.example"):
        client.run(SandboxSpec(image=GIT, command=["version"]))
    client, _ = _client(lambda request: _signed(request, 422, {"error": "x", "kind": "refused"}))
    with pytest.raises(SandboxError, match="refused"):
        client.run(SandboxSpec(image=GIT, command=["version"]))


def test_an_unreachable_runner_is_a_sandbox_error():
    def fail(request):
        raise httpx.ConnectError("refused", request=request)

    client, _ = _client(fail)
    with pytest.raises(SandboxError, match="unreachable"):
        client.run(SandboxSpec(image=GIT, command=["version"]))


def test_run_sandboxed_uses_the_runner_when_one_is_configured(monkeypatch, docker, secret_file):
    settings = get_settings()
    monkeypatch.setattr(settings, "sandbox_runner_url", "http://runner:8700", raising=False)
    monkeypatch.setattr(settings, "sandbox_runner_secret_file", secret_file, raising=False)
    sent: list[SandboxSpec] = []

    def fake_run(self, spec):
        sent.append(spec)
        return SandboxResult(exit_code=0, stdout="{}", stderr="")

    from athena.scanners import runner_client

    monkeypatch.setattr(runner_client.RunnerClient, "run", fake_run)
    spec = SandboxSpec(image=GIT, command=["version"])
    assert run_sandboxed(spec).ok
    assert sent == [spec]
    assert docker == []


def test_run_sandboxed_without_a_secret_does_not_fall_back_to_docker(monkeypatch, docker):
    settings = get_settings()
    monkeypatch.setattr(settings, "sandbox_runner_url", "http://runner:8700", raising=False)
    monkeypatch.setattr(settings, "sandbox_runner_secret_file", None, raising=False)
    with pytest.raises(SandboxError, match="secret"):
        run_sandboxed(SandboxSpec(image=GIT, command=["version"]))
    assert docker == []


def test_the_runner_audits_before_and_after_each_run():
    auditor = MemoryAuditor()
    executor = RecordingExecutor()
    runner = SandboxRunner(SETTINGS, ledger=MemoryLedger(), auditor=auditor, executor=executor)
    answer = runner.handle(RUN_PATH, _wire())
    assert answer["exit_code"] == 0
    assert auditor.actions() == ["SANDBOX_RUN", "SANDBOX_RUN_FINISHED"]
    started = auditor.events[0]
    assert started["subject"] == f"image:{GIT}"
    assert started["detail"]["network"] == "none"
    assert "rev-parse" not in json.dumps(started)
    assert auditor.events[1]["detail"]["outcome"] == "ok"
    assert len(executor.specs) == 1


def test_the_runner_never_starts_an_unaudited_run():
    executor = RecordingExecutor()
    runner = SandboxRunner(
        SETTINGS, ledger=MemoryLedger(), auditor=MemoryAuditor(fail=True), executor=executor
    )
    with pytest.raises(Exception, match="unaudited"):
        runner.handle(RUN_PATH, _wire())
    assert executor.specs == []


def test_the_runner_audits_refusals_and_never_executes_them():
    auditor = MemoryAuditor()
    executor = RecordingExecutor()
    runner = SandboxRunner(SETTINGS, ledger=MemoryLedger(), auditor=auditor, executor=executor)
    for payload in (_wire(privileged=True), _wire(image="alpine/git:latest")):
        with pytest.raises(Exception, match="never accepts|pinned"):
            runner.handle(RUN_PATH, payload)
    evil = _wire(
        network=SETTINGS.sandbox_network,
        egress={
            "purpose": "x",
            "subject": "",
            "destinations": [{"host": "evil.example", "port": 443, "internal": False}],
        },
    )
    with pytest.raises(Exception, match="evil.example"):
        runner.handle(RUN_PATH, evil)
    assert executor.specs == []
    assert auditor.actions() == ["SANDBOX_REFUSED"] * 3
    assert auditor.events[2]["detail"]["kind"] == "egress_not_permitted"


def test_the_runner_launches_a_locked_down_container_and_owns_the_ledger(docker):
    ledger = MemoryLedger()
    runner = SandboxRunner(SETTINGS, ledger=ledger, auditor=MemoryAuditor())
    spec = SandboxSpec(
        image=GIT,
        command=["clone", "--", "https://github.com/acme/app.git", "/work/checkout-x"],
        mounts=[Mount(volume="athena-work", target="/work", read_only=False)],
        egress=_github(),
    )
    answer = runner.handle(RUN_PATH, spec_to_wire(spec, SETTINGS))
    (args,) = [call for call in docker if call[:2] == ["docker", "run"]]
    assert args[args.index("--network") + 1] == SETTINGS.sandbox_network
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert "--read-only" in args and "--privileged" not in args
    assert args[args.index("--user") + 1] == "10001:10001"
    assert [args[i + 1] for i, a in enumerate(args) if a == "-v"] == ["athena-work:/work:rw"]
    (run_id,) = ledger.runs
    assert answer["egress_run"] == run_id.hex
    assert ledger.runs[run_id]["allowlist"].destinations == (Destination("github.com", 443),)
    assert ledger.runs[run_id]["outcome"] == "ok"


def test_the_runner_pulls_only_allowlisted_images():
    pulled: list[str] = []
    auditor = MemoryAuditor()
    runner = SandboxRunner(SETTINGS, ledger=MemoryLedger(), auditor=auditor, puller=pulled.append)
    assert runner.handle("/v1/pull", {"image": SYFT}) == {"image": SYFT, "pulled": True}
    with pytest.raises(Exception, match="pinned"):
        runner.handle("/v1/pull", {"image": "anchore/syft:latest"})
    assert pulled == [SYFT]
    assert auditor.actions() == ["SANDBOX_PULL", "SANDBOX_REFUSED"]


@pytest.fixture
def live_runner():
    auditor = MemoryAuditor()
    executor = RecordingExecutor()
    settings = Settings(sandbox_runner_bind_host="127.0.0.1", sandbox_runner_bind_port=0)
    runner = SandboxRunner(settings, ledger=MemoryLedger(), auditor=auditor, executor=executor)
    server = build_server(settings, runner=runner, secret=SECRET)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    yield SimpleNamespace(
        url=f"http://{host}:{port}", auditor=auditor, executor=executor, settings=settings
    )
    server.shutdown()
    server.server_close()


def test_the_runner_serves_a_signed_run_end_to_end(live_runner):
    client = RunnerClient(live_runner.url, SECRET, live_runner.settings)
    spec = SandboxSpec(
        image=GIT,
        command=["-C", "/work/checkout-0123456789ab", "rev-parse", "HEAD"],
        mounts=[Mount(volume="athena-work", target="/work", read_only=True)],
        timeout=60,
    )
    result = client.run(spec)
    assert result.ok and result.stdout == '{"ok": true}'
    assert live_runner.executor.specs == [spec]
    assert live_runner.auditor.actions() == ["SANDBOX_RUN", "SANDBOX_RUN_FINISHED"]


def test_the_live_runner_rejects_unsigned_and_replayed_requests(live_runner):
    body = encode(_wire())
    headers = sign_request(SECRET, "POST", RUN_PATH, body)
    with httpx.Client(base_url=live_runner.url) as http:
        assert http.post(RUN_PATH, content=body).status_code == 401
        forged = {**headers, SIGNATURE_HEADER: "0" * 64}
        assert http.post(RUN_PATH, content=body, headers=forged).status_code == 401
        assert http.post(RUN_PATH, content=body, headers=headers).status_code == 200
        assert http.post(RUN_PATH, content=body, headers=headers).status_code == 401
        other = sign_request(SECRET, "POST", RUN_PATH, body)
        assert http.post(RUN_PATH, content=body + b" ", headers=other).status_code == 401
        assert http.get("/healthz").status_code == 200
    assert len(live_runner.executor.specs) == 1
    assert live_runner.auditor.actions() == ["SANDBOX_RUN", "SANDBOX_RUN_FINISHED"]


def test_the_live_runner_answers_a_refusal_signed(live_runner):
    client = RunnerClient(live_runner.url, SECRET, live_runner.settings)
    with pytest.raises(SandboxError, match="not one of the configured scanner images"):
        client._post(RUN_PATH, _wire(image="ghcr.io/evil/x:1@sha256:" + "0" * 64), timeout=10)
    assert live_runner.executor.specs == []


def test_the_live_runner_refuses_oversized_bodies(live_runner):
    with httpx.Client(base_url=live_runner.url) as http:
        response = http.post(RUN_PATH, content=b"x" * (1024 * 1024 + 1))
    assert response.status_code == 413


class HangingDocker:
    """`docker run` blocks until `docker rm` names its container, as the real CLI does."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.removed = threading.Event()
        self.ran: list[str] = []
        self.removals: list[str] = []

    def __call__(self, args, **_kwargs):
        if args[:2] == ["docker", "run"]:
            self.ran.append(args[args.index("--name") + 1])
            self.started.set()
            assert self.removed.wait(10)
            return SimpleNamespace(returncode=137, stdout=b"", stderr=b"")
        if args[:2] == ["docker", "rm"]:
            self.removals.append(args[-1])
            if args[-1] in self.ran:
                self.removed.set()
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")


def test_stopping_the_runner_removes_live_containers_and_closes_their_records(monkeypatch):
    hanging = HangingDocker()
    monkeypatch.setattr(sandbox.subprocess, "run", hanging)
    monkeypatch.setattr(sandbox, "live", sandbox.LiveSandboxes())
    ledger, auditor = MemoryLedger(), MemoryAuditor()
    runner = SandboxRunner(SETTINGS, ledger=ledger, auditor=auditor)
    server = build_server(
        Settings(sandbox_runner_bind_host="127.0.0.1", sandbox_runner_bind_port=0),
        runner=runner,
        secret=SECRET,
    )
    serving = threading.Thread(target=server.serve_forever, daemon=True)
    serving.start()
    body = encode(spec_to_wire(SandboxSpec(image=GIT, command=["x"], egress=_github()), SETTINGS))
    answers: list[httpx.Response] = []

    def request() -> None:
        url = f"http://127.0.0.1:{server.server_address[1]}{RUN_PATH}"
        headers = sign_request(SECRET, "POST", RUN_PATH, body)
        answers.append(httpx.post(url, content=body, headers=headers, timeout=10))

    client = threading.Thread(target=request, daemon=True)
    client.start()
    assert hanging.started.wait(10)

    server.shutdown()
    assert sandbox.live.stop(timeout=10)
    server.server_close()

    assert set(hanging.removals) == set(hanging.ran) and len(hanging.ran) == 1
    (run,) = ledger.runs.values()
    assert run["outcome"] == "error"
    assert auditor.actions() == ["SANDBOX_RUN", "SANDBOX_RUN_FINISHED"]
    client.join(10)
    assert answers[0].status_code == 502
    with pytest.raises(SandboxError, match="stopping"):
        sandbox.run_locally(SandboxSpec(image="img", command=["x"]))
    assert len(hanging.ran) == 1


def test_the_runner_path_removes_a_timed_out_container(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(args, **_kwargs):
        calls.append(list(args))
        if args[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired("docker", 1)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    answer = SandboxRunner(SETTINGS, ledger=MemoryLedger(), auditor=MemoryAuditor()).run(_wire())

    assert answer["timed_out"] is True
    (started,) = [call for call in calls if call[:2] == ["docker", "run"]]
    name = started[started.index("--name") + 1]
    assert calls[-1] == ["docker", "rm", "--force", "--volumes", name]
