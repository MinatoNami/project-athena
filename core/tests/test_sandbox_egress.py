from __future__ import annotations

import ast
import asyncio
import base64
import contextlib
import pathlib
import subprocess
import time
import uuid
from types import SimpleNamespace

import pytest
import structlog

from athena.config import Settings, get_settings
from athena.scanners import git, sandbox, syft
from athena.scanners.egress import (
    Destination,
    EgressAllowlist,
    EgressPolicyError,
    OperatorPolicy,
    address_permitted,
    parse_host_patterns,
    split_host_port,
)
from athena.scanners.egress_ledger import RunGrant
from athena.scanners.egress_proxy import (
    EgressProxy,
    ProxyRequestError,
    decide,
    parse_request,
    vet_addresses,
)
from athena.scanners.sandbox import (
    EgressNotPermitted,
    SandboxError,
    SandboxSpec,
    UndeclaredEgress,
    run_sandboxed,
)

ATHENA = pathlib.Path(__file__).resolve().parents[1] / "athena"


class MemoryLedger:
    def __init__(self, *, fail_open: bool = False) -> None:
        self.runs: dict[uuid.UUID, dict] = {}
        self.connections: list[dict] = []
        self.fail_open = fail_open

    def open_run(self, allowlist, *, image, timeout):
        if self.fail_open:
            raise RuntimeError("database down")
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
        if run is None or run["outcome"] is not None:
            return None
        return RunGrant(
            run_id=run_id,
            destinations=run["allowlist"].destinations,
            seconds_left=run["timeout"],
        )

    def connection_opened(self, **fields):
        self.connections.append({**fields, "bytes_up": 0, "bytes_down": 0, "closed": False})
        return len(self.connections)

    def connection_closed(self, connection_id, *, bytes_up, bytes_down):
        self.connections[connection_id - 1].update(
            bytes_up=bytes_up, bytes_down=bytes_down, closed=True
        )


@pytest.fixture
def docker(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(args, **_kwargs):
        calls.append(list(args))
        return SimpleNamespace(returncode=0, stdout=b"{}", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    return calls


def _sandbox_runs(calls):
    return [call for call in calls if call[:2] == ["docker", "run"]]


def _network(args):
    return args[args.index("--network") + 1]


def _env(args):
    return dict(args[i + 1].split("=", 1) for i, arg in enumerate(args) if arg == "-e")


def _github() -> EgressAllowlist:
    return EgressAllowlist(purpose="test.fetch", destinations=(Destination("github.com", 443),))


def test_destinations_are_normalised_and_validated():
    assert str(Destination("GitHub.COM.", 443)) == "github.com:443"
    assert split_host_port("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert split_host_port("example.org", default_port=443) == ("example.org", 443)
    for bad in ("exa mple.com:443", "example.com:0", "example.com:99999", "-bad.com:443"):
        with pytest.raises(EgressPolicyError):
            split_host_port(bad)


def test_operator_allowlist_parses_hosts_ports_and_wildcards():
    patterns = parse_host_patterns(" github.com, *.githubusercontent.com ,registry.local:5000,")
    policy = OperatorPolicy(external=patterns)
    allowed = EgressAllowlist(
        purpose="t",
        destinations=(
            Destination("github.com", 443),
            Destination("objects.githubusercontent.com", 443),
            Destination("registry.local", 5000),
        ),
    )
    assert policy.refusals(allowed) == []
    refused = EgressAllowlist(
        purpose="t",
        destinations=(
            Destination("githubusercontent.com", 443),
            Destination("github.com", 22),
            Destination("evil.example", 443),
            Destination("docker-proxy", 2375, internal=True),
        ),
    )
    assert len(policy.refusals(refused)) == 4


@pytest.mark.parametrize("entry", ["*.com", "*", "github.com:notaport", "bad host"])
def test_operator_allowlist_rejects_overbroad_or_malformed_entries(entry):
    with pytest.raises(EgressPolicyError):
        parse_host_patterns(entry)


def test_an_allowlist_must_name_a_destination():
    with pytest.raises(EgressPolicyError):
        EgressAllowlist(purpose="t", destinations=())


@pytest.mark.parametrize("network", ["bridge", "host", "athena-nodechannel", "athena-sandbox"])
def test_a_sandbox_cannot_choose_a_network(network):
    with pytest.raises(UndeclaredEgress):
        SandboxSpec(image="img", command=["x"], network=network)


def test_a_network_mutated_after_construction_is_still_refused(docker):
    spec = SandboxSpec(image="img", command=["x"])
    spec.network = "bridge"
    with pytest.raises(UndeclaredEgress):
        run_sandboxed(spec, ledger=MemoryLedger())
    assert _sandbox_runs(docker) == []


def test_a_sandbox_cannot_set_its_own_proxy_variables():
    with pytest.raises(UndeclaredEgress):
        SandboxSpec(image="img", command=["x"], env={"HTTPS_PROXY": "http://elsewhere:1"})


def test_an_undeclared_sandbox_runs_with_no_network(docker):
    ledger = MemoryLedger()
    result = run_sandboxed(SandboxSpec(image="img", command=["x"]), ledger=ledger)
    (args,) = _sandbox_runs(docker)
    assert _network(args) == "none"
    assert not set(_env(args)) & set(sandbox.PROXY_ENV)
    assert ledger.runs == {}
    assert result.egress_run is None


def test_a_declared_sandbox_runs_behind_the_proxy_and_is_recorded(docker):
    ledger = MemoryLedger()
    result = run_sandboxed(SandboxSpec(image="img", command=["x"], egress=_github()), ledger=ledger)
    (args,) = _sandbox_runs(docker)
    settings = get_settings()
    assert _network(args) == settings.sandbox_network
    env = _env(args)
    run_id = result.egress_run
    assert run_id in ledger.runs
    assert env["HTTPS_PROXY"] == f"http://{run_id.hex}:sandbox@{settings.sandbox_egress_proxy}"
    assert env["http_proxy"] == env["HTTPS_PROXY"]
    assert env["NO_PROXY"] == ""
    assert ledger.runs[run_id]["allowlist"].destinations == (Destination("github.com", 443),)
    assert ledger.runs[run_id]["outcome"] == "ok"


def test_a_destination_the_operator_did_not_allow_never_starts(docker):
    ledger = MemoryLedger()
    spec = SandboxSpec(
        image="img",
        command=["x"],
        egress=EgressAllowlist(purpose="t", destinations=(Destination("evil.example", 443),)),
    )
    with pytest.raises(EgressNotPermitted, match="evil.example:443"):
        run_sandboxed(spec, ledger=ledger)
    assert _sandbox_runs(docker) == []
    assert ledger.runs == {}


def test_a_declared_internal_service_must_be_one_athena_runs(docker):
    spec = SandboxSpec(
        image="img",
        command=["x"],
        egress=EgressAllowlist(purpose="t", destinations=(Destination("db", 5432, internal=True),)),
    )
    with pytest.raises(EgressNotPermitted, match="internal"):
        run_sandboxed(spec, ledger=MemoryLedger())
    assert _sandbox_runs(docker) == []


def test_an_unrecorded_grant_does_not_start(docker):
    spec = SandboxSpec(image="img", command=["x"], egress=_github())
    with pytest.raises(SandboxError, match="unrecorded"):
        run_sandboxed(spec, ledger=MemoryLedger(fail_open=True))
    assert _sandbox_runs(docker) == []


def test_the_run_is_closed_when_docker_is_missing(monkeypatch):
    def fake_run(args, **_kwargs):
        if args[:2] == ["docker", "run"]:
            raise FileNotFoundError("docker")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    ledger = MemoryLedger()
    with pytest.raises(SandboxError):
        run_sandboxed(SandboxSpec(image="img", command=["x"], egress=_github()), ledger=ledger)
    (run,) = ledger.runs.values()
    assert run["outcome"] == "error"


def test_a_timed_out_run_is_closed_as_timeout(monkeypatch):
    def fake_run(args, **kwargs):
        if args[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout"))
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    ledger = MemoryLedger()
    result = run_sandboxed(SandboxSpec(image="img", command=["x"], egress=_github()), ledger=ledger)
    assert result.timed_out
    assert ledger.runs[result.egress_run]["outcome"] == "timeout"


def _interrupted_docker(monkeypatch, interruption, removal=None):
    """Docker whose `run` raises or returns `interruption`, and whose `rm` does `removal`."""
    calls: list[list[str]] = []

    def act(outcome):
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def fake_run(args, **_kwargs):
        calls.append(list(args))
        if args[:2] == ["docker", "run"]:
            return act(interruption)
        if args[:2] == ["docker", "rm"] and removal is not None:
            return act(removal)
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    monkeypatch.setattr(sandbox.subprocess, "run", fake_run)
    return calls


def _assert_removed_exactly_what_was_started(calls):
    (started,) = _sandbox_runs(calls)
    name = started[started.index("--name") + 1]
    assert [call for call in calls if call[:2] == ["docker", "rm"]] == [
        ["docker", "rm", "--force", "--volumes", name]
    ]


@pytest.mark.parametrize("egress", [None, _github()], ids=["offline", "networked"])
def test_a_timed_out_container_is_removed(egress, monkeypatch):
    calls = _interrupted_docker(monkeypatch, subprocess.TimeoutExpired("docker", 1))
    spec = SandboxSpec(image="img", command=["x"], egress=egress)
    assert run_sandboxed(spec, ledger=MemoryLedger()).timed_out
    _assert_removed_exactly_what_was_started(calls)


@pytest.mark.parametrize("interruption", [KeyboardInterrupt(), SystemExit(1)])
def test_a_cancelled_container_is_removed_and_the_cancellation_propagates(
    interruption, monkeypatch
):
    calls = _interrupted_docker(monkeypatch, interruption)
    ledger = MemoryLedger()
    with pytest.raises(type(interruption)):
        run_sandboxed(SandboxSpec(image="img", command=["x"], egress=_github()), ledger=ledger)
    _assert_removed_exactly_what_was_started(calls)
    (run,) = ledger.runs.values()
    assert run["outcome"] == "error"


def test_a_container_is_removed_when_its_docker_client_is_killed(monkeypatch):
    calls = _interrupted_docker(
        monkeypatch, SimpleNamespace(returncode=-9, stdout=b"", stderr=b"")
    )
    assert run_sandboxed(SandboxSpec(image="img", command=["x"])).exit_code == -9
    _assert_removed_exactly_what_was_started(calls)


@pytest.mark.parametrize(
    "removal",
    [
        SimpleNamespace(returncode=1, stdout=b"", stderr=b"permission denied"),
        subprocess.TimeoutExpired("docker", 30),
        OSError("docker went away"),
    ],
    ids=["refused", "timeout", "oserror"],
)
def test_a_failed_cleanup_is_logged_and_does_not_hide_the_timeout(removal, monkeypatch):
    _interrupted_docker(monkeypatch, subprocess.TimeoutExpired("docker", 1), removal)
    ledger = MemoryLedger()
    with structlog.testing.capture_logs() as logs:
        result = run_sandboxed(
            SandboxSpec(image="img", command=["x"], egress=_github()), ledger=ledger
        )
    assert result.timed_out
    assert ledger.runs[result.egress_run]["outcome"] == "timeout"
    assert [e["log_level"] for e in logs if e["event"] == "sandbox.cleanup_failed"] == ["error"]


def test_a_container_that_already_went_away_is_not_a_cleanup_failure(monkeypatch):
    gone = SimpleNamespace(
        returncode=1, stdout=b"", stderr=b"Error response from daemon: No such container: x"
    )
    _interrupted_docker(monkeypatch, subprocess.TimeoutExpired("docker", 1), gone)
    with structlog.testing.capture_logs() as logs:
        assert run_sandboxed(SandboxSpec(image="img", command=["x"])).timed_out
    assert not [e for e in logs if e["event"] == "sandbox.cleanup_failed"]


def test_containers_are_uniquely_named(docker):
    for _ in range(2):
        run_sandboxed(SandboxSpec(image="img", command=["x"]))
    names = {args[args.index("--name") + 1] for args in _sandbox_runs(docker)}
    assert len(names) == 2
    assert not [call for call in docker if call[:2] == ["docker", "rm"]]


def test_operator_settings_shape_the_policy():
    settings = Settings(
        sandbox_egress_allow="git.internal.example:8443",
        docker_proxy_host="tcp://docker-proxy:2375",
    )
    policy = sandbox.operator_policy(settings)
    allowlist = EgressAllowlist(
        purpose="t",
        destinations=(
            Destination("git.internal.example", 8443),
            Destination("docker-proxy", 2375, internal=True),
        ),
    )
    assert policy.refusals(allowlist) == []
    with pytest.raises(EgressNotPermitted):
        sandbox.operator_policy(Settings(sandbox_egress_allow="*.com"))


def test_every_sandbox_spec_in_athena_declares_its_egress():
    offenders = []
    for path in ATHENA.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "SandboxSpec"):
                continue
            for keyword in node.keywords:
                if keyword.arg == "network" and not (
                    isinstance(keyword.value, ast.Constant) and keyword.value.value == "none"
                ):
                    offenders.append(f"{path.relative_to(ATHENA)}:{node.lineno}")
    assert offenders == []


def test_clone_declares_only_the_repository_host(docker, monkeypatch):
    ledger = MemoryLedger()
    monkeypatch.setattr(git, "run_sandboxed", lambda spec: run_sandboxed(spec, ledger=ledger))
    git.clone("https://user:token@github.com/acme/app.git", work_volume="athena-work")
    clone_run, head_run = _sandbox_runs(docker)
    assert _network(clone_run) == get_settings().sandbox_network
    assert _network(head_run) == "none"
    (run,) = ledger.runs.values()
    assert run["allowlist"].purpose == "git.clone"
    assert run["allowlist"].destinations == (Destination("github.com", 443),)
    assert run["allowlist"].subject == "https://github.com/acme/app.git"


def test_clone_refuses_a_host_outside_the_operator_allowlist(docker):
    with pytest.raises(EgressNotPermitted):
        git.clone("https://git.evil.example/acme/app.git", work_volume="athena-work")
    assert _sandbox_runs(docker) == []


@pytest.mark.parametrize(
    "url", ["git@github.com:acme/app.git", "ssh://git@github.com/acme/app.git"]
)
def test_clone_refuses_ssh_because_it_cannot_use_the_proxy(url, docker):
    with pytest.raises(git.CheckoutError, match="https"):
        git.clone(url, work_volume="athena-work")
    assert _sandbox_runs(docker) == []


def test_image_scan_declares_only_the_docker_proxy(docker, monkeypatch, tmp_path):
    monkeypatch.setattr(get_settings(), "work_dir", str(tmp_path), raising=False)
    ledger = MemoryLedger()
    monkeypatch.setattr(syft, "run_sandboxed", lambda spec: run_sandboxed(spec, ledger=ledger))
    result, _ = syft.scan_image("ghcr.io/acme/api:1.0")
    (args,) = _sandbox_runs(docker)
    assert _network(args) == get_settings().sandbox_network
    assert _env(args)["DOCKER_HOST"] == get_settings().docker_proxy_host
    run = ledger.runs[result.egress_run]
    assert run["allowlist"].destinations == (Destination("docker-proxy", 2375, internal=True),)
    assert run["allowlist"].subject == "ghcr.io/acme/api:1.0"


def test_directory_scan_stays_offline(docker):
    syft.scan_directory("checkout-0123456789ab", work_volume="athena-work")
    (args,) = _sandbox_runs(docker)
    assert _network(args) == "none"


@pytest.mark.parametrize(
    ("address", "internal", "expected"),
    [
        ("140.82.112.3", False, True),
        ("10.0.0.5", False, False),
        ("169.254.169.254", False, False),
        ("127.0.0.1", False, False),
        ("::ffff:10.0.0.5", False, False),
        ("0.0.0.0", False, False),  # noqa: S104
        ("172.18.0.4", True, True),
        ("140.82.112.3", True, False),
        ("127.0.0.1", True, False),
        ("169.254.169.254", True, False),
        ("not-an-ip", False, False),
    ],
)
def test_addresses_are_vetted_against_the_destination_kind(address, internal, expected):
    assert address_permitted(address, internal=internal) is expected


def test_one_forbidden_resolution_refuses_the_whole_destination():
    github = Destination("github.com", 443)
    assert vet_addresses(["140.82.112.3"], github) == "140.82.112.3"
    assert vet_addresses(["140.82.112.3", "10.0.0.1"], github) is None
    assert vet_addresses([], github) is None


def _auth(run_id: uuid.UUID) -> str:
    token = base64.b64encode(f"{run_id.hex}:sandbox".encode()).decode()
    return f"Proxy-Authorization: Basic {token}"


def test_parse_connect_and_absolute_requests():
    run_id = uuid.uuid4()
    connect = parse_request(
        f"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n{_auth(run_id)}".encode()
    )
    assert (connect.method, connect.host, connect.port, connect.token) == (
        "CONNECT",
        "github.com",
        443,
        run_id,
    )
    forward = parse_request(
        "GET http://docker-proxy:2375/v1.43/images/x/get?a=1 HTTP/1.1\r\n"
        f"Host: docker-proxy:2375\r\n{_auth(run_id)}\r\nConnection: keep-alive".encode()
    )
    assert (forward.host, forward.port) == ("docker-proxy", 2375)
    assert forward.forward_head == (
        b"GET /v1.43/images/x/get?a=1 HTTP/1.1\r\nHost: docker-proxy:2375\r\n"
        b"Connection: close\r\n\r\n"
    )


@pytest.mark.parametrize(
    "head",
    [
        b"GET /relative HTTP/1.1\r\nHost: x",
        b"GET https://github.com/ HTTP/1.1",
        b"CONNECT github.com HTTP/1.1",
        b"CONNECT bad host:443 HTTP/1.1",
        b"BREW coffee HTCPCP/1.0",
        b"CONNECT github.com:443 HTTP/1.1\r\nbroken header",
        b" http://ok.test/ HTTP/1.1",
        b"GET http://ok.test/ HTTP/1.1\r\nX: a\nHost: evil.test",
        b"GET http://ok.test/ HTTP/1.1\r\nX: a\rHost: evil.test",
        b"GET http://ok.test/ HTTP/1.1\r\nHost : evil.test",
        b"GET\thttp://evil.test/ http://ok.test/ HTTP/1.1",
        b"GET http://ok.test//evil.test/x HTTP/1.1",
        b"POST http://ok.test/ HTTP/1.1\r\nTransfer-Encoding: chunked",
        b"POST http://ok.test/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2",
        b"POST http://ok.test/ HTTP/1.1\r\nContent-Length: +5",
    ],
)
def test_malformed_proxy_requests_are_rejected(head):
    with pytest.raises(ProxyRequestError):
        parse_request(head)


@pytest.mark.parametrize(
    ("target", "host_headers", "expected"),
    [
        ("http://ok.test/x", ["Host: evil.test"], "ok.test"),
        ("http://ok.test/x", ["Host: ok.test", "hOsT: evil.test", "HOST:evil.test"], "ok.test"),
        ("http://ok.test/x", [], "ok.test"),
        ("http://user:pw@OK.test:80/x", ["Host: evil.test:80"], "ok.test"),
        ("http://ok.test:8080/x", ["Host: ok.test"], "ok.test:8080"),
        ("http://[2606:4700::1111]/x", ["Host: evil.test"], "[2606:4700::1111]"),
        ("http://[2606:4700:0::1111]:8080/x", ["Host: evil.test"], "[2606:4700::1111]:8080"),
    ],
)
def test_the_forwarded_host_is_the_checked_target(target, host_headers, expected):
    head = "\r\n".join([f"GET {target} HTTP/1.1", "Accept: */*", *host_headers])
    lines = parse_request(head.encode()).forward_head.decode().split("\r\n")
    assert lines == [
        "GET /x HTTP/1.1", f"Host: {expected}", "Accept: */*", "Connection: close", "", ""
    ]


@pytest.mark.parametrize("body", [b"", b"hello"])
def test_a_second_request_on_the_connection_is_not_forwarded(body):
    second = b"GET /admin HTTP/1.1\r\nHost: evil.test\r\n\r\n"
    received = b""

    async def upstream(reader, writer):
        # Ignores `Connection: close` and keeps listening, as a careless server might.
        nonlocal received
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(0.3):
                while chunk := await reader.read(4096):
                    received += chunk
        writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
        await writer.drain()
        writer.close()

    async def resolver(_host, _port):
        return ["127.0.0.1"]

    ledger = MemoryLedger()

    async def scenario():
        server = await asyncio.start_server(upstream, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        run_id = ledger.open_run(
            EgressAllowlist(purpose="t", destinations=(Destination("ok.test", port),)),
            image="img",
            timeout=60,
        )
        proxy = EgressProxy(ledger, resolver=resolver, address_check=lambda address, internal: True)
        proxy_server = await proxy.start("127.0.0.1", 0)
        head = (
            f"POST http://ok.test:{port}/ HTTP/1.1\r\nHost: evil.test\r\n{_auth(run_id)}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode()
        async with server, proxy_server:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", proxy_server.sockets[0].getsockname()[1]
            )
            writer.write(head + body + second)
            await writer.drain()
            await asyncio.sleep(0.05)
            writer.write(second)
            response = await asyncio.wait_for(reader.read(), 5)
            writer.close()
        return port, response

    port, response = asyncio.run(scenario())
    assert response.startswith(b"HTTP/1.1 204")
    assert received == (
        f"POST / HTTP/1.1\r\nHost: ok.test:{port}\r\nContent-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode() + body


def test_a_bad_token_is_treated_as_no_token():
    request = parse_request(
        b"CONNECT github.com:443 HTTP/1.1\r\nProxy-Authorization: Basic !!!notbase64"
    )
    assert request.token is None
    assert decide(request, None).status == 407


def test_decide_allows_only_the_runs_own_destinations():
    run_id = uuid.uuid4()
    grant = RunGrant(
        run_id=run_id, destinations=(Destination("github.com", 443),), seconds_left=60
    )
    allowed = parse_request(f"CONNECT github.com:443 HTTP/1.1\r\n{_auth(run_id)}".encode())
    other_port = parse_request(f"CONNECT github.com:22 HTTP/1.1\r\n{_auth(run_id)}".encode())
    assert decide(allowed, grant).allowed
    assert not decide(other_port, grant).allowed
    assert decide(allowed, None).status == 403


class _Upstream:
    def __init__(self) -> None:
        self.received = b""
        self.connections = 0

    async def handle(self, reader, writer):
        self.connections += 1
        data = await reader.read(4096)
        self.received += data
        writer.write(b"echo:" + data)
        await writer.drain()
        writer.close()


async def _exchange(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    response = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return response


def _proxy_scenario(payload_for, *, destinations, resolved=("127.0.0.1",), granted=True):
    ledger = MemoryLedger()
    upstream = _Upstream()
    allowlist = EgressAllowlist(purpose="t", destinations=destinations)
    run_id = ledger.open_run(allowlist, image="img", timeout=60)
    if not granted:
        ledger.close_run(run_id, exit_code=0, outcome="ok")

    async def scenario():
        upstream_server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0)
        upstream_port = upstream_server.sockets[0].getsockname()[1]

        async def resolver(_host, _port):
            return list(resolved)

        proxy = EgressProxy(
            ledger,
            resolver=resolver,
            address_check=lambda address, internal: address == "127.0.0.1",
        )
        proxy_server = await proxy.start("127.0.0.1", 0)
        proxy_port = proxy_server.sockets[0].getsockname()[1]
        async with upstream_server, proxy_server:
            return await _exchange(proxy_port, payload_for(run_id, upstream_port))

    response = asyncio.run(scenario())
    return response, ledger, upstream, run_id


def test_proxy_tunnels_an_allowlisted_connect_and_records_it():
    def payload(run_id, port):
        return f"CONNECT upstream.test:{port} HTTP/1.1\r\n{_auth(run_id)}\r\n\r\nhello".encode()

    ledger = MemoryLedger()
    upstream = _Upstream()

    async def scenario():
        upstream_server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0)
        port = upstream_server.sockets[0].getsockname()[1]
        run_id = ledger.open_run(
            EgressAllowlist(purpose="t", destinations=(Destination("upstream.test", port),)),
            image="img",
            timeout=60,
        )

        async def resolver(_host, _port):
            return ["127.0.0.1"]

        proxy = EgressProxy(ledger, resolver=resolver, address_check=lambda address, internal: True)
        proxy_server = await proxy.start("127.0.0.1", 0)
        proxy_port = proxy_server.sockets[0].getsockname()[1]
        async with upstream_server, proxy_server:
            response = await _exchange(proxy_port, payload(run_id, port))
            await asyncio.sleep(0.05)
            return response, run_id

    response, run_id = asyncio.run(scenario())
    assert response.startswith(b"HTTP/1.1 200 Connection established\r\n\r\n")
    assert response.endswith(b"echo:hello")
    assert upstream.received == b"hello"
    (connection,) = ledger.connections
    assert connection["allowed"] is True
    assert connection["run_id"] == run_id
    assert connection["address"] == "127.0.0.1"
    assert connection["bytes_up"] == len(b"hello")
    assert connection["bytes_down"] == len(b"echo:hello")
    assert connection["closed"] is True


def test_proxy_forwards_plain_http_in_origin_form_without_credentials():
    def payload(run_id, port):
        return (
            f"GET http://docker-proxy:{port}/v1.43/version HTTP/1.1\r\n"
            f"Host: docker-proxy:{port}\r\n{_auth(run_id)}\r\n\r\n"
        ).encode()

    ledger = MemoryLedger()
    upstream = _Upstream()

    async def scenario():
        upstream_server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0)
        port = upstream_server.sockets[0].getsockname()[1]
        run_id = ledger.open_run(
            EgressAllowlist(
                purpose="t", destinations=(Destination("docker-proxy", port, internal=True),)
            ),
            image="img",
            timeout=60,
        )

        async def resolver(_host, _port):
            return ["127.0.0.1"]

        proxy = EgressProxy(
            ledger, resolver=resolver, address_check=lambda address, internal: internal
        )
        proxy_server = await proxy.start("127.0.0.1", 0)
        proxy_port = proxy_server.sockets[0].getsockname()[1]
        async with upstream_server, proxy_server:
            response = await _exchange(proxy_port, payload(run_id, port))
            return response, port

    response, port = asyncio.run(scenario())
    assert (
        upstream.received
        == (
            f"GET /v1.43/version HTTP/1.1\r\nHost: docker-proxy:{port}\r\nConnection: close\r\n\r\n"
        ).encode()
    )
    assert b"Proxy-Authorization" not in upstream.received
    assert response.startswith(b"echo:GET /v1.43/version")
    assert ledger.connections[0]["allowed"] is True


def test_proxy_refuses_a_destination_outside_the_run_allowlist():
    response, ledger, upstream, run_id = _proxy_scenario(
        lambda run_id, port: (
            f"CONNECT evil.example:443 HTTP/1.1\r\n{_auth(run_id)}\r\n\r\n".encode()
        ),
        destinations=(Destination("github.com", 443),),
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert upstream.connections == 0
    (connection,) = ledger.connections
    assert connection["allowed"] is False
    assert connection["run_id"] == run_id
    assert (connection["host"], connection["port"]) == ("evil.example", 443)


def test_proxy_demands_a_run_token():
    response, ledger, upstream, _ = _proxy_scenario(
        lambda run_id, port: b"CONNECT github.com:443 HTTP/1.1\r\n\r\n",
        destinations=(Destination("github.com", 443),),
    )
    assert response.startswith(b"HTTP/1.1 407 ")
    assert b"Proxy-Authenticate: Basic" in response
    assert upstream.connections == 0
    assert ledger.connections[0]["run_id"] is None
    assert ledger.connections[0]["allowed"] is False


def test_proxy_refuses_a_finished_run():
    response, ledger, upstream, _ = _proxy_scenario(
        lambda run_id, port: f"CONNECT github.com:443 HTTP/1.1\r\n{_auth(run_id)}\r\n\r\n".encode(),
        destinations=(Destination("github.com", 443),),
        granted=False,
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert upstream.connections == 0
    assert ledger.connections[0]["allowed"] is False


def test_proxy_refuses_an_allowlisted_name_that_resolves_somewhere_forbidden():
    response, ledger, upstream, _ = _proxy_scenario(
        lambda run_id, port: f"CONNECT github.com:443 HTTP/1.1\r\n{_auth(run_id)}\r\n\r\n".encode(),
        destinations=(Destination("github.com", 443),),
        resolved=("169.254.169.254",),
    )
    assert response.startswith(b"HTTP/1.1 403 ")
    assert b"forbidden address" in response
    assert upstream.connections == 0
    assert ledger.connections[0]["allowed"] is False


def test_proxy_rejects_garbage_without_connecting():
    response, ledger, upstream, _ = _proxy_scenario(
        lambda run_id, port: b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n",
        destinations=(Destination("github.com", 443),),
    )
    assert response.startswith(b"HTTP/1.1 400 ")
    assert upstream.connections == 0
    assert ledger.connections == []


async def _open_tunnel(ledger, upstream_handler, client, *, timeout=60, **proxy_options):
    """Run `client(reader, writer, run_id)` over an established tunnel to `upstream_handler`."""

    async def resolver(_host, _port):
        return ["127.0.0.1"]

    upstream_server = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
    port = upstream_server.sockets[0].getsockname()[1]
    run_id = ledger.open_run(
        EgressAllowlist(purpose="t", destinations=(Destination("upstream.test", port),)),
        image="img",
        timeout=timeout,
    )
    proxy = EgressProxy(
        ledger, resolver=resolver, address_check=lambda address, internal: True, **proxy_options
    )
    proxy_server = await proxy.start("127.0.0.1", 0)
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", proxy_server.sockets[0].getsockname()[1]
    )
    try:
        writer.write(f"CONNECT upstream.test:{port} HTTP/1.1\r\n{_auth(run_id)}\r\n\r\n".encode())
        assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
        await client(reader, writer, run_id)
        async with asyncio.timeout(5):
            while not ledger.connections[0]["closed"]:
                await asyncio.sleep(0.01)
        assert proxy._watches == {}
    finally:
        writer.transport.abort()
        proxy_server.close()
        upstream_server.close()


async def _chatter(reader, writer):
    """An upstream that never goes idle."""
    try:
        while True:
            writer.write(b"tick")
            await writer.drain()
            await asyncio.sleep(0.01)
    except OSError:
        pass
    finally:
        writer.close()


async def _read_until_cut(reader) -> int:
    received = 0
    try:
        async with asyncio.timeout(5):
            while chunk := await reader.read(4096):
                received += len(chunk)
    except ConnectionError:
        pass
    return received


def test_proxy_cuts_an_active_tunnel_when_its_run_is_closed():
    ledger = MemoryLedger()

    async def client(reader, writer, run_id):
        for _ in range(10):
            assert await reader.readexactly(4) == b"tick"
        assert ledger.connections[0]["closed"] is False
        ledger.close_run(run_id, exit_code=-1, outcome="timeout")
        await _read_until_cut(reader)

    asyncio.run(_open_tunnel(ledger, _chatter, client, grant_poll_interval=0.02))
    assert ledger.connections[0]["bytes_down"] >= 40


def test_proxy_cuts_an_active_tunnel_at_expiry_even_if_the_ledger_is_down():
    class FailingLedger(MemoryLedger):
        checks = 0

        def active_grant(self, run_id):
            self.checks += 1
            if self.checks > 1:
                raise RuntimeError("database down")
            return super().active_grant(run_id)

    ledger = FailingLedger()

    async def client(reader, writer, run_id):
        assert await _read_until_cut(reader) > 0

    asyncio.run(_open_tunnel(ledger, _chatter, client, timeout=0.3, grant_poll_interval=0.02))
    assert ledger.checks > 2


@pytest.mark.parametrize("ending", ["expired", "closed"])
@pytest.mark.parametrize("slow_step", ["dns", "ledger"])
def test_a_request_whose_grant_ends_before_the_relay_never_reaches_upstream(slow_step, ending):
    class SlowLedger(MemoryLedger):
        def connection_opened(self, **fields):
            if slow_step == "ledger" and fields["allowed"]:
                self.dawdle()
            return super().connection_opened(**fields)

        def dawdle(self):
            if ending == "closed":
                (run_id,) = self.runs
                self.close_run(run_id, exit_code=0, outcome="ok")
            time.sleep(0.3)

    ledger = SlowLedger()
    upstream = _Upstream()

    async def resolver(_host, _port):
        if slow_step == "dns":
            await asyncio.to_thread(ledger.dawdle)
        return ["127.0.0.1"]

    async def scenario():
        upstream_server = await asyncio.start_server(upstream.handle, "127.0.0.1", 0)
        port = upstream_server.sockets[0].getsockname()[1]
        run_id = ledger.open_run(
            EgressAllowlist(purpose="t", destinations=(Destination("upstream.test", port),)),
            image="img",
            timeout=0.15 if ending == "expired" else 60,
        )
        proxy = EgressProxy(
            ledger,
            resolver=resolver,
            address_check=lambda address, internal: True,
            grant_poll_interval=0.02,
        )
        proxy_server = await proxy.start("127.0.0.1", 0)
        async with upstream_server, proxy_server:
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", proxy_server.sockets[0].getsockname()[1]
            )
            writer.write(
                f"POST http://upstream.test:{port}/x HTTP/1.1\r\n{_auth(run_id)}\r\n\r\n".encode()
            )
            response = b""
            with contextlib.suppress(ConnectionError):
                response = await asyncio.wait_for(reader.read(), 5)
            await asyncio.sleep(0.05)
            writer.close()
        assert proxy._watches == {}
        return response

    response = asyncio.run(scenario())
    assert upstream.received == b""
    (connection,) = ledger.connections
    if slow_step == "dns":
        assert response.startswith(b"HTTP/1.1 403 ")
        assert upstream.connections == 0
        assert connection["allowed"] is False
    else:
        assert connection["bytes_up"] == 0
        assert connection["closed"] is True


def test_proxy_drops_a_peer_that_stops_reading():
    ledger = MemoryLedger()
    release = asyncio.Event()

    async def never_reads(reader, writer):
        reader._transport.pause_reading()
        await release.wait()
        writer.transport.abort()

    async def client(reader, writer, run_id):
        async def flood():
            while True:
                writer.write(b"x" * 65536)
                await writer.drain()

        with pytest.raises(ConnectionError):
            async with asyncio.timeout(10):
                await flood()
        release.set()

    asyncio.run(_open_tunnel(ledger, never_reads, client, idle_timeout=0.3))
    assert ledger.connections[0]["bytes_up"] > 0


def test_pipe_aborts_a_writer_that_never_drains():
    class Transport:
        aborted = False

        def abort(self):
            self.aborted = True

    class StalledWriter:
        transport = Transport()

        def write(self, data):
            pass

        async def drain(self):
            if self.transport.aborted:
                raise ConnectionResetError
            await asyncio.Event().wait()

        def can_write_eof(self):
            return True

        def is_closing(self):
            return self.transport.aborted

    async def scenario():
        source = asyncio.StreamReader()
        source.feed_data(b"payload")
        sink = StalledWriter()
        proxy = EgressProxy(MemoryLedger(), idle_timeout=0.05)
        async with asyncio.timeout(2):
            await proxy._pipe(source, sink, SimpleNamespace(count=0))
        assert sink.transport.aborted

    asyncio.run(scenario())


def test_database_ledger_records_runs_grants_and_connections(engine):
    from sqlalchemy import delete, select
    from sqlalchemy.orm import Session

    from athena.db.models import SandboxConnection, SandboxRun
    from athena.scanners.egress_ledger import DatabaseLedger

    ledger = DatabaseLedger()
    allowlist = EgressAllowlist(
        purpose="git.clone",
        destinations=(Destination("github.com", 443),),
        subject="https://github.com/acme/app.git",
    )
    run_id = ledger.open_run(allowlist, image="img", timeout=60)
    try:
        grant = ledger.active_grant(run_id)
        assert grant is not None
        assert grant.permits("github.com", 443) == Destination("github.com", 443)
        assert 60 < grant.seconds_left <= 120
        assert ledger.active_grant(uuid.uuid4()) is None

        allowed = ledger.connection_opened(
            run_id=run_id,
            method="CONNECT",
            host="github.com",
            port=443,
            address="140.82.112.3",
            allowed=True,
            reason="allowlisted",
        )
        ledger.connection_closed(allowed, bytes_up=10, bytes_down=20)
        ledger.connection_opened(
            run_id=None,
            method="CONNECT",
            host="evil.example",
            port=443,
            address=None,
            allowed=False,
            reason="no sandbox run token",
        )
        ledger.close_run(run_id, exit_code=0, outcome="ok")
        assert ledger.active_grant(run_id) is None

        with Session(engine) as session:
            run = session.get(SandboxRun, run_id)
            assert run.outcome == "ok"
            assert run.exit_code == 0
            assert run.destinations == [{"host": "github.com", "port": 443, "internal": False}]
            assert run.expires_at > run.started_at
            rows = session.scalars(
                select(SandboxConnection)
                .where(
                    SandboxConnection.host.in_(["github.com", "evil.example"]),
                    SandboxConnection.at >= run.started_at,
                )
                .order_by(SandboxConnection.id)
            ).all()
            assert [(r.host, r.allowed, r.bytes_up, r.bytes_down) for r in rows] == [
                ("github.com", True, 10, 20),
                ("evil.example", False, 0, 0),
            ]
            assert all(r.closed_at is not None for r in rows)
    finally:
        with Session(engine) as session:
            session.execute(delete(SandboxConnection).where(SandboxConnection.run_id.is_(None)))
            session.execute(delete(SandboxRun).where(SandboxRun.id == run_id))
            session.commit()


def test_database_ledger_refuses_an_expired_run(engine):
    from sqlalchemy import delete, update
    from sqlalchemy.orm import Session

    from athena.db.models import SandboxRun
    from athena.scanners.egress_ledger import DatabaseLedger

    ledger = DatabaseLedger()
    run_id = ledger.open_run(_github(), image="img", timeout=60)
    try:
        with Session(engine) as session:
            session.execute(
                update(SandboxRun)
                .where(SandboxRun.id == run_id)
                .values(expires_at=SandboxRun.started_at)
            )
            session.commit()
        assert ledger.active_grant(run_id) is None
    finally:
        with Session(engine) as session:
            session.execute(delete(SandboxRun).where(SandboxRun.id == run_id))
            session.commit()
