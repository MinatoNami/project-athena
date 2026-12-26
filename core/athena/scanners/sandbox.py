from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

import structlog

from athena.config import Settings, get_settings
from athena.scanners.egress import (
    EgressAllowlist,
    EgressPolicyError,
    OperatorPolicy,
    internal_destination_from_url,
    parse_host_patterns,
)
from athena.scanners.egress_ledger import DatabaseLedger, EgressLedger

log = structlog.get_logger(__name__)

DEFAULT_TIMEOUT = 300
DEFAULT_MEMORY = "1g"
DEFAULT_PIDS = 512
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
REMOVE_TIMEOUT = 30
STOP_TIMEOUT = 30.0
STOP_POLL = 0.2


NO_NETWORK = "none"
REDACTED = "[redacted]"
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
CLOUD_PROFILE = re.compile(
    r"^cloud:(?P<provider>aws|azure|gcp):(?P<name>[a-z0-9][a-z0-9_-]{0,31})$"
)
PROXY_ENV = (
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
    "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
)


class SandboxError(RuntimeError):
    pass


class UndeclaredEgress(SandboxError):
    pass


class EgressNotPermitted(SandboxError):
    pass


@dataclass
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False
    egress_run: uuid.UUID | None = None

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.truncated

    @property
    def diagnosis(self) -> str:
        if self.timed_out:
            return "timeout"
        if self.truncated:
            return "output exceeded the size limit"
        if self.exit_code == 137:
            return "killed (exit 137) — out of memory against the sandbox limit"
        if self.exit_code == 143:
            return "terminated (exit 143)"
        return f"exit {self.exit_code}"

    def json(self) -> dict:
        try:
            return json.loads(self.stdout)
        except json.JSONDecodeError as exc:
            raise SandboxError(f"Scanner did not emit valid JSON: {exc}") from exc


@dataclass
class Mount:
    volume: str
    target: str
    read_only: bool = True
    subpath: str | None = None

    def as_args(self) -> list[str]:
        if self.subpath is None:
            return ["-v", f"{self.volume}:{self.target}:{'ro' if self.read_only else 'rw'}"]
        # The directory must exist: Docker refuses to start rather than mount the whole volume.
        options = [
            "type=volume",
            f"source={self.volume}",
            f"target={self.target}",
            f"volume-subpath={self.subpath}",
        ]
        if self.read_only:
            options.append("readonly")
        return ["--mount", ",".join(options)]


@dataclass
class SandboxSpec:
    image: str
    command: list[str]
    mounts: list[Mount] = field(default_factory=list)
    network: str = NO_NETWORK
    egress: EgressAllowlist | None = None
    timeout: int = DEFAULT_TIMEOUT
    memory: str = DEFAULT_MEMORY
    pids: int = DEFAULT_PIDS
    workdir: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    tmpfs_size: str = "256m"
    secret_env: dict[str, str] = field(default_factory=dict, repr=False)
    credential_profile: str | None = None

    def __post_init__(self) -> None:
        check_network_declaration(self)
        if self.credential_profile is not None:
            if not CLOUD_PROFILE.fullmatch(self.credential_profile):
                raise SandboxError(
                    f"credential profile {self.credential_profile!r} is not cloud:<provider>:<name>"
                )
            if self.egress is None:
                raise UndeclaredEgress("a sandbox with a cloud credential profile declares egress")


def check_network_declaration(spec: SandboxSpec) -> None:
    if spec.network != NO_NETWORK:
        raise UndeclaredEgress(
            f"sandbox for {spec.image} asked for network {spec.network!r}; a sandbox never "
            "picks a network: declare egress=EgressAllowlist(...) and it runs behind the "
            "egress proxy"
        )
    if spec.egress is not None and not isinstance(spec.egress, EgressAllowlist):
        raise UndeclaredEgress("SandboxSpec.egress must be an EgressAllowlist")
    reserved = sorted(set(spec.env) & set(PROXY_ENV))
    if reserved:
        raise UndeclaredEgress(
            f"sandbox environment may not set proxy variables ({', '.join(reserved)}); "
            "the runner sets them from the declared allowlist"
        )
    secret_names = set(spec.secret_env)
    clashing = sorted(secret_names & (set(spec.env) | set(PROXY_ENV)))
    if clashing:
        raise UndeclaredEgress(
            f"sandbox secrets may not reuse environment or proxy names ({', '.join(clashing)})"
        )
    malformed = sorted(name for name in secret_names if not _ENV_NAME.fullmatch(name))
    if malformed:
        raise SandboxError(f"sandbox secret names must be plain identifiers: {malformed}")


def operator_policy(settings: Settings | None = None) -> OperatorPolicy:
    settings = settings or get_settings()
    try:
        return OperatorPolicy(
            external=parse_host_patterns(settings.sandbox_egress_allow),
            internal=frozenset({internal_destination_from_url(settings.docker_proxy_host)}),
        )
    except EgressPolicyError as exc:
        raise EgressNotPermitted(f"sandbox egress settings are invalid: {exc}") from exc


def permit_egress(spec: SandboxSpec, settings: Settings | None = None) -> EgressAllowlist:
    check_network_declaration(spec)
    if spec.egress is None:
        raise UndeclaredEgress(f"sandbox for {spec.image} declared no egress allowlist")
    refused = operator_policy(settings).refusals(spec.egress)
    if refused:
        raise EgressNotPermitted(
            f"sandbox egress for {spec.egress.purpose} refused: " + "; ".join(refused)
        )
    return spec.egress


def proxy_environment(run_id: uuid.UUID, proxy: str) -> dict[str, str]:
    url = f"http://{run_id.hex}:sandbox@{proxy}"
    return {
        "HTTPS_PROXY": url, "https_proxy": url,
        "HTTP_PROXY": url, "http_proxy": url,
        "ALL_PROXY": url, "all_proxy": url,
        "NO_PROXY": "", "no_proxy": "",
    }


def docker_arguments(
    spec: SandboxSpec, *, name: str, network: str, extra_env: dict[str, str] | None = None
) -> list[str]:
    args = [
        "docker", "run", "--rm",
        "--name", name,
        "--network", network,
        "--memory", spec.memory,
        "--pids-limit", str(spec.pids),
        "--cpus", "1.0",
        "--security-opt", "no-new-privileges",
        "--cap-drop", "ALL",
        "--read-only",
        "--tmpfs", f"/tmp:rw,nosuid,mode=1777,size={spec.tmpfs_size}",  # noqa: S108
        "--user", "10001:10001",
    ]
    for mount in spec.mounts:
        args += mount.as_args()
    for key, value in {**spec.env, **(extra_env or {})}.items():
        args += ["-e", f"{key}={value}"]
    for key in spec.secret_env:
        args += ["-e", key]
    if spec.workdir:
        args += ["-w", spec.workdir]
    args.append(spec.image)
    args += spec.command
    return args


NO_NATIVE_MANIFEST = "no matching manifest"
EMULATED_PLATFORM = "linux/amd64"


def ensure_image(image: str, *, timeout: int = 600) -> None:
    inspect = subprocess.run(  # noqa: S603
        ["docker", "image", "inspect", image],  # noqa: S607
        capture_output=True, timeout=60, check=False,
    )
    if inspect.returncode == 0:
        return
    log.info("sandbox.pull", image=image)
    pull = _pull(image, None, timeout)
    if pull.returncode != 0 and NO_NATIVE_MANIFEST in pull.stderr.decode("utf-8", "replace"):
        log.info("sandbox.pull_emulated", image=image, platform=EMULATED_PLATFORM)
        pull = _pull(image, EMULATED_PLATFORM, timeout)
    if pull.returncode != 0:
        raise SandboxError(
            f"Could not pull scanner image {image}: "
            f"{pull.stderr.decode('utf-8', 'replace').strip()[-300:]}"
        )


def _pull(image: str, platform: str | None, timeout: int) -> subprocess.CompletedProcess:
    command = ["docker", "pull", "--quiet"]
    if platform is not None:
        command += ["--platform", platform]
    return subprocess.run(  # noqa: S603
        [*command, image],
        capture_output=True, timeout=timeout, check=False,
    )


def run_sandboxed(spec: SandboxSpec, *, ledger: EgressLedger | None = None) -> SandboxResult:
    check_network_declaration(spec)
    if spec.credential_profile is not None:
        raise SandboxError(
            f"credential profile {spec.credential_profile} is held only by the sandbox runner, "
            "which builds the cloud scan itself"
        )
    settings = get_settings()
    if settings.sandbox_runner_url:
        from athena.scanners.runner_client import RunnerClient

        return RunnerClient.from_settings(settings).run(spec)
    return run_locally(spec, ledger=ledger)


def run_locally(
    spec: SandboxSpec,
    *,
    ledger: EgressLedger | None = None,
    settings: Settings | None = None,
) -> SandboxResult:
    check_network_declaration(spec)
    if spec.credential_profile is not None and not spec.secret_env:
        raise SandboxError(
            f"credential profile {spec.credential_profile} was not resolved by the sandbox runner"
        )
    name = f"athena-sandbox-{uuid.uuid4().hex}"
    if spec.egress is None:
        ensure_image(spec.image)
        args = docker_arguments(spec, name=name, network=NO_NETWORK)
        return _execute(spec, args, name=name, network=NO_NETWORK)

    settings = settings or get_settings()
    allowlist = permit_egress(spec, settings)
    ledger = ledger or DatabaseLedger()
    ensure_image(spec.image)
    try:
        run_id = ledger.open_run(allowlist, image=spec.image, timeout=spec.timeout)
    except Exception as exc:
        raise SandboxError(
            f"could not record the egress grant for {allowlist.purpose}; "
            "a networked sandbox does not start unrecorded"
        ) from exc
    args = docker_arguments(
        spec,
        name=name,
        network=settings.sandbox_network,
        extra_env=proxy_environment(run_id, settings.sandbox_egress_proxy),
    )
    log.info("sandbox.egress", run=str(run_id), purpose=allowlist.purpose,
             destinations=[str(d) for d in allowlist.destinations])
    result: SandboxResult | None = None
    try:
        result = _execute(spec, args, name=name, network=settings.sandbox_network)
    finally:
        ledger.close_run(
            run_id,
            exit_code=result.exit_code if result else None,
            outcome=_outcome(result),
        )
    result.egress_run = run_id
    return result


def _outcome(result: SandboxResult | None) -> str:
    if result is None:
        return "error"
    if result.timed_out:
        return "timeout"
    return "ok" if result.ok else "failed"


class LiveSandboxes:
    """The containers this process started and still waits for, so a shutdown can remove them."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._names: set[str] = set()
        self.stopping = False

    @contextmanager
    def track(self, name: str) -> Iterator[None]:
        with self._changed:
            if self.stopping:
                raise SandboxError("the sandbox runner is stopping; no new sandbox starts")
            self._names.add(name)
        try:
            yield
        finally:
            with self._changed:
                self._names.discard(name)
                self._changed.notify_all()

    def stop(self, timeout: float = STOP_TIMEOUT) -> bool:
        """Refuse new sandboxes and remove live ones; return whether every one ended in time."""
        deadline = time.monotonic() + timeout
        with self._changed:
            self.stopping = True
        while True:
            with self._changed:
                names = sorted(self._names)
            if not names:
                return True
            if time.monotonic() >= deadline:
                log.error("sandbox.stop_incomplete", containers=names)
                return False
            # Repeated because the daemon may not have created a just-started container yet.
            for name in names:
                _remove_container(name)
            with self._changed:
                self._changed.wait_for(lambda: not self._names, STOP_POLL)


live = LiveSandboxes()


def _remove_container(name: str) -> None:
    """Stop and remove one sandbox. Failure is logged, never raised over the original outcome."""
    try:
        removal = subprocess.run(  # noqa: S603
            ["docker", "rm", "--force", "--volumes", name],  # noqa: S607
            capture_output=True, timeout=REMOVE_TIMEOUT, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log.error("sandbox.cleanup_failed", container=name, error=str(exc))
        return
    error = removal.stderr.decode("utf-8", "replace").strip()
    already_gone = any(
        text in error.lower() for text in ("no such container", "is already in progress")
    )
    if removal.returncode != 0 and not already_gone:
        log.error("sandbox.cleanup_failed", container=name, error=error[-300:])


def _execute(
    spec: SandboxSpec, args: list[str], *, name: str, network: str
) -> SandboxResult:
    with live.track(name):
        result = _run_container(spec, args, name=name, network=network)
    if live.stopping and not result.ok:
        raise SandboxError("the sandbox was stopped because the sandbox runner is shutting down")
    return result


def _run_container(
    spec: SandboxSpec, args: list[str], *, name: str, network: str
) -> SandboxResult:
    log.info("sandbox.run", container=name, image=spec.image, command=shlex.join(spec.command),
             network=network, timeout=spec.timeout)

    try:
        proc = subprocess.run(  # noqa: S603, S607
            args,
            capture_output=True,
            timeout=spec.timeout,
            check=False,
            env={**os.environ, **spec.secret_env} if spec.secret_env else None,
        )
    except subprocess.TimeoutExpired:
        log.warning("sandbox.timeout", container=name, image=spec.image, timeout=spec.timeout)
        _remove_container(name)
        return SandboxResult(exit_code=-1, stdout="", stderr="timed out", timed_out=True)
    except FileNotFoundError as exc:
        raise SandboxError(
            "docker is not available to the worker; the scanner sandbox cannot start"
        ) from exc
    except BaseException:
        # Interrupting the wait kills only the Docker CLI; the daemon keeps the container going.
        _remove_container(name)
        raise
    if proc.returncode < 0:
        _remove_container(name)

    truncated = len(proc.stdout) > MAX_OUTPUT_BYTES
    stdout = proc.stdout[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")
    stderr = proc.stderr[-8192:].decode("utf-8", "replace")
    stdout, stderr = redact_secrets(stdout, spec), redact_secrets(stderr, spec)

    if truncated:
        log.warning("sandbox.output_truncated", image=spec.image, limit=MAX_OUTPUT_BYTES)

    return SandboxResult(
        exit_code=proc.returncode, stdout=stdout, stderr=stderr, truncated=truncated
    )


def redact_secrets(text: str, spec: SandboxSpec) -> str:
    for value in sorted(spec.secret_env.values(), key=len, reverse=True):
        if value:
            text = text.replace(value, REDACTED)
    return text


def sandbox_available() -> bool:
    try:
        proc = subprocess.run(  # noqa: S603
            ["docker", "version", "--format", "{{.Server.Version}}"],  # noqa: S607
            capture_output=True, timeout=10, check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0
