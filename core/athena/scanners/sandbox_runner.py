from __future__ import annotations

import dataclasses
import hashlib
import json
import signal
import threading
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol

import structlog

from athena.config import Settings, get_settings
from athena.scanners import sandbox
from athena.scanners.cloud_profiles import ProfileUnavailable
from athena.scanners.cloud_profiles import environment as profile_environment
from athena.scanners.egress_ledger import DatabaseLedger, EgressLedger
from athena.scanners.runner_auth import (
    SIGNATURE_HEADER,
    RequestVerifier,
    RunnerAuthError,
    load_secret,
    sign_response,
)
from athena.scanners.runner_client import CLOUD_SCAN_PATH, PULL_PATH, RUN_PATH, encode
from athena.scanners.runner_wire import (
    SpecRefused,
    cloud_scan_from_wire,
    declared_network,
    pull_from_wire,
    result_to_wire,
    spec_from_wire,
)
from athena.scanners.sandbox import (
    EgressNotPermitted,
    SandboxError,
    SandboxResult,
    SandboxSpec,
    UndeclaredEgress,
    ensure_image,
    permit_egress,
    run_locally,
)

log = structlog.get_logger(__name__)

ACTOR = "system:sandbox-runner"
MAX_BODY = 1024 * 1024
HEALTH_PATH = "/healthz"


class Auditor(Protocol):
    def record(self, *, action: str, subject: str, detail: dict[str, Any]) -> None: ...


class DatabaseAuditor:
    def record(self, *, action: str, subject: str, detail: dict[str, Any]) -> None:
        from athena.audit import record_isolated

        record_isolated(actor=ACTOR, action=action, subject=subject, detail=detail)


Executor = Callable[[SandboxSpec, EgressLedger, Settings], SandboxResult]
Parser = Callable[[Any, Settings], SandboxSpec]


def _execute_locally(spec: SandboxSpec, ledger: EgressLedger, settings: Settings) -> SandboxResult:
    return run_locally(spec, ledger=ledger, settings=settings)


def _describe(spec: SandboxSpec, settings: Settings) -> dict[str, Any]:
    return {
        "image": spec.image,
        "network": declared_network(spec, settings),
        "purpose": spec.egress.purpose if spec.egress else None,
        "subject": spec.egress.subject if spec.egress else None,
        "destinations": [str(d) for d in spec.egress.destinations] if spec.egress else [],
        "mounts": [{"target": m.target, "read_only": m.read_only} for m in spec.mounts],
        "command_sha256": hashlib.sha256(
            json.dumps(spec.command, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "timeout": spec.timeout,
        "memory": spec.memory,
        "credential_profile": spec.credential_profile,
    }


def _outcome(result: SandboxResult) -> str:
    if result.timed_out:
        return "timeout"
    return "ok" if result.ok else "failed"


class Refusal(Exception):
    def __init__(self, status: HTTPStatus, kind: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.kind = kind


class SandboxRunner:
    def __init__(
        self,
        settings: Settings,
        *,
        ledger: EgressLedger | None = None,
        auditor: Auditor | None = None,
        executor: Executor = _execute_locally,
        puller: Callable[[str], None] = ensure_image,
        profiles: Callable[[str], dict[str, str]] | None = None,
    ) -> None:
        self.settings = settings
        self.profiles = profiles or (
            lambda profile: profile_environment(profile, settings.cloud_credentials_dir)
        )
        self.ledger = ledger or DatabaseLedger()
        self.auditor = auditor or DatabaseAuditor()
        self.executor = executor
        self.puller = puller
        self.slots = threading.BoundedSemaphore(settings.sandbox_runner_max_concurrency)

    def handle(self, path: str, payload: Any) -> dict[str, Any]:
        if path == RUN_PATH:
            return self.run(payload)
        if path == CLOUD_SCAN_PATH:
            return self.cloud_scan(payload)
        if path == PULL_PATH:
            return self.pull(payload)
        raise Refusal(HTTPStatus.NOT_FOUND, "not_found", "unknown runner endpoint")

    def _refuse(self, kind: str, reason: str, subject: str) -> Refusal:
        log.warning("sandbox_runner.refused", kind=kind, reason=reason)
        try:
            self.auditor.record(
                action="SANDBOX_REFUSED",
                subject=subject,
                detail={"kind": kind, "reason": reason[:500]},
            )
        except Exception as exc:  # noqa: BLE001
            log.error("sandbox_runner.audit_failed", error=str(exc))
        return Refusal(HTTPStatus.UNPROCESSABLE_ENTITY, kind, reason)

    def _validated(self, payload: Any, *, parse: Parser, image: Any) -> SandboxSpec:
        subject = f"image:{image}" if isinstance(image, str) else "image:unknown"
        try:
            spec = parse(payload, self.settings)
            if spec.egress is not None:
                permit_egress(spec, self.settings)
        except SpecRefused as exc:
            raise self._refuse("refused", str(exc), subject[:255]) from exc
        except EgressNotPermitted as exc:
            raise self._refuse("egress_not_permitted", str(exc), subject[:255]) from exc
        except UndeclaredEgress as exc:
            raise self._refuse("undeclared_egress", str(exc), subject[:255]) from exc
        return spec

    def run(self, payload: Any) -> dict[str, Any]:
        image = payload.get("image") if isinstance(payload, dict) else None
        return self._run(self._validated(payload, parse=spec_from_wire, image=image))

    def cloud_scan(self, payload: Any) -> dict[str, Any]:
        image = self.settings.prowler_image
        spec = self._validated(payload, parse=cloud_scan_from_wire, image=image)
        try:
            secrets = self.profiles(spec.credential_profile)
        except ProfileUnavailable as exc:
            raise self._refuse("credential_profile", str(exc), f"image:{image}"[:255]) from exc
        return self._run(dataclasses.replace(spec, secret_env=secrets))

    def _run(self, spec: SandboxSpec) -> dict[str, Any]:
        description = _describe(spec, self.settings)
        subject = f"image:{spec.image}"
        try:
            self.auditor.record(action="SANDBOX_RUN", subject=subject, detail=description)
        except Exception as exc:
            log.error("sandbox_runner.audit_failed", error=str(exc))
            raise Refusal(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "unaudited",
                "the run could not be audited; a sandbox does not start unaudited",
            ) from exc

        with self.slots:
            try:
                result = self.executor(spec, self.ledger, self.settings)
            except SandboxError as exc:
                self._finished(subject, description, outcome="error", error=str(exc))
                raise Refusal(HTTPStatus.BAD_GATEWAY, "sandbox_error", str(exc)) from exc
        self._finished(
            subject,
            description,
            outcome=_outcome(result),
            exit_code=result.exit_code,
            truncated=result.truncated,
            egress_run=str(result.egress_run) if result.egress_run else None,
        )
        return result_to_wire(result)

    def _finished(self, subject: str, description: dict[str, Any], **outcome: Any) -> None:
        try:
            self.auditor.record(
                action="SANDBOX_RUN_FINISHED",
                subject=subject,
                detail={"image": description["image"], **outcome},
            )
        except Exception as exc:  # noqa: BLE001
            log.error("sandbox_runner.audit_failed", error=str(exc))

    def pull(self, payload: Any) -> dict[str, Any]:
        image = payload.get("image") if isinstance(payload, dict) else None
        subject = f"image:{image}" if isinstance(image, str) else "image:unknown"
        try:
            image = pull_from_wire(payload, self.settings)
        except SpecRefused as exc:
            raise self._refuse("refused", str(exc), subject[:255]) from exc
        try:
            self.auditor.record(action="SANDBOX_PULL", subject=subject, detail={"image": image})
        except Exception as exc:
            raise Refusal(
                HTTPStatus.SERVICE_UNAVAILABLE, "unaudited", "the pull could not be audited"
            ) from exc
        try:
            self.puller(image)
        except SandboxError as exc:
            raise Refusal(HTTPStatus.BAD_GATEWAY, "sandbox_error", str(exc)) from exc
        return {"image": image, "pulled": True}


class RunnerHTTPServer(ThreadingHTTPServer):
    # server_close() waits for these, so a stopped run still closes its ledger and audit entries.
    daemon_threads = False

    def __init__(
        self,
        address: tuple[str, int],
        runner: SandboxRunner,
        verifier: RequestVerifier,
    ) -> None:
        self.runner = runner
        self.verifier = verifier
        super().__init__(address, RunnerHandler)


class RunnerHandler(BaseHTTPRequestHandler):
    server: RunnerHTTPServer
    server_version = "athena-sandbox-runner"
    sys_version = ""
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        log.info("sandbox_runner.http", message=format % args)

    def do_GET(self) -> None:  # noqa: N802
        if self.path != HEALTH_PATH:
            self._plain(HTTPStatus.NOT_FOUND, b"not found")
            return
        self._plain(HTTPStatus.OK, b"ok")

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in (RUN_PATH, PULL_PATH, CLOUD_SCAN_PATH):
            self._plain(HTTPStatus.NOT_FOUND, b"not found")
            return
        length_header = self.headers.get("Content-Length")
        if length_header is None or not length_header.isdigit():
            self._plain(HTTPStatus.LENGTH_REQUIRED, b"length required")
            return
        length = int(length_header)
        if length > MAX_BODY:
            self._plain(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, b"request too large")
            return
        body = self.rfile.read(length)
        try:
            nonce = self.server.verifier.verify("POST", self.path, self.headers, body)
        except RunnerAuthError as exc:
            log.warning("sandbox_runner.auth_refused", reason=str(exc), peer=self.client_address[0])
            self._plain(HTTPStatus.UNAUTHORIZED, b"unauthorized")
            return

        try:
            payload = json.loads(body)
        except ValueError:
            self._signed(
                nonce, HTTPStatus.BAD_REQUEST, {"error": "invalid JSON", "kind": "malformed"}
            )
            return
        try:
            answer = self.server.runner.handle(self.path, payload)
        except Refusal as refusal:
            self._signed(nonce, refusal.status, {"error": str(refusal), "kind": refusal.kind})
            return
        except Exception as exc:  # noqa: BLE001
            log.exception("sandbox_runner.error", error=str(exc))
            self._signed(
                nonce,
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "the runner failed", "kind": "internal"},
            )
            return
        self._signed(nonce, HTTPStatus.OK, answer)

    def _plain(self, status: HTTPStatus, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _signed(self, nonce: str, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = encode(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            SIGNATURE_HEADER, sign_response(self.server.verifier.secret, nonce, status, body)
        )
        self.end_headers()
        self.wfile.write(body)


def build_server(
    settings: Settings,
    *,
    runner: SandboxRunner | None = None,
    secret: bytes | None = None,
) -> RunnerHTTPServer:
    secret = secret if secret is not None else load_secret(settings.sandbox_runner_secret_file)
    verifier = RequestVerifier(secret, max_skew=settings.sandbox_runner_max_skew_seconds)
    return RunnerHTTPServer(
        (settings.sandbox_runner_bind_host, settings.sandbox_runner_bind_port),
        runner or SandboxRunner(settings),
        verifier,
    )


def run() -> None:
    settings = get_settings()
    server = build_server(settings)
    log.info(
        "sandbox_runner.listening",
        host=settings.sandbox_runner_bind_host,
        port=settings.sandbox_runner_bind_port,
    )

    def handle(signum: int, _frame: Any) -> None:
        log.info("sandbox_runner.stopping", signal=signum)
        # shutdown() waits for serve_forever(), which runs on this thread.
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    try:
        server.serve_forever()
    finally:
        sandbox.live.stop()
        server.server_close()
