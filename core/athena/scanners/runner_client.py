from __future__ import annotations

import json
from typing import Any

import httpx

from athena.config import Settings
from athena.scanners.prowler import TIMEOUT as CLOUD_SCAN_TIMEOUT
from athena.scanners.prowler import CloudScan
from athena.scanners.runner_auth import (
    NONCE_HEADER,
    SIGNATURE_HEADER,
    RunnerAuthError,
    load_secret,
    sign_request,
    verify_response,
)
from athena.scanners.runner_wire import cloud_scan_to_wire, result_from_wire, spec_to_wire
from athena.scanners.sandbox import (
    EgressNotPermitted,
    SandboxError,
    SandboxResult,
    SandboxSpec,
    UndeclaredEgress,
)

RUN_PATH = "/v1/run"
PULL_PATH = "/v1/pull"
CLOUD_SCAN_PATH = "/v1/cloud-scan"
PULL_TIMEOUT = 600
TRANSPORT_MARGIN = 30

REFUSALS: dict[str, type[SandboxError]] = {
    "egress_not_permitted": EgressNotPermitted,
    "undeclared_egress": UndeclaredEgress,
}


def encode(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class RunnerClient:
    def __init__(
        self,
        base_url: str,
        secret: bytes,
        settings: Settings,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.settings = settings
        self.transport = transport

    @classmethod
    def from_settings(cls, settings: Settings) -> RunnerClient:
        try:
            secret = load_secret(settings.sandbox_runner_secret_file)
        except RunnerAuthError as exc:
            raise SandboxError(f"cannot reach the sandbox runner: {exc}") from exc
        return cls(settings.sandbox_runner_url, secret, settings)

    def run(self, spec: SandboxSpec) -> SandboxResult:
        payload = self._post(
            RUN_PATH,
            spec_to_wire(spec, self.settings),
            timeout=spec.timeout + PULL_TIMEOUT + TRANSPORT_MARGIN,
        )
        return result_from_wire(payload)

    def cloud_scan(self, scan: CloudScan) -> SandboxResult:
        payload = self._post(
            CLOUD_SCAN_PATH,
            cloud_scan_to_wire(scan),
            timeout=CLOUD_SCAN_TIMEOUT + PULL_TIMEOUT + TRANSPORT_MARGIN,
        )
        return result_from_wire(payload)

    def pull(self, image: str) -> None:
        self._post(PULL_PATH, {"image": image}, timeout=PULL_TIMEOUT + TRANSPORT_MARGIN)

    def _post(self, path: str, payload: dict[str, Any], *, timeout: float) -> Any:
        body = encode(payload)
        headers = sign_request(self.secret, "POST", path, body)
        headers["Content-Type"] = "application/json"
        try:
            with httpx.Client(transport=self.transport, timeout=timeout) as client:
                response = client.post(f"{self.base_url}{path}", content=body, headers=headers)
        except httpx.HTTPError as exc:
            raise SandboxError(f"the sandbox runner is unreachable: {exc}") from exc

        try:
            verify_response(
                self.secret,
                headers[NONCE_HEADER],
                response.status_code,
                response.content,
                response.headers.get(SIGNATURE_HEADER),
            )
        except RunnerAuthError as exc:
            raise SandboxError(
                f"refusing the sandbox runner's answer (HTTP {response.status_code}): {exc}"
            ) from exc

        try:
            answer = response.json()
        except ValueError as exc:
            raise SandboxError("the sandbox runner answered with invalid JSON") from exc
        if response.status_code == 200:
            return answer
        message = answer.get("error") if isinstance(answer, dict) else None
        kind = answer.get("kind") if isinstance(answer, dict) else None
        error = REFUSALS.get(kind or "", SandboxError)
        raise error(
            f"sandbox runner refused the request (HTTP {response.status_code}): "
            f"{message or 'no reason given'}"
        )
