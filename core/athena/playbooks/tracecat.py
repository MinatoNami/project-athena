from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from athena.config import _read_secret_file, get_settings
from athena.notify.transport import Transport, get_transport

EXPORT_SCHEMA = "athena.playbook_run.v1"


class TracecatDisabled(RuntimeError):
    pass


class TracecatError(RuntimeError):
    pass


def webhook_url() -> str | None:
    settings = get_settings()
    return _read_secret_file(settings.tracecat_webhook_url_file) or (
        settings.tracecat_webhook_url or None
    )


def enabled() -> bool:
    return webhook_url() is not None


def export_payload(run: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema": EXPORT_SCHEMA,
        "run": {
            key: run.get(key)
            for key in (
                "id",
                "playbook_id",
                "playbook_name",
                "version",
                "finding_id",
                "state",
                "failure_reason",
                "created_at",
                "finished_at",
            )
        },
        "steps": [
            {
                key: step.get(key)
                for key in (
                    "step_id",
                    "name",
                    "type",
                    "kind",
                    "action",
                    "d3fend",
                    "state",
                    "outcome",
                    "proposal_id",
                )
            }
            for step in run.get("steps", [])
        ],
    }


class TracecatClient:
    def __init__(self, url: str, transport: Transport | None = None) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise TracecatError("the Tracecat webhook url must be https")
        self._url = url
        self._host = parts.hostname
        self._transport = transport or get_transport()

    @classmethod
    def from_settings(cls, transport: Transport | None = None) -> TracecatClient:
        url = webhook_url()
        if url is None:
            raise TracecatDisabled("Tracecat export is not configured")
        return cls(url, transport)

    @property
    def host(self) -> str:
        return self._host

    def export_run(self, run: Mapping[str, Any]) -> int:
        body = json.dumps(export_payload(run), sort_keys=True).encode("utf-8")
        reply = self._transport.exchange(
            method="POST",
            host=self._host,
            url=self._url,
            body=body,
            headers={"Content-Type": "application/json"},
        )
        if not 200 <= reply.status < 300:
            raise TracecatError(f"Tracecat answered {reply.status}")
        return reply.status
