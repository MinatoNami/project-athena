from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from athena.approvals.connector_plans import (
    AWS,
    GITHUB,
    GITLAB,
    INSTALLATION_TOKEN,
    PERSONAL_ACCESS_TOKEN,
    SLACK,
    VALIDATE,
)

SECRET = "secret"  # noqa: S105
OBSERVATION = "secret_validation"

RULE_PROVIDERS: dict[str, tuple[str, str | None]] = {
    "github-pat": (GITHUB, PERSONAL_ACCESS_TOKEN),
    "github-fine-grained-pat": (GITHUB, PERSONAL_ACCESS_TOKEN),
    "github-app-token": (GITHUB, INSTALLATION_TOKEN),
    "gitlab-pat": (GITLAB, None),
    "slack-bot-token": (SLACK, None),
    "slack-user-token": (SLACK, None),
    "slack-legacy-token": (SLACK, None),
    "slack-legacy-bot-token": (SLACK, None),
    "slack-legacy-workspace-token": (SLACK, None),
    "aws-access-token": (AWS, None),
}


def validation_request(
    finding_id: str, kind: str, rule_id: str | None, detail: Mapping[str, Any]
) -> dict[str, Any] | None:
    if kind != SECRET:
        return None
    provider, token_kind = RULE_PROVIDERS.get(rule_id or "", (None, None))
    last = detail.get(OBSERVATION)
    return {
        "action": VALIDATE,
        "target": f"finding:{finding_id}",
        "finding_id": finding_id,
        "provider": provider,
        "token_kind": token_kind,
        "last": dict(last) if isinstance(last, Mapping) else None,
    }
