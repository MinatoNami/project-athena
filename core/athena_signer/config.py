from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from athena.signing.wire import API_CALLER, WORKER_CALLER
from athena_signer.auth import CallerAuthenticator, load_caller_secret
from athena_signer.mandates import (
    DEFAULT_MAX_CALLS,
    DEFAULT_MAX_CALLS_PER_TOOL,
    DEFAULT_MAX_EVIDENCE_REQUESTS,
    MandatePolicy,
    allowlisted_evidence_ids,
    registry_tools,
)
from athena_signer.webauthn import RelyingParty


def _names(value: str) -> frozenset[str]:
    return frozenset(item.strip() for item in value.split(",") if item.strip())


class SignerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ATHENA_SIGNER_", extra="ignore")

    grant_private_key_file: str = "/run/secrets/grant_private_key"
    mandate_private_key_file: str | None = "/run/secrets/mandate_private_key"
    rp_id: str = "localhost"
    rp_origins: str = "http://localhost:8080"
    require_user_verification: bool = True
    challenge_ttl_seconds: int = Field(default=120, ge=10, le=900)
    grant_ttl_seconds: int = Field(default=300, ge=10, le=900)
    bind_host: str = "0.0.0.0"  # noqa: S104
    bind_port: int = 8100
    api_secret_file: str | None = "/run/secrets/signer_api_secret"  # noqa: S105
    worker_secret_file: str | None = "/run/secrets/signer_worker_secret"  # noqa: S105
    max_skew_seconds: int = Field(default=60, ge=5, le=600)
    mandate_tools: str | None = None
    mandate_evidence_ids: str | None = None
    mandate_max_calls: int = Field(default=DEFAULT_MAX_CALLS, ge=1, le=256)
    mandate_max_calls_per_tool: int = Field(default=DEFAULT_MAX_CALLS_PER_TOOL, ge=1, le=256)
    mandate_max_evidence_requests: int = Field(default=DEFAULT_MAX_EVIDENCE_REQUESTS, ge=0, le=64)
    mandate_max_ttl_seconds: int = Field(default=3600, ge=60, le=86400)

    @property
    def mandate_policy(self) -> MandatePolicy:
        registry = registry_tools()
        allowlist = allowlisted_evidence_ids()
        tools = registry if self.mandate_tools is None else _names(self.mandate_tools)
        evidence = (
            allowlist if self.mandate_evidence_ids is None else _names(self.mandate_evidence_ids)
        )
        if not tools <= registry:
            raise ValueError(
                f"ATHENA_SIGNER_MANDATE_TOOLS names tools outside the registry: "
                f"{', '.join(sorted(tools - registry))}"
            )
        if not evidence <= allowlist:
            raise ValueError(
                f"ATHENA_SIGNER_MANDATE_EVIDENCE_IDS names ids outside the allowlist: "
                f"{', '.join(sorted(evidence - allowlist))}"
            )
        return MandatePolicy(
            allowed_tools=tools,
            evidence_ids=evidence,
            max_calls=self.mandate_max_calls,
            max_calls_per_tool=self.mandate_max_calls_per_tool,
            max_evidence_requests=self.mandate_max_evidence_requests,
            max_ttl=timedelta(seconds=self.mandate_max_ttl_seconds),
        )

    def caller_authenticator(self) -> CallerAuthenticator:
        secrets: dict[str, bytes] = {}
        for caller, path in (
            (API_CALLER, self.api_secret_file),
            (WORKER_CALLER, self.worker_secret_file),
        ):
            if path and Path(path).is_file():
                secrets[caller] = load_caller_secret(path)
        if not secrets:
            raise ValueError("no signer caller secret is readable; the signer would trust no one")
        return CallerAuthenticator(secrets, max_skew=self.max_skew_seconds)

    @property
    def relying_party(self) -> RelyingParty:
        origins = frozenset(o.strip() for o in self.rp_origins.split(",") if o.strip())
        if not origins:
            raise ValueError("ATHENA_SIGNER_RP_ORIGINS names no origin")
        return RelyingParty(
            rp_id=self.rp_id,
            origins=origins,
            require_user_verification=self.require_user_verification,
        )

    @property
    def challenge_ttl(self) -> timedelta:
        return timedelta(seconds=self.challenge_ttl_seconds)

    @property
    def grant_ttl(self) -> timedelta:
        return timedelta(seconds=self.grant_ttl_seconds)
