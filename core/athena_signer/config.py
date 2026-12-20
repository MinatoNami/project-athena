from __future__ import annotations

from datetime import timedelta

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from athena_signer.webauthn import RelyingParty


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
