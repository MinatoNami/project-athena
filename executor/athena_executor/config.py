from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

from athena_executor.sealed import load_private_key


class ExecutorSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ATHENA_", extra="ignore")

    db_host: str = "db"
    db_port: int = 5432
    db_name: str = "athena"
    db_user: str = "athena_executor"
    db_password_file: str | None = None

    poll_interval_seconds: float = Field(default=2.0, gt=0)
    health_check_interval_seconds: float = Field(default=30.0, ge=0)

    noop_health_window_seconds: float = Field(default=0.0, ge=0)
    noop_healthy: bool = True
    host_health_window_seconds: float = Field(default=3600.0, gt=0)

    grant_public_key_file: str | None = None
    grant_max_lifetime_seconds: int = Field(default=900, gt=0)

    executor_private_key_file: str | None = None
    egress_proxy: str | None = None

    forge_hosts: str = "github.com=github,gitlab.com=gitlab"
    forge_rollback_window_seconds: float = Field(default=3600.0, gt=0, le=604800)
    forge_timeout_seconds: float = Field(default=20.0, gt=0, le=120)
    node_result_timeout_seconds: int = Field(default=900, gt=0)
    node_health_timeout_seconds: float = Field(default=60.0, gt=0)
    node_poll_interval_seconds: float = Field(default=2.0, gt=0)

    def database_url(self) -> URL:
        password = None
        if self.db_password_file:
            source = Path(self.db_password_file)
            if source.exists():
                password = source.read_text(encoding="utf-8").strip()
        return URL.create(
            "postgresql+psycopg",
            username=self.db_user,
            password=password,
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )

    @property
    def grant_public_key(self) -> bytes | None:
        if not self.grant_public_key_file:
            return None
        p = Path(self.grant_public_key_file)
        return p.read_bytes() if p.exists() else None

    def credential_key(self) -> X25519PrivateKey | None:
        if not self.executor_private_key_file:
            return None
        p = Path(self.executor_private_key_file)
        return load_private_key(p.read_bytes()) if p.exists() else None

    @property
    def node_result_timeout(self) -> timedelta:
        return timedelta(seconds=self.node_result_timeout_seconds)

    @property
    def node_health_timeout(self) -> timedelta:
        return timedelta(seconds=self.node_health_timeout_seconds)

    @property
    def host_health_window(self) -> timedelta:
        return timedelta(seconds=self.host_health_window_seconds)

    @property
    def grant_max_lifetime(self) -> timedelta:
        return timedelta(seconds=self.grant_max_lifetime_seconds)

    @property
    def forge_rollback_window(self) -> timedelta:
        return timedelta(seconds=self.forge_rollback_window_seconds)

    @property
    def noop_health_window(self) -> timedelta:
        return timedelta(seconds=self.noop_health_window_seconds)
