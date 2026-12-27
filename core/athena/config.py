from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_secret_file(path: str | None) -> str | None:
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    return p.read_text(encoding="utf-8").strip()


PINNED_IMAGE = re.compile(
    r"^[a-z0-9][a-z0-9./_-]*:(?P<tag>[A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}$"
)

DEFAULT_INTEGRITY_PATHS = (
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/pam.d",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/profile.d",
    "/etc/systemd/system",
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ATHENA_", extra="ignore")

    db_host: str = "db"
    db_port: int = 5432
    db_name: str = "athena"
    db_user: str = "athena"
    db_password_file: str | None = None
    db_password: str | None = None

    db_role: str = "app"
    db_role_secrets_dir: str | None = None

    master_key_file: str | None = None
    master_key: str | None = None
    node_signing_key_file: str | None = None
    signer_url: str = "http://signer:8100"
    signer_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    signer_caller: str = ""
    signer_secret_file: str | None = None
    mandate_public_key_file: str | None = None
    executor_public_key_file: str | None = None

    bind_host: str = "0.0.0.0"  # noqa: S104
    bind_port: int = 8000
    session_ttl_hours: int = 12
    cookie_secure: bool = True
    session_idle_minutes: int = 30
    step_up_ttl_seconds: int = 300
    mfa_lockout_failures: int = 5
    mfa_lockout_window_seconds: int = 900
    single_use_credential_ttl_hours: int = 72
    auth_rate_limit_attempts: int = Field(default=20, ge=1)
    auth_rate_limit_window_seconds: int = Field(default=300, ge=1)
    node_enrol_rate_limit_attempts: int = Field(default=30, ge=1)
    node_enrol_rate_limit_window_seconds: int = Field(default=300, ge=1)
    trusted_proxies: str = ""

    worker_concurrency: int = 4
    job_lease_seconds: int = 300
    poll_interval_seconds: float = 1.0

    work_volume: str = "athena-work"
    work_dir: str = "/work"
    image_scan_memory: str = "3g"
    sandbox_network: str = "athena-sandbox"
    sandbox_egress_proxy: str = "egress-proxy:3128"
    sandbox_egress_allow: str = (
        "github.com,gitlab.com,bitbucket.org,"
        "registry.npmjs.org,pypi.org,files.pythonhosted.org,proxy.golang.org,sum.golang.org"
    )
    sandbox_egress_bind_host: str = "0.0.0.0"  # noqa: S104
    sandbox_egress_bind_port: int = 3128
    executor_egress_bind_host: str = "0.0.0.0"  # noqa: S104
    executor_egress_bind_port: int = 3129
    docker_proxy_host: str = "tcp://docker-proxy:2375"
    sandbox_runner_url: str = ""
    sandbox_runner_secret_file: str | None = None
    sandbox_runner_bind_host: str = "0.0.0.0"  # noqa: S104
    sandbox_runner_bind_port: int = 8700
    sandbox_runner_max_skew_seconds: int = Field(default=60, ge=5, le=600)
    sandbox_runner_max_concurrency: int = Field(default=8, ge=1, le=64)

    node_integrity_paths: list[str] = Field(default_factory=lambda: list(DEFAULT_INTEGRITY_PATHS))
    node_late_after_seconds: int = Field(default=120, ge=30, le=86_400)
    node_offline_after_seconds: int = Field(default=900, ge=60, le=7 * 86_400)
    node_collector_stale_after_hours: int = Field(default=12, ge=1, le=24 * 30)
    node_alert_after_seconds: int = Field(default=86_400, ge=60, le=30 * 86_400)
    ops_metrics_enabled: bool = True

    @field_validator("node_integrity_paths")
    @classmethod
    def _integrity_paths_are_system_paths(cls, value: list[str]) -> list[str]:
        from athena.nodes.paths import validate_system_path

        if len(value) > 256:
            raise ValueError("at most 256 integrity paths may be configured")
        return [validate_system_path(path) for path in value]

    athena_networks: list[str] = Field(default_factory=list)

    @field_validator("athena_networks")
    @classmethod
    def _athena_networks_are_networks(cls, value: list[str]) -> list[str]:
        import ipaddress

        if len(value) > 64:
            raise ValueError("at most 64 Athena networks may be configured")
        return [str(ipaddress.ip_network(item, strict=False)) for item in value]

    code_scans_enabled: bool = True
    reachability_scans_enabled: bool = False
    gitleaks_image: str = (
        "ghcr.io/gitleaks/gitleaks:v8.30.1"
        "@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
    )
    trivy_image: str = (
        "aquasec/trivy:0.76.2"
        "@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
    )
    syft_image: str = (
        "anchore/syft:v1.57.2"
        "@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
    )
    git_image: str = (
        "alpine/git:v2.54.1"
        "@sha256:29cff25811f790b9f72fc266bf8009a5a911714c0e03c31c47339c50909d9aef"
    )
    prowler_image: str = (
        "prowlercloud/prowler:5.53.0"
        "@sha256:33c2e70cd610aa02d74df35f1db22f9e1f92d2a457599f01423e7ecd965a16dc"
    )
    osv_scanner_image: str = (
        "ghcr.io/google/osv-scanner:v2.8.0"
        "@sha256:ac5adadd5ad1bedcb2b09b68f7955084237754dbcc2cb77220fdb05d3d71cb7e"
    )

    node_image: str = (
        "node:22.21.1-slim"
        "@sha256:25b3eb23a00590b7499f2a2ce939322727fcce1b15fdd69754fcd09536a3ae2c"
    )
    python_image: str = (
        "python:3.12.12-slim"
        "@sha256:f3fa41d74a768c2fce8016b98c191ae8c1bacd8f1152870a3f9f87d350920b7c"
    )
    golang_image: str = (
        "golang:1.27.3-alpine"
        "@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18"
    )
    patch_fetch_timeout: int = Field(default=900, ge=60)
    patch_test_timeout: int = Field(default=1800, ge=60)

    forge_hosts: str = "github.com=github,gitlab.com=gitlab"
    forge_read_token_file: str | None = None
    forge_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    forge_max_pages: int = Field(default=10, ge=1, le=50)

    layer_image: str = (
        "python:3.12.16-alpine"
        "@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc"
    )
    yarax_image: str = (
        "zgrep/yara-x:1.25.0"
        "@sha256:b4f1f2d4dfff06bcd7288aab6a06c2223cafea389a1575f370a532d027114304"
    )
    image_layer_scans_enabled: bool = True
    image_layer_max_archive_bytes: int = Field(default=4 * 1024**3, ge=1)
    image_layer_max_bytes: int = Field(default=4 * 1024**3, ge=1)
    image_layer_max_files: int = Field(default=500_000, ge=1)
    yarax_max_file_bytes: int = Field(default=64 * 1024**2, ge=1)

    mcp_scanner_image: str = ""
    cloud_credentials_dir: str = "/run/secrets"

    @field_validator("mcp_scanner_image")
    @classmethod
    def _optional_image_is_pinned(cls, value: str) -> str:
        value = value.strip()
        if value and not PINNED_IMAGE.fullmatch(value):
            raise ValueError("a scanner image must be pinned as name:version@sha256:digest")
        if value and PINNED_IMAGE.fullmatch(value)["tag"] == "latest":
            raise ValueError("a scanner image must name a version, not latest")
        return value

    @field_validator(
        "gitleaks_image", "trivy_image", "syft_image", "git_image",
        "node_image", "python_image", "golang_image", "osv_scanner_image",
        "layer_image", "yarax_image", "prowler_image",
        mode="before",
    )
    @classmethod
    def _blank_image_means_default(cls, value: Any, info: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return cls.model_fields[info.field_name].default
        return value

    ai_mode: str = "local_only"

    csaf_providers: str = ""
    csaf_documents_per_poll: int = Field(default=500, ge=1)

    csaf_signature_required: str = ""

    @property
    def csaf_provider_list(self) -> list[str]:
        return [p.strip() for p in self.csaf_providers.split(",") if p.strip()]

    def csaf_requires_signature(self, provider: str) -> bool:
        from athena.intel.csaf import provider_key

        wanted = {p.strip() for p in self.csaf_signature_required.split(",") if p.strip()}
        return "*" in wanted or provider_key(provider) in {provider_key(p) for p in wanted}

    misp_url: str = ""
    misp_api_key_file: str | None = None
    misp_api_key: str | None = None
    misp_attributes_per_poll: int = Field(default=20000, ge=1)
    opencti_url: str = ""
    opencti_token_file: str | None = None
    opencti_token: str | None = None
    opencti_indicators_per_poll: int = Field(default=20000, ge=1)
    stix_import_dir: str = ""

    @model_validator(mode="after")
    def _resolve_indicator_secrets(self) -> Settings:
        self.misp_api_key = self.misp_api_key or _read_secret_file(self.misp_api_key_file)
        self.opencti_token = self.opencti_token or _read_secret_file(self.opencti_token_file)
        return self

    notify_max_per_window: int = 10
    notify_window_minutes: int = 60
    notify_quiet_hours: str = ""
    notify_dashboard_url: str = ""
    notify_delivery_attempts: int = Field(default=5, ge=1, le=10)
    notify_delivery_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    tracecat_webhook_url: str | None = None
    tracecat_webhook_url_file: str | None = None

    verify_deadline_minutes: int = Field(default=240, ge=5)
    verify_merge_deadline_days: int = Field(default=14, ge=1)

    sla_days_critical: int = 7
    sla_days_high: int = 30
    sla_days_medium: int = 90

    deadline_window_short_days: int = Field(default=3, ge=1)
    deadline_window_medium_days: int = Field(default=14, ge=1)
    deadline_window_long_days: int = Field(default=60, ge=1)

    @model_validator(mode="after")
    def _deadline_windows_ascend(self) -> Settings:
        short = self.deadline_window_short_days
        medium = self.deadline_window_medium_days
        long = self.deadline_window_long_days
        if not short <= medium <= long:
            raise ValueError(
                "deadline windows must be ordered short <= medium <= long "
                f"(got {short}, {medium}, {long})"
            )
        return self

    llm_base_url: str = "http://127.0.0.1:1234"
    llm_model: str = "qwen/qwen3.6-35b-a3b"
    llm_timeout: float = 300.0
    ai_budget_calls: int = 500
    ai_budget_window_hours: int = 24
    triage_batch: int = 40

    investigation_floor: str = "all"

    selfwatch_window_hours: int = Field(default=14 * 24, ge=24, le=90 * 24)
    selfwatch_min_samples: int = Field(default=72, ge=12)
    selfwatch_threshold: float = Field(default=6.0, gt=0)
    selfwatch_eval_lookback_hours: int = Field(default=3, ge=1, le=48)
    selfwatch_pause_on_drift: bool = False

    reporting_nis2_enabled: bool = False
    reporting_cra_manufacturer_products: str = ""
    reporting_cra_destination: str = ""
    reporting_nis2_destination: str = ""
    reporting_reminder_hours: str = "12,3"

    csaf_publisher_name: str = "Athena operator"
    csaf_publisher_namespace: str = "https://athena.invalid"
    csaf_publisher_category: str = "user"
    csaf_tlp_label: str = "AMBER"

    nvd_enabled: bool = True
    nvd_api_key: str | None = None
    nvd_api_key_file: str | None = None
    nvd_backfill_days: int = Field(default=120, ge=1, le=3650)
    nvd_window_days: int = Field(default=7, ge=1, le=120)
    nvd_windows_per_poll: int = Field(default=4, ge=1)

    cve_services_url: str = "https://cveawg.mitre.org/api/cve/{cve}"

    vulnerability_lookup_url: str = ""
    vulnerability_lookup_api_key_file: str | None = None
    vulnerability_lookup_api_key: str | None = None

    log_level: str = "INFO"
    environment: str = Field(default="production")
    shirudo_lab: bool = False

    telemetry_retention_days: int = Field(default=14, ge=1, le=90)
    telemetry_source_daily_budget: int = Field(default=1_000_000, ge=1)
    telemetry_coverage_bucket_seconds: int = Field(default=300, ge=60, le=3600)
    telemetry_max_future_skew_seconds: int = Field(default=600, ge=0, le=86_400)
    telemetry_batch_max_records: int = Field(default=5000, ge=1, le=50_000)

    @model_validator(mode="after")
    def _resolve_secret_files(self) -> Settings:
        self.db_password = self.db_password or _read_secret_file(self.db_password_file)
        self.master_key = self.master_key or _read_secret_file(self.master_key_file)
        self.nvd_api_key = self.nvd_api_key or _read_secret_file(self.nvd_api_key_file)
        self.vulnerability_lookup_api_key = self.vulnerability_lookup_api_key or (
            _read_secret_file(self.vulnerability_lookup_api_key_file)
        )
        return self

    @property
    def database_url(self) -> str:
        if not self.db_password:
            raise RuntimeError(
                "No database password. Set ATHENA_DB_PASSWORD_FILE to a readable file."
            )
        user = self.db_user if self.db_role == "app" else f"{self.db_user}_executor"
        return (
            f"postgresql+psycopg://{user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
