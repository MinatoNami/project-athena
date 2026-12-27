from __future__ import annotations

import re
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from athena.db.models import CLOUD_PROVIDERS, CloudAccount

MAX_REGIONS = 32

_AWS_ACCOUNT = re.compile(r"^\d{12}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_AWS_REGION = re.compile(r"^[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d{1,2}$")
_PROFILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


class InvalidCloudAccount(ValueError):
    pass


def validate_provider(provider: str) -> str:
    if provider not in CLOUD_PROVIDERS:
        raise InvalidCloudAccount(f"Unknown cloud provider {provider!r}")
    return provider


def validate_account_ref(provider: str, account_ref: str) -> str:
    ref = (account_ref or "").strip()
    patterns = {"aws": _AWS_ACCOUNT, "azure": _UUID, "gcp": _GCP_PROJECT}
    pattern = patterns[validate_provider(provider)]
    if provider == "azure":
        ref = ref.lower()
    if not pattern.fullmatch(ref):
        noun = {
            "aws": "a 12-digit account id",
            "azure": "a subscription UUID",
            "gcp": "a project id",
        }
        raise InvalidCloudAccount(f"A {provider} account reference must be {noun[provider]}")
    return ref


def validate_regions(provider: str, regions: list[str] | None) -> list[str]:
    cleaned = sorted({(r or "").strip().lower() for r in regions or [] if (r or "").strip()})
    if provider != "aws":
        if cleaned:
            raise InvalidCloudAccount(f"Regions are only declared for aws accounts, not {provider}")
        return []
    if not cleaned:
        raise InvalidCloudAccount(
            "An aws account must name the regions to scan; the egress allowlist is built from them"
        )
    if len(cleaned) > MAX_REGIONS:
        raise InvalidCloudAccount(f"At most {MAX_REGIONS} regions may be scanned")
    bad = [r for r in cleaned if not _AWS_REGION.fullmatch(r)]
    if bad:
        raise InvalidCloudAccount(f"Not aws region names: {bad}")
    return cleaned


def validate_profile(profile: str) -> str:
    name = (profile or "").strip()
    if not _PROFILE.fullmatch(name):
        raise InvalidCloudAccount(
            "A credential profile is 1 to 32 lower-case letters, digits, '-' or '_'"
        )
    return name


def create_account(
    session: Session,
    *,
    provider: str,
    account_ref: str,
    display_name: str,
    regions: list[str] | None,
    credential_profile: str,
    enabled: bool,
    actor: str,
) -> CloudAccount:
    provider = validate_provider(provider)
    ref = validate_account_ref(provider, account_ref)
    cleaned = validate_regions(provider, regions)
    profile = validate_profile(credential_profile)
    account = CloudAccount(
        provider=provider,
        account_ref=ref,
        display_name=display_name.strip() or ref,
        regions=cleaned,
        credential_profile=profile,
        enabled=enabled,
        created_by=actor,
    )
    session.add(account)
    session.flush()
    return account


def set_profile(session: Session, account: CloudAccount, profile: str) -> str:
    account.credential_profile = validate_profile(profile)
    account.updated_at = datetime.now(UTC)
    session.flush()
    return account.credential_profile


def delete_account(session: Session, account: CloudAccount) -> None:
    session.delete(account)
    session.flush()
