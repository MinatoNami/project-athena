from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from athena.crypto.envelope import seal, unseal
from athena.db.models import CLOUD_PROVIDERS, CloudAccount, CloudCredential

READ_ONLY = "read_only"
MAX_REGIONS = 32

_AWS_ACCOUNT = re.compile(r"^\d{12}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_AWS_REGION = re.compile(r"^[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-\d{1,2}$")
_AWS_KEY_ID = re.compile(r"^(?:AKIA|ASIA)[A-Z0-9]{16}$")
_PRINTABLE = re.compile(r"^[\x21-\x7e]+$")


class InvalidCloudAccount(ValueError):
    pass


@dataclass(frozen=True)
class CloudSecret:
    provider: str
    values: dict[str, Any]

    def __repr__(self) -> str:
        return f"CloudSecret(provider={self.provider!r}, values=<sealed>)"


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


def _text(raw: dict[str, Any], name: str, *, min_length: int = 1, pattern=None) -> str:
    value = raw.get(name)
    if not isinstance(value, str) or len(value.strip()) < min_length:
        raise InvalidCloudAccount(f"The credential needs {name}")
    value = value.strip()
    if len(value) > 4096 or not _PRINTABLE.fullmatch(value):
        raise InvalidCloudAccount(f"The credential's {name} is malformed")
    if pattern is not None and not pattern.fullmatch(value):
        raise InvalidCloudAccount(f"The credential's {name} is malformed")
    return value


def validate_secret(provider: str, raw: dict[str, Any]) -> CloudSecret:
    validate_provider(provider)
    if not isinstance(raw, dict):
        raise InvalidCloudAccount("The credential must be an object")
    allowed = {
        "aws": {"access_key_id", "secret_access_key", "session_token"},
        "azure": {"tenant_id", "client_id", "client_secret"},
        "gcp": {"service_account"},
    }[provider]
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise InvalidCloudAccount(f"Unexpected credential fields: {unknown}")
    if provider == "aws":
        values = {
            "access_key_id": _text(raw, "access_key_id", pattern=_AWS_KEY_ID),
            "secret_access_key": _text(raw, "secret_access_key", min_length=16),
        }
        if raw.get("session_token"):
            values["session_token"] = _text(raw, "session_token", min_length=16)
        return CloudSecret(provider, values)
    if provider == "azure":
        return CloudSecret(
            provider,
            {
                "tenant_id": _text(raw, "tenant_id", pattern=_UUID),
                "client_id": _text(raw, "client_id", pattern=_UUID),
                "client_secret": _text(raw, "client_secret", min_length=8),
            },
        )
    account = raw.get("service_account")
    if not isinstance(account, dict) or account.get("type") != "service_account":
        raise InvalidCloudAccount("A gcp credential needs a service_account key of that type")
    for name in ("client_email", "private_key"):
        if not isinstance(account.get(name), str) or not account[name]:
            raise InvalidCloudAccount(f"The gcp service account key needs {name}")
    if len(json.dumps(account)) > 16384:
        raise InvalidCloudAccount("The gcp service account key is too large")
    return CloudSecret(provider, {"service_account": account})


def _aad(credential_id: uuid.UUID) -> str:
    return f"cloud_credential:{credential_id}"


def store_credential(session: Session, secret: CloudSecret, *, actor: str) -> CloudCredential:
    credential_id = uuid.uuid4()
    sealed = seal(json.dumps(secret.values, sort_keys=True), aad=_aad(credential_id))
    credential = CloudCredential(
        id=credential_id,
        provider=secret.provider,
        access=READ_ONLY,
        created_by=actor,
        **sealed,
    )
    session.add(credential)
    session.flush()
    return credential


def open_credential(credential: CloudCredential) -> CloudSecret:
    if credential.access != READ_ONLY:
        raise InvalidCloudAccount("Only read-only cloud credentials are ever used")
    values = json.loads(
        unseal(
            wrapped_dek=credential.wrapped_dek,
            dek_nonce=credential.dek_nonce,
            ciphertext=credential.ciphertext,
            nonce=credential.nonce,
            aad=_aad(credential.id),
        )
    )
    return CloudSecret(credential.provider, values)


def create_account(
    session: Session,
    *,
    provider: str,
    account_ref: str,
    display_name: str,
    regions: list[str] | None,
    secret_raw: dict[str, Any],
    enabled: bool,
    actor: str,
) -> CloudAccount:
    provider = validate_provider(provider)
    ref = validate_account_ref(provider, account_ref)
    cleaned = validate_regions(provider, regions)
    secret = validate_secret(provider, secret_raw)
    credential = store_credential(session, secret, actor=actor)
    account = CloudAccount(
        provider=provider,
        account_ref=ref,
        display_name=display_name.strip() or ref,
        regions=cleaned,
        credential_id=credential.id,
        enabled=enabled,
        created_by=actor,
    )
    session.add(account)
    session.flush()
    return account


def rotate_credential(
    session: Session, account: CloudAccount, secret_raw: dict[str, Any], *, actor: str
) -> CloudCredential:
    secret = validate_secret(account.provider, secret_raw)
    previous = session.get(CloudCredential, account.credential_id)
    credential = store_credential(session, secret, actor=actor)
    credential.rotated_at = datetime.now(UTC)
    account.credential_id = credential.id
    account.updated_at = datetime.now(UTC)
    session.flush()
    if previous is not None:
        session.delete(previous)
        session.flush()
    return credential


def delete_account(session: Session, account: CloudAccount) -> None:
    credential = session.get(CloudCredential, account.credential_id)
    session.delete(account)
    session.flush()
    if credential is not None:
        session.delete(credential)
        session.flush()
