from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import quote

ALGORITHM = "AWS4-HMAC-SHA256"


@dataclass(frozen=True)
class AwsKey:
    access_key_id: str
    secret_access_key: str
    session_token: str | None = None

    def __repr__(self) -> str:
        return f"AwsKey({self.access_key_id!r}, <secret>)"

    __str__ = __repr__


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _uri_encode(value: str, *, slash: bool) -> str:
    return quote(value, safe="-_.~" + ("/" if not slash else ""))


def canonical_query(query: Mapping[str, str] | None) -> str:
    if not query:
        return ""
    pairs = sorted(
        (_uri_encode(k, slash=True), _uri_encode(v, slash=True)) for k, v in query.items()
    )
    return "&".join(f"{k}={v}" for k, v in pairs)


def _trim(value: str) -> str:
    return " ".join(value.strip().split())


def signing_key(secret: str, date: str, region: str, service: str) -> bytes:
    key = _hmac(f"AWS4{secret}".encode(), date)
    key = _hmac(key, region)
    key = _hmac(key, service)
    return _hmac(key, "aws4_request")


@dataclass(frozen=True)
class SignedRequest:
    headers: dict[str, str]
    canonical_request: str
    string_to_sign: str
    signature: str


def sign(
    *,
    key: AwsKey,
    method: str,
    host: str,
    path: str,
    query: Mapping[str, str] | None,
    headers: Mapping[str, str],
    body: bytes,
    region: str,
    service: str,
    now: datetime | None = None,
) -> SignedRequest:
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    merged = {name.lower(): _trim(value) for name, value in headers.items()}
    merged["host"] = host
    merged["x-amz-date"] = amz_date
    if key.session_token:
        merged["x-amz-security-token"] = key.session_token
    names = sorted(merged)
    canonical_headers = "".join(f"{name}:{merged[name]}\n" for name in names)
    signed_headers = ";".join(names)
    canonical_request = "\n".join(
        [
            method.upper(),
            _uri_encode(path or "/", slash=False),
            canonical_query(query),
            canonical_headers,
            signed_headers,
            _sha256(body),
        ]
    )
    scope = f"{date}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [ALGORITHM, amz_date, scope, _sha256(canonical_request.encode("utf-8"))]
    )
    signature = hmac.new(
        signing_key(key.secret_access_key, date, region, service),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    out = {name: value for name, value in merged.items()}
    out["authorization"] = (
        f"{ALGORITHM} Credential={key.access_key_id}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return SignedRequest(out, canonical_request, string_to_sign, signature)
