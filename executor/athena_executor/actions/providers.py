from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from athena_executor.actions.connector_plans import (
    AWS,
    GITHUB,
    GITLAB,
    IAM_HOST,
    PROBES,
    REVOCATIONS,
    SLACK,
    STS_HOST,
)
from athena_executor.http import HttpResponse, Transport
from athena_executor.sigv4 import AwsKey, sign

USER_AGENT = "athena-executor"
GITHUB_API_VERSION = "2022-11-28"
AWS_REGION = "us-east-1"
FORM = "application/x-www-form-urlencoded; charset=utf-8"
SLACK_DEAD = frozenset(
    {"invalid_auth", "token_revoked", "account_inactive", "not_authed", "token_expired"}
)
AWS_DEAD = frozenset(
    {"InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken", "InvalidAccessKeyId"}
)
_AWS_CODE = re.compile(rb"<Code>([A-Za-z]{1,64})</Code>")
_AWS_ACCOUNT = re.compile(rb"<Account>([0-9]{12})</Account>")
_IDENTITY = re.compile(r"^[A-Za-z0-9_.@:/+=-]{1,200}$")


class Inconclusive(Exception):
    pass


class RevocationFailed(Exception):
    pass


@dataclass(frozen=True)
class Liveness:
    live: bool
    status: int
    identity: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"live": self.live, "status": self.status, "identity": self.identity}


def aws_key(secret: bytes) -> AwsKey:
    try:
        text = secret.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise Inconclusive("the AWS credential is not text") from None
    parts = text.split(":")
    if len(parts) not in (2, 3) or not all(parts):
        raise Inconclusive("the AWS credential is not access_key_id:secret_access_key")
    return AwsKey(parts[0], parts[1], parts[2] if len(parts) == 3 else None)


def _token(secret: bytes) -> str:
    try:
        token = secret.decode("ascii").strip()
    except UnicodeDecodeError:
        raise Inconclusive("the token is not ASCII") from None
    if not token or any(c.isspace() or not c.isprintable() for c in token):
        raise Inconclusive("the token is not a single printable value")
    return token


def _identity(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if _IDENTITY.fullmatch(text) else None


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": USER_AGENT,
    }


def _aws_call(
    transport: Transport, key: AwsKey, host: str, service: str, form: Mapping[str, str]
) -> HttpResponse:
    body = urlencode(sorted(form.items())).encode("ascii")
    signed = sign(
        key=key,
        method="POST",
        host=host,
        path="/",
        query=None,
        headers={"Content-Type": FORM},
        body=body,
        region=AWS_REGION,
        service=service,
    )
    headers = {k: v for k, v in signed.headers.items() if k != "host"}
    headers["user-agent"] = USER_AGENT
    return transport.request("POST", f"https://{host}/", headers=headers, body=body)


def _aws_code(response: HttpResponse) -> str | None:
    match = _AWS_CODE.search(response.body)
    return match.group(1).decode("ascii") if match else None


def probe(
    transport: Transport, provider: str, kind: str | None, host: str, secret: bytes
) -> Liveness:
    method, path = PROBES[(provider, kind)]
    url = f"https://{host}{path}"
    if provider == AWS:
        response = _aws_call(
            transport,
            aws_key(secret),
            STS_HOST,
            "sts",
            {"Action": "GetCallerIdentity", "Version": "2011-06-15"},
        )
        if response.status == 200:
            account = _AWS_ACCOUNT.search(response.body)
            return Liveness(True, 200, account.group(1).decode("ascii") if account else None)
        if response.status in (400, 403) and _aws_code(response) in AWS_DEAD:
            return Liveness(False, response.status)
        raise Inconclusive(f"STS answered {response.status}")
    token = _token(secret)
    if provider == GITHUB:
        response = transport.request(method, url, headers=_github_headers(token))
        if response.status == 200:
            data = response.json()
            login = data.get("login") if isinstance(data, dict) else None
            return Liveness(True, 200, _identity(login))
        if response.status == 401:
            return Liveness(False, 401)
        raise Inconclusive(f"GitHub answered {response.status}")
    if provider == GITLAB:
        response = transport.request(
            method, url, headers={"PRIVATE-TOKEN": token, "User-Agent": USER_AGENT}
        )
        if response.status == 200:
            data = response.json()
            active = data.get("active", True) if isinstance(data, dict) else True
            if active is False:
                return Liveness(False, 200)
            name = data.get("id") if isinstance(data, dict) else None
            return Liveness(True, 200, _identity(name))
        if response.status == 401:
            return Liveness(False, 401)
        raise Inconclusive(f"GitLab answered {response.status}")
    if provider == SLACK:
        response = transport.request(
            method,
            url,
            headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT},
            body=b"",
        )
        data = response.json()
        if response.status == 200 and isinstance(data, dict):
            if data.get("ok") is True:
                return Liveness(True, 200, _identity(data.get("team_id")))
            if data.get("error") in SLACK_DEAD:
                return Liveness(False, 200)
        raise Inconclusive(f"Slack answered {response.status}")
    raise Inconclusive(f"no probe for {provider}")


def revoke(
    transport: Transport,
    provider: str,
    kind: str | None,
    host: str,
    secret: bytes,
    *,
    admin: bytes | None = None,
    aws: Mapping[str, str] | None = None,
) -> int:
    method, path = REVOCATIONS[(provider, kind)]
    url = f"https://{host}{path}"
    if provider == AWS:
        if admin is None or aws is None:
            raise RevocationFailed("an AWS revocation needs the IAM credential")
        leaked = aws_key(secret)
        if leaked.access_key_id != aws["access_key_id"]:
            raise RevocationFailed("the sealed credential is not the declared access key")
        response = _aws_call(
            transport,
            aws_key(admin),
            IAM_HOST,
            "iam",
            {
                "Action": "UpdateAccessKey",
                "AccessKeyId": aws["access_key_id"],
                "Status": "Inactive",
                "UserName": aws["user_name"],
                "Version": "2010-05-08",
            },
        )
        if response.status != 200:
            raise RevocationFailed(f"IAM answered {response.status}")
        return response.status
    token = _token(secret)
    if provider == GITHUB:
        headers = _github_headers(token)
        body = None
        if method == "POST":
            headers = {k: v for k, v in headers.items() if k != "Authorization"}
            headers["Content-Type"] = "application/json"
            body = json.dumps({"credentials": [token]}).encode("utf-8")
        response = transport.request(method, url, headers=headers, body=body)
        if response.status not in (200, 202, 204):
            raise RevocationFailed(f"GitHub answered {response.status}")
        return response.status
    if provider == GITLAB:
        response = transport.request(
            method, url, headers={"PRIVATE-TOKEN": token, "User-Agent": USER_AGENT}
        )
        if response.status not in (200, 204):
            raise RevocationFailed(f"GitLab answered {response.status}")
        return response.status
    if provider == SLACK:
        response = transport.request(
            method,
            url,
            headers={"Authorization": f"Bearer {token}", "User-Agent": USER_AGENT},
            body=b"",
        )
        data = response.json()
        if response.status != 200 or not isinstance(data, dict) or data.get("ok") is not True:
            raise RevocationFailed(f"Slack answered {response.status}")
        return response.status
    raise RevocationFailed(f"no revocation for {provider}")
