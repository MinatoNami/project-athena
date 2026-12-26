from __future__ import annotations

import json
import re
import threading
import urllib.request
from collections.abc import Mapping
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from athena_executor.credentials import ApplyContext
from athena_executor.http import HttpResponse, ProviderUnreachable, send
from athena_executor.sigv4 import AwsKey, sign

ACCOUNT = "123456789012"
_AUTH = re.compile(
    r"^AWS4-HMAC-SHA256 Credential=(?P<akid>[^/]+)/(?P<date>\d{8})/(?P<region>[^/]+)/"
    r"(?P<service>[^/]+)/aws4_request, SignedHeaders=(?P<signed>[^,]+), "
    r"Signature=(?P<sig>[0-9a-f]{64})$"
)


class Provider:
    def __init__(self) -> None:
        self.tokens: dict[str, dict[str, Any]] = {}
        self.aws_keys: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str, str]] = []
        self.fail_with: int | None = None
        self.ignore_revoke = False
        self._lock = threading.Lock()

    def token(self, value: str, **identity: Any) -> None:
        self.tokens[value] = {"active": True, **identity}

    def aws_key(self, akid: str, secret: str, *, user: str = "deploy", admin: bool = False) -> None:
        self.aws_keys[akid] = {"secret": secret, "active": True, "user": user, "admin": admin}

    def handle(
        self, host: str, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> tuple[int, bytes]:
        with self._lock:
            self.calls.append((host, method, path))
            if self.fail_with is not None:
                return self.fail_with, b"{}"
            if host.endswith("amazonaws.com"):
                return self._aws(host, method, path, headers, body)
            if host == "slack.com":
                return self._slack(path, headers)
            if host == "api.github.com":
                return self._github(method, path, headers, body)
            return self._gitlab(method, path, headers)

    def _live(self, token: str | None) -> dict[str, Any] | None:
        entry = self.tokens.get(token or "")
        return entry if entry and entry["active"] else None

    def _revoke(self, token: str | None) -> None:
        if not self.ignore_revoke and token in self.tokens:
            self.tokens[token]["active"] = False

    def _github(
        self, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> tuple[int, bytes]:
        bearer = headers.get("authorization", "").removeprefix("Bearer ")
        if method == "POST" and path == "/credentials/revoke":
            for token in json.loads(body)["credentials"]:
                self._revoke(token)
            return 202, b"{}"
        entry = self._live(bearer)
        if entry is None:
            return 401, b'{"message":"Bad credentials"}'
        if method == "GET" and path == "/user" and entry.get("kind") == "pat":
            return 200, json.dumps({"login": entry.get("login", "octocat")}).encode()
        if method == "GET" and path.startswith("/installation/repositories"):
            return 200, b'{"total_count":1,"repositories":[]}'
        if method == "DELETE" and path == "/installation/token":
            self._revoke(bearer)
            return 204, b""
        return 403, b"{}"

    def _gitlab(self, method: str, path: str, headers: Mapping[str, str]) -> tuple[int, bytes]:
        token = headers.get("private-token")
        entry = self._live(token)
        if path != "/api/v4/personal_access_tokens/self" or entry is None:
            return 401, b'{"message":"401 Unauthorized"}'
        if method == "DELETE":
            self._revoke(token)
            return 204, b""
        return 200, json.dumps({"id": entry.get("id", 7), "active": True}).encode()

    def _slack(self, path: str, headers: Mapping[str, str]) -> tuple[int, bytes]:
        token = headers.get("authorization", "").removeprefix("Bearer ")
        entry = self._live(token)
        if entry is None:
            reason = "token_revoked" if token in self.tokens else "invalid_auth"
            return 200, json.dumps({"ok": False, "error": reason}).encode()
        if path == "/api/auth.revoke":
            self._revoke(token)
            return 200, b'{"ok":true,"revoked":true}'
        return 200, json.dumps({"ok": True, "team_id": "T0001"}).encode()

    def _aws_error(self, code: str) -> tuple[int, bytes]:
        return 403, f"<ErrorResponse><Error><Code>{code}</Code></Error></ErrorResponse>".encode()

    def _aws(
        self, host: str, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> tuple[int, bytes]:
        match = _AUTH.match(headers.get("authorization", ""))
        if match is None:
            return self._aws_error("MissingAuthenticationToken")
        key = self.aws_keys.get(match["akid"])
        if key is None or not key["active"]:
            return self._aws_error("InvalidClientTokenId")
        when = datetime.strptime(headers["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        signed_names = match["signed"].split(";")
        resigned = sign(
            key=AwsKey(match["akid"], key["secret"]),
            method=method,
            host=host,
            path=path,
            query=None,
            headers={n: headers[n] for n in signed_names if n not in ("host", "x-amz-date")},
            body=body,
            region=match["region"],
            service=match["service"],
            now=when,
        )
        if resigned.signature != match["sig"]:
            return self._aws_error("SignatureDoesNotMatch")
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        if host == "sts.amazonaws.com" and form.get("Action") == "GetCallerIdentity":
            return 200, (
                f"<GetCallerIdentityResponse><GetCallerIdentityResult><Account>{ACCOUNT}"
                f"</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"
            ).encode()
        if host == "iam.amazonaws.com" and form.get("Action") == "UpdateAccessKey":
            if not key["admin"]:
                return self._aws_error("AccessDenied")
            target = self.aws_keys.get(form.get("AccessKeyId", ""))
            if target is None or target["user"] != form.get("UserName"):
                return (
                    404,
                    b"<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>",
                )
            if not self.ignore_revoke:
                target["active"] = form.get("Status") == "Active"
            return 200, b"<UpdateAccessKeyResponse/>"
        return 400, b"<ErrorResponse><Error><Code>InvalidAction</Code></Error></ErrorResponse>"


class FakeServer:
    def __init__(self, provider: Provider) -> None:
        owner = provider

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                host = headers.get("x-test-host", "")
                status, payload = owner.handle(host, self.command, self.path, headers, body)
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_DELETE = _serve

            def log_message(self, *args: Any) -> None:
                return None

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> FakeServer:
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


class LoopbackTransport:
    def __init__(self, port: int, context: ApplyContext) -> None:
        self._port = port
        self._context = context
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.hosts: list[str] = []

    def request(
        self, method: str, url: str, *, headers: Mapping[str, str], body: bytes | None = None
    ) -> HttpResponse:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise ProviderUnreachable("provider calls are HTTPS only")
        host = parts.hostname or ""
        if f"{host}:{parts.port or 443}" not in self._context.egress:
            return HttpResponse(403, b"egress refused")
        self._context.egress_proxy_url()
        self.hosts.append(host)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        local = f"http://127.0.0.1:{self._port}{path}"
        return send(self._opener, method, local, {**headers, "X-Test-Host": host}, body, timeout=5)


class Loopback:
    def __init__(self, port: int) -> None:
        self.port = port
        self.transports: list[LoopbackTransport] = []

    def __call__(self, context: ApplyContext) -> LoopbackTransport:
        transport = LoopbackTransport(self.port, context)
        self.transports.append(transport)
        return transport

    @property
    def hosts(self) -> list[str]:
        return [h for t in self.transports for h in t.hosts]
