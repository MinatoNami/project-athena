"""Runs the deploy/gateway examples in real nginx and Caddy containers.

Opt-in, because it needs Docker and pulls images: set
ATHENA_TEST_GATEWAY_CONTAINERS=1. Two stub upstreams answer as "api" and "web" on
a private network and echo what they received, so the test sees exactly what core
would: the path, the method, the body hash and the client-address headers. A
request signed as athena-node signs it must still verify against what core
received.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import shutil
import ssl
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from athena.nodes.protocol import b64, canonical_request, verify_node_signature
from tests.gateway_support import (
    AGENT_ROUTES,
    DASHBOARD_PATHS,
    GATEWAY_DIR,
    NORMALISES_TO_AGENT_PATH,
    REFUSED_PATHS,
)

DOCKER = shutil.which("docker")

pytestmark = pytest.mark.skipif(
    os.environ.get("ATHENA_TEST_GATEWAY_CONTAINERS") != "1" or DOCKER is None,
    reason="set ATHENA_TEST_GATEWAY_CONTAINERS=1 (needs Docker) to run the gateway containers",
)

STUB = Path(__file__).parent / "fixtures" / "gateway" / "stub_upstream.py"
PYTHON_IMAGE = "python:3.12-alpine"
NGINX_IMAGE = "nginx:1.27-alpine"
CADDY_IMAGE = "caddy:2-alpine"
SPOOFED = "192.0.2.66"
SITE = "athena.example.com"


def _docker(*args: str, check: bool = True) -> str:
    assert DOCKER is not None
    # Fixed image names and generated container names only; no outside input.
    return subprocess.run(  # noqa: S603
        [DOCKER, *args], check=check, capture_output=True, text=True, timeout=120
    ).stdout.strip()


def _published_port(container: str, port: str) -> int:
    return int(_docker("port", container, port).splitlines()[0].rsplit(":", 1)[1])


class Gateway:
    def __init__(self, port: int, *, tls: bool) -> None:
        self.port = port
        self.tls = tls

    def request(
        self, method: str, path: str, body: bytes | None = None, headers: dict | None = None
    ) -> tuple[int, dict | None]:
        if self.tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                "127.0.0.1", self.port, context=context, timeout=30
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            # putrequest sends the target exactly as given: no normalisation.
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", SITE)
            for name, value in (headers or {}).items():
                conn.putheader(name, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            response = conn.getresponse()
            payload = response.read()
        finally:
            conn.close()
        try:
            seen = json.loads(payload)
        except ValueError:
            seen = None
        if not isinstance(seen, dict) or "service" not in seen:
            seen = None
        return response.status, seen


def _self_signed(directory: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SITE)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(SITE)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    (directory / "fullchain.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / "privkey.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    for path in directory.iterdir():
        path.chmod(0o644)


def _wait_ready(gateway: Gateway, container: str) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            status, seen = gateway.request("GET", "/")
            if status == 200 and seen and seen["service"] == "web":
                return
        except OSError:
            pass
        time.sleep(0.5)
    raise AssertionError(f"{container} never came up:\n" + _docker("logs", container))


@pytest.fixture(scope="module")
def network():
    name = f"athena-gw-test-{uuid.uuid4().hex[:8]}"
    _docker("network", "create", name)
    stubs = []
    try:
        for service, port in (("api", "8000"), ("web", "3000")):
            container = f"{name}-{service}"
            _docker(
                "run", "-d", "--rm", "--name", container, "--network", name,
                "--network-alias", service,
                "-e", f"STUB_SERVICE={service}", "-e", f"STUB_PORT={port}",
                "-v", f"{STUB}:/stub.py:ro",
                PYTHON_IMAGE, "python", "/stub.py",
            )
            stubs.append(container)
        yield name
    finally:
        for container in stubs:
            _docker("rm", "-f", container, check=False)
        _docker("network", "rm", name, check=False)


@pytest.fixture(scope="module", params=["nginx", "caddy"])
def gateway(request, network, tmp_path_factory):
    container = f"{network}-{request.param}"
    if request.param == "nginx":
        tls_dir = tmp_path_factory.mktemp("tls")
        _self_signed(tls_dir)
        _docker(
            "run", "-d", "--name", container, "--network", network,
            "-p", "127.0.0.1::443",
            "-v", f"{GATEWAY_DIR / 'nginx.conf'}:/etc/nginx/conf.d/default.conf:ro",
            "-v", f"{GATEWAY_DIR / 'athena-core-headers.inc'}:"
                  "/etc/nginx/conf.d/athena-core-headers.inc:ro",
            "-v", f"{tls_dir}:/etc/nginx/tls:ro",
            NGINX_IMAGE,
        )
        gw = Gateway(_published_port(container, "443/tcp"), tls=True)
    else:
        # Plain HTTP so the test needs no certificate authority; the routing is
        # the same site block as with a real hostname.
        _docker(
            "run", "-d", "--name", container, "--network", network,
            "-p", "127.0.0.1::80",
            "-e", "ATHENA_GATEWAY_SITE=http://:80",
            "-v", f"{GATEWAY_DIR / 'Caddyfile'}:/etc/caddy/Caddyfile:ro",
            CADDY_IMAGE,
        )
        gw = Gateway(_published_port(container, "80/tcp"), tls=False)
    try:
        _wait_ready(gw, container)
        yield gw
    finally:
        _docker("rm", "-f", container, check=False)


def _signed_headers(key: Ed25519PrivateKey, method: str, path: str, body: bytes) -> dict:
    timestamp = datetime.now(UTC).isoformat()
    nonce = uuid.uuid4().hex
    signature = key.sign(
        canonical_request(method=method, path=path, timestamp=timestamp, nonce=nonce, body=body)
    )
    return {
        "Content-Type": "application/json",
        "X-Athena-Node": str(uuid.uuid4()),
        "X-Athena-Timestamp": timestamp,
        "X-Athena-Nonce": nonce,
        "X-Athena-Signature": b64(signature),
        "X-Athena-Client-IP": SPOOFED,
        "X-Forwarded-For": SPOOFED,
    }


@pytest.mark.parametrize(("path", "method"), sorted(AGENT_ROUTES.items()))
def test_a_signed_agent_request_reaches_core_and_still_verifies(gateway, path, method):
    key = Ed25519PrivateKey.generate()
    body = (
        json.dumps({"task_id": str(uuid.uuid4()), "result": {"k": "v" * 1000}}).encode()
        if method == "POST"
        else b""
    )
    headers = _signed_headers(key, method, path, body)
    status, seen = gateway.request(method, path, body if method == "POST" else None, headers)

    assert status == 200
    assert seen is not None and seen["service"] == "api"
    assert seen["method"] == method
    assert seen["path"] == path
    assert seen["body_sha256"] == hashlib.sha256(body).hexdigest()
    sent = {name.lower(): value for name, value in headers.items()}
    for name in ("x-athena-node", "x-athena-timestamp", "x-athena-nonce", "x-athena-signature"):
        assert seen["headers"][name] == sent[name]

    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    verify_node_signature(
        public_key=public,
        signature=seen["headers"]["x-athena-signature"],
        method=seen["method"],
        path=seen["path"],
        timestamp=seen["headers"]["x-athena-timestamp"],
        nonce=seen["headers"]["x-athena-nonce"],
        body=body,
    )

    client_ip = seen["headers"]["x-athena-client-ip"]
    assert client_ip != SPOOFED
    assert "x-forwarded-for" not in seen["headers"] or SPOOFED not in seen["headers"][
        "x-forwarded-for"
    ]


def test_a_large_result_passes_byte_for_byte(gateway):
    path = "/api/v1/nodes/results"
    body = base64.b64encode(os.urandom(12 * 1024 * 1024))
    headers = _signed_headers(Ed25519PrivateKey.generate(), "POST", path, body)
    status, seen = gateway.request("POST", path, body, headers)
    assert status == 200
    assert seen is not None and seen["service"] == "api"
    assert seen["body_length"] == len(body)
    assert seen["body_sha256"] == hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize(("path", "method"), sorted(AGENT_ROUTES.items()))
def test_agent_paths_refuse_other_methods(gateway, path, method):
    other = "GET" if method == "POST" else "POST"
    status, seen = gateway.request(other, path, b"{}" if other == "POST" else None)
    assert seen is None
    assert status in (403, 404, 405)


@pytest.mark.parametrize("path", REFUSED_PATHS)
def test_every_other_core_path_is_unreachable(gateway, path):
    for method, body in (("GET", None), ("POST", b"{}")):
        status, seen = gateway.request(method, path, body)
        assert seen is None, f"{method} {path} reached {seen and seen['service']} as {seen}"
        assert status in (400, 403, 404), (method, path, status)


@pytest.mark.parametrize(("raw", "literal"), sorted(NORMALISES_TO_AGENT_PATH.items()))
def test_traversal_into_an_agent_path_reaches_core_only_as_the_literal_path(gateway, raw, literal):
    status, seen = gateway.request(AGENT_ROUTES[literal], raw)
    if seen is not None:
        assert seen["service"] == "api"
        assert seen["path"] == literal
    else:
        assert status in (400, 403, 404)


@pytest.mark.parametrize("path", DASHBOARD_PATHS)
def test_the_dashboard_gets_everything_else(gateway, path):
    status, seen = gateway.request("GET", path, headers={"X-Forwarded-For": SPOOFED})
    assert status == 200
    assert seen is not None and seen["service"] == "web"
    assert seen["path"] == path
    assert SPOOFED not in seen["headers"].get("x-forwarded-for", "")
