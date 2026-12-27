from __future__ import annotations

import asyncio
import json
import threading
import time
import urllib.request

import uvicorn

from athena import cli
from athena.api.ratelimit import CLIENT_IP_HEADER, TrustedProxies, resolve_client_ip


def test_serve_leaves_forwarded_headers_to_athena() -> None:
    options = cli._uvicorn_options("127.0.0.1", 8000)
    assert options["proxy_headers"] is False


def test_uvicorn_does_not_rewrite_the_peer_from_a_loopback_forwarder() -> None:
    seen: dict[str, object] = {}

    async def app(scope, receive, send) -> None:
        if scope["type"] != "http":
            return
        seen["client"] = scope["client"][0]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    options = cli._uvicorn_options("127.0.0.1", 0)
    config = uvicorn.Config(app, lifespan="off", **{**options, "log_level": "error"})
    server = uvicorn.Server(config)
    thread = threading.Thread(target=lambda: asyncio.run(server.serve()), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]
        request = urllib.request.Request(  # noqa: S310
            f"http://127.0.0.1:{port}/",
            headers={"x-forwarded-for": "192.0.2.77", CLIENT_IP_HEADER: "192.0.2.77"},
        )
        with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310
            assert json.loads(json.dumps(response.status)) == 200
    finally:
        server.should_exit = True
        thread.join(timeout=10)

    assert seen["client"] == "127.0.0.1"
    headers = {"x-forwarded-for": "192.0.2.77", CLIENT_IP_HEADER: "192.0.2.77"}
    resolved = resolve_client_ip(str(seen["client"]), headers, TrustedProxies("10.20.0.0/16"))
    assert str(resolved) == "127.0.0.1"
