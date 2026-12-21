"""Stub for core or the dashboard behind the gateway in test_gateway_containers.py.

Answers every request with what it received: the raw request target, method,
SHA-256 of the body and the headers, plus which service it is pretending to be.
"""

import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = os.environ["STUB_SERVICE"]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _answer(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        if self.headers.get("transfer-encoding", "").lower() == "chunked":
            body = b""
            while True:
                size = int(self.rfile.readline().strip(), 16)
                if size == 0:
                    self.rfile.readline()
                    break
                body += self.rfile.read(size)
                self.rfile.readline()
        else:
            body = self.rfile.read(length)
        payload = json.dumps(
            {
                "service": SERVICE,
                "method": self.command,
                "path": self.path,
                "body_sha256": hashlib.sha256(body).hexdigest(),
                "body_length": len(body),
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _answer

    def log_message(self, *args) -> None:
        pass


# Inside a throwaway container on a test-only network.
ADDRESS = ("0.0.0.0", int(os.environ.get("STUB_PORT", "8000")))  # noqa: S104
ThreadingHTTPServer(ADDRESS, Handler).serve_forever()
