from __future__ import annotations

import base64
import hashlib
import http.client
import itertools
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from athena_executor.egress import ProxiedHttps, ProxyRoute
from athena_executor.patch import git_blob_sha

TOKEN = "fake-gitlab-token"  # noqa: S105


class FakeGitLab:
    def __init__(self, files: dict[str, bytes], *, project: str = "group/sub/app"):
        self.project = project
        self.commits: dict[str, dict[str, Any]] = {}
        self.branches: dict[str, str] = {}
        self.merges: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str]] = []
        self.tunnels: list[tuple[ProxyRoute, str, int]] = []
        self.failures: dict[tuple[str, str], int] = {}
        self.default_branch = "main"
        self._counter = itertools.count(1)
        self._lock = threading.Lock()
        self.base_commit = self._commit(dict(files), [], "initial")
        self.branches["main"] = self.base_commit
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def http(self, hosts: frozenset[str], proxy_url: str) -> ProxiedHttps:
        port = self.server.server_address[1]

        def connector(route: ProxyRoute, host: str, _port: int, timeout: float):
            self.tunnels.append((route, host, _port))
            return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

        return ProxiedHttps(hosts, proxy_url, connector=connector)

    def _commit(self, files: dict[str, bytes], parents: list[str], message: str) -> str:
        sha = hashlib.sha1(  # noqa: S324
            f"{sorted(files)}{parents}{message}{next(self._counter)}".encode()
        ).hexdigest()
        self.commits[sha] = {"files": files, "parent_ids": parents, "message": message}
        return sha

    def file_at(self, ref: str, path: str) -> bytes | None:
        return self.commits[self.branches.get(ref, ref)]["files"].get(path)

    def open_merges(self) -> list[dict[str, Any]]:
        return [m for m in self.merges if m["state"] == "opened"]

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

            def _send(self, status: int, payload: Any = None) -> None:
                data = b"" if payload is None else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _route(self, method: str) -> None:
                raw = self.path.split("?", 1)
                prefix = f"/api/v4/projects/{quote(fake.project, safe='')}"
                with fake._lock:
                    fake.requests.append((method, raw[0]))
                    if self.headers.get("PRIVATE-TOKEN") != TOKEN:
                        return self._send(401, {"message": "401 Unauthorized"})
                    if not raw[0].startswith(prefix):
                        return self._send(404, {"message": "404 Project Not Found"})
                    path = raw[0][len(prefix) :]
                    for (m, p), status in fake.failures.items():
                        if m == method and path.startswith(p):
                            return self._send(status, {"message": "injected"})
                    length = int(self.headers.get("Content-Length") or 0)
                    body = json.loads(self.rfile.read(length)) if length else None
                    query = {k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()}
                    status, payload = fake.dispatch(method, path, query, body)
                    return self._send(status, payload)

            def do_GET(self) -> None:
                self._route("GET")

            def do_POST(self) -> None:
                self._route("POST")

            def do_PUT(self) -> None:
                self._route("PUT")

            def do_DELETE(self) -> None:
                self._route("DELETE")

        return Handler

    def _commit_json(self, sha: str) -> dict[str, Any]:
        commit = self.commits[sha]
        return {"id": sha, "parent_ids": commit["parent_ids"], "message": commit["message"]}

    def dispatch(self, method: str, path: str, query: dict[str, str], body: Any) -> tuple[int, Any]:
        if method == "GET" and path == "":
            return 200, {"default_branch": self.default_branch}
        if method == "GET" and (m := re.fullmatch(r"/repository/commits/([0-9a-f]{40})", path)):
            return (200, self._commit_json(m[1])) if m[1] in self.commits else (404, None)
        if method == "GET" and (m := re.fullmatch(r"/repository/files/([^/]+)", path)):
            name = unquote(m[1])
            ref = self.branches.get(query.get("ref", ""), query.get("ref", ""))
            if ref not in self.commits or name not in self.commits[ref]["files"]:
                return 404, {"message": "404 File Not Found"}
            data = self.commits[ref]["files"][name]
            return 200, {
                "file_path": name,
                "blob_id": git_blob_sha(data),
                "encoding": "base64",
                "content": base64.b64encode(data).decode(),
            }
        if method == "GET" and path == "/repository/compare":
            old = self.commits[query["from"]]["files"]
            new = self.commits[query["to"]]["files"]
            changed = sorted(p for p in set(old) | set(new) if old.get(p) != new.get(p))
            return 200, {"diffs": [{"old_path": p, "new_path": p} for p in changed]}
        if method == "POST" and path == "/repository/commits":
            if body["branch"] in self.branches:
                return 400, {"message": "A branch called this already exists"}
            files = dict(self.commits[body["start_sha"]]["files"])
            for action in body["actions"]:
                if action["action"] == "delete":
                    files.pop(action["file_path"])
                elif action["action"] == "create" and action["file_path"] in files:
                    return 400, {"message": "file exists"}
                else:
                    files[action["file_path"]] = base64.b64decode(action["content"])
            sha = self._commit(files, [body["start_sha"]], body["commit_message"])
            self.branches[body["branch"]] = sha
            return 201, self._commit_json(sha)
        if m := re.fullmatch(r"/repository/branches/([^/]+)", path):
            name = unquote(m[1])
            if name not in self.branches:
                return 404, {"message": "404 Branch Not Found"}
            if method == "DELETE":
                del self.branches[name]
                return 204, None
            return 200, {"name": name, "commit": {"id": self.branches[name]}}
        if method == "GET" and path == "/merge_requests":
            return 200, [
                m
                for m in self.merges
                if query.get("state") in ("all", m["state"])
                and m["source_branch"] == query.get("source_branch")
            ]
        if method == "POST" and path == "/merge_requests":
            branch = body["source_branch"]
            if branch not in self.branches:
                return 400, {"message": "source branch missing"}
            if any(m["source_branch"] == branch for m in self.open_merges()):
                return 409, {"message": "Another open merge request already exists"}
            iid = len(self.merges) + 1
            merge = {
                "iid": iid,
                "state": "opened",
                "title": body["title"],
                "description": body["description"],
                "source_branch": branch,
                "target_branch": body["target_branch"],
                "source_project_id": 3,
                "target_project_id": 3,
                "sha": self.branches[branch],
                "web_url": f"https://gitlab.example.com/{self.project}/-/merge_requests/{iid}",
            }
            self.merges.append(merge)
            return 201, merge
        if method == "PUT" and (m := re.fullmatch(r"/merge_requests/(\d+)", path)):
            for merge in self.merges:
                if merge["iid"] == int(m[1]):
                    if body.get("state_event") == "close" and merge["state"] == "opened":
                        merge["state"] = "closed"
                    return 200, merge
            return 404, None
        return 404, {"message": "404 Not Found"}
