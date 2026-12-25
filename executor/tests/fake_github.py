from __future__ import annotations

import base64
import difflib
import hashlib
import http.client
import itertools
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from athena_executor.egress import ProxiedHttps, ProxyRoute
from athena_executor.patch import ZERO_SHA, git_blob_sha

TOKEN = "fake-forge-token"  # noqa: S105


def make_diff(files: dict[str, tuple[bytes | None, bytes | None]]) -> str:
    chunks: list[str] = []
    for path, (old, new) in sorted(files.items()):
        old_sha = git_blob_sha(old) if old is not None else ZERO_SHA
        new_sha = git_blob_sha(new) if new is not None else ZERO_SHA
        header = [f"diff --git a/{path} b/{path}"]
        if old is None:
            header += ["new file mode 100644", f"index {old_sha}..{new_sha}"]
        elif new is None:
            header += ["deleted file mode 100644", f"index {old_sha}..{new_sha}"]
        else:
            header += [f"index {old_sha}..{new_sha} 100644"]
        old_lines = (old or b"").decode().splitlines(keepends=True)
        new_lines = (new or b"").decode().splitlines(keepends=True)
        body = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{path}" if old is not None else "/dev/null",
                tofile=f"b/{path}" if new is not None else "/dev/null",
                n=3,
            )
        )
        body[0] = body[0].rstrip() + "\n"
        body[1] = body[1].rstrip() + "\n"
        chunks.append("\n".join(header) + "\n" + "".join(body))
    return "".join(chunks)


class FakeGitHub:
    def __init__(self, files: dict[str, bytes], *, owner: str = "acme", repo: str = "app"):
        self.owner = owner
        self.repo = repo
        self.blobs: dict[str, bytes] = {}
        self.trees: dict[str, dict[str, tuple[str, str]]] = {}
        self.commits: dict[str, dict[str, Any]] = {}
        self.refs: dict[str, str] = {}
        self.pulls: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str]] = []
        self.tunnels: list[tuple[ProxyRoute, str, int]] = []
        self.failures: dict[tuple[str, str], int] = {}
        self.default_branch = "main"
        self._counter = itertools.count(1)
        self._lock = threading.Lock()
        entries = {path: ("100644", self._blob(data)) for path, data in files.items()}
        tree = self._tree(entries)
        self.base_commit = self._commit(tree, [], "initial")
        self.refs["main"] = self.base_commit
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

    def _blob(self, data: bytes) -> str:
        sha = git_blob_sha(data)
        self.blobs[sha] = data
        return sha

    def _tree(self, entries: dict[str, tuple[str, str]]) -> str:
        sha = hashlib.sha1(  # noqa: S324
            json.dumps(sorted(entries.items())).encode()
        ).hexdigest()
        self.trees[sha] = dict(entries)
        return sha

    def _commit(self, tree: str, parents: list[str], message: str) -> str:
        sha = hashlib.sha1(  # noqa: S324
            f"{tree}{parents}{message}{next(self._counter)}".encode()
        ).hexdigest()
        self.commits[sha] = {"tree": tree, "parents": parents, "message": message}
        return sha

    def file_at(self, ref: str, path: str) -> bytes | None:
        commit = self.commits[self.refs.get(ref, ref)]
        entry = self.trees[commit["tree"]].get(path)
        return self.blobs[entry[1]] if entry else None

    def open_pulls(self) -> list[dict[str, Any]]:
        return [p for p in self.pulls if p["state"] == "open"]

    def merge(self, number: int, *, delete_branch: bool = False) -> str:
        """Merge a pull request on the forge, as a person would."""
        pull = self.pulls[number - 1]
        base, head = pull["base"]["ref"], pull["head"]["sha"]
        sha = self._commit(self.commits[head]["tree"], [self.refs[base], head], "merge")
        self.refs[base] = sha
        pull.update(
            state="closed", merged=True, merged_at="2026-12-21T12:00:00Z", merge_commit_sha=sha
        )
        if delete_branch:
            del self.refs[pull["head"]["ref"]]
        return sha

    def descends(self, commit: str, ancestor: str) -> bool:
        seen, todo = set(), [commit]
        while todo:
            sha = todo.pop()
            if sha == ancestor:
                return True
            if sha not in seen:
                seen.add(sha)
                todo += self.commits[sha]["parents"]
        return False

    def _commit_json(self, sha: str) -> dict[str, Any]:
        commit = self.commits[sha]
        return {
            "sha": sha,
            "tree": {"sha": commit["tree"]},
            "parents": [{"sha": p} for p in commit["parents"]],
            "message": commit["message"],
        }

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
                parts = urlsplit(self.path)
                prefix = f"/repos/{fake.owner}/{fake.repo}"
                with fake._lock:
                    fake.requests.append((method, parts.path))
                    if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                        return self._send(401, {"message": "Bad credentials"})
                    if not parts.path.startswith(prefix):
                        return self._send(404, {"message": "Not Found"})
                    path = parts.path[len(prefix) :]
                    for (m, p), status in fake.failures.items():
                        if m == method and path.startswith(p):
                            return self._send(status, {"message": "injected"})
                    length = int(self.headers.get("Content-Length") or 0)
                    body = json.loads(self.rfile.read(length)) if length else None
                    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                    status, payload = fake.dispatch(method, path, query, body)
                    return self._send(status, payload)

            def do_GET(self) -> None:
                self._route("GET")

            def do_POST(self) -> None:
                self._route("POST")

            def do_PATCH(self) -> None:
                self._route("PATCH")

            def do_DELETE(self) -> None:
                self._route("DELETE")

        return Handler

    def dispatch(self, method: str, path: str, query: dict[str, str], body: Any) -> tuple[int, Any]:
        if method == "GET" and path == "":
            return 200, {"default_branch": self.default_branch}
        if m := re.fullmatch(r"/git/commits/([0-9a-f]{40})", path):
            if method == "GET":
                return (200, self._commit_json(m[1])) if m[1] in self.commits else (404, None)
        if m := re.fullmatch(r"/contents/(.+)", path):
            ref = query.get("ref", self.default_branch)
            sha = self.refs.get(ref, ref)
            if sha not in self.commits:
                return 404, {"message": "No commit found"}
            entry = self.trees[self.commits[sha]["tree"]].get(unquote(m[1]))
            if entry is None:
                return 404, {"message": "Not Found"}
            return 200, {"type": "file", "sha": entry[1], "path": unquote(m[1])}
        if m := re.fullmatch(r"/git/blobs/([0-9a-f]{40})", path):
            data = self.blobs.get(m[1])
            if data is None:
                return 404, None
            encoded = base64.encodebytes(data).decode()
            return 200, {"sha": m[1], "encoding": "base64", "content": encoded}
        if method == "POST" and path == "/git/blobs":
            return 201, {"sha": self._blob(base64.b64decode(body["content"]))}
        if method == "POST" and path == "/git/trees":
            base = self.trees.get(body.get("base_tree") or "", {})
            entries = dict(base)
            for entry in body["tree"]:
                if entry["sha"] is None:
                    entries.pop(entry["path"], None)
                else:
                    if entry["sha"] not in self.blobs:
                        return 422, {"message": "blob missing"}
                    entries[entry["path"]] = (entry["mode"], entry["sha"])
            return 201, {"sha": self._tree(entries)}
        if method == "POST" and path == "/git/commits":
            if body["tree"] not in self.trees:
                return 422, None
            sha = self._commit(body["tree"], list(body["parents"]), body["message"])
            return 201, self._commit_json(sha)
        if m := re.fullmatch(r"/git/ref/heads/(.+)", path):
            branch = unquote(m[1])
            if branch not in self.refs:
                return 404, {"message": "Not Found"}
            return 200, {
                "ref": f"refs/heads/{branch}",
                "object": {"sha": self.refs[branch], "type": "commit"},
            }
        if method == "POST" and path == "/git/refs":
            branch = body["ref"].removeprefix("refs/heads/")
            if branch in self.refs:
                return 422, {"message": "Reference already exists"}
            self.refs[branch] = body["sha"]
            return 201, {"ref": body["ref"], "object": {"sha": body["sha"], "type": "commit"}}
        if method == "DELETE" and (m := re.fullmatch(r"/git/refs/heads/(.+)", path)):
            branch = unquote(m[1])
            if self.refs.pop(branch, None) is None:
                return 422, {"message": "Reference does not exist"}
            for pull in self.pulls:
                if pull["head"]["ref"] == branch and pull["state"] == "open":
                    pull["state"] = "closed"
            return 204, None
        if method == "GET" and path == "/pulls":
            owner, _, branch = query.get("head", ":").partition(":")
            found = [
                p
                for p in self.pulls
                if query.get("state", "open") in ("all", p["state"])
                and (not branch or (owner == self.owner and p["head"]["ref"] == branch))
            ]
            return 200, found
        if method == "POST" and path == "/pulls":
            if body["head"] not in self.refs:
                return 422, {"message": "head missing"}
            if any(p["head"]["ref"] == body["head"] for p in self.open_pulls()):
                return 422, {"message": "A pull request already exists"}
            number = len(self.pulls) + 1
            pull = {
                "number": number,
                "state": "open",
                "title": body["title"],
                "body": body["body"],
                "merged": False,
                "merged_at": None,
                "merge_commit_sha": None,
                "html_url": f"https://github.com/{self.owner}/{self.repo}/pull/{number}",
                "head": {"ref": body["head"], "sha": self.refs[body["head"]]},
                "base": {"ref": body["base"]},
            }
            self.pulls.append(pull)
            return 201, pull
        if method == "GET" and (m := re.fullmatch(r"/pulls/(\d+)", path)):
            found = [p for p in self.pulls if p["number"] == int(m[1])]
            return (200, found[0]) if found else (404, None)
        if method == "GET" and (m := re.fullmatch(r"/compare/(\w{40})\.\.\.(\w{40})", path)):
            if m[1] not in self.commits or m[2] not in self.commits:
                return 404, None
            if m[1] == m[2]:
                return 200, {"status": "identical"}
            if self.descends(m[2], m[1]):
                return 200, {"status": "ahead"}
            return 200, {"status": "behind" if self.descends(m[1], m[2]) else "diverged"}
        if method == "PATCH" and (m := re.fullmatch(r"/pulls/(\d+)", path)):
            for pull in self.pulls:
                if pull["number"] == int(m[1]):
                    pull["state"] = body.get("state", pull["state"])
                    return 200, pull
            return 404, None
        return 404, {"message": "Not Found"}
