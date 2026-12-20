from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

from athena_executor.actions.base import Action, ActionRequest
from athena_executor.canonical import sha256_hex
from athena_executor.egress import ProxiedHttps
from athena_executor.patch import FilePatch, apply_patch, git_blob_sha, parse_diff

ACTION = "forge.open_pull_request"
GITHUB = "github"
GITLAB = "gitlab"
PUBLIC_GITHUB = "github.com"

PARAMETERS = frozenset(
    {
        "branch",
        "base",
        "base_commit",
        "diff",
        "diff_sha256",
        "title",
        "body",
        "egress",
        "credentials",
    }
)
MAX_DIFF_BYTES = 1_000_000
MAX_TITLE = 256
MAX_BODY = 65536
MAX_EGRESS = 8
MARKER = "Athena-Plan"

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
_CREDENTIAL = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


class ForgeError(RuntimeError):
    pass


class BranchTaken(ForgeError):
    pass


@dataclass(frozen=True)
class ForgeLocation:
    kind: str
    host: str
    api_host: str
    api_prefix: str
    owner: str
    repo: str


def parse_forge_hosts(spec: str) -> dict[str, str]:
    hosts: dict[str, str] = {}
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        host, sep, kind = item.partition("=")
        host, kind = host.strip().lower(), kind.strip().lower()
        if not sep or kind not in (GITHUB, GITLAB) or not _HOST.match(host):
            raise ValueError(f"forge host entry {item!r} is not host=github or host=gitlab")
        hosts[host] = kind
    return hosts


def locate(target: str, hosts: Mapping[str, str]) -> ForgeLocation:
    parts = target.split("/")
    if len(parts) != 3:
        raise ValueError("the target is not host/owner/repository")
    host, owner, repo = parts[0].lower(), parts[1], parts[2]
    if not _HOST.match(host) or not _NAME.match(owner) or not _NAME.match(repo):
        raise ValueError("the target is not host/owner/repository")
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("the target is not host/owner/repository")
    kind = hosts.get(host)
    if kind is None:
        raise ValueError(f"{host} is not a configured forge")
    if kind == GITHUB:
        if host == PUBLIC_GITHUB:
            return ForgeLocation(kind, host, "api.github.com", "", owner, repo)
        return ForgeLocation(kind, host, host, "/api/v3", owner, repo)
    return ForgeLocation(kind, host, host, "/api/v4", owner, repo)


def _branch(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or not _BRANCH.match(value)
        or ".." in value
        or "//" in value
        or value.endswith(("/", ".", ".lock"))
        or "@{" in value
    ):
        raise ValueError(f"{field} is not a plain branch name")
    return value


def _text(value: Any, field: str, limit: int, *, single_line: bool) -> str:
    if not isinstance(value, str) or len(value) > limit:
        raise ValueError(f"{field} must be text of at most {limit} characters")
    if _CONTROL.search(value) or (single_line and ("\n" in value or "\t" in value)):
        raise ValueError(f"{field} carries control characters")
    return value


def check_parameters(parameters: Mapping[str, Any]) -> dict[str, Any]:
    if set(parameters) != PARAMETERS:
        raise ValueError(f"{ACTION} takes exactly {', '.join(sorted(PARAMETERS))}")
    branch = _branch(parameters["branch"], "branch")
    base = parameters["base"]
    if base is not None:
        base = _branch(base, "base")
    base_commit = parameters["base_commit"]
    if not isinstance(base_commit, str) or not _COMMIT.match(base_commit):
        raise ValueError("base_commit must be a full lowercase commit id")
    diff = parameters["diff"]
    if not isinstance(diff, str) or not diff:
        raise ValueError("diff must be non-empty text")
    encoded = diff.encode("utf-8")
    if len(encoded) > MAX_DIFF_BYTES:
        raise ValueError(f"the diff is larger than {MAX_DIFF_BYTES} bytes")
    diff_sha256 = parameters["diff_sha256"]
    if not isinstance(diff_sha256, str) or not _DIGEST.match(diff_sha256):
        raise ValueError("diff_sha256 must be a lowercase sha256 hex digest")
    if hashlib.sha256(encoded).hexdigest() != diff_sha256:
        raise ValueError("diff_sha256 is not the digest of the diff")
    title = _text(parameters["title"], "title", MAX_TITLE, single_line=True)
    if not title.strip():
        raise ValueError("title is empty")
    body = _text(parameters["body"], "body", MAX_BODY, single_line=False)
    egress = parameters["egress"]
    if (
        not isinstance(egress, list)
        or not 1 <= len(egress) <= MAX_EGRESS
        or not all(isinstance(h, str) and _HOST.match(h) for h in egress)
    ):
        raise ValueError("egress must list between one and eight lowercase host names")
    credentials = parameters["credentials"]
    if (
        not isinstance(credentials, list)
        or len(credentials) != 1
        or not isinstance(credentials[0], str)
        or not _CREDENTIAL.match(credentials[0])
    ):
        raise ValueError("credentials must name exactly one forge credential")
    return {
        "branch": branch,
        "base": base,
        "base_commit": base_commit,
        "diff": diff,
        "diff_sha256": diff_sha256,
        "title": title,
        "body": body,
        "egress": list(egress),
        "credentials": list(credentials),
    }


def credential_name(host: str) -> str:
    return f"forge.{host.lower()}"


def pull_request_plan(*, repository: str, branch: str, diff_sha256: str) -> dict[str, str]:
    return {"action": ACTION, "target": repository, "branch": branch, "diff_sha256": diff_sha256}


HttpFactory = Callable[[frozenset[str], str], ProxiedHttps]


class GitHub:
    def __init__(self, http: ProxiedHttps, location: ForgeLocation, token: str) -> None:
        self._http = http
        self._location = location
        self._token = token
        self._repo = f"/repos/{quote(location.owner, safe='')}/{quote(location.repo, safe='')}"

    def call(
        self,
        method: str,
        path: str,
        payload: Any = None,
        *,
        accept: tuple[int, ...] = (200,),
        query: Mapping[str, str] | None = None,
    ) -> tuple[int, Any]:
        location = self._location
        url = f"https://{location.api_host}{location.api_prefix}{self._repo}{path}"
        if query:
            url += "?" + urlencode(query)
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "athena-executor",
        }
        body = None
        if payload is not None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
        response = self._http.request(method, url, body=body, headers=headers)
        if response.status not in accept:
            raise ForgeError(f"{method} {path.split('?')[0][:80]} answered {response.status}")
        if not response.data:
            return response.status, None
        try:
            return response.status, json.loads(response.data)
        except ValueError:
            raise ForgeError(f"{method} {path[:80]} answered with malformed JSON") from None

    def default_branch(self) -> str:
        _, repo = self.call("GET", "")
        branch = repo.get("default_branch") if isinstance(repo, dict) else None
        return _branch(branch, "the default branch")

    def commit(self, sha: str) -> dict[str, Any] | None:
        status, commit = self.call("GET", f"/git/commits/{sha}", accept=(200, 404, 422))
        if status != 200 or not isinstance(commit, dict):
            return None
        return commit

    def file_sha(self, path: str, ref: str) -> str | None:
        status, meta = self.call(
            "GET", f"/contents/{quote(path, safe='/')}", accept=(200, 404), query={"ref": ref}
        )
        if status == 404:
            return None
        if not isinstance(meta, dict) or meta.get("type") != "file":
            raise ForgeError(f"{path} is not a file at the base commit")
        return str(meta.get("sha") or "")

    def blob(self, sha: str) -> bytes:
        _, blob = self.call("GET", f"/git/blobs/{sha}")
        if not isinstance(blob, dict) or blob.get("encoding") != "base64":
            raise ForgeError("a blob came back without base64 content")
        try:
            return base64.b64decode(str(blob.get("content") or "").replace("\n", ""), validate=True)
        except (ValueError, binascii.Error):
            raise ForgeError("a blob came back with malformed content") from None

    def create_blob(self, data: bytes) -> str:
        _, blob = self.call(
            "POST",
            "/git/blobs",
            {"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"},
            accept=(201,),
        )
        return str(blob.get("sha") or "") if isinstance(blob, dict) else ""

    def create_tree(self, base_tree: str, entries: list[dict[str, Any]]) -> str:
        _, tree = self.call(
            "POST", "/git/trees", {"base_tree": base_tree, "tree": entries}, accept=(201,)
        )
        return str(tree.get("sha") or "") if isinstance(tree, dict) else ""

    def create_commit(self, message: str, tree: str, parent: str) -> str:
        _, commit = self.call(
            "POST",
            "/git/commits",
            {"message": message, "tree": tree, "parents": [parent]},
            accept=(201,),
        )
        return str(commit.get("sha") or "") if isinstance(commit, dict) else ""

    def ref(self, branch: str) -> str | None:
        status, ref = self.call(
            "GET", f"/git/ref/heads/{quote(branch, safe='/')}", accept=(200, 404)
        )
        if status == 404 or not isinstance(ref, dict):
            return None
        target = ref.get("object") or {}
        if ref.get("ref") != f"refs/heads/{branch}" or target.get("type") != "commit":
            return None
        return str(target.get("sha") or "") or None

    def create_ref(self, branch: str, sha: str) -> bool:
        status, _ = self.call(
            "POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha}, accept=(201, 422)
        )
        return status == 201

    def delete_ref(self, branch: str) -> None:
        self.call("DELETE", f"/git/refs/heads/{quote(branch, safe='/')}", accept=(204, 404, 422))

    def open_pulls(self, branch: str) -> list[dict[str, Any]]:
        _, pulls = self.call(
            "GET",
            "/pulls",
            query={
                "state": "open",
                "head": f"{self._location.owner}:{branch}",
                "per_page": "100",
            },
        )
        if not isinstance(pulls, list):
            raise ForgeError("the pull request list is malformed")
        return [
            p for p in pulls if isinstance(p, dict) and (p.get("head") or {}).get("ref") == branch
        ]

    def create_pull(self, *, title: str, branch: str, base: str, body: str) -> dict[str, Any]:
        _, pull = self.call(
            "POST",
            "/pulls",
            {
                "title": title,
                "head": branch,
                "base": base,
                "body": body,
                "maintainer_can_modify": False,
            },
            accept=(201,),
        )
        if not isinstance(pull, dict):
            raise ForgeError("the new pull request is malformed")
        return pull

    def close_pull(self, number: int) -> None:
        self.call("PATCH", f"/pulls/{int(number)}", {"state": "closed"})


@dataclass(frozen=True)
class Prepared:
    base: str
    tree: str
    message: str


class OpenPullRequest(Action):
    name = ACTION
    reversible = True

    def __init__(
        self,
        *,
        forge_hosts: str | Mapping[str, str] = "github.com=github",
        http_factory: HttpFactory | None = None,
        timeout: float = 20.0,
    ) -> None:
        self._hosts = (
            parse_forge_hosts(forge_hosts) if isinstance(forge_hosts, str) else dict(forge_hosts)
        )
        self._http_factory = http_factory or (
            lambda hosts, proxy: ProxiedHttps(hosts, proxy, timeout=timeout)
        )

    def _checked(self, request: ActionRequest) -> tuple[dict[str, Any], ForgeLocation]:
        parameters = check_parameters(request.parameters)
        location = locate(request.target, self._hosts)
        if location.kind != GITHUB:
            raise ValueError("the executor opens pull requests on GitHub forges only")
        if location.api_host not in parameters["egress"]:
            raise ValueError(f"{location.api_host} is not in the grant's egress list")
        if parameters["credentials"] != [credential_name(location.host)]:
            raise ValueError(f"the grant must name the {credential_name(location.host)} credential")
        return parameters, location

    def plan(self, request: ActionRequest) -> dict[str, str]:
        parameters, _ = self._checked(request)
        parse_diff(parameters["diff"])
        return pull_request_plan(
            repository=request.target,
            branch=parameters["branch"],
            diff_sha256=parameters["diff_sha256"],
        )

    def _client(self, request: ActionRequest) -> tuple[GitHub, dict[str, Any]]:
        parameters, location = self._checked(request)
        context = request.context
        if context is None or not context.active:
            raise ForgeError("the forge is reached only while a grant is applying")
        http = self._http_factory(frozenset({location.api_host}), context.egress_proxy_url())
        unexpected = http.allowed_hosts - set(parameters["egress"])
        if unexpected:
            raise ValueError("the egress client allows hosts the grant does not")
        secret = context.credential(credential_name(location.host)).reveal()
        try:
            token = secret.decode("utf-8").strip()
        except UnicodeDecodeError:
            raise ForgeError("the forge credential is not text") from None
        if not token or any(ch in token for ch in "\r\n\0 \t"):
            raise ForgeError("the forge credential is malformed")
        return GitHub(http, location, token), parameters

    def _prepare(self, forge: GitHub, parameters: dict[str, Any], plan: Any) -> Prepared:
        base_commit = parameters["base_commit"]
        commit = forge.commit(base_commit)
        if commit is None:
            raise ForgeError("the base commit does not exist on the forge")
        base_tree = str((commit.get("tree") or {}).get("sha") or "")
        patches = parse_diff(parameters["diff"])
        entries = [self._entry(forge, patch, base_commit) for patch in patches]
        tree = forge.create_tree(base_tree, entries)
        if not tree:
            raise ForgeError("the forge did not return a tree")
        base = parameters["base"] or forge.default_branch()
        message = f"{parameters['title']}\n\n{MARKER}: {sha256_hex(plan)}\n"
        return Prepared(base=base, tree=tree, message=message)

    @staticmethod
    def _entry(forge: GitHub, patch: FilePatch, base_commit: str) -> dict[str, Any]:
        current = forge.file_sha(patch.path, base_commit)
        if patch.created:
            if current is not None:
                raise ForgeError(f"{patch.path} already exists at the base commit")
            original = b""
        else:
            if current != patch.old_sha:
                raise ForgeError(f"{patch.path} at the base commit is not the diffed file")
            original = forge.blob(patch.old_sha)
            if git_blob_sha(original) != patch.old_sha:
                raise ForgeError(f"{patch.path} came back with the wrong content")
        updated = apply_patch(original, patch)
        if patch.deleted:
            return {"path": patch.path, "mode": patch.old_mode, "type": "blob", "sha": None}
        if forge.create_blob(updated) != patch.new_sha:
            raise ForgeError(f"the forge stored {patch.path} under another blob id")
        return {"path": patch.path, "mode": patch.new_mode, "type": "blob", "sha": patch.new_sha}

    @staticmethod
    def _owned(forge: GitHub, sha: str | None, prepared: Prepared, base_commit: str) -> bool:
        if not sha:
            return False
        commit = forge.commit(sha)
        if commit is None:
            return False
        parents = [str((p or {}).get("sha")) for p in commit.get("parents") or []]
        return (
            str((commit.get("tree") or {}).get("sha")) == prepared.tree
            and parents == [base_commit]
            and str(commit.get("message") or "").rstrip("\n") == prepared.message.rstrip("\n")
        )

    def apply(self, request: ActionRequest, plan: Any) -> dict[str, Any]:
        forge, parameters = self._client(request)
        branch, base_commit = parameters["branch"], parameters["base_commit"]
        prepared = self._prepare(forge, parameters, plan)

        head = forge.ref(branch)
        if head is not None and not self._owned(forge, head, prepared, base_commit):
            raise BranchTaken(f"{branch} already exists with other content")
        if head is None:
            head = forge.create_commit(prepared.message, prepared.tree, base_commit)
            if not head:
                raise ForgeError("the forge did not return a commit")
            if not forge.create_ref(branch, head):
                existing = forge.ref(branch)
                if not self._owned(forge, existing, prepared, base_commit):
                    raise BranchTaken(f"{branch} was created with other content")
                head = existing

        pulls = forge.open_pulls(branch)
        ours = [p for p in pulls if (p.get("head") or {}).get("sha") == head]
        if pulls and not ours:
            raise BranchTaken(f"an open pull request from {branch} has another head")
        pull = (
            ours[0]
            if ours
            else forge.create_pull(
                title=parameters["title"],
                branch=branch,
                base=prepared.base,
                body=parameters["body"],
            )
        )
        return {
            "branch": branch,
            "commit": head,
            "tree": prepared.tree,
            "base": prepared.base,
            "number": pull.get("number"),
            "url": pull.get("html_url"),
        }

    def verify(self, request: ActionRequest, plan: Any, applied: Any) -> bool:
        forge, parameters = self._client(request)
        branch, base_commit = parameters["branch"], parameters["base_commit"]
        prepared = self._prepare(forge, parameters, plan)
        if isinstance(applied, dict) and applied.get("tree") != prepared.tree:
            return False
        head = forge.ref(branch)
        if not self._owned(forge, head, prepared, base_commit):
            return False
        for pull in forge.open_pulls(branch):
            if (pull.get("head") or {}).get("sha") == head and (pull.get("base") or {}).get(
                "ref"
            ) == prepared.base:
                return True
        return False

    def rollback(self, request: ActionRequest, plan: Any, applied: Any) -> None:
        forge, parameters = self._client(request)
        branch, base_commit = parameters["branch"], parameters["base_commit"]
        prepared = self._prepare(forge, parameters, plan)
        head = forge.ref(branch)
        if head is None or not self._owned(forge, head, prepared, base_commit):
            return
        for pull in forge.open_pulls(branch):
            if (pull.get("head") or {}).get("sha") == head and isinstance(pull.get("number"), int):
                forge.close_pull(pull["number"])
        forge.delete_ref(branch)
