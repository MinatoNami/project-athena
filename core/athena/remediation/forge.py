from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlencode

import structlog

from athena.config import Settings, _read_secret_file, get_settings
from athena.inventory.identity import IdentityError, normalise_repository_url
from athena.notify.transport import DeliveryError, EgressRefused, Reply, StdlibTransport, Transport
from athena.remediation.dedupe import ForgeUnavailable, OpenPullRequest
from athena.remediation.upgrade import DIRECTORY, FILE, LINK
from athena.supplychain.forge import PullRequest, WorkflowRun

log = structlog.get_logger(__name__)

GITHUB = "github"
GITLAB = "gitlab"
PUBLIC_GITHUB = "github.com"
PER_PAGE = 100
OPEN = "open"
CLOSED = "closed"
MERGED = "merged"
MAX_REPLY_BYTES = 4 * 1024 * 1024
ACCEPT = {GITHUB: "application/vnd.github+json", GITLAB: "application/json"}
GITLAB_PIPELINE = ".gitlab-ci.yml"

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
_COMMIT = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SEGMENT = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


@dataclass(frozen=True)
class ForgeRepository:
    kind: str
    host: str
    api_host: str
    api_prefix: str
    path: str

    @property
    def owner(self) -> str:
        return self.path.split("/", 1)[0]


@dataclass(frozen=True)
class PullRequestStatus:
    """What the forge says now about one pull or merge request."""

    number: int
    url: str
    state: str
    head_branch: str
    base_branch: str
    merge_commit: str | None = None
    merged_at: datetime | None = None

    @property
    def merged(self) -> bool:
        return self.state == MERGED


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


def locate(repository: str, hosts: Mapping[str, str]) -> ForgeRepository:
    host, _, path = repository.partition("/")
    host = host.lower()
    segments = path.split("/") if path else []
    if not _HOST.match(host) or len(segments) < 2:
        raise ValueError(f"{repository!r} is not host/owner/repository")
    for segment in segments:
        if segment in (".", "..") or not _SEGMENT.match(segment):
            raise ValueError(f"{repository!r} is not host/owner/repository")
    kind = hosts.get(host)
    if kind is None:
        raise ValueError(f"{host} is not a configured forge")
    if kind == GITHUB:
        if len(segments) != 2:
            raise ValueError(f"{repository!r} is not a GitHub owner/repository")
        if host == PUBLIC_GITHUB:
            return ForgeRepository(kind, host, "api.github.com", "", path)
        return ForgeRepository(kind, host, host, "/api/v3", path)
    return ForgeRepository(kind, host, host, "/api/v4", path)


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def repository_on_forge(url: str, settings: Settings | None = None) -> str | None:
    settings = settings or get_settings()
    try:
        repository = normalise_repository_url(url)
        locate(repository, parse_forge_hosts(settings.forge_hosts))
    except (IdentityError, ValueError):
        return None
    return repository


def credential_name(host: str) -> str:
    return f"forge.{host.lower()}"


@dataclass(frozen=True)
class GrantScope:
    egress: tuple[str, ...]
    credentials: tuple[str, ...]


def grant_scope(repository: str, settings: Settings | None = None) -> GrantScope:
    settings = settings or get_settings()
    location = locate(repository, parse_forge_hosts(settings.forge_hosts))
    return GrantScope(egress=(location.api_host,), credentials=(credential_name(location.host),))


class ForgeClient:
    def __init__(
        self,
        hosts: Mapping[str, str],
        token: str,
        *,
        transport: Transport | None = None,
        max_pages: int = 10,
    ) -> None:
        self._hosts = dict(hosts)
        self._token = token
        self._transport = transport or StdlibTransport(max_reply_bytes=MAX_REPLY_BYTES)
        self._max_pages = max_pages

    def open_pull_requests(self, repository: str) -> list[OpenPullRequest]:
        location = self._locate(repository)
        if location.kind == GITHUB:
            return self._github(location)
        return self._gitlab(location)

    def default_branch(self, repository: str) -> str:
        location = self._locate(repository)
        path = (
            self._github_repo(location)
            if location.kind == GITHUB
            else self._gitlab_project(location)
        )
        found = self._get(location, path, {})
        branch = found.get("default_branch") if isinstance(found, dict) else None
        if not isinstance(branch, str) or not branch:
            raise ForgeUnavailable("the forge names no default branch")
        return branch

    def read_file(self, repository: str, commit: str, path: str) -> str | None:
        """One file as it is at `commit`, or None when that commit does not have it."""
        if not _COMMIT.match(commit):
            raise ForgeUnavailable("a file can only be read at a full commit id")
        location = self._locate(repository)
        if location.kind == GITHUB:
            url = f"{self._github_repo(location)}/contents/{quote(path, safe='/')}"
            accept = "application/vnd.github.raw+json"
        else:
            project = self._gitlab_project(location)
            url = f"{project}/repository/files/{quote(path, safe='')}/raw"
            accept = "text/plain"
        reply = self._fetch(location, url, {"ref": commit}, accept=accept)
        if reply.status == 404:
            return None
        try:
            return self._body(location, reply).decode("utf-8")
        except UnicodeDecodeError:
            raise ForgeUnavailable(f"{path} is not UTF-8 text") from None

    def path_kind(self, repository: str, commit: str, path: str) -> str | None:
        """Whether `path` is a DIRECTORY, a FILE or a LINK at `commit`; None when it is missing."""
        if not _COMMIT.match(commit):
            raise ForgeUnavailable("a path can only be looked up at a full commit id")
        location = self._locate(repository)
        if location.kind == GITHUB:
            return self._github_kind(location, commit, path)
        return self._gitlab_kind(location, commit, path)

    def _github_kind(self, location: ForgeRepository, commit: str, path: str) -> str | None:
        # The listing of the parent would not do: it shows links as files and stops at 1000 entries.
        url = f"{self._github_repo(location)}/contents/{quote(path, safe='/')}"
        reply = self._fetch(location, url, {"ref": commit})
        if reply.status == 404:
            return None
        found = self._json(location, reply)
        if isinstance(found, list):
            return DIRECTORY
        kinds = {"dir": DIRECTORY, "file": FILE, "symlink": LINK, "submodule": LINK}
        kind = kinds.get(str(found.get("type"))) if isinstance(found, dict) else None
        if kind is None:
            raise ForgeUnavailable(f"the forge does not say what {path} is")
        return kind

    def _gitlab_kind(self, location: ForgeRepository, commit: str, path: str) -> str | None:
        # Asked about the path itself, GitLab answers 404 for a missing one and for a link alike.
        parent, _, name = path.rpartition("/")
        query = {"ref": commit, **({"path": parent} if parent else {})}
        url = f"{self._gitlab_project(location)}/repository/tree"
        entry = None
        for entry in self._pages(location, url, query, what=f"entries beside {path}"):
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise ForgeUnavailable("an entry in the directory listing is malformed")
            if entry["name"] != name:
                continue
            if entry.get("type") == "tree":
                return DIRECTORY
            if entry.get("type") == "blob" and str(entry.get("mode")).startswith("100"):
                return FILE
            return LINK
        if entry is None:
            raise ForgeUnavailable(f"the forge lists nothing beside {path}")
        return None

    def pull_request(self, repository: str, number: int) -> PullRequestStatus:
        location = self._locate(repository)
        try:
            if location.kind == GITHUB:
                return self._github_pull(location, int(number))
            return self._gitlab_merge(location, int(number))
        except (KeyError, TypeError, ValueError, AttributeError):
            raise ForgeUnavailable("the pull request is malformed") from None

    def contains(self, repository: str, ancestor: str, commit: str) -> bool:
        """Whether `commit` is `ancestor` or was built on top of it."""
        if not _COMMIT.match(ancestor) or not _COMMIT.match(commit):
            raise ForgeUnavailable("only full commit ids can be compared")
        if ancestor == commit:
            return True
        location = self._locate(repository)
        if location.kind == GITHUB:
            compared = self._get(
                location, f"{self._github_repo(location)}/compare/{ancestor}...{commit}",
                {"per_page": "1"},
            )
            status = compared.get("status") if isinstance(compared, dict) else None
            if status not in ("ahead", "behind", "diverged", "identical"):
                raise ForgeUnavailable("the comparison is malformed")
            return status in ("ahead", "identical")
        base = self._get(
            location,
            f"{self._gitlab_project(location)}/repository/merge_base",
            [("refs[]", ancestor), ("refs[]", commit)],
        )
        if not isinstance(base, dict) or not _COMMIT.match(str(base.get("id"))):
            raise ForgeUnavailable("the comparison is malformed")
        return base["id"] == ancestor

    def _locate(self, repository: str) -> ForgeRepository:
        try:
            return locate(repository, self._hosts)
        except ValueError as exc:
            raise ForgeUnavailable(str(exc)) from None

    @staticmethod
    def _github_repo(location: ForgeRepository) -> str:
        owner, repo = location.path.split("/")
        return f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"

    @staticmethod
    def _gitlab_project(location: ForgeRepository) -> str:
        return f"/projects/{quote(location.path, safe='')}"

    def _github_pull(self, location: ForgeRepository, number: int) -> PullRequestStatus:
        item = self._get(location, f"{self._github_repo(location)}/pulls/{number}", {})
        merged = item["merged"] is True
        return self._status(
            item,
            number=int(item["number"]),
            wanted=number,
            url=str(item.get("html_url") or ""),
            state=MERGED if merged else (OPEN if item["state"] == "open" else CLOSED),
            head=str(item["head"]["ref"]),
            base=str(item["base"]["ref"]),
            commits=(item.get("merge_commit_sha"),),
        )

    def _gitlab_merge(self, location: ForgeRepository, number: int) -> PullRequestStatus:
        item = self._get(
            location, f"{self._gitlab_project(location)}/merge_requests/{number}", {}
        )
        state = {"merged": MERGED, "closed": CLOSED}.get(item["state"], OPEN)
        return self._status(
            item,
            number=int(item["iid"]),
            wanted=number,
            url=str(item.get("web_url") or ""),
            state=state,
            head=str(item["source_branch"]),
            base=str(item["target_branch"]),
            # A fast-forward merge has no merge commit: the head itself lands on the target.
            commits=(item.get("merge_commit_sha"), item.get("squash_commit_sha"), item.get("sha")),
        )

    @staticmethod
    def _status(
        item: dict[str, Any],
        *,
        number: int,
        wanted: int,
        url: str,
        state: str,
        head: str,
        base: str,
        commits: tuple[Any, ...],
    ) -> PullRequestStatus:
        if number != wanted:
            raise ForgeUnavailable("the forge answered about another pull request")
        if state != MERGED:
            return PullRequestStatus(number, url, state, head, base)
        commit = next((str(c) for c in commits if c), "")
        if not _COMMIT.match(commit):
            raise ForgeUnavailable("the merged pull request names no merge commit")
        merged_at = datetime.fromisoformat(str(item["merged_at"]))
        if merged_at.tzinfo is None:
            raise ForgeUnavailable("the merge time has no time zone")
        return PullRequestStatus(number, url, state, head, base, commit, merged_at)

    def _get(
        self,
        location: ForgeRepository,
        path: str,
        query: Mapping[str, str] | Sequence[tuple[str, str]],
    ) -> Any:
        return self._json(location, self._fetch(location, path, query))

    @classmethod
    def _json(cls, location: ForgeRepository, reply: Reply) -> Any:
        body = cls._body(location, reply)
        try:
            return json.loads(body)
        except ValueError:
            raise ForgeUnavailable(f"{location.api_host} sent malformed JSON") from None

    @staticmethod
    def _body(location: ForgeRepository, reply: Reply) -> bytes:
        if reply.status != 200:
            raise ForgeUnavailable(f"{location.api_host} answered {reply.status}")
        if not reply.data:
            raise ForgeUnavailable(f"{location.api_host} sent an empty or oversized reply")
        return reply.data

    def _fetch(
        self,
        location: ForgeRepository,
        path: str,
        query: Mapping[str, str] | Sequence[tuple[str, str]],
        *,
        accept: str | None = None,
    ) -> Reply:
        url = f"https://{location.api_host}{location.api_prefix}{path}"
        if query:
            url += f"?{urlencode(query)}"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": accept or ACCEPT[location.kind],
            "User-Agent": "athena-forge-reader",
        }
        if location.kind == GITHUB:
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        try:
            return self._transport.exchange(
                method="GET", host=location.api_host, url=url, body=None, headers=headers
            )
        except (EgressRefused, DeliveryError) as exc:
            raise ForgeUnavailable(f"{location.api_host}: {exc}") from None

    def _pages(
        self,
        location: ForgeRepository,
        path: str,
        query: dict[str, str],
        *,
        what: str = "open pull requests",
        envelope: str | None = None,
    ) -> Iterator[Any]:
        for page in range(1, self._max_pages + 1):
            batch = self._get(
                location, path, {**query, "per_page": str(PER_PAGE), "page": str(page)}
            )
            if envelope is not None:
                batch = batch.get(envelope) if isinstance(batch, dict) else None
            if not isinstance(batch, list):
                raise ForgeUnavailable(f"{location.api_host} sent a list that is not a list")
            yield from batch
            if len(batch) < PER_PAGE:
                return
        raise ForgeUnavailable(
            f"more than {self._max_pages * PER_PAGE} {what}; the list is incomplete"
        )

    def workflow_runs(self, repository: str) -> list[WorkflowRun]:
        location = self._locate(repository)
        if location.kind == GITHUB:
            owner, repo = location.path.split("/")
            path = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/actions/runs"
            listed = self._pages(location, path, {}, what="workflow runs", envelope="workflow_runs")
        else:
            path = f"/projects/{quote(location.path, safe='')}/pipelines"
            listed = self._pages(location, path, {}, what="pipelines")
        runs = []
        for item in listed:
            try:
                if location.kind == GITHUB:
                    workflow = str(item.get("path") or item["workflow_id"])
                    number, run_id = int(item["run_number"]), str(item["id"])
                else:
                    workflow = GITLAB_PIPELINE
                    number, run_id = int(item["iid"]), str(item["id"])
                runs.append(
                    WorkflowRun(
                        workflow=workflow,
                        run_number=number,
                        run_id=run_id,
                        created_at=_when(item.get("created_at")),
                    )
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                raise ForgeUnavailable("a workflow run in the list is malformed") from None
        return runs

    def pull_requests(self, repository: str) -> list[PullRequest]:
        location = self._locate(repository)
        if location.kind == GITHUB:
            owner, repo = location.path.split("/")
            path = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/pulls"
            query = {"state": "all", "sort": "created", "direction": "desc"}
        else:
            path = f"/projects/{quote(location.path, safe='')}/merge_requests"
            query = {"state": "all", "order_by": "created_at", "sort": "desc"}
        found = []
        for item in self._pages(location, path, query, what="pull requests"):
            try:
                if location.kind == GITHUB:
                    number, ref = int(item["number"]), str(item["head"]["ref"])
                    author = (item.get("user") or {}).get("login")
                    state = "merged" if item.get("merged_at") else str(item["state"])
                else:
                    number, ref = int(item["iid"]), str(item["source_branch"])
                    author = (item.get("author") or {}).get("username")
                    state = str(item["state"])
                found.append(
                    PullRequest(
                        number=number,
                        title=str(item["title"]),
                        head_ref=ref,
                        state=state,
                        author=str(author) if author else None,
                        created_at=_when(item.get("created_at")),
                    )
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                raise ForgeUnavailable("a pull request in the list is malformed") from None
        return found

    def _github(self, location: ForgeRepository) -> list[OpenPullRequest]:
        path = f"{self._github_repo(location)}/pulls"
        found = []
        for item in self._pages(location, path, {"state": "open"}):
            try:
                head = item["head"]
                ref = str(head["ref"])
                source = ((head.get("repo") or {}).get("full_name") or "").lower()
                branch = (
                    ref if source == location.path.lower() else str(head.get("label") or f":{ref}")
                )
                found.append(
                    OpenPullRequest(
                        number=int(item["number"]),
                        title=str(item["title"]),
                        head_branch=branch,
                        url=str(item.get("html_url") or ""),
                        author=str((item.get("user") or {}).get("login") or ""),
                        base_branch=str(item["base"]["ref"]),
                        head_commit=str(head["sha"]),
                    )
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                raise ForgeUnavailable("a pull request in the list is malformed") from None
        return found

    def _gitlab(self, location: ForgeRepository) -> list[OpenPullRequest]:
        path = f"{self._gitlab_project(location)}/merge_requests"
        found = []
        for item in self._pages(location, path, {"state": "opened"}):
            try:
                ref = str(item["source_branch"])
                fork = item.get("source_project_id") != item.get("target_project_id")
                found.append(
                    OpenPullRequest(
                        number=int(item["iid"]),
                        title=str(item["title"]),
                        head_branch=f"fork:{ref}" if fork else ref,
                        url=str(item.get("web_url") or ""),
                        author=str((item.get("author") or {}).get("username") or ""),
                        base_branch=str(item["target_branch"]),
                        # GitLab leaves this empty while a merge request is being prepared.
                        head_commit=str(item.get("sha") or ""),
                    )
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                raise ForgeUnavailable("a merge request in the list is malformed") from None
        return found


def forge_reader_from_settings(settings: Settings | None = None) -> ForgeClient | None:
    settings = settings or get_settings()
    token = _read_secret_file(settings.forge_read_token_file)
    if not token:
        return None
    try:
        hosts = parse_forge_hosts(settings.forge_hosts)
    except ValueError as exc:
        log.warning("forge.hosts_invalid", error=str(exc))
        return None
    return ForgeClient(
        hosts,
        token,
        transport=StdlibTransport(
            max_reply_bytes=MAX_REPLY_BYTES, timeout=settings.forge_timeout_seconds
        ),
        max_pages=settings.forge_max_pages,
    )
