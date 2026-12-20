from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlencode

import structlog

from athena.config import Settings, _read_secret_file, get_settings
from athena.inventory.identity import IdentityError, normalise_repository_url
from athena.notify.transport import DeliveryError, EgressRefused, StdlibTransport, Transport
from athena.remediation.dedupe import ForgeReader, ForgeUnavailable, OpenPullRequest
from athena.supplychain.forge import PullRequest, WorkflowRun

log = structlog.get_logger(__name__)

GITHUB = "github"
GITLAB = "gitlab"
PUBLIC_GITHUB = "github.com"
PER_PAGE = 100
MAX_REPLY_BYTES = 4 * 1024 * 1024
ACCEPT = {GITHUB: "application/vnd.github+json", GITLAB: "application/json"}
GITLAB_PIPELINE = ".gitlab-ci.yml"

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")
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

    def _get(self, location: ForgeRepository, path: str, query: dict[str, str]) -> Any:
        url = f"https://{location.api_host}{location.api_prefix}{path}?{urlencode(query)}"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json"
            if location.kind == GITHUB
            else "application/json",
            "User-Agent": "athena-forge-reader",
        }
        if location.kind == GITHUB:
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        try:
            reply = self._transport.exchange(
                method="GET", host=location.api_host, url=url, body=None, headers=headers
            )
        except (EgressRefused, DeliveryError) as exc:
            raise ForgeUnavailable(f"{location.api_host}: {exc}") from None
        if reply.status != 200:
            raise ForgeUnavailable(f"{location.api_host} answered {reply.status}")
        if not reply.data:
            raise ForgeUnavailable(f"{location.api_host} sent an empty or oversized reply")
        try:
            return json.loads(reply.data)
        except ValueError:
            raise ForgeUnavailable(f"{location.api_host} sent malformed JSON") from None

    def _pages(
        self,
        location: ForgeRepository,
        path: str,
        query: dict[str, str],
        *,
        what: str = "open pull requests",
        envelope: str | None = None,
    ) -> list[Any]:
        items: list[Any] = []
        for page in range(1, self._max_pages + 1):
            batch = self._get(
                location, path, {**query, "per_page": str(PER_PAGE), "page": str(page)}
            )
            if envelope is not None:
                batch = batch.get(envelope) if isinstance(batch, dict) else None
            if not isinstance(batch, list):
                raise ForgeUnavailable(f"{location.api_host} sent a list that is not a list")
            items.extend(batch)
            if len(batch) < PER_PAGE:
                return items
        raise ForgeUnavailable(
            f"more than {self._max_pages * PER_PAGE} {what}; the list is incomplete"
        )

    def _locate(self, repository: str) -> ForgeRepository:
        try:
            return locate(repository, self._hosts)
        except ValueError as exc:
            raise ForgeUnavailable(str(exc)) from None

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
        owner, repo = location.path.split("/")
        path = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/pulls"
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
                    )
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                raise ForgeUnavailable("a pull request in the list is malformed") from None
        return found

    def _gitlab(self, location: ForgeRepository) -> list[OpenPullRequest]:
        path = f"/projects/{quote(location.path, safe='')}/merge_requests"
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
                    )
                )
            except (KeyError, TypeError, ValueError, AttributeError):
                raise ForgeUnavailable("a merge request in the list is malformed") from None
        return found


def forge_reader_from_settings(settings: Settings | None = None) -> ForgeReader | None:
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
