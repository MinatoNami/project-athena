from __future__ import annotations

import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from athena.notify.transport import StdlibTransport
from athena.remediation import forge as forge_module
from athena.remediation.dedupe import ForgeUnavailable, OpenPullRequest, candidates
from athena.remediation.forge import (
    ForgeClient,
    credential_name,
    forge_reader_from_settings,
    grant_scope,
    locate,
    parse_forge_hosts,
)
from athena.remediation.upgrade import DIRECTORY, FILE, LINK, Upgrade

TOKEN = "read-only-token"  # noqa: S105
PUBLIC = "140.82.112.6"
HEAD = "c" * 40
HOSTS = parse_forge_hosts("github.com=github,gitlab.example.com=gitlab")


class FakeForge:
    def __init__(self) -> None:
        self.routes: dict[str, Any] = {}
        self.status = 200
        self.seen: list[tuple[str, str, dict[str, str], str | None]] = []
        self.connected: list[tuple[str, str]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

            def do_GET(self) -> None:
                parts = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                fake.seen.append(
                    (self.headers.get("Host"), parts.path, query, self.headers.get("Authorization"))
                )
                page = int(query.get("page", "1"))
                items = fake.routes.get(parts.path)
                if fake.status != 200 or items is None:
                    body, status = b'{"message": "no"}', fake.status if fake.status != 200 else 404
                else:
                    if isinstance(items, list):
                        items = items[(page - 1) * 100 : page * 100]
                    raw = isinstance(items, bytes)
                    body, status = items if raw else json.dumps(items).encode(), 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def transport(self, resolved: str = PUBLIC) -> StdlibTransport:
        port = self.server.server_address[1]

        def connector(address: str, host: str, _port: int, timeout: float):
            self.connected.append((address, host))
            return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

        return StdlibTransport(
            resolver=lambda h, p: [resolved],
            connector=connector,
            max_reply_bytes=forge_module.MAX_REPLY_BYTES,
            timeout=5,
        )


@pytest.fixture
def fake():
    server = FakeForge()
    yield server
    server.close()


def github_pull(number: int, title: str, ref: str, repo: str = "acme/app") -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "html_url": f"https://github.com/acme/app/pull/{number}",
        "user": {"login": "renovate[bot]"},
        "head": {
            "ref": ref,
            "label": f"{repo.split('/')[0]}:{ref}",
            "sha": HEAD,
            "repo": {"full_name": repo},
        },
        "base": {"ref": "main"},
    }


def test_github_open_pull_requests_are_read_across_pages(fake):
    pulls = [github_pull(n, f"chore: thing {n}", f"b{n}") for n in range(1, 151)]
    pulls.append(github_pull(200, "Update dependency lodash to v4.17.21", "renovate/lodash-4.x"))
    pulls.append(github_pull(201, "fork change", "main", repo="someone/app"))
    fake.routes["/repos/acme/app/pulls"] = pulls
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport())

    found = client.open_pull_requests("github.com/acme/app")

    assert len(found) == 152
    assert [q["page"] for _, _, q, _ in fake.seen] == ["1", "2"]
    assert all(q["state"] == "open" and q["per_page"] == "100" for _, _, q, _ in fake.seen)
    assert {auth for *_, auth in fake.seen} == {f"Bearer {TOKEN}"}
    assert fake.connected[0] == (PUBLIC, "api.github.com")
    assert found[-1].head_branch == "someone:main"
    [match] = candidates(
        found,
        upgrade=Upgrade("npm", "lodash", "4.17.20", "4.17.21"),
        branch="athena/x",
        base="main",
    )
    assert match.pull_request.number == 200
    assert (match.pull_request.base_branch, match.pull_request.head_commit) == ("main", HEAD)


def test_gitlab_merge_requests_are_read_for_nested_groups(fake):
    fake.routes["/api/v4/projects/group%2Fsub%2Fapp/merge_requests"] = [
        {
            "iid": 7,
            "title": "Update dependency requests to v2.32.4",
            "source_branch": "renovate/requests",
            "target_branch": "main",
            "sha": HEAD,
            "web_url": "https://gitlab.example.com/group/sub/app/-/merge_requests/7",
            "author": {"username": "renovate"},
            "source_project_id": 3,
            "target_project_id": 3,
        },
        {
            "iid": 8,
            "title": "fork",
            "source_branch": "athena/pypi/requests-2.32.4",
            "target_branch": "dev",
            "sha": None,
            "source_project_id": 9,
            "target_project_id": 3,
        },
    ]
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport())
    found = client.open_pull_requests("gitlab.example.com/group/sub/app")
    assert found == [
        OpenPullRequest(
            7,
            "Update dependency requests to v2.32.4",
            "renovate/requests",
            url="https://gitlab.example.com/group/sub/app/-/merge_requests/7",
            author="renovate",
            base_branch="main",
            head_commit=HEAD,
        ),
        OpenPullRequest(8, "fork", "fork:athena/pypi/requests-2.32.4", base_branch="dev"),
    ]
    assert fake.seen[0][2]["state"] == "opened"


@pytest.mark.parametrize("status", [401, 403, 404, 500])
def test_a_failing_forge_is_unavailable_not_clean(fake, status):
    fake.status = status
    fake.routes["/repos/acme/app/pulls"] = []
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport())
    with pytest.raises(ForgeUnavailable, match=str(status)):
        client.open_pull_requests("github.com/acme/app")


def test_too_many_pages_is_incomplete(fake):
    fake.routes["/repos/acme/app/pulls"] = [github_pull(n, "t", f"b{n}") for n in range(300)]
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport(), max_pages=2)
    with pytest.raises(ForgeUnavailable, match="incomplete"):
        client.open_pull_requests("github.com/acme/app")


def test_a_malformed_pull_request_makes_the_list_unavailable(fake):
    fake.routes["/repos/acme/app/pulls"] = [{"number": 1}]
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport())
    with pytest.raises(ForgeUnavailable, match="malformed"):
        client.open_pull_requests("github.com/acme/app")


def test_a_forge_resolving_to_a_private_address_is_refused(fake):
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport(resolved="10.0.0.7"))
    with pytest.raises(ForgeUnavailable, match="private"):
        client.open_pull_requests("github.com/acme/app")
    assert fake.connected == []


def test_unknown_hosts_and_shapes_are_unavailable(fake):
    client = ForgeClient(HOSTS, TOKEN, transport=fake.transport())
    for repository in ("bitbucket.org/acme/app", "github.com/acme", "github.com/a/b/c", "x"):
        with pytest.raises(ForgeUnavailable):
            client.open_pull_requests(repository)
    assert fake.connected == []


def test_locations_and_grant_scope(monkeypatch):
    assert locate("github.com/acme/app", HOSTS).api_host == "api.github.com"
    enterprise = locate("ghe.example.com/a/b", parse_forge_hosts("ghe.example.com=github"))
    assert (enterprise.api_host, enterprise.api_prefix) == ("ghe.example.com", "/api/v3")
    assert credential_name("GitHub.com") == "forge.github.com"
    with pytest.raises(ValueError):
        parse_forge_hosts("github.com")

    from athena.config import Settings

    scope = grant_scope("github.com/acme/app", Settings())
    assert scope.egress == ("api.github.com",)
    assert scope.credentials == ("forge.github.com",)
    gitlab = grant_scope("gitlab.com/group/sub/app", Settings())
    assert gitlab.egress == ("gitlab.com",)
    assert gitlab.credentials == ("forge.gitlab.com",)
    with pytest.raises(ValueError, match="not a configured forge"):
        grant_scope("bitbucket.org/acme/app", Settings())


def test_the_reader_is_built_only_with_a_read_token(tmp_path):
    from athena.config import Settings

    assert forge_reader_from_settings(Settings(forge_read_token_file=None)) is None
    assert forge_reader_from_settings(Settings(forge_read_token_file=str(tmp_path / "x"))) is None
    token = tmp_path / "forge_read_token"
    token.write_text("read-only\n")
    reader = forge_reader_from_settings(Settings(forge_read_token_file=str(token)))
    assert isinstance(reader, ForgeClient)
    assert (
        forge_reader_from_settings(
            Settings(forge_read_token_file=str(token), forge_hosts="nonsense")
        )
        is None
    )


def test_the_patch_job_uses_the_configured_reader(monkeypatch, tmp_path):
    from athena import config
    from athena.workers import patch_jobs

    token = tmp_path / "forge_read_token"
    token.write_text("read-only\n")
    monkeypatch.setattr(config, "_settings", config.Settings(forge_read_token_file=str(token)))
    assert isinstance(patch_jobs.forge_reader(), ForgeClient)
    monkeypatch.setattr(config, "_settings", config.Settings(forge_read_token_file=None))
    assert patch_jobs.forge_reader() is None


MERGE, LATER = "a" * 40, "b" * 40


def _reader(fake) -> ForgeClient:
    return ForgeClient(HOSTS, TOKEN, transport=fake.transport())


def _github_pull(**override):
    return {
        "number": 7,
        "state": "open",
        "merged": False,
        "merged_at": None,
        # GitHub fills this with a test merge while the pull request is open.
        "merge_commit_sha": MERGE,
        "html_url": "https://github.com/acme/app/pull/7",
        "head": {"ref": "athena/npm/x"},
        "base": {"ref": "main"},
        **override,
    }


def test_a_github_pull_request_is_merged_only_when_the_forge_says_so(fake):
    path = "/repos/acme/app/pulls/7"
    client = _reader(fake)

    fake.routes[path] = _github_pull()
    found = client.pull_request("github.com/acme/app", 7)
    assert (found.state, found.merge_commit, found.merged) == ("open", None, False)

    fake.routes[path] = _github_pull(state="closed")
    assert client.pull_request("github.com/acme/app", 7).state == "closed"

    merged = {"state": "closed", "merged": True, "merged_at": "2026-12-21T12:00:00Z"}
    fake.routes[path] = _github_pull(**merged)
    found = client.pull_request("github.com/acme/app", 7)
    assert (found.merged, found.merge_commit, found.base_branch) == (True, MERGE, "main")
    assert found.merged_at.isoformat() == "2026-12-21T12:00:00+00:00"

    for broken in ({"merge_commit_sha": None}, {"number": 8}, {"merged_at": None}, {"head": None}):
        fake.routes[path] = _github_pull(**{**merged, **broken})
        with pytest.raises(ForgeUnavailable):
            client.pull_request("github.com/acme/app", 7)


@pytest.mark.parametrize(
    ("commits", "expected"),
    [
        ({"merge_commit_sha": MERGE, "sha": LATER}, MERGE),
        ({"merge_commit_sha": None, "squash_commit_sha": MERGE, "sha": LATER}, MERGE),
        ({"merge_commit_sha": None, "squash_commit_sha": None, "sha": LATER}, LATER),
    ],
)
def test_a_gitlab_merge_request_names_the_commit_that_landed(fake, commits, expected):
    fake.routes["/api/v4/projects/group%2Fapp/merge_requests/7"] = {
        "iid": 7,
        "state": "merged",
        "merged_at": "2026-12-21T12:00:00.000Z",
        "source_branch": "athena/npm/x",
        "target_branch": "main",
        **commits,
    }
    found = _reader(fake).pull_request("gitlab.example.com/group/app", 7)
    assert (found.merged, found.merge_commit) == (True, expected)


@pytest.mark.parametrize(
    ("status", "contained"),
    [("ahead", True), ("identical", True), ("behind", False), ("diverged", False)],
)
def test_github_ancestry_comes_from_the_comparison(fake, status, contained):
    fake.routes[f"/repos/acme/app/compare/{MERGE}...{LATER}"] = {"status": status}
    assert _reader(fake).contains("github.com/acme/app", MERGE, LATER) is contained


@pytest.mark.parametrize(("base", "contained"), [(MERGE, True), ("c" * 40, False)])
def test_gitlab_ancestry_comes_from_the_merge_base(fake, base, contained):
    fake.routes["/api/v4/projects/group%2Fapp/repository/merge_base"] = {"id": base}
    client = _reader(fake)
    assert client.contains("gitlab.example.com/group/app", MERGE, LATER) is contained


def test_ancestry_needs_full_commits_and_a_readable_forge(fake):
    client = _reader(fake)
    assert client.contains("github.com/acme/app", MERGE, MERGE) is True
    assert fake.seen == []
    with pytest.raises(ForgeUnavailable, match="full commit"):
        client.contains("github.com/acme/app", MERGE, "abc1234")
    with pytest.raises(ForgeUnavailable, match="answered 404"):
        client.contains("github.com/acme/app", MERGE, LATER)


@pytest.mark.parametrize(
    ("repository", "route"),
    [
        ("github.com/acme/app", "/repos/acme/app/contents/apps/one/package.json"),
        (
            "gitlab.example.com/group/app",
            "/api/v4/projects/group%2Fapp/repository/files/apps%2Fone%2Fpackage.json/raw",
        ),
    ],
)
def test_a_file_is_read_at_one_commit(fake, repository, route):
    client = _reader(fake)
    assert client.read_file(repository, HEAD, "apps/one/package.json") is None
    fake.routes[route] = b'{"name": "one"}'
    assert client.read_file(repository, HEAD, "apps/one/package.json") == '{"name": "one"}'
    assert fake.seen[-1][2] == {"ref": HEAD}

    fake.routes[route] = b"\xff\xfe"
    with pytest.raises(ForgeUnavailable, match="UTF-8"):
        client.read_file(repository, HEAD, "apps/one/package.json")
    fake.status = 403
    with pytest.raises(ForgeUnavailable, match="403"):
        client.read_file(repository, HEAD, "apps/one/package.json")
    with pytest.raises(ForgeUnavailable, match="full commit"):
        client.read_file(repository, "", "apps/one/package.json")


GITHUB_VENDOR = "/repos/acme/app/contents/svc/api/vendor"
GITLAB_TREE = "/api/v4/projects/group%2Fapp/repository/tree"


@pytest.mark.parametrize(
    ("answer", "kind"),
    [
        ([{"name": "example.com", "type": "dir"}], DIRECTORY),
        ([], DIRECTORY),
        ({"name": "vendor", "type": "file"}, FILE),
        ({"name": "vendor", "type": "symlink", "target": "../lib"}, LINK),
        ({"name": "vendor", "type": "submodule"}, LINK),
        (None, None),
    ],
)
def test_github_says_what_a_path_is_at_one_commit(fake, answer, kind):
    fake.routes[GITHUB_VENDOR] = answer
    assert _reader(fake).path_kind("github.com/acme/app", HEAD, "svc/api/vendor") == kind
    assert [(path, query) for _, path, query, _ in fake.seen] == [(GITHUB_VENDOR, {"ref": HEAD})]


def _entry(name, type_="blob", mode="100644"):
    return {"name": name, "type": type_, "mode": mode}


@pytest.mark.parametrize(
    ("entry", "kind"),
    [
        (_entry("vendor", "tree", "040000"), DIRECTORY),
        (_entry("vendor"), FILE),
        (_entry("vendor", mode="120000"), LINK),
        (_entry("vendor", "commit", "160000"), LINK),
        (_entry("vendored", "tree", "040000"), None),
    ],
)
def test_gitlab_says_what_a_path_is_from_its_parent(fake, entry, kind):
    client = _reader(fake)
    fake.routes[GITLAB_TREE] = [_entry(f"f{n}") for n in range(120)] + [entry]
    assert client.path_kind("gitlab.example.com/group/app", HEAD, "svc/api/vendor") == kind
    assert [query["page"] for _, _, query, _ in fake.seen] == ["1", "2"]
    assert {(query["ref"], query["path"]) for _, _, query, _ in fake.seen} == {(HEAD, "svc/api")}
    assert client.path_kind("gitlab.example.com/group/app", HEAD, "vendor") == kind
    assert "path" not in fake.seen[-1][2]


def test_a_failed_or_cut_off_lookup_never_means_that_the_path_is_missing(fake):
    client = _reader(fake)
    gitlab, github = "gitlab.example.com/group/app", "github.com/acme/app"
    with pytest.raises(ForgeUnavailable, match="answered 404"):
        client.path_kind(gitlab, HEAD, "vendor")
    for listing, reason in (
        ([], "lists nothing"),
        ({"message": "no"}, "not a list"),
        ([{"type": "tree"}], "malformed"),
        ([_entry(f"f{n}") for n in range(1001)], "incomplete"),
    ):
        fake.routes[GITLAB_TREE] = listing
        with pytest.raises(ForgeUnavailable, match=reason):
            client.path_kind(gitlab, HEAD, "vendor")
    fake.routes[GITHUB_VENDOR] = {"message": "no"}
    with pytest.raises(ForgeUnavailable, match="does not say"):
        client.path_kind(github, HEAD, "svc/api/vendor")
    fake.status = 502
    for repository in (gitlab, github):
        with pytest.raises(ForgeUnavailable, match="502"):
            client.path_kind(repository, HEAD, "svc/api/vendor")
        with pytest.raises(ForgeUnavailable, match="full commit"):
            client.path_kind(repository, "main", "svc/api/vendor")


def test_the_default_branch_is_read_from_the_repository(fake):
    client = _reader(fake)
    fake.routes["/repos/acme/app"] = {"default_branch": "trunk"}
    fake.routes["/api/v4/projects/group%2Fapp"] = {"default_branch": None}
    assert client.default_branch("github.com/acme/app") == "trunk"
    with pytest.raises(ForgeUnavailable, match="default branch"):
        client.default_branch("gitlab.example.com/group/app")
