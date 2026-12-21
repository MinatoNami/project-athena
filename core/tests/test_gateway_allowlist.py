"""Static check of the deploy/gateway examples.

Parses the nginx and Caddy configs and replays each server's routing rules for the
paths that matter: the five agent paths reach core at their literal path with
their one method, and every other /api/v1 path, including encoded and
dot-segment variants, never does. test_gateway_containers.py runs the same
expectations against real nginx and Caddy.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

import pytest

from tests.gateway_support import (
    AGENT_ROUTES,
    DASHBOARD_PATHS,
    GATEWAY_DIR,
    NORMALISES_TO_AGENT_PATH,
    REFUSED_PATHS,
)

CORE_UPSTREAM = "api:8000"
WEB_UPSTREAM = "web:3000"
MAX_AGENT_BODY = 32 * 1024 * 1024


@dataclass
class Directive:
    name: str
    args: list[str]
    block: list[Directive] | None = None

    def find(self, name: str) -> list[Directive]:
        return [d for d in self.block or [] if d.name == name]


@dataclass(frozen=True)
class Route:
    target: str  # "core", "web" or "refused"
    upstream_path: str | None = None
    methods: frozenset[str] | None = None  # None: any method


@dataclass
class Parsed:
    directives: list[Directive] = field(default_factory=list)


def normalise(raw: str) -> str:
    """What nginx and Caddy match on: decoded, dot segments resolved, slashes merged."""
    decoded = unquote(raw.split("?", 1)[0])
    trailing = decoded.endswith("/") or decoded.endswith("/.") or decoded.endswith("/..")
    cleaned = posixpath.normpath(re.sub("/+", "/", decoded))
    if cleaned.startswith("//"):
        cleaned = "/" + cleaned.lstrip("/")
    if trailing and cleaned != "/":
        cleaned += "/"
    return cleaned


# --- nginx -------------------------------------------------------------------------

NGINX_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[{};]|[^\s{};"]+')


def parse_nginx(text: str) -> list[Directive]:
    tokens = NGINX_TOKEN.findall(re.sub(r"#[^\n]*", "", text))
    position = 0

    def block() -> list[Directive]:
        nonlocal position
        out: list[Directive] = []
        words: list[str] = []
        while position < len(tokens):
            piece = tokens[position]
            position += 1
            if piece == ";":
                out.append(Directive(words[0], words[1:]))
                words = []
            elif piece == "{":
                out.append(Directive(words[0], words[1:], block()))
                words = []
            elif piece == "}":
                assert not words, f"dangling tokens {words}"
                return out
            else:
                words.append(piece.strip('"'))
        assert not words, f"dangling tokens {words}"
        return out

    return block()


def nginx_tls_server() -> tuple[Directive, list[Directive]]:
    tree = parse_nginx((GATEWAY_DIR / "nginx.conf").read_text())
    include = parse_nginx((GATEWAY_DIR / "athena-core-headers.inc").read_text())
    servers = [d for d in tree if d.name == "server"]
    tls = [s for s in servers if any("ssl" in d.args for d in s.find("listen"))]
    assert len(tls) == 1
    return tls[0], include


def nginx_route(server: Directive, raw_path: str) -> Route:
    uri = normalise(raw_path)
    locations = server.find("location")
    exact = [loc for loc in locations if loc.args[0] == "=" and loc.args[1] == uri]
    if exact:
        chosen = exact[0]
    else:
        prefixes = [
            (loc.args[-1], loc)
            for loc in locations
            if loc.args[0] != "=" and uri.startswith(loc.args[-1])
        ]
        assert prefixes, f"no location for {uri}"
        chosen = max(prefixes, key=lambda pair: len(pair[0]))[1]

    if chosen.find("return"):
        assert chosen.find("return")[0].args == ["404"]
        return Route("refused")
    methods = None
    if limits := chosen.find("limit_except"):
        methods = frozenset(limits[0].args)
        assert limits[0].block is not None
        assert [(d.name, d.args) for d in limits[0].block] == [("deny", ["all"])]
        if "GET" in methods:
            methods |= {"HEAD"}
    (proxy,) = chosen.find("proxy_pass")
    target = proxy.args[0]
    if target.startswith("http://athena_core"):
        path = target.removeprefix("http://athena_core")
        return Route("core", path or uri, methods)
    assert target == "http://athena_web", target
    return Route("web", uri, methods)


def test_nginx_has_no_regex_locations_that_could_shadow_the_allowlist() -> None:
    server, _ = nginx_tls_server()
    for location in server.find("location"):
        assert location.args[0] in ("=", "^~") or len(location.args) == 1, location.args


def test_nginx_upstreams_are_core_and_dashboard() -> None:
    tree = parse_nginx((GATEWAY_DIR / "nginx.conf").read_text())
    upstreams = {d.args[0]: d.find("server")[0].args[0] for d in tree if d.name == "upstream"}
    assert upstreams == {"athena_core": CORE_UPSTREAM, "athena_web": WEB_UPSTREAM}


@pytest.mark.parametrize(("path", "method"), sorted(AGENT_ROUTES.items()))
def test_nginx_routes_each_agent_path_to_core_with_only_its_method(path, method) -> None:
    server, include = nginx_tls_server()
    route = nginx_route(server, path)
    assert route == Route("core", path, route.methods)
    assert method in route.methods
    assert route.methods - {method, "HEAD"} == set()

    location = next(loc for loc in server.find("location") if loc.args == ["=", path])
    (included,) = location.find("include")
    assert included.args == ["/etc/nginx/conf.d/athena-core-headers.inc"]


@pytest.mark.parametrize("path", REFUSED_PATHS)
def test_nginx_refuses_every_other_core_path(path) -> None:
    server, _ = nginx_tls_server()
    assert nginx_route(server, path).target == "refused"


@pytest.mark.parametrize(("raw", "literal"), sorted(NORMALISES_TO_AGENT_PATH.items()))
def test_nginx_sends_core_only_the_literal_agent_path(raw, literal) -> None:
    server, _ = nginx_tls_server()
    assert nginx_route(server, raw) == Route("core", literal, nginx_route(server, literal).methods)


@pytest.mark.parametrize("path", DASHBOARD_PATHS)
def test_nginx_sends_everything_else_to_the_dashboard(path) -> None:
    server, _ = nginx_tls_server()
    assert nginx_route(server, path).target == "web"


def test_nginx_streams_signed_bodies_and_overwrites_the_client_address() -> None:
    server, include = nginx_tls_server()
    settings = {d.name: d.args for d in server.block or [] if d.block is None}
    assert settings["proxy_request_buffering"] == ["off"]
    assert settings["proxy_buffering"] == ["off"]
    assert settings["client_max_body_size"] == ["32m"]
    assert 32 * 1024 * 1024 >= MAX_AGENT_BODY
    headers = {d.args[0].lower(): d.args[1:] for d in include if d.name == "proxy_set_header"}
    assert headers["x-athena-client-ip"] == ["$remote_addr"]
    assert headers["x-forwarded-for"] == [""]
    for location in server.find("location"):
        names = {d.name for d in location.block or []}
        assert not names & {"gzip", "sub_filter", "rewrite", "proxy_set_body"}, location.args


# --- Caddy -------------------------------------------------------------------------


def parse_caddy(text: str) -> list[Directive]:
    lines = [re.sub(r"(^|\s)#.*$", "", line).strip() for line in text.splitlines()]
    tokens: list[list[str]] = [line.split() for line in lines if line]
    position = 0

    def block() -> list[Directive]:
        nonlocal position
        out: list[Directive] = []
        while position < len(tokens):
            words = tokens[position]
            position += 1
            if words == ["}"]:
                return out
            if words[-1] == "{":
                out.append(Directive(words[0], words[1:-1], block()))
            else:
                out.append(Directive(words[0], words[1:]))
        return out

    return block()


def caddy_site() -> tuple[Directive, dict[str, Directive]]:
    tree = parse_caddy((GATEWAY_DIR / "Caddyfile").read_text())
    snippets = {d.name.strip("()"): d for d in tree if d.name.startswith("(")}
    sites = [d for d in tree if not d.name.startswith("(")]
    assert len(sites) == 1
    assert sites[0].name == "{$ATHENA_GATEWAY_SITE}"
    return sites[0], snippets


def caddy_path_matches(pattern: str, path: str) -> bool:
    pattern, path = pattern.lower(), path.lower()
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def caddy_handles(site: Directive) -> list[Directive]:
    """Caddy's order for sibling handle blocks: named matchers in file order, then
    path matchers most specific first, then the bare handle."""
    handles = site.find("handle")
    named = [h for h in handles if h.args and h.args[0].startswith("@")]
    pathed = [h for h in handles if h.args and h.args[0].startswith("/")]
    bare = [h for h in handles if not h.args]
    pathed.sort(key=lambda h: (-len(h.args[0].rstrip("*")), h.args[0].endswith("*")))
    assert len(named) + len(pathed) + len(bare) == len(handles)
    return named + pathed + bare


def caddy_route(site: Directive, snippets: dict[str, Directive], raw: str, method: str) -> Route:
    path = normalise(raw)
    matchers = {d.name: d for d in site.block or [] if d.name.startswith("@")}
    for handle in caddy_handles(site):
        methods = None
        if handle.args and handle.args[0].startswith("@"):
            matcher = matchers[handle.args[0]]
            assert {d.name for d in matcher.block or []} == {"method", "path"}
            (paths,) = [d.args for d in matcher.find("path")]
            (allowed,) = [d.args for d in matcher.find("method")]
            if not any(caddy_path_matches(p, path) for p in paths):
                continue
            if method not in allowed:
                continue
            methods = frozenset(allowed)
        elif handle.args and not caddy_path_matches(handle.args[0], path):
            continue

        body = handle.block or []
        names = [d.name for d in body]
        if names == ["respond"]:
            assert body[0].args == ["404"]
            return Route("refused")
        if names == ["rewrite", "import"]:
            assert body[0].args[0] == "*"
            snippet = snippets[body[1].args[0]]
            (proxy,) = snippet.find("reverse_proxy")
            assert proxy.args == [CORE_UPSTREAM]
            return Route("core", body[0].args[1], methods)
        (proxy,) = handle.find("reverse_proxy")
        assert proxy.args == [WEB_UPSTREAM]
        return Route("web", path)
    raise AssertionError(f"no handle for {method} {raw}")


@pytest.mark.parametrize(("path", "method"), sorted(AGENT_ROUTES.items()))
def test_caddy_routes_each_agent_path_to_core_with_only_its_method(path, method) -> None:
    site, snippets = caddy_site()
    assert caddy_route(site, snippets, path, method) == Route("core", path, frozenset({method}))
    for other in {"GET", "POST", "PUT", "DELETE", "PATCH"} - {method}:
        assert caddy_route(site, snippets, path, other).target == "refused"


@pytest.mark.parametrize("path", REFUSED_PATHS)
@pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
def test_caddy_refuses_every_other_core_path(path, method) -> None:
    site, snippets = caddy_site()
    assert caddy_route(site, snippets, path, method).target == "refused"


@pytest.mark.parametrize(("raw", "literal"), sorted(NORMALISES_TO_AGENT_PATH.items()))
def test_caddy_sends_core_only_the_literal_agent_path(raw, literal) -> None:
    site, snippets = caddy_site()
    method = AGENT_ROUTES[literal]
    assert caddy_route(site, snippets, raw, method).upstream_path == literal


@pytest.mark.parametrize("path", DASHBOARD_PATHS)
def test_caddy_sends_everything_else_to_the_dashboard(path) -> None:
    site, snippets = caddy_site()
    assert caddy_route(site, snippets, path, "GET").target == "web"


def test_caddy_streams_signed_bodies_and_overwrites_the_client_address() -> None:
    site, snippets = caddy_site()
    (limits,) = site.find("request_body")
    assert [(d.name, d.args) for d in limits.block or []] == [("max_size", ["32MiB"])]
    (proxy,) = snippets["athena_core"].find("reverse_proxy")
    ups = [d.args for d in proxy.block or [] if d.name == "header_up"]
    assert ["X-Athena-Client-IP", "{remote_host}"] in ups
    assert ["-X-Forwarded-For"] in ups
    text = (GATEWAY_DIR / "Caddyfile").read_text()
    for forbidden in ("request_buffers", "encode", "handle_path", "uri strip_prefix"):
        assert not re.search(rf"^\s*{forbidden}\b", text, re.MULTILINE), forbidden


def test_normalise_models_the_servers() -> None:
    assert normalise("/api/v1/nodes/tasks/../../findings") == "/api/v1/findings"
    assert normalise("/api/v1//findings") == "/api/v1/findings"
    assert normalise("/api/v1/%66indings") == "/api/v1/findings"
    assert normalise("/api/v1/") == "/api/v1/"
    assert normalise("/api/v1/findings/..%2Fnodes/tasks") == "/api/v1/nodes/tasks"
