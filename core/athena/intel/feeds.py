from __future__ import annotations

import csv
import gzip
import io
import json
import re
import tempfile
import zipfile
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from athena.intel import csaf, eol, nvd

log = structlog.get_logger(__name__)

USER_AGENT = "athena/0.1 (self-hosted security agent)"
TIMEOUT = httpx.Timeout(60.0, connect=15.0)

OSV_ECOSYSTEM_ZIP = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

DEFAULT_ECOSYSTEMS = ["PyPI", "npm", "Go", "Debian", "Ubuntu", "Alpine"]


class FeedError(RuntimeError):
    pass


def _client(timeout: float | None = None) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(timeout, connect=15.0) if timeout else TIMEOUT,
        headers={"User-Agent": USER_AGENT},
        follow_redirects=True,
    )


def http_client(timeout: float | None = None) -> httpx.Client:
    return _client(timeout)


def fetch_osv_ecosystem(
    ecosystem: str, *, limit: int | None = None, timeout: float = 1800.0
) -> Iterator[dict[str, Any]]:
    url = OSV_ECOSYSTEM_ZIP.format(ecosystem=ecosystem)
    log.info("intel.fetch", source="osv", ecosystem=ecosystem)

    with tempfile.NamedTemporaryFile(suffix=".zip") as spool:
        try:
            with _client(timeout) as client, client.stream("GET", url) as response:
                response.raise_for_status()
                for chunk in response.iter_bytes(chunk_size=1 << 20):
                    spool.write(chunk)
        except httpx.HTTPError as exc:
            raise FeedError(f"OSV {ecosystem}: {exc}") from exc

        spool.flush()
        size_mb = round(spool.tell() / (1 << 20), 1)
        log.info("intel.fetched", source="osv", ecosystem=ecosystem, size_mb=size_mb)

        with zipfile.ZipFile(spool.name) as archive:
            names = [n for n in archive.namelist() if n.endswith(".json")]
            if limit:
                names = names[:limit]
            for name in names:
                try:
                    yield json.loads(archive.read(name))
                except (json.JSONDecodeError, KeyError, zipfile.BadZipFile):
                    continue


def fetch_kev() -> list[dict[str, Any]]:
    try:
        with _client() as client:
            response = client.get(KEV_URL)
            response.raise_for_status()
            return response.json().get("vulnerabilities") or []
    except (httpx.HTTPError, ValueError) as exc:
        raise FeedError(f"KEV: {exc}") from exc


def fetch_epss() -> tuple[dict[str, tuple[float, float]], dict[str, str]]:
    try:
        with _client() as client:
            response = client.get(EPSS_URL)
            response.raise_for_status()
            raw = gzip.decompress(response.content).decode("utf-8", "replace")
    except (httpx.HTTPError, OSError) as exc:
        raise FeedError(f"EPSS: {exc}") from exc
    return parse_epss_csv(raw)


def parse_epss_csv(raw: str) -> tuple[dict[str, tuple[float, float]], dict[str, str]]:
    scores: dict[str, tuple[float, float]] = {}
    meta: dict[str, str] = {}
    for row in csv.reader(io.StringIO(raw)):
        if not row:
            continue
        if row[0].startswith("#"):
            for cell in row:
                key, sep, value = cell.lstrip("#").partition(":")
                if sep and key.strip():
                    meta[key.strip()] = value.strip()
            continue
        if row[0] == "cve":
            continue
        try:
            scores[row[0]] = (float(row[1]), float(row[2]))
        except (IndexError, ValueError):
            continue
    return scores, meta


VULNRICHMENT_URL = (
    "https://raw.githubusercontent.com/cisagov/vulnrichment/develop/{year}/{bucket}xxx/{cve}.json"
)
_CVE = re.compile(r"^CVE-(\d{4})-(\d{4,19})$")


def vulnrichment_url(cve: str) -> str | None:
    match = _CVE.match(cve or "")
    if not match:
        return None
    year, number = match.group(1), int(match.group(2))
    return VULNRICHMENT_URL.format(year=year, bucket=number // 1000, cve=cve)


def fetch_vulnrichment(client: httpx.Client, cve: str) -> dict[str, Any] | None:
    url = vulnrichment_url(cve)
    if url is None:
        return None
    try:
        response = client.get(url)
    except httpx.HTTPError as exc:
        raise FeedError(f"Vulnrichment {cve}: {exc}") from exc
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise FeedError(f"Vulnrichment {cve}: HTTP {response.status_code}")
    try:
        return response.json()
    except ValueError as exc:
        raise FeedError(f"Vulnrichment {cve}: not JSON") from exc


CISA_ADP = "CISA-ADP"
_SSVC_KEYS = {
    "exploitation": "exploitation",
    "automatable": "automatable",
    "technical impact": "technical_impact",
    "technicalimpact": "technical_impact",
}


def parse_vulnrichment(record: dict[str, Any]) -> dict[str, Any] | None:
    containers = (record.get("containers") or {}).get("adp") or []
    for container in containers:
        provider = (container.get("providerMetadata") or {}).get("shortName")
        if provider != CISA_ADP:
            continue
        for metric in container.get("metrics") or []:
            other = metric.get("other") or {}
            if (other.get("type") or "").lower() != "ssvc":
                continue
            content = other.get("content") or {}
            out: dict[str, Any] = {}
            for option in content.get("options") or []:
                if not isinstance(option, dict):
                    continue
                for key, value in option.items():
                    name = _SSVC_KEYS.get(str(key).strip().lower())
                    if name and isinstance(value, str):
                        out[name] = value.strip().lower()
            if not out:
                continue
            out["timestamp"] = content.get("timestamp")
            out["version"] = content.get("version")
            out["role"] = content.get("role")
            return out
    return None


def feed_age(last_success: datetime | None) -> float | None:
    if last_success is None:
        return None
    return (datetime.now(UTC) - last_success).total_seconds()


CSAF_WELL_KNOWN = "https://{domain}/.well-known/csaf/provider-metadata.json"
CSAF_SECURITY_TXT = "https://{domain}/.well-known/security.txt"
CSAF_DNS = "https://csaf.data.security.{domain}"
CSAF_MAX_DOCUMENT_BYTES = 32 << 20
ROLIE_MAX_PAGES = 100
CSAF_MAX_REDIRECTS = 10
# How httpx words the only error it gives for a Location it cannot parse.
INVALID_LOCATION = "Invalid URL in location header"


class DocumentError(FeedError):
    """One document is missing or unusable, which says nothing about the rest of the provider."""


class DocumentMissing(DocumentError):
    """The server confirmed that there is no such file (404 or 410)."""


class NoAnswer(FeedError):
    """The request got no usable HTTP response, such as a timeout or a refused connection."""


class IntegrityFileUnavailable(FeedError):
    """A hash, signature or key could not be fetched, so whether it is published is unknown."""

    def __init__(self, message: str, *, no_answer: bool = False) -> None:
        super().__init__(message)
        self.no_answer = no_answer


class RedirectRefused(FeedError):
    """A redirect led somewhere a CSAF request must not go, or nowhere. It was not followed."""


def _csaf_checked(response: httpx.Response, url: str) -> httpx.Response:
    if response.status_code != 200:
        kind = DocumentMissing if response.status_code in (404, 410) else FeedError
        raise kind(f"CSAF {url}: HTTP {response.status_code}")
    if len(response.content) > CSAF_MAX_DOCUMENT_BYTES:
        raise DocumentError(f"CSAF {url}: larger than {CSAF_MAX_DOCUMENT_BYTES} bytes")
    return response


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return url.scheme, url.host, url.port


def _site(url: httpx.URL) -> str:
    """The origin only, so a target whose path changes every time gives the same reason."""
    return f"{url.scheme}://{url.host}" + (f":{url.port}" if url.port is not None else "")


def _page_key(url: httpx.URL) -> str:
    return str(url.copy_with(fragment=None))


def _csaf_follow(
    client: httpx.Client,
    url: str,
    *,
    origin: httpx.URL | None = None,
    seen: set[str] | None = None,
) -> tuple[httpx.Response, set[str]]:
    """Fetch a CSAF URL, and every URL visited on the way. All CSAF requests go through here.

    Redirects are followed by hand, so each hop is checked before it is requested: it must be
    https, on `origin` when one is given, and not visited before when `seen` is given.
    """
    visited: set[str] = set()
    try:
        target = httpx.URL(url)
        for _ in range(CSAF_MAX_REDIRECTS + 1):
            if target.scheme != "https" or not target.host:
                raise RedirectRefused(f"CSAF {url}: refusing a non-https URL at {_site(target)}")
            if origin is not None and _origin(target) != _origin(origin):
                raise RedirectRefused(f"CSAF {url}: refusing another origin, {_site(target)}")
            if seen is not None and _page_key(target) in seen | visited:
                raise FeedError(f"CSAF {url}: {str(target)!r} was already read")
            visited.add(_page_key(target))
            response = client.get(target, follow_redirects=False)
            if response.next_request is None:
                if response.is_redirect:
                    raise RedirectRefused(f"CSAF {url}: HTTP {response.status_code} leads nowhere")
                return _csaf_checked(response, str(target)), visited
            target = response.next_request.url
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        if str(exc).startswith(INVALID_LOCATION):
            raise RedirectRefused(f"CSAF {url}: redirect to an invalid URL") from exc
        raise NoAnswer(f"CSAF {url}: {exc}") from exc
    raise RedirectRefused(f"CSAF {url}: more than {CSAF_MAX_REDIRECTS} redirects")


def csaf_json_object(raw: bytes, url: str) -> dict[str, Any]:
    try:
        body = json.loads(raw)
    except ValueError as exc:
        raise DocumentError(f"CSAF {url}: not JSON") from exc
    if not isinstance(body, dict):
        raise DocumentError(f"CSAF {url}: not a JSON object")
    return body


def csaf_metadata_candidates(client: httpx.Client, provider: str) -> Iterator[str]:
    value = provider.strip()
    if "://" in value:
        yield value
        return
    domain = value.strip("/").lower()
    try:
        yield from csaf.security_txt_urls(
            _csaf_follow(client, CSAF_SECURITY_TXT.format(domain=domain))[0].text
        )
    except FeedError:
        pass
    yield CSAF_WELL_KNOWN.format(domain=domain)
    yield CSAF_DNS.format(domain=domain)


def discover_csaf_provider(client: httpx.Client, provider: str) -> tuple[str, dict[str, Any]]:
    """The provider's metadata. It may redirect to another host, but only over https."""
    errors = []
    for url in csaf_metadata_candidates(client, provider):
        try:
            metadata = csaf_json_object(_csaf_follow(client, url)[0].content, url)
        except FeedError as exc:
            errors.append(str(exc))
            continue
        if isinstance(metadata.get("distributions"), list):
            return url, metadata
        errors.append(f"CSAF {url}: no distributions")
    raise FeedError(f"CSAF provider {provider}: " + "; ".join(errors[:3]))


def csaf_document_index(
    client: httpx.Client, metadata: dict[str, Any]
) -> list[csaf.IndexEntry]:
    return csaf_document_listing(client, metadata)[0]


def csaf_document_listing(
    client: httpx.Client, metadata: dict[str, Any]
) -> tuple[list[csaf.IndexEntry], bool]:
    """The merged index, and whether every row of every listing was understood.

    A listing that redirects to another origin is not read. The others still are.
    """
    entries: list[csaf.IndexEntry] = []
    complete = csaf.distributions_understood(metadata)
    for directory in csaf.directory_urls(metadata):
        base = directory if directory.endswith("/") else directory + "/"
        url = base + "changes.csv"
        try:
            response, _ = _csaf_follow(client, url, origin=_https_url(url))
        except RedirectRefused as exc:
            log.warning("intel.csaf_listing_refused", listing=url, error=str(exc))
            complete = False
            continue
        found, ok = csaf.changes_listing(response.text, base)
        entries += found
        complete = complete and ok
    for feed_url in csaf.public_rolie_feeds(metadata):
        try:
            found, ok = rolie_feed_listing(client, feed_url)
        except RedirectRefused as exc:
            log.warning("intel.csaf_listing_refused", listing=feed_url, error=str(exc))
            complete = False
            continue
        entries += found
        complete = complete and ok
    return csaf.merge_index(entries), complete


def _https_url(url: str) -> httpx.URL:
    try:
        parsed = httpx.URL(url)
    except httpx.InvalidURL as exc:
        raise DocumentError(f"CSAF {url!r}: {exc}") from exc
    if parsed.scheme != "https" or not parsed.host:
        raise FeedError(f"CSAF: refusing a non-https URL {url!r}")
    return parsed


def _next_page_url(links: list[Any], page_url: httpx.URL) -> str:
    if len(links) != 1 or not isinstance(links[0], str) or not links[0].strip():
        raise FeedError(f"CSAF {page_url}: unusable next link")
    try:
        return str(page_url.join(links[0].strip()))
    except httpx.InvalidURL as exc:
        raise FeedError(f"CSAF {page_url}: unusable next link: {exc}") from exc


def rolie_feed_listing(
    client: httpx.Client, feed_url: str
) -> tuple[list[csaf.IndexEntry], bool]:
    """Every page of a ROLIE feed, and whether the walk reached the end and understood it all.

    Every page, the first included, must stay on the feed's own origin through any redirect. A
    first page that cannot be fetched raises. A later one ends the walk, and what was read before
    it is kept. No request is conditional, so an unchanged page never hides a later one.
    """
    origin = _https_url(feed_url)
    response, seen = _csaf_follow(client, feed_url, origin=origin)
    page = csaf_json_object(response.content, feed_url)
    entries, complete = csaf.rolie_page(page, str(response.url))
    pages = 1
    while links := csaf.next_page_links(page):
        try:
            if pages >= ROLIE_MAX_PAGES:
                raise FeedError(f"CSAF {feed_url}: more than {ROLIE_MAX_PAGES} pages")
            following = _next_page_url(links, response.url)
            response, visited = _csaf_follow(client, following, origin=origin, seen=seen)
            page = csaf_json_object(response.content, following)
        except FeedError as exc:
            log.warning("intel.rolie_incomplete", feed=feed_url, pages=pages, error=str(exc))
            return entries, False
        seen |= visited
        pages += 1
        found, understood = csaf.rolie_page(page, str(response.url))
        entries += [replace(entry, later_page=True) for entry in found]
        complete = complete and understood
    return entries, complete


def fetch_csaf_raw(client: httpx.Client, url: str) -> bytes:
    """A listed document. It may redirect only within the origin of its listed URL."""
    return _csaf_follow(client, url, origin=_https_url(url))[0].content


def fetch_csaf_companion(client: httpx.Client, url: str) -> bytes | None:
    """A hash or signature file, or None when the server confirms there is none.

    It may redirect only within its own origin. Anything else raises, because it does not show
    that the file is absent: `RedirectRefused` or `DocumentError` when what was published cannot
    be used, and `IntegrityFileUnavailable` when it could not be fetched.
    """
    return _csaf_optional(client, url, origin=True)


def fetch_csaf_key(client: httpx.Client, url: str) -> bytes | None:
    """A provider key, which may be on any host but only over https. See the companion rules.

    None means only that the server has no such file. The metadata still says there is one.
    """
    return _csaf_optional(client, url, origin=False)


def _csaf_optional(client: httpx.Client, url: str, *, origin: bool) -> bytes | None:
    try:
        within = _https_url(url) if origin else None
        content = _csaf_follow(client, url, origin=within)[0].content
    except DocumentMissing:
        return None
    except (RedirectRefused, DocumentError):
        raise
    except FeedError as exc:
        raise IntegrityFileUnavailable(str(exc), no_answer=isinstance(exc, NoAnswer)) from exc
    if not content.strip():
        raise DocumentError(f"CSAF {url}: empty")
    return content


def fetch_eol_product(client: httpx.Client, product: str) -> dict[str, Any]:
    if not eol.PRODUCT_NAME.match(product):
        raise FeedError(f"endoflife.date: refusing product name {product!r}")
    url = eol.API_URL.format(product=product)
    try:
        response = client.get(url)
    except httpx.HTTPError as exc:
        raise FeedError(f"endoflife.date {product}: {exc}") from exc
    if response.status_code != 200:
        raise FeedError(f"endoflife.date {product}: HTTP {response.status_code}")
    try:
        body = response.json()
    except ValueError as exc:
        raise FeedError(f"endoflife.date {product}: not JSON") from exc
    if not isinstance(body, dict):
        raise FeedError(f"endoflife.date {product}: not a JSON object")
    return body


NVD_CVES_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DELAY_WITHOUT_KEY = 6.0
NVD_DELAY_WITH_KEY = 0.6
NVD_RETRY_STATUSES = (403, 429, 503)


class NvdClient:
    def __init__(
        self,
        client: httpx.Client,
        *,
        api_key: str | None = None,
        url: str = NVD_CVES_URL,
        sleep: Any = None,
        clock: Any = None,
        retries: int = 2,
    ) -> None:
        import time

        self.client = client
        self.api_key = api_key or None
        self.url = url
        self.sleep = sleep or time.sleep
        self.clock = clock or time.monotonic
        self.retries = retries
        self.delay = NVD_DELAY_WITH_KEY if self.api_key else NVD_DELAY_WITHOUT_KEY
        self._last: float | None = None
        self.requests = 0

    def _pace(self) -> None:
        if self._last is not None:
            wait = self.delay - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        self._last = self.clock()

    def _get(self, params: dict[str, Any]) -> dict[str, Any]:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        for attempt in range(self.retries + 1):
            self._pace()
            self.requests += 1
            try:
                response = self.client.get(self.url, params=params, headers=headers)
            except httpx.HTTPError as exc:
                raise FeedError(f"NVD: {exc}") from exc
            if response.status_code in NVD_RETRY_STATUSES and attempt < self.retries:
                self.sleep(_retry_after(response, default=30.0 * (attempt + 1)))
                continue
            if response.status_code != 200:
                raise FeedError(f"NVD: HTTP {response.status_code}")
            try:
                body = response.json()
            except ValueError as exc:
                raise FeedError("NVD: not JSON") from exc
            if not isinstance(body, dict):
                raise FeedError("NVD: not a JSON object")
            return body
        raise FeedError("NVD: retries exhausted")

    def window(
        self, params: dict[str, str], *, page_size: int = 2000
    ) -> Iterator[dict[str, Any]]:
        start = 0
        expected: int | None = None
        seen: set[str] = set()
        while True:
            body = self._get({**params, "resultsPerPage": page_size, "startIndex": start})
            items = body.get("vulnerabilities") or []
            total = body.get("totalResults")
            if not isinstance(items, list) or not isinstance(total, int) or isinstance(total, bool):
                raise FeedError(f"NVD: page at {start} lacks a usable totalResults")
            if expected is not None and total != expected:
                raise FeedError(
                    f"NVD: totalResults changed from {expected} to {total} at {start}"
                )
            expected = total
            if body.get("startIndex", start) != start:
                raise FeedError(f"NVD: asked for results from {start}, got another page")
            if not items and start < total:
                raise FeedError(f"NVD: empty page at {start} of {total} results")
            if start + len(items) > total:
                raise FeedError(f"NVD: more results than the reported total of {total}")
            # A record repeated across pages means the pages shifted and another was never sent.
            for cve_id in filter(None, map(nvd.record_id, items)):
                if cve_id in seen:
                    raise FeedError(f"NVD: {cve_id} repeated within a window at {start}")
                seen.add(cve_id)
            yield body
            start += len(items)
            if not items or start >= total:
                return


def _retry_after(response: httpx.Response, *, default: float) -> float:
    try:
        return min(float(response.headers.get("Retry-After", default)), 120.0)
    except ValueError:
        return default


CVE_SERVICES_URL = "https://cveawg.mitre.org/api/cve/{cve}"


def fetch_cve_record(
    client: httpx.Client, cve: str, *, url: str = CVE_SERVICES_URL
) -> dict[str, Any] | None:
    if not _CVE.match(cve or ""):
        return None
    try:
        response = client.get(url.format(cve=cve))
    except httpx.HTTPError as exc:
        raise FeedError(f"CVE Services {cve}: {exc}") from exc
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise FeedError(f"CVE Services {cve}: HTTP {response.status_code}")
    try:
        body = response.json()
    except ValueError as exc:
        raise FeedError(f"CVE Services {cve}: not JSON") from exc
    if not isinstance(body, dict):
        raise FeedError(f"CVE Services {cve}: not a JSON object")
    return body


MISP_MIN_VERSION = (2, 5, 52)
INDICATOR_MAX_RESPONSE_BYTES = 64 << 20


def _instance_url(base_url: str, path: str) -> str:
    parts = base_url.strip()
    if not parts.lower().startswith("https://"):
        raise FeedError("refusing a non-https indicator source URL")
    return parts.rstrip("/") + path


def _indicator_json(response: httpx.Response, label: str) -> Any:
    if response.status_code in (401, 403):
        raise FeedError(f"{label}: HTTP {response.status_code}, check the API key")
    if response.status_code != 200:
        raise FeedError(f"{label}: HTTP {response.status_code}")
    if len(response.content) > INDICATOR_MAX_RESPONSE_BYTES:
        raise FeedError(f"{label}: larger than {INDICATOR_MAX_RESPONSE_BYTES} bytes")
    try:
        return response.json()
    except ValueError as exc:
        raise FeedError(f"{label}: not JSON") from exc


def _misp_headers(api_key: str) -> dict[str, str]:
    return {
        "Authorization": api_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def misp_version_tuple(version: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", version or "")
    return tuple(int(n) for n in numbers[:3])


def misp_version(client: httpx.Client, base_url: str, api_key: str) -> str:
    try:
        response = client.get(
            _instance_url(base_url, "/servers/getVersion"), headers=_misp_headers(api_key)
        )
    except httpx.HTTPError as exc:
        raise FeedError(f"MISP version: {exc}") from exc
    body = _indicator_json(response, "MISP version")
    version = str((body or {}).get("version") or "") if isinstance(body, dict) else ""
    if not version:
        raise FeedError("MISP version: no version in the response")
    if misp_version_tuple(version) < MISP_MIN_VERSION:
        minimum = ".".join(str(n) for n in MISP_MIN_VERSION)
        raise FeedError(f"MISP {version} is older than the supported {minimum}")
    return version


def fetch_misp_attributes(
    client: httpx.Client,
    base_url: str,
    api_key: str,
    *,
    since: int,
    page: int,
    limit: int,
) -> list[dict[str, Any]]:
    query = {
        "returnFormat": "json",
        "timestamp": since,
        "deleted": [0, 1],
        "includeWarninglistHits": True,
        "includeEventTags": True,
        "page": page,
        "limit": limit,
    }
    try:
        response = client.post(
            _instance_url(base_url, "/attributes/restSearch"),
            headers=_misp_headers(api_key),
            json=query,
        )
    except httpx.HTTPError as exc:
        raise FeedError(f"MISP restSearch: {exc}") from exc
    body = _indicator_json(response, "MISP restSearch")
    attributes = (
        ((body or {}).get("response") or {}).get("Attribute") if isinstance(body, dict) else None
    )
    if attributes is None:
        raise FeedError("MISP restSearch: no Attribute list in the response")
    return [a for a in attributes if isinstance(a, dict)]


OPENCTI_INDICATORS_QUERY = """
query AthenaIndicators($first: Int!, $after: ID, $filters: FilterGroup) {
  indicators(first: $first, after: $after, orderBy: updated_at, orderMode: asc,
             filters: $filters) {
    edges {
      node {
        id
        standard_id
        pattern_type
        pattern
        valid_from
        valid_until
        confidence
        revoked
        updated_at
        objectLabel { value }
      }
    }
    pageInfo { endCursor hasNextPage }
  }
}
"""


def fetch_opencti_indicators(
    client: httpx.Client,
    base_url: str,
    token: str,
    *,
    since: str | None,
    after: str | None,
    first: int,
) -> tuple[list[dict[str, Any]], str | None, bool]:
    filters = None
    if since:
        filters = {
            "mode": "and",
            "filters": [{"key": "updated_at", "values": [since], "operator": "gte"}],
            "filterGroups": [],
        }
    payload = {
        "query": OPENCTI_INDICATORS_QUERY,
        "variables": {"first": first, "after": after, "filters": filters},
    }
    try:
        response = client.post(
            _instance_url(base_url, "/graphql"),
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            json=payload,
        )
    except httpx.HTTPError as exc:
        raise FeedError(f"OpenCTI: {exc}") from exc
    body = _indicator_json(response, "OpenCTI")
    if not isinstance(body, dict):
        raise FeedError("OpenCTI: not a JSON object")
    if body.get("errors"):
        first_error = body["errors"][0]
        message = first_error.get("message") if isinstance(first_error, dict) else first_error
        raise FeedError(f"OpenCTI: {str(message)[:200]}")
    connection = ((body.get("data") or {}).get("indicators")) or {}
    if not isinstance(connection, dict) or "edges" not in connection:
        raise FeedError("OpenCTI: no indicators in the response")
    nodes = [
        edge["node"]
        for edge in connection.get("edges") or []
        if isinstance(edge, dict) and isinstance(edge.get("node"), dict)
    ]
    info = connection.get("pageInfo") or {}
    return nodes, info.get("endCursor"), bool(info.get("hasNextPage"))
