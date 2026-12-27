from __future__ import annotations

import csv
import hashlib
import hmac
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, unquote, urljoin, urlsplit

from sqlalchemy import text
from sqlalchemy.orm import Session

from athena.intel import cvss
from athena.intel.authority import authority_for
from athena.intel.ingest import in_lock_order, upsert_advisory
from athena.intel.model import NormalisedAdvisory, NormalisedRange

SOURCE = "csaf"
SUPPORTED_VERSIONS = {"2.0", "2.1"}
WITHDRAWN_CATEGORIES = {"csaf_withdrawn", "csaf_superseded"}
PUBLIC_TLP = {"WHITE", "CLEAR"}
RESTRICTED_TLP = {"UNLABELED", "GREEN", "AMBER", "AMBER+STRICT", "RED"}
COMPANION_SUFFIXES = (".sha256", ".sha512", ".asc")
FIXED_STATUSES = ("fixed", "first_fixed")
AFFECTED_STATUSES = ("known_affected", "first_affected", "last_affected")

DISTRO_PUBLISHERS = {
    "redhat.com": "redhat",
    "rockylinux.org": "rocky",
    "resf.org": "rocky",
    "almalinux.org": "alma",
}

PLATFORM_CPES: dict[tuple[str, str], tuple[str, str]] = {
    ("redhat", "enterprise_linux"): ("redhat", "standard"),
    ("redhat", "rhel_eus"): ("redhat", "eus"),
    ("redhat", "rhel_aus"): ("redhat", "aus"),
    ("redhat", "rhel_e4s"): ("redhat", "e4s"),
    ("redhat", "rhel_tus"): ("redhat", "tus"),
    ("rocky", "rocky"): ("rocky", "standard"),
    ("rocky", "rocky_linux"): ("rocky", "standard"),
    ("almalinux", "almalinux"): ("alma", "standard"),
}

PURL_DISTROS = {
    "rhel": "redhat",
    "redhat": "redhat",
    "rocky": "rocky",
    "rocky-linux": "rocky",
    "almalinux": "alma",
    "alma": "alma",
}

RPM_ARCHES = {
    "noarch",
    "src",
    "x86_64",
    "i686",
    "i386",
    "aarch64",
    "ppc64le",
    "ppc64",
    "s390x",
    "s390",
    "armv7hl",
}

SEVERITY_WORDS = {
    "critical": "critical",
    "important": "high",
    "high": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
    "negligible": "low",
}


class CsafError(ValueError):
    pass


HASH_ALGORITHMS = {"sha256": 64, "sha512": 128}
FINGERPRINT = re.compile(r"^[0-9A-F]{40,}$")
FILENAME_SEPARATORS = re.compile(r"[^+\-a-z0-9]+")


@dataclass(frozen=True)
class IndexEntry:
    updated: datetime
    url: str
    hashes: tuple[str, ...] = field(default=(), compare=False)
    signature: str | None = field(default=None, compare=False)
    later_page: bool = field(default=False, compare=False)

    @property
    def cursor(self) -> str:
        return f"{self.updated.isoformat()}|{self.url}"


@dataclass
class ParsedDocument:
    source_record: str
    modified_at: datetime | None
    withdrawn_at: datetime | None
    advisories: list[NormalisedAdvisory] = field(default_factory=list)
    unmapped: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Product:
    name: str | None = None
    purl: str | None = None
    cpe: str | None = None


@dataclass(frozen=True)
class _Package:
    name: str
    version: str | None
    distro_hint: str | None


@dataclass(frozen=True)
class _Platform:
    distro: str
    release: str | None
    channel: str


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def provider_key(provider: str) -> str:
    value = provider.strip().lower()
    host = urlsplit(value).hostname if "://" in value else value.strip("/")
    return host or value


def is_https(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and bool(parts.hostname)


def same_host(url: str, base: str) -> bool:
    return is_https(url) and urlsplit(url).hostname == urlsplit(base).hostname


def security_txt_urls(body: str) -> list[str]:
    urls = []
    for line in body.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() == "csaf" and is_https(value.strip()):
            urls.append(value.strip())
    return urls


def _rolie_feeds(distribution: Any) -> list[Any] | None:
    """The feed list of a ROLIE distribution, or None when it does not hold one."""
    rolie = distribution.get("rolie") if isinstance(distribution, dict) else None
    feeds = rolie.get("feeds") if isinstance(rolie, dict) else None
    return feeds if isinstance(feeds, list) else None


def _feed_label(feed: dict[str, Any]) -> str:
    return str(feed.get("tlp_label") or "").upper()


def public_rolie_feeds(metadata: dict[str, Any]) -> list[str]:
    return [
        feed["url"]
        for distribution in metadata.get("distributions") or []
        for feed in _rolie_feeds(distribution) or []
        if isinstance(feed, dict)
        and _feed_label(feed) in PUBLIC_TLP
        and isinstance(feed.get("url"), str)
    ]


def distributions_understood(metadata: dict[str, Any]) -> bool:
    """Whether every distribution names a listing that is either read or knowingly not public."""
    for distribution in metadata.get("distributions") or []:
        if not isinstance(distribution, dict):
            return False
        if not ({"directory_url", "rolie"} & set(distribution)):
            return False
        if "directory_url" in distribution and not isinstance(distribution["directory_url"], str):
            return False
        if "rolie" not in distribution:
            continue
        feeds = _rolie_feeds(distribution)
        if feeds is None:
            return False
        for feed in feeds:
            if not isinstance(feed, dict) or not isinstance(feed.get("url"), str):
                return False
            if _feed_label(feed) not in PUBLIC_TLP | RESTRICTED_TLP:
                return False
    return True


def directory_urls(metadata: dict[str, Any]) -> list[str]:
    return [
        d["directory_url"]
        for d in metadata.get("distributions") or []
        if isinstance(d, dict) and isinstance(d.get("directory_url"), str)
    ]


def rolie_entries(feed: dict[str, Any], feed_url: str) -> list[IndexEntry]:
    return rolie_listing(feed, feed_url)[0]


def rolie_listing(feed: dict[str, Any], feed_url: str) -> tuple[list[IndexEntry], bool]:
    """One page's documents, and whether they are certainly the whole listing."""
    entries, understood = rolie_page(feed, feed_url)
    return entries, understood and not next_page_links(feed)


def next_page_links(feed: dict[str, Any]) -> list[Any]:
    """The reference of every `next` link of a page, usable or not."""
    envelope = feed.get("feed")
    if not isinstance(envelope, dict):
        return []
    return [
        link.get("href")
        for link in _link_rows(envelope)
        if str(link.get("rel") or "").lower() == "next"
    ]


def rolie_page(feed: dict[str, Any], feed_url: str) -> tuple[list[IndexEntry], bool]:
    """One page's documents, and whether all of its rows and links were understood."""
    entries: list[IndexEntry] = []
    envelope = feed.get("feed")
    rows = envelope.get("entry") if isinstance(envelope, dict) else None
    if not isinstance(rows, list):
        return entries, False
    links = envelope.get("link")
    # A link that cannot be read may have been the one to the next page.
    complete = links is None or (
        isinstance(links, list) and all(isinstance(link, dict) for link in links)
    )
    for entry in rows:
        if not isinstance(entry, dict):
            complete = False
            continue
        updated = parse_time(entry.get("updated"))
        content = entry.get("content")
        href = content.get("src") if isinstance(content, dict) else None
        if not href:
            href = next(
                (link.get("href") for link in _link_rows(entry) if link.get("rel") == "self"), None
            )
        if updated is None or not isinstance(href, str) or not href.strip():
            complete = False
            continue
        url = _absolute(feed_url, href)
        if url and same_host(url, feed_url) and urlsplit(url).path.endswith(".json"):
            entries.append(
                IndexEntry(
                    updated=updated,
                    url=url,
                    hashes=tuple(_links(entry, "hash", feed_url)),
                    signature=next(iter(_links(entry, "signature", feed_url)), None),
                )
            )
        else:
            complete = False
    return entries, complete


def _absolute(base: str, reference: str) -> str | None:
    try:
        url = urljoin(base, reference.strip())
        urlsplit(url)
    except ValueError:
        return None
    return url


def _link_rows(holder: dict[str, Any]) -> list[dict[str, Any]]:
    links = holder.get("link")
    return [link for link in links if isinstance(link, dict)] if isinstance(links, list) else []


def _links(entry: dict[str, Any], rel: str, feed_url: str) -> list[str]:
    found = []
    for link in _link_rows(entry):
        href = link.get("href")
        if link.get("rel") == rel and isinstance(href, str):
            url = _absolute(feed_url, href)
            if url and same_host(url, feed_url):
                found.append(url)
    return found


def hash_urls(entry: IndexEntry) -> list[tuple[str, str]]:
    urls = entry.hashes or tuple(f"{entry.url}.{algorithm}" for algorithm in HASH_ALGORITHMS)
    found = []
    for url in urls:
        algorithm = urlsplit(url).path.rpartition(".")[2].lower()
        if algorithm in HASH_ALGORITHMS:
            found.append((algorithm, url))
    return found


def signature_url(entry: IndexEntry) -> str:
    return entry.signature or f"{entry.url}.asc"


def published_digest(body: bytes, algorithm: str) -> str | None:
    words = body.decode("ascii", errors="replace").split()
    if not words:
        return None
    value = words[0].lower()
    if len(value) != HASH_ALGORITHMS[algorithm] or any(c not in "0123456789abcdef" for c in value):
        return None
    return value


def digest_matches(document: bytes, algorithm: str, published: str) -> bool:
    actual = hashlib.new(algorithm, document).hexdigest()
    return hmac.compare_digest(actual, published)


def normalise_fingerprint(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = "".join(value.split()).upper()
    return cleaned if FINGERPRINT.match(cleaned) else None


def pinned_keys(metadata: dict[str, Any]) -> list[tuple[str, str]]:
    keys = []
    for key in metadata.get("public_openpgp_keys") or []:
        if not isinstance(key, dict):
            continue
        url, fingerprint = key.get("url"), normalise_fingerprint(key.get("fingerprint"))
        if isinstance(url, str) and is_https(url) and fingerprint:
            keys.append((url, fingerprint))
    return keys


def filename_stem(tracking_id: str) -> str:
    return FILENAME_SEPARATORS.sub("_", tracking_id.strip().lower())


def url_stem(url: str) -> str:
    name = urlsplit(url).path.rpartition("/")[2]
    return name[: -len(".json")] if name.endswith(".json") else name


def changes_entries(body: str, directory_url: str) -> list[IndexEntry]:
    return changes_listing(body, directory_url)[0]


def changes_listing(body: str, directory_url: str) -> tuple[list[IndexEntry], bool]:
    """Parse changes.csv; the flag is False when a row that may name a document was dropped.

    Rows are parsed one line at a time, so a stray quote costs its own row, not the rest. A body
    with no rows has nothing to show it is a listing, so it is never complete.
    """
    base = directory_url if directory_url.endswith("/") else directory_url + "/"
    entries = []
    lines = [line for line in body.splitlines() if line.strip()]
    complete = bool(lines)
    for line in lines:
        try:
            row = next(csv.reader([line], strict=True))
        except csv.Error:
            complete = False
            continue
        path = row[0].strip()
        if path.endswith(COMPANION_SUFFIXES):
            continue
        updated = parse_time(row[1]) if len(row) > 1 else None
        if updated is None or not path.endswith(".json"):
            complete = False
            continue
        url = _absolute(base, path)
        if url and same_host(url, base) and url.startswith(base):
            entries.append(IndexEntry(updated=updated, url=url))
        else:
            complete = False
    return entries, complete


def merge_index(entries: list[IndexEntry]) -> list[IndexEntry]:
    latest: dict[str, IndexEntry] = {}
    for entry in entries:
        known = latest.get(entry.url)
        if known is None or entry.updated > known.updated:
            latest[entry.url] = entry
    return sorted(latest.values(), key=lambda e: (e.updated, e.url))


def _cursor_key(cursor: str | None) -> tuple[datetime, str] | None:
    if not cursor:
        return None
    stamp, _, url = cursor.partition("|")
    since = parse_time(stamp)
    return None if since is None else (since, url)


def later_cursor(cursor: str | None, entry: IndexEntry) -> str:
    current = _cursor_key(cursor)
    if current is None or (entry.updated, entry.url) > current:
        return entry.cursor
    return cursor or entry.cursor


def after_cursor(entry: IndexEntry, cursor: str | None) -> bool:
    if not cursor:
        return True
    stamp, _, url = cursor.partition("|")
    since = parse_time(stamp)
    if since is None:
        return True
    return (entry.updated, entry.url) > (since, url)


def _purl(value: str | None) -> dict[str, Any] | None:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    body = value[4:].split("#", 1)[0]
    body, _, query = body.partition("?")
    path, at, version = body.rpartition("@")
    if not at:
        path, version = body, ""
    segments = [unquote(s) for s in path.strip("/").split("/") if s]
    if len(segments) < 2:
        return None
    qualifiers = {k.lower(): v[-1] for k, v in parse_qs(query).items() if v}
    return {
        "type": segments[0].lower(),
        "namespace": "/".join(segments[1:-1]).lower(),
        "name": segments[-1],
        "version": unquote(version) or None,
        "qualifiers": qualifiers,
    }


def _cpe(value: str | None) -> tuple[str, str, str | None] | None:
    if not isinstance(value, str):
        return None
    if value.startswith("cpe:2.3:"):
        parts = value[len("cpe:2.3:") :].split(":")
    elif value.startswith("cpe:/"):
        parts = value[len("cpe:/") :].split(":")
    else:
        return None
    if len(parts) < 3:
        return None
    version = parts[3] if len(parts) > 3 and parts[3] not in ("", "*", "-") else None
    return parts[1].lower(), parts[2].lower(), version


def _nevra(name: str | None) -> tuple[str, str] | None:
    if not name:
        return None
    stem = name.strip()
    head, dot, arch = stem.rpartition(".")
    if dot and arch in RPM_ARCHES:
        stem = head
    pieces = stem.rsplit("-", 2)
    if len(pieces) != 3 or not all(pieces):
        return None
    package, version, release = pieces
    epoch, colon, bare = version.partition(":")
    if colon and not epoch.isdigit():
        return None
    if not any(c.isdigit() for c in (bare if colon else version)):
        return None
    if colon:
        return package, _with_epoch(epoch, f"{bare}-{release}")
    return package, f"{version}-{release}"


def _with_epoch(epoch: str | None, version: str) -> str:
    if epoch and epoch.isdigit() and int(epoch) != 0:
        return f"{int(epoch)}:{version}"
    return version


def _helper_purl(helper: dict[str, Any]) -> str | None:
    if isinstance(helper.get("purl"), str):
        return helper["purl"]
    purls = helper.get("purls")
    if isinstance(purls, list):
        return next((p for p in purls if isinstance(p, str)), None)
    return None


def _full_product(entry: dict[str, Any] | None) -> tuple[str, _Product] | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("product_id"), str):
        return None
    helper = entry.get("product_identification_helper") or {}
    return entry["product_id"], _Product(
        name=entry.get("name"),
        purl=_helper_purl(helper),
        cpe=helper.get("cpe") if isinstance(helper.get("cpe"), str) else None,
    )


def _index(tree: dict[str, Any]) -> tuple[dict[str, _Product], dict[str, tuple[str, str]]]:
    products: dict[str, _Product] = {}

    def walk(branches: list[Any]) -> None:
        for branch in branches or []:
            if not isinstance(branch, dict):
                continue
            found = _full_product(branch.get("product"))
            if found:
                products[found[0]] = found[1]
            walk(branch.get("branches") or [])

    walk(tree.get("branches") or [])
    for entry in tree.get("full_product_names") or []:
        found = _full_product(entry)
        if found:
            products[found[0]] = found[1]

    relations: dict[str, tuple[str, str]] = {}
    for relation in tree.get("relationships") or []:
        if not isinstance(relation, dict):
            continue
        found = _full_product(relation.get("full_product_name"))
        package = relation.get("product_reference")
        platform = relation.get("relates_to_product_reference")
        if found and isinstance(package, str) and isinstance(platform, str):
            products.setdefault(found[0], found[1])
            relations[found[0]] = (package, platform)
    return products, relations


def _package(product: _Product | None) -> _Package | None:
    if product is None:
        return None
    purl = _purl(product.purl)
    if purl is not None:
        if purl["type"] != "rpm":
            return None
        version = purl["version"]
        if version:
            version = _with_epoch(purl["qualifiers"].get("epoch"), version)
        return _Package(
            name=purl["name"],
            version=version,
            distro_hint=purl["qualifiers"].get("distro"),
        )
    nevra = _nevra(product.name)
    if nevra is None:
        return None
    return _Package(name=nevra[0], version=nevra[1], distro_hint=None)


def _platform_from_cpe(cpe: str | None) -> _Platform | None:
    parts = _cpe(cpe)
    if parts is None:
        return None
    vendor, product, version = parts
    known = PLATFORM_CPES.get((vendor, product))
    if known is None:
        return None
    return _Platform(distro=known[0], release=version, channel=known[1])


def _platform_from_hint(hint: str | None) -> _Platform | None:
    if not hint:
        return None
    name, _, release = hint.lower().rpartition("-")
    distro = PURL_DISTROS.get(name)
    if distro is None or not release:
        return None
    return _Platform(distro=distro, release=release, channel="standard")


def _resolve(
    product_id: str,
    products: dict[str, _Product],
    relations: dict[str, tuple[str, str]],
) -> tuple[_Package, _Platform] | None:
    package_id, platform_id = relations.get(product_id, (product_id, None))
    package = _package(products.get(package_id))
    if package is None:
        return None
    platform = None
    if platform_id is not None:
        platform = _platform_from_cpe((products.get(platform_id) or _Product()).cpe)
    platform = platform or _platform_from_hint(package.distro_hint)
    if platform is None or platform.release is None:
        return None
    return package, platform


def _publisher_distro(document: dict[str, Any]) -> str | None:
    namespace = ((document.get("publisher") or {}).get("namespace")) or ""
    host = (urlsplit(namespace).hostname or "").lower()
    for domain, distro in DISTRO_PUBLISHERS.items():
        if host == domain or host.endswith("." + domain):
            return distro
    return None


def _vectors(vulnerability: dict[str, Any]) -> list[str]:
    vectors = []
    containers = [s for s in vulnerability.get("scores") or [] if isinstance(s, dict)]
    containers += [
        m.get("content") or {} for m in vulnerability.get("metrics") or [] if isinstance(m, dict)
    ]
    for container in containers:
        for key in ("cvss_v3", "cvss_v4"):
            vector = (container.get(key) or {}).get("vectorString")
            if isinstance(vector, str) and vector.strip():
                vectors.append(vector.strip())
    return vectors


def _cwes(vulnerability: dict[str, Any]) -> list[str]:
    entries = vulnerability.get("cwes")
    if not isinstance(entries, list):
        entries = [vulnerability.get("cwe")]
    return [e["id"] for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)]


def _severity(vulnerability: dict[str, Any], document: dict[str, Any]) -> str | None:
    for threat in vulnerability.get("threats") or []:
        if isinstance(threat, dict) and threat.get("category") == "impact":
            word = SEVERITY_WORDS.get(str(threat.get("details") or "").strip().lower())
            if word:
                return word
    aggregate = (document.get("aggregate_severity") or {}).get("text")
    return SEVERITY_WORDS.get(str(aggregate or "").strip().lower())


def _details(vulnerability: dict[str, Any]) -> str | None:
    for note in vulnerability.get("notes") or []:
        if isinstance(note, dict) and note.get("category") == "description":
            value = note.get("text")
            if isinstance(value, str) and value.strip():
                return value[:20000]
    return None


def _references(*sources: dict[str, Any]) -> list[dict[str, Any]]:
    seen, out = set(), []
    for source in sources:
        for ref in source.get("references") or []:
            url = (ref or {}).get("url") if isinstance(ref, dict) else None
            if isinstance(url, str) and url not in seen:
                seen.add(url)
                out.append({"type": ref.get("category"), "url": url})
    return out[:50]


def _identity(vulnerability: dict[str, Any]) -> tuple[str | None, list[str]]:
    others = [
        i["text"]
        for i in vulnerability.get("ids") or []
        if isinstance(i, dict) and isinstance(i.get("text"), str) and i["text"].strip()
    ]
    cve = vulnerability.get("cve")
    if isinstance(cve, str) and cve.strip():
        return cve.strip(), others
    if others:
        return others[0], others[1:]
    return None, []


def _ranges(
    status: dict[str, Any],
    products: dict[str, _Product],
    relations: dict[str, tuple[str, str]],
    *,
    trusted_distro: str | None,
) -> list[NormalisedRange]:
    found: dict[tuple, NormalisedRange] = {}

    def add(product_id: str, kind: str) -> None:
        resolved = _resolve(product_id, products, relations)
        if resolved is None:
            return
        package, platform = resolved
        if platform.distro == trusted_distro:
            source, distro = platform.distro, platform.distro
        else:
            source, distro = SOURCE, platform.distro
        version = package.version
        if version is None:
            if kind in FIXED_STATUSES:
                return
            bounds = {"introduced": "0"}
        elif kind in FIXED_STATUSES:
            bounds = {"introduced": "0", "fixed": version}
        elif kind == "first_affected":
            bounds = {"introduced": version}
        elif kind == "last_affected":
            bounds = {"introduced": "0", "last_affected": version}
        else:
            bounds = {"introduced": version, "last_affected": version}
        r = NormalisedRange(
            ecosystem="rpm",
            package=package.name,
            source=source,
            authority=authority_for(source),
            distro=distro,
            distro_release=platform.release,
            channel=platform.channel,
            **bounds,
        )
        key = (
            r.package,
            r.distro,
            r.distro_release,
            r.channel,
            r.introduced,
            r.fixed,
            r.last_affected,
            r.source,
        )
        found[key] = r

    for kind in (*FIXED_STATUSES, *AFFECTED_STATUSES):
        for product_id in status.get(kind) or []:
            if isinstance(product_id, str):
                add(product_id, kind)

    fixed_streams = {
        (r.package, r.distro, r.distro_release, r.channel) for r in found.values() if r.fixed
    }
    return [
        r
        for r in found.values()
        if r.fixed
        or r.last_affected
        or (r.package, r.distro, r.distro_release, r.channel) not in fixed_streams
    ]


def parse(document: dict[str, Any]) -> ParsedDocument:
    meta = document.get("document") if isinstance(document, dict) else None
    if not isinstance(meta, dict):
        raise CsafError("not a CSAF document")
    version = str(meta.get("csaf_version") or "")
    if version not in SUPPORTED_VERSIONS:
        raise CsafError(f"unsupported CSAF version {version!r}")
    tracking = meta.get("tracking") or {}
    tracking_id = tracking.get("id")
    if not isinstance(tracking_id, str) or not tracking_id.strip():
        raise CsafError("CSAF document has no tracking id")

    source_record = f"{SOURCE}:{tracking_id.strip()}"
    modified = parse_time(tracking.get("current_release_date"))
    published = parse_time(tracking.get("initial_release_date"))
    category = str(meta.get("category") or "").lower()
    if category in WITHDRAWN_CATEGORIES:
        return ParsedDocument(
            source_record=source_record,
            modified_at=modified,
            withdrawn_at=modified or datetime.now(UTC),
        )

    products, relations = _index(document.get("product_tree") or {})
    trusted = _publisher_distro(meta)
    parsed = ParsedDocument(source_record=source_record, modified_at=modified, withdrawn_at=None)

    for vulnerability in document.get("vulnerabilities") or []:
        if not isinstance(vulnerability, dict):
            continue
        identity, others = _identity(vulnerability)
        if identity is None:
            continue
        ranges = _ranges(
            vulnerability.get("product_status") or {},
            products,
            relations,
            trusted_distro=trusted,
        )
        if not ranges:
            parsed.unmapped.append(identity)
            continue
        vectors = _vectors(vulnerability)
        cvss_vector = next((v for v in vectors if v.startswith("CVSS:3")), None)
        parsed.advisories.append(
            NormalisedAdvisory(
                id=identity,
                aliases=sorted({tracking_id.strip(), *others} - {identity}),
                summary=vulnerability.get("title") or meta.get("title"),
                details=_details(vulnerability),
                cwe=_cwes(vulnerability),
                cvss_vector=cvss_vector or (vectors[0] if vectors else None),
                scoring_vector=cvss.choose(vectors),
                severity=_severity(vulnerability, meta),
                published_at=parse_time(
                    vulnerability.get("disclosure_date") or vulnerability.get("release_date")
                )
                or published,
                modified_at=modified,
                references=_references(vulnerability, meta),
                ranges=ranges,
                source=SOURCE,
                source_record=source_record,
            )
        )
    return parsed


def recorded_vulnerabilities(session: Session, source_record: str) -> set[str]:
    rows = session.execute(
        text(
            "SELECT s.vulnerability_id FROM advisory_source s"
            " WHERE s.source_record = :rec"
            "   AND EXISTS (SELECT 1 FROM affected_range r"
            "                WHERE r.vulnerability_id = s.vulnerability_id"
            "                  AND r.source_record = s.source_record)"
        ),
        {"rec": source_record},
    ).scalars()
    return set(rows)


def _retraction(vulnerability_id: str, parsed: ParsedDocument) -> NormalisedAdvisory:
    return NormalisedAdvisory(
        id=vulnerability_id,
        source=SOURCE,
        source_record=parsed.source_record,
        modified_at=parsed.modified_at,
        source_withdrawn_at=parsed.withdrawn_at or parsed.modified_at or datetime.now(UTC),
    )


def ingest(session: Session, document: dict[str, Any]) -> tuple[str, dict[str, str]]:
    try:
        parsed = parse(document)
    except CsafError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise CsafError(f"malformed CSAF document: {type(exc).__name__}: {exc}"[:300]) from exc
    previous = recorded_vulnerabilities(session, parsed.source_record)
    dropped = previous - {advisory.id for advisory in parsed.advisories}
    retractions = [_retraction(vulnerability_id, parsed) for vulnerability_id in dropped]
    outcomes: dict[str, str] = {}
    for advisory in in_lock_order([*parsed.advisories, *retractions]):
        outcomes[advisory.id] = upsert_advisory(session, advisory)
    return parsed.source_record, outcomes


def ingest_document(session: Session, document: dict[str, Any]) -> dict[str, str]:
    return ingest(session, document)[1]


def retract_record(session: Session, source_record: str, *, at: datetime) -> dict[str, str]:
    retraction = ParsedDocument(source_record=source_record, modified_at=at, withdrawn_at=at)
    return {
        vulnerability_id: upsert_advisory(session, _retraction(vulnerability_id, retraction))
        for vulnerability_id in sorted(recorded_vulnerabilities(session, source_record))
    }
