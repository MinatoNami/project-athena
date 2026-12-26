from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import structlog
from sqlalchemy import select

from athena.config import Settings
from athena.db.models import AffectedRange, AuditEvent, CsafDocument, IntelSource, Job
from athena.intel import csaf, csaf_integrity, csaf_ledger, feeds, openpgp
from athena.workers import intel_jobs

FIXTURES = Path(__file__).parent / "fixtures" / "csaf"
PROVIDER = "csaf.example.test"
METADATA_URL = f"https://{PROVIDER}/.well-known/csaf/provider-metadata.json"
PIN = "A" * 40
KEY_URL = f"https://{PROVIDER}/keys/signing.asc"


def _raw(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _sha(body: bytes, algorithm: str = "sha256", name: str = "doc.json") -> bytes:
    return f"{hashlib.new(algorithm, body).hexdigest()}  {name}\n".encode()


def _never(document: bytes, signature: bytes) -> openpgp.Verdict:
    raise AssertionError("no signature should be checked")


def _verdict(status: str):
    return lambda document, signature: openpgp.Verdict(status, "test", PIN)


def test_a_published_hash_is_its_first_word_in_hex():
    body = b"x"
    digest = hashlib.sha256(body).hexdigest()
    assert csaf.published_digest(f"{digest.upper()}  doc.json\n".encode(), "sha256") == digest
    assert csaf.published_digest(digest.encode(), "sha256") == digest
    assert csaf.published_digest(b"", "sha256") is None
    assert csaf.published_digest(b"nothex", "sha256") is None
    assert csaf.published_digest(digest.encode(), "sha512") is None


def test_a_matching_hash_without_a_signature_is_hashed_not_signed():
    doc = b"{}"
    result = csaf_integrity.assess(
        doc,
        [("sha256", _sha(doc)), ("sha512", _sha(doc, "sha512"))],
        None,
        _never,
        require_signature=False,
    )
    assert result.status == csaf_integrity.HASHED
    assert "sha256, sha512 matched" in result.detail


@pytest.mark.parametrize(
    "hashes",
    [
        [("sha256", _sha(b"other"))],
        [("sha256", _sha(b"{}")), ("sha512", _sha(b"other", "sha512"))],
        [("sha512", b"not a hash")],
    ],
)
def test_a_wrong_or_malformed_hash_rejects_the_document(hashes):
    result = csaf_integrity.assess(b"{}", hashes, None, _never, require_signature=False)
    assert result.status == csaf_integrity.REJECTED
    assert not result.accepted


def test_a_bad_signature_rejects_even_when_the_hash_matches():
    result = csaf_integrity.assess(
        b"{}", [("sha256", _sha(b"{}"))], b"sig", _verdict(openpgp.BAD), require_signature=False
    )
    assert result.status == csaf_integrity.REJECTED


def test_a_verified_signature_is_signed():
    result = csaf_integrity.assess(
        b"{}", [], b"sig", _verdict(openpgp.VERIFIED), require_signature=True
    )
    assert result.status == csaf_integrity.SIGNED
    assert PIN in result.detail


@pytest.mark.parametrize("signature", [None, b"sig"])
def test_an_unverifiable_signature_is_never_recorded_as_verified(signature):
    unverified = _verdict(openpgp.UNVERIFIED)
    allowed = csaf_integrity.assess(b"{}", [], signature, unverified, require_signature=False)
    assert allowed.status == csaf_integrity.UNVERIFIED
    required = csaf_integrity.assess(b"{}", [], signature, unverified, require_signature=True)
    assert required.status == csaf_integrity.REJECTED
    assert "required" in required.detail


def test_rolie_entries_carry_their_hash_and_signature_links():
    feed_url = f"https://{PROVIDER}/rolie/clear.json"
    feed = {
        "feed": {
            "entry": [
                {
                    "updated": "2099-01-01T00:00:00Z",
                    "content": {"src": "../csaf/a.json"},
                    "link": [
                        {"rel": "self", "href": "../csaf/a.json"},
                        {"rel": "hash", "href": "../csaf/a.json.sha512"},
                        {"rel": "hash", "href": "https://evil.test/a.json.sha256"},
                        {"rel": "signature", "href": "../csaf/a.json.asc"},
                    ],
                },
                {"updated": "2099-01-01T00:00:00Z", "content": {"src": "../csaf/b.json"}},
            ]
        }
    }
    a, b = csaf.rolie_entries(feed, feed_url)
    assert csaf.hash_urls(a) == [("sha512", f"https://{PROVIDER}/csaf/a.json.sha512")]
    assert csaf.signature_url(a) == f"https://{PROVIDER}/csaf/a.json.asc"
    assert csaf.hash_urls(b) == [
        ("sha256", f"https://{PROVIDER}/csaf/b.json.sha256"),
        ("sha512", f"https://{PROVIDER}/csaf/b.json.sha512"),
    ]
    assert csaf.signature_url(b) == f"https://{PROVIDER}/csaf/b.json.asc"


def test_only_https_keys_with_a_fingerprint_are_pinned():
    metadata = {
        "public_openpgp_keys": [
            {"url": KEY_URL, "fingerprint": "aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa aaaa"},
            {"url": f"https://{PROVIDER}/keys/unpinned.asc"},
            {"url": "http://csaf.example.test/k.asc", "fingerprint": PIN},
            {"url": KEY_URL, "fingerprint": "short"},
        ]
    }
    assert csaf.pinned_keys(metadata) == [(KEY_URL, PIN)]


def test_the_signature_policy_names_providers_or_all():
    settings = Settings(csaf_signature_required="https://Csaf.Example.Test/x.json, other.test")
    assert settings.csaf_requires_signature(PROVIDER)
    assert not settings.csaf_requires_signature("third.test")
    assert Settings(csaf_signature_required="*").csaf_requires_signature("third.test")
    assert not Settings().csaf_requires_signature(PROVIDER)


def _status(*lines: str) -> str:
    return "".join(f"[GNUPG:] {line}\n" for line in lines)


VALID = f"VALIDSIG {'B' * 40} 2099-01-01 0 0 4 0 1 10 00 {PIN}"


@pytest.mark.parametrize(
    ("output", "code", "status"),
    [
        (_status(f"GOODSIG {PIN[-16:]} Provider", VALID), 0, openpgp.VERIFIED),
        (
            _status("GOODSIG 1 x", f"VALIDSIG {'C' * 40} 2099 0 0 4 0 1 10 00 {'C' * 40}"),
            0,
            openpgp.UNVERIFIED,
        ),
        (_status(f"BADSIG {PIN[-16:]} Provider"), 1, openpgp.BAD),
        (_status("REVKEYSIG 1 x", VALID), 0, openpgp.BAD),
        (_status("ERRSIG 1 1 10 00 0 9", "NO_PUBKEY 1"), 2, openpgp.UNVERIFIED),
        (_status("EXPKEYSIG 1 x"), 0, openpgp.UNVERIFIED),
        (_status(f"GOODSIG {PIN[-16:]} Provider", VALID), 2, openpgp.UNVERIFIED),
        ("", 2, openpgp.UNVERIFIED),
    ],
)
def test_gpg_status_lines_decide_the_verdict(output, code, status):
    assert openpgp.judge(output, code, {PIN}).status == status


class FakeGpg:
    def __init__(self, *, verify_output: str = "", verify_code: int = 0, fail: bool = False):
        self.calls: list[list[str]] = []
        self.kwargs: list[dict] = []
        self.verify_output = verify_output
        self.verify_code = verify_code
        self.fail = fail

    def __call__(self, args, **kwargs):
        self.calls.append(list(args))
        self.kwargs.append(kwargs)
        if self.fail:
            raise subprocess.TimeoutExpired(args, kwargs.get("timeout"))
        if "--verify" in args:
            return subprocess.CompletedProcess(
                args, self.verify_code, self.verify_output.encode(), b""
            )
        return subprocess.CompletedProcess(args, 0, b"", b"")


def test_gpg_runs_with_fixed_arguments_in_an_isolated_home():
    fake = FakeGpg(verify_output=_status(f"GOODSIG {PIN[-16:]} Provider", VALID))
    verdict = openpgp.verify_detached(
        b"{}", b"sig", [b"key"], [PIN.lower()], gpg="/usr/bin/gpg", runner=fake
    )
    assert verdict == openpgp.Verdict(openpgp.VERIFIED, "signed by a pinned provider key", PIN)

    imported, verified = fake.calls
    home = imported[imported.index("--homedir") + 1]
    for call in fake.calls:
        assert call[0] == "/usr/bin/gpg"
        assert call[1:3] == ["--homedir", home]
        assert {"--batch", "--no-tty", "--no-auto-key-retrieve", "--no-options"} <= set(call)
    assert imported[-2] == "--import"
    assert verified[-3:] == ["--verify", f"{home}/document.json.asc", f"{home}/document.json"]
    assert all(k.get("timeout") and "shell" not in k for k in fake.kwargs)
    assert not Path(home).exists()


@pytest.mark.parametrize(
    ("keys", "pins", "gpg", "reason"),
    [
        ([b"key"], [], "/usr/bin/gpg", "pinned key fingerprint"),
        ([], [PIN], "/usr/bin/gpg", "no provider public key was fetched"),
    ],
)
def test_missing_keys_or_pins_are_unverified_without_running_gpg(keys, pins, gpg, reason):
    fake = FakeGpg()
    verdict = openpgp.verify_detached(b"{}", b"sig", keys, pins, gpg=gpg, runner=fake)
    assert verdict.status == openpgp.UNVERIFIED
    assert reason in verdict.reason
    assert fake.calls == []


def test_an_absent_or_failing_gpg_is_unverified(monkeypatch):
    monkeypatch.setattr(openpgp.shutil, "which", lambda name: None)
    absent = openpgp.verify_detached(b"{}", b"sig", [b"key"], [PIN])
    assert (absent.status, absent.reason) == (openpgp.UNVERIFIED, "gpg is not installed")

    failing = openpgp.verify_detached(
        b"{}", b"sig", [b"key"], [PIN], gpg="/usr/bin/gpg", runner=FakeGpg(fail=True)
    )
    assert failing.status == openpgp.UNVERIFIED


def _gpg(home: Path, *args: str) -> bytes:
    base = ["gpg", "--homedir", str(home), "--batch", "--no-tty", "--pinentry-mode", "loopback"]
    return subprocess.run(  # noqa: S603
        [*base, "--passphrase", "", *args], check=True, capture_output=True
    ).stdout


@pytest.mark.skipif(shutil.which("gpg") is None, reason="gpg is not installed")
def test_real_gpg_verifies_a_pinned_signature_and_rejects_tampering(tmp_path):
    home = tmp_path / "signer"
    home.mkdir(mode=0o700)
    _gpg(home, "--quick-gen-key", "csaf-test@example.test", "ed25519", "sign", "1d")
    listing = _gpg(home, "--with-colons", "--list-keys").decode()
    fingerprint = next(
        line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr")
    )
    public = _gpg(home, "--armor", "--export")
    document = tmp_path / "doc.json"
    document.write_bytes(b'{"document": {}}')
    _gpg(home, "--armor", "--detach-sign", "--output", str(tmp_path / "doc.asc"), str(document))
    signature = (tmp_path / "doc.asc").read_bytes()

    good = openpgp.verify_detached(document.read_bytes(), signature, [public], [fingerprint])
    assert (good.status, good.fingerprint) == (openpgp.VERIFIED, fingerprint)
    tampered = openpgp.verify_detached(b'{"document": 1}', signature, [public], [fingerprint])
    assert tampered.status == openpgp.BAD
    unpinned = openpgp.verify_detached(document.read_bytes(), signature, [public], ["D" * 40])
    assert unpinned.status == openpgp.UNVERIFIED


class Site:
    def __init__(self, documents: dict[str, bytes]):
        self.documents = dict(documents)
        self.files: dict[str, bytes] = {}
        self.listing_status = 200
        self.garbled_rows: set[str] = set()
        self.metadata_extra: dict = {}
        self.rolie_override: dict | None = None
        self.changes_override: str | None = None
        self.stamps: dict[str, str] = {}
        self.missing: set[str] = set()
        self.requested: list[str] = []

    def _stamp(self, name: str, index: int) -> str:
        if name in self.garbled_rows:
            return "not a date"
        return self.stamps.get(name, f"2099-01-0{index + 1}T00:00:00Z")

    def metadata(self) -> dict:
        return {
            "canonical_url": METADATA_URL,
            "distributions": [
                {"directory_url": f"https://{PROVIDER}/csaf/"},
                {
                    "rolie": {
                        "feeds": [
                            {"tlp_label": "WHITE", "url": f"https://{PROVIDER}/rolie/white.json"}
                        ]
                    }
                },
            ],
            **self.metadata_extra,
        }

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requested.append(path)
        if path == "/.well-known/csaf/provider-metadata.json":
            return httpx.Response(200, json=self.metadata())
        if path == "/csaf/changes.csv":
            if self.listing_status != 200:
                return httpx.Response(self.listing_status)
            if self.changes_override is not None:
                return httpx.Response(200, text=self.changes_override)
            body = "".join(
                f'"{name}","{self._stamp(name, i)}"\n'
                for i, name in enumerate(sorted(self.documents))
                if name.startswith("2099/")
            )
            return httpx.Response(200, text=body)
        if path == "/rolie/white.json":
            if self.rolie_override is not None:
                return httpx.Response(200, json=self.rolie_override)
            entries = [
                {"updated": "2099-02-01T00:00:00Z", "content": {"src": f"../csaf/{name}"}}
                for name in sorted(self.documents)
                if name.startswith("rolie/")
            ]
            return httpx.Response(200, json={"feed": {"entry": entries}})
        name = path.removeprefix("/csaf/")
        if name in self.missing:
            return httpx.Response(404)
        if name in self.documents:
            return httpx.Response(200, content=self.documents[name])
        if path in self.files:
            return httpx.Response(200, content=self.files[path])
        return httpx.Response(404)


@pytest.fixture
def poll(session, monkeypatch):
    @contextmanager
    def same_session():
        yield session
        session.flush()

    monkeypatch.setattr(intel_jobs, "session_scope", same_session)
    provider = f"{uuid.uuid4().hex[:8]}.{PROVIDER}"
    policy = {"csaf_signature_required": ""}
    monkeypatch.setattr(
        intel_jobs, "get_settings", lambda: Settings(csaf_providers=provider, **policy)
    )

    def run(site: Site, **payload):
        def rehost(request: httpx.Request) -> httpx.Response:
            if request.url.host == provider:
                request = httpx.Request(request.method, request.url.copy_with(host=PROVIDER))
            return site(request)

        monkeypatch.setattr(
            feeds,
            "http_client",
            lambda timeout=None: httpx.Client(
                transport=httpx.MockTransport(rehost), follow_redirects=True
            ),
        )
        return intel_jobs.poll_csaf({"provider": provider, **payload})

    run.source = f"csaf:{provider}"
    run.policy = policy
    return run


def _ranges(session, record: str) -> int:
    return session.query(AffectedRange).filter_by(source_record=record).count()


def _audits(session, action: str) -> list[AuditEvent]:
    return list(session.execute(select(AuditEvent).where(AuditEvent.action == action)).scalars())


def _row(session, poll, name: str) -> CsafDocument:
    session.expire_all()
    return session.get(CsafDocument, (poll.source, f"https://{PROVIDER}/csaf/{name}"))


@pytest.mark.usefixtures("engine")
def test_a_document_that_leaves_a_complete_listing_is_retracted(session, poll):
    site = Site(
        {
            "2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json"),
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
        }
    )
    assert poll(site)["documents"] == 2
    assert _row(session, poll, "2099/rhsa-2099_0001.json").source_record == "csaf:RHSA-2099:0001"
    session.query(Job).filter(Job.kind == "correlate.advisory").delete()

    del site.documents["2099/rhsa-2099_0001.json"]
    result = poll(site)
    assert (result["status"], result["retracted"], result["documents"]) == ("ok", 1, 0)
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").retracted_at is not None

    [audit] = _audits(session, "CSAF_DOCUMENT_RETRACTED")
    assert audit.subject == "advisory_source:csaf:RHSA-2099:0001"
    assert audit.detail["vulnerabilities"] == ["CVE-2099-10001", "CVE-2099-10002"]
    queued = {j.key for j in session.query(Job).filter(Job.kind == "correlate.advisory")}
    assert queued == {"CVE-2099-10001", "CVE-2099-10002"}

    assert poll(site)["retracted"] == 0
    assert len(_audits(session, "CSAF_DOCUMENT_RETRACTED")) == 1


@pytest.mark.usefixtures("engine")
def test_a_partly_unreadable_listing_never_retracts(session, poll):
    site = Site(
        {
            "2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json"),
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
        }
    )
    poll(site)

    site.garbled_rows.add("2099/rhsa-2099_0001.json")
    result = poll(site)
    assert result["retracted"] == 0
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").retracted_at is None
    assert _audits(session, "CSAF_DOCUMENT_RETRACTED") == []

    site.garbled_rows.clear()
    del site.documents["2099/rhsa-2099_0001.json"]
    assert poll(site)["retracted"] == 1


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("envelope", [{}, {"feed": {}}, {"feed": {"entry": "x"}}, []])
def test_a_malformed_rolie_feed_beside_a_populated_listing_never_retracts(
    session, poll, envelope
):
    site = Site(
        {
            "2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json"),
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
        }
    )
    poll(site)

    del site.documents["2099/rhsa-2099_0001.json"]
    site.rolie_override = envelope
    result = poll(site)
    assert result["retracted"] == 0
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").retracted_at is None

    site.rolie_override = None
    assert poll(site)["retracted"] == 1


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("href", ["", "   "])
def test_a_rolie_row_with_a_blank_reference_never_retracts(session, poll, href):
    site = Site(
        {
            "2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json"),
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
        }
    )
    poll(site)

    del site.documents["2099/rhsa-2099_0001.json"]
    site.rolie_override = {
        "feed": {
            "entry": [
                {"updated": "2099-02-01T00:00:00Z", "link": [{"rel": "self", "href": href}]}
            ]
        }
    }
    assert poll(site)["retracted"] == 0
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").retracted_at is None


@pytest.mark.usefixtures("engine")
def test_a_persistently_unreadable_row_does_not_stall_the_readable_backlog(session, poll):
    names = [
        "2099/alsa-2099_0007.json",
        "2099/rhsa-2099_0001.json",
        "2099/rhsa-vex-2099_30001.json",
    ]
    site = Site({name: _raw(name.removeprefix("2099/")) for name in names})
    site.documents["2099/zzz-unreadable.json"] = _raw("alsa-2099_0007.json")
    site.garbled_rows.add("2099/zzz-unreadable.json")

    for expected in (1, 1, 1, 0):
        assert poll(site, limit=1)["documents"] == expected
    assert session.get(IntelSource, poll.source).cursor is None
    for name in names:
        assert _row(session, poll, name).last_read_at is not None

    site.garbled_rows.clear()
    assert poll(site, limit=1)["documents"] == 1
    assert _row(session, poll, "2099/zzz-unreadable.json").last_read_at is not None


@pytest.mark.usefixtures("engine")
def test_an_advisory_that_recovers_behind_a_later_row_is_still_read(session, poll):
    site = Site(
        {
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
            "2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json"),
        }
    )
    site.garbled_rows.add("2099/alsa-2099_0007.json")
    assert poll(site)["documents"] == 1
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _ranges(session, "csaf:ALSA-2099:0007") == 0
    assert session.get(IntelSource, poll.source).cursor is None

    site.garbled_rows.clear()
    assert poll(site)["documents"] == 1, "the document already read is not read again"
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("failure", ["listing", "empty"])
def test_a_failed_or_empty_listing_never_retracts(session, poll, failure):
    site = Site({"2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json")})
    poll(site)

    if failure == "listing":
        site.listing_status = 503
    else:
        site.documents.clear()
    result = poll(site)
    assert result["retracted"] == 0
    assert result["status"] == ("failed" if failure == "listing" else "ok")
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").retracted_at is None
    assert _audits(session, "CSAF_DOCUMENT_RETRACTED") == []


@pytest.mark.usefixtures("engine")
def test_a_retracted_document_that_returns_is_read_again(session, poll):
    document = _raw("rhsa-2099_0001.json")
    site = Site(
        {
            "2099/rhsa-2099_0001.json": document,
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
        }
    )
    poll(site)
    del site.documents["2099/rhsa-2099_0001.json"]
    poll(site)
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0

    site.documents["2099/rhsa-2099_0001.json"] = document
    result = poll(site)
    assert result["documents"] == 1
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").retracted_at is None


@pytest.mark.usefixtures("engine")
def test_a_document_still_listed_at_another_url_is_kept(session, poll):
    document = _raw("rhsa-2099_0001.json")
    site = Site({"2099/rhsa-2099_0001.json": document, "rolie/rhsa-2099_0001.json": document})
    poll(site)
    del site.documents["2099/rhsa-2099_0001.json"]

    assert poll(site)["retracted"] == 0
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine")
def test_a_document_read_before_the_ledger_is_retracted_by_its_file_name(session, poll):
    csaf.ingest_document(session, json.loads(_raw("rhsa-2099_0001.json")))
    future = datetime(2100, 1, 1, tzinfo=UTC).isoformat()
    session.add(IntelSource(name=poll.source, cursor=f"{future}|z"))
    session.flush()
    site = Site(
        {
            "2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json"),
            "2099/alsa-2099_0007.json": _raw("alsa-2099_0007.json"),
        }
    )
    assert poll(site)["documents"] == 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").source_record is None

    del site.documents["2099/rhsa-2099_0001.json"]
    assert poll(site)["retracted"] == 1
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0


@pytest.mark.usefixtures("engine")
def test_a_hash_mismatch_rejects_the_document_until_it_is_fixed(session, poll):
    document = _raw("rhsa-2099_0001.json")
    site = Site({"2099/rhsa-2099_0001.json": document})
    site.files["/csaf/2099/rhsa-2099_0001.json.sha256"] = _sha(b"tampered")

    result = poll(site)
    assert (result["rejected"], result["new"]) == (1, 0)
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    row = _row(session, poll, "2099/rhsa-2099_0001.json")
    assert row.integrity == "rejected" and "sha256 mismatch" in row.integrity_detail
    assert "integrity" in session.get(IntelSource, poll.source).last_error
    [audit] = _audits(session, "CSAF_DOCUMENT_REJECTED")
    assert audit.detail["reason"].startswith("sha256 mismatch")

    assert poll(site)["rejected"] == 1
    assert len(_audits(session, "CSAF_DOCUMENT_REJECTED")) == 1

    site.files["/csaf/2099/rhsa-2099_0001.json.sha256"] = _sha(document)
    site.files["/csaf/2099/rhsa-2099_0001.json.sha512"] = _sha(document, "sha512")
    fixed = poll(site)
    assert (fixed["rejected"], fixed["documents"], fixed["integrity"]) == (0, 1, {"hashed": 1})
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, "2099/rhsa-2099_0001.json").integrity == "hashed"


@pytest.mark.usefixtures("engine")
def test_an_unsigned_document_is_unverified_unless_a_signature_is_required(session, poll):
    site = Site({"2099/rhsa-2099_0001.json": _raw("rhsa-2099_0001.json")})
    poll.policy["csaf_signature_required"] = "*"
    assert poll(site)["rejected"] == 1
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0

    poll.policy["csaf_signature_required"] = ""
    result = poll(site)
    assert (result["rejected"], result["integrity"]) == (0, {"unverified": 1})
    assert _row(session, poll, "2099/rhsa-2099_0001.json").integrity == "unverified"


@pytest.mark.usefixtures("engine")
def test_a_signature_is_checked_against_the_pinned_provider_key(session, poll, monkeypatch):
    document = _raw("rhsa-2099_0001.json")
    site = Site({"2099/rhsa-2099_0001.json": document})
    site.files["/csaf/2099/rhsa-2099_0001.json.asc"] = b"signature"
    site.files["/keys/signing.asc"] = b"public key"
    site.metadata_extra = {"public_openpgp_keys": [{"url": KEY_URL, "fingerprint": PIN}]}
    seen = []

    def verify(doc, signature, keys, pins, **kwargs):
        seen.append((doc, signature, list(keys), set(pins)))
        return openpgp.Verdict(openpgp.VERIFIED, "ok", PIN)

    monkeypatch.setattr(openpgp, "verify_detached", verify)
    poll.policy["csaf_signature_required"] = "*"
    result = poll(site)
    assert (result["rejected"], result["integrity"]) == (0, {"signed": 1})
    assert seen == [(document, b"signature", [b"public key"], {PIN})]
    assert _row(session, poll, "2099/rhsa-2099_0001.json").integrity == "signed"
    assert site.requested.count("/keys/signing.asc") == 1


RHSA = "2099/rhsa-2099_0001.json"
ALSA = "2099/alsa-2099_0007.json"
VEX = "2099/rhsa-vex-2099_30001.json"


def _site(*names: str) -> Site:
    return Site({name: _raw(name.removeprefix("2099/")) for name in names})


@pytest.mark.usefixtures("engine")
def test_a_document_listed_late_with_a_timestamp_before_the_cursor_is_read(session, poll):
    site = _site(RHSA)
    site.stamps = {RHSA: "2099-03-01T00:00:00Z", ALSA: "2098-01-01T00:00:00Z"}
    assert poll(site)["documents"] == 1
    cursor = session.get(IntelSource, poll.source).cursor
    assert cursor.startswith("2099-03-01")

    site.documents[ALSA] = _raw("alsa-2099_0007.json")
    assert poll(site)["documents"] == 1
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0
    assert _row(session, poll, ALSA).last_read_at is not None
    assert session.get(IntelSource, poll.source).cursor == cursor, "a backfill never rewinds it"
    assert poll(site)["documents"] == 0


@pytest.mark.usefixtures("engine")
def test_a_late_listed_document_stays_unread_until_the_limit_reaches_it(session, poll):
    site = _site(RHSA)
    site.stamps = {
        RHSA: "2099-03-01T00:00:00Z",
        ALSA: "2098-01-01T00:00:00Z",
        VEX: "2098-01-02T00:00:00Z",
    }
    poll(site)
    site.documents |= _site(ALSA, VEX).documents
    assert [poll(site, limit=1)["documents"] for _ in range(3)] == [1, 1, 0]
    assert _row(session, poll, ALSA).last_read_at and _row(session, poll, VEX).last_read_at


@pytest.mark.usefixtures("engine")
def test_a_document_read_before_revisions_were_kept_is_not_read_again(session, poll):
    site = _site(RHSA, ALSA)
    poll(site)
    for name in (RHSA, ALSA):
        _row(session, poll, name).read_revision = None
        session.flush()
    assert poll(site)["documents"] == 0
    site.stamps[RHSA] = "2099-05-01T00:00:00Z"
    assert poll(site)["documents"] == 1


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("failure", ["rejected", "unsupported", "malformed", "not json", "missing"])
@pytest.mark.parametrize("garbled", [True, False])
def test_the_oldest_document_failing_every_time_does_not_starve_later_ones(
    session, poll, failure, garbled
):
    first = "2099/aaa-broken.json"
    site = _site(ALSA, RHSA, VEX)
    broken = json.loads(_raw("rhsa-2099_0001.json"))
    if failure == "unsupported":
        broken["document"]["csaf_version"] = "3.0"
    elif failure == "malformed":
        broken["document"]["tracking"] = ["not an object"]
    site.documents[first] = b"<html>" if failure == "not json" else json.dumps(broken).encode()
    if failure == "rejected":
        site.files[f"/csaf/{first}.sha256"] = _sha(b"tampered")
    if failure == "missing":
        site.missing.add(first)
    if garbled:
        site.documents["2099/zzz.json"] = b"{}"
        site.garbled_rows.add("2099/zzz.json")

    results = [poll(site, limit=1) for _ in range(5)]
    assert [r["status"] for r in results] == ["ok"] * 5
    for name in (ALSA, RHSA, VEX):
        assert _row(session, poll, name).integrity == "unverified", name
    row = _row(session, poll, first)
    assert row.integrity == ("rejected" if failure == "rejected" else "unreadable")
    assert site.requested.count(f"/csaf/{first}") == 2, "retried once nothing unread was left"

    site.files.clear()
    site.missing.clear()
    site.documents[first] = _raw("rhsa-2099_0001.json")
    assert poll(site, limit=1)["documents"] == 1
    assert _row(session, poll, first).integrity == "unverified"


@pytest.mark.usefixtures("engine")
def test_failing_documents_take_turns_and_a_new_revision_is_read_at_once(session, poll):
    broken = {f"2099/broken-{n}.json": b"[]" for n in range(3)}
    site = Site(broken)
    poll(site)
    site.requested.clear()
    for _ in range(3):
        poll(site, limit=1)
    fetched = [p.removeprefix("/csaf/") for p in site.requested if p.endswith("json")]
    assert [p for p in fetched if p in broken] == sorted(broken)

    site.stamps["2099/broken-2.json"] = "2099-06-01T00:00:00Z"
    site.documents["2099/broken-2.json"] = _raw("alsa-2099_0007.json")
    assert poll(site, limit=1)["new"] == 1


def test_retries_get_a_bounded_share_of_a_poll():
    def entries(prefix: str, count: int) -> list[csaf.IndexEntry]:
        stamp = datetime(2099, 1, 1, tzinfo=UTC)
        return [csaf.IndexEntry(stamp, f"https://x.test/{prefix}{n}.json") for n in range(count)]

    def shares(fresh: int, failed: int, limit: int) -> tuple[int, int]:
        chosen = csaf_ledger.select_for_poll(entries("n", fresh), entries("f", failed), limit)
        retried = sum("/f" in e.url for e in chosen)
        return len(chosen) - retried, retried

    assert shares(1000, 1000, 100) == (75, 25)
    assert shares(1000, 5, 100) == (95, 5)
    assert shares(0, 1000, 100) == (0, 25)
    assert shares(1000, 1000, 1) == (1, 0)
    assert shares(0, 1000, 1) == (0, 1)
    assert shares(1000, 0, 100) == (100, 0)


@pytest.mark.usefixtures("engine")
def test_a_provider_outage_stops_the_poll_but_not_the_next_ones(session, poll):
    site = _site(ALSA, RHSA)
    serve = site.__class__.__call__

    def flaky(request):
        if request.url.path == f"/csaf/{ALSA}":
            return httpx.Response(503)
        return serve(site, request)

    assert poll(flaky)["status"] == "failed"
    assert (poll(flaky, limit=1)["status"], _ranges(session, "csaf:RHSA-2099:0001") > 0) == (
        "ok",
        True,
    )
    assert poll(site)["documents"] == 1
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0


ROW = '"2099/alsa-2099_0007.json","2099-01-01T00:00:00Z"'


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize(
    "changes",
    [
        "",
        f'{ROW}\n"2099/rhsa-2099_0001.jso","2099-01-02T00:00:00Z"\n',
        f'{ROW}\n"","2099-01-02T00:00:00Z"\n',
        f'{ROW}\n"2099/rhsa-2099_0001.json,"2099-01-02T00:00:00Z"\n',
        f'"2099/rhsa-2099_0001.json,"2099-01-02T00:00:00Z"\n{ROW}\n',
        f'{ROW}\n"2099/rhsa-2099_0001.json","2099-01',
    ],
)
def test_a_damaged_changes_file_beside_a_populated_feed_never_retracts(session, poll, changes):
    site = _site(RHSA, ALSA)
    site.documents["rolie/rhsa-vex-2099_30001.json"] = _raw("rhsa-vex-2099_30001.json")
    poll(site)

    site.changes_override = changes
    result = poll(site)
    assert (result["status"], result["retracted"]) == ("ok", 0)
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, RHSA).retracted_at is None

    site.changes_override = f"{ROW}\n"
    assert poll(site)["retracted"] == 1


def test_a_stray_quote_costs_only_its_own_row():
    body = f'"2099/bad.json,"2099-01-02T00:00:00Z"\n{ROW}\n'
    entries, complete = csaf.changes_listing(body, f"https://{PROVIDER}/csaf/")
    assert [e.url for e in entries] == [f"https://{PROVIDER}/csaf/{ALSA}"]
    assert not complete


def test_companion_files_in_a_changes_file_do_not_make_it_incomplete():
    body = f'{ROW}\n"{ALSA}.sha256","2099-01-01T00:00:00Z"\n"{ALSA}.asc","2099-01-01T00:00:00Z"\n'
    entries, complete = csaf.changes_listing(body, f"https://{PROVIDER}/csaf/")
    assert len(entries) == 1 and complete


@pytest.mark.parametrize(
    "feed",
    [
        {"entry": [], "link": [{"rel": "next", "href": "page2.json"}]},
        {"entry": [{"updated": "2099-01-01T00:00:00Z", "content": "x"}]},
        {"entry": [{"updated": "2099-01-01T00:00:00Z", "content": {"src": "../csaf/"}}]},
        {"entry": [{"updated": "2099-01-01T00:00:00Z", "content": {"src": "https://[x/a.json"}}]},
        {"entry": [{"updated": "2099-01-01T00:00:00Z", "link": 3}]},
    ],
)
def test_a_rolie_feed_that_may_hold_more_is_not_complete(feed):
    assert csaf.rolie_listing({"feed": feed}, f"https://{PROVIDER}/rolie/white.json") == ([], False)


FEED = {"tlp_label": "WHITE", "url": f"https://{PROVIDER}/rolie/white.json"}


@pytest.mark.parametrize(
    ("distribution", "understood"),
    [
        ({"rolie": {"feeds": [FEED]}}, True),
        ({"rolie": {"feeds": [FEED, {**FEED, "tlp_label": "AMBER"}]}}, True),
        ({"directory_url": f"https://{PROVIDER}/csaf/"}, True),
        ({"directory_url": None}, False),
        ({"rolie": {"feeds": [{"tlp_label": "WHITE"}]}}, False),
        ({"rolie": {"feeds": [{"url": FEED["url"]}]}}, False),
        ({"rolie": {"feeds": "x"}}, False),
        ({"rolie": []}, False),
        ({}, False),
        ("x", False),
    ],
)
def test_a_distribution_that_cannot_be_read_makes_the_listing_incomplete(distribution, understood):
    metadata = {"distributions": [distribution]}
    assert csaf.distributions_understood(metadata) is understood
    csaf.public_rolie_feeds(metadata), csaf.directory_urls(metadata)


@pytest.mark.usefixtures("engine")
def test_a_feed_that_drops_out_of_damaged_metadata_never_retracts(session, poll):
    site = _site(ALSA)
    site.documents["rolie/rhsa-2099_0001.json"] = _raw("rhsa-2099_0001.json")
    poll(site)
    site.metadata_extra = {
        "distributions": [
            {"directory_url": f"https://{PROVIDER}/csaf/"},
            {"rolie": {"feeds": [{"tlp_label": "WHITE", "url": None}]}},
        ]
    }
    assert poll(site)["retracted"] == 0
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


FEED_URL = f"https://{PROVIDER}/rolie/white.json"
PAGE_TWO = f"https://{PROVIDER}/rolie/page2.json"


def _page(*names: str, following=None, **envelope) -> dict:
    entry = [
        {"updated": "2099-02-01T00:00:00Z", "content": {"src": f"/csaf/{name}"}} for name in names
    ]
    link = [{"rel": "self", "href": "ignored.json"}]
    if following is not None:
        link.append({"rel": "next", "href": following})
    return {"feed": {"entry": entry, "link": link, **envelope}}


class Pages:
    """A server of ROLIE pages by full URL: a dict is a body, a string redirects, an int fails."""

    def __init__(self, pages: dict[str, object]):
        self.pages = pages
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        page = self.pages.get(str(request.url), 404)
        if isinstance(page, Exception):
            raise page
        if isinstance(page, int):
            return httpx.Response(page)
        if isinstance(page, str):
            return httpx.Response(302, headers={"Location": page})
        if isinstance(page, bytes):
            return httpx.Response(200, content=page)
        return httpx.Response(200, json=page)

    def listing(self) -> tuple[list[str], bool]:
        # The real client follows redirects by default.
        with httpx.Client(transport=httpx.MockTransport(self), follow_redirects=True) as client:
            entries, complete = feeds.rolie_feed_listing(client, FEED_URL)
        return [entry.url.rpartition("/")[2] for entry in entries], complete

    @property
    def asked(self) -> list[str]:
        return [str(request.url) for request in self.requests]


@pytest.mark.parametrize("following", ["page2.json", "/rolie/page2.json", PAGE_TWO])
def test_rolie_pages_are_followed_and_combined(following):
    third = f"https://{PROVIDER}/rolie/page3.json"
    site = Pages(
        {
            FEED_URL: _page("a.json", following=following),
            PAGE_TWO: _page("b.json", following="page3.json"),
            third: _page("c.json"),
        }
    )
    assert site.listing() == (["a.json", "b.json", "c.json"], True)
    assert site.asked == [FEED_URL, PAGE_TWO, third]


def test_same_origin_redirects_are_followed_and_set_the_base_of_the_next_link():
    moved, last = f"https://{PROVIDER}/v2/two.json", f"https://{PROVIDER}/v2/three.json"
    site = Pages(
        {
            FEED_URL: _page("a.json", following="page2.json"),
            PAGE_TWO: moved,
            moved: _page("b.json", following="three.json"),
            last: _page("c.json"),
        }
    )
    assert site.listing() == (["a.json", "b.json", "c.json"], True)


@pytest.mark.parametrize(
    "second",
    [
        500,
        404,
        304,
        httpx.ReadTimeout("slow"),
        b"not json",
        b"[]",
        {},
        {"feed": {"entry": "x"}},
    ],
)
def test_a_failed_or_malformed_next_page_keeps_what_was_read_and_is_incomplete(second):
    site = Pages({FEED_URL: _page("a.json", following="page2.json"), PAGE_TWO: second})
    assert site.listing() == (["a.json"], False)


@pytest.mark.parametrize(
    "following",
    [
        "https://evil.test/page2.json",
        "//evil.test/page2.json",
        f"http://{PROVIDER}/rolie/page2.json",
        f"https://{PROVIDER}:8443/rolie/page2.json",
        f"https://{PROVIDER}@evil.test/page2.json",
        "file:///etc/passwd",
        "https://[x/page2.json",
        f"https://{PROVIDER}:99999/page2.json",
        "",
        "   ",
        7,
    ],
)
def test_an_unusable_or_cross_origin_next_link_is_never_requested(following):
    site = Pages({FEED_URL: _page("a.json", following=following)})
    assert site.listing() == (["a.json"], False)
    assert site.asked == [FEED_URL]


@pytest.mark.parametrize(
    "target", ["https://evil.test/page2.json", f"http://{PROVIDER}/rolie/page2.json"]
)
def test_a_next_page_redirect_to_another_origin_is_never_requested(target):
    site = Pages(
        {
            FEED_URL: _page("a.json", following="page2.json"),
            PAGE_TWO: target,
            target: _page("b.json"),
        }
    )
    assert site.listing() == (["a.json"], False)
    assert site.asked == [FEED_URL, PAGE_TWO]


@pytest.mark.parametrize("back", ["white.json", "page2.json", "white.json#again"])
def test_a_cycle_of_rolie_pages_ends_the_walk_as_incomplete(back):
    site = Pages(
        {
            FEED_URL: _page("a.json", following="page2.json"),
            PAGE_TWO: _page("b.json", following=back),
        }
    )
    assert site.listing() == (["a.json", "b.json"], False)
    assert site.asked == [FEED_URL, PAGE_TWO]


def test_a_redirect_loop_on_a_next_page_ends_the_walk():
    site = Pages({FEED_URL: _page("a.json", following="page2.json"), PAGE_TWO: PAGE_TWO})
    assert site.listing() == (["a.json"], False)
    assert site.asked == [FEED_URL, PAGE_TWO]

    hops = {f"https://{PROVIDER}/hop{i}": f"/hop{i + 1}" for i in range(50)}
    site = Pages({FEED_URL: _page("a.json", following="/hop0"), **hops})
    assert site.listing() == (["a.json"], False)
    assert len(site.asked) == 2 + feeds.CSAF_MAX_REDIRECTS


@pytest.mark.parametrize(("limit", "complete"), [(3, True), (2, False)])
def test_a_feed_longer_than_the_page_limit_is_incomplete(monkeypatch, limit, complete):
    monkeypatch.setattr(feeds, "ROLIE_MAX_PAGES", limit)
    site = Pages(
        {
            FEED_URL: _page("a.json", following="page2.json"),
            PAGE_TWO: _page("b.json", following="page3.json"),
            f"https://{PROVIDER}/rolie/page3.json": _page("c.json"),
        }
    )
    names, whole = site.listing()
    assert (len(names), whole, len(site.asked)) == (limit, complete, limit)


@pytest.mark.parametrize(
    "link",
    [
        {"rel": "next", "href": "page2.json"},
        ["page2.json"],
        [{"rel": "next", "href": "page2.json"}, {"rel": "next", "href": "page3.json"}],
    ],
)
def test_links_that_may_hide_a_next_page_make_the_feed_incomplete(link):
    site = Pages({FEED_URL: _page("a.json", link=link), PAGE_TWO: _page("b.json")})
    assert site.listing() == (["a.json"], False)


class PagedSite(Site):
    """A provider with no directory whose feed has two pages, each a list of document names."""

    def __init__(self, first: list[str], second: list[str]):
        super().__init__({name: _raw(name) for name in first + second})
        self.metadata_extra = {"distributions": [{"rolie": {"feeds": [FEED]}}]}
        self.first, self.second = first, second
        self.next_href = "page2.json"
        self.second_status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rolie/white.json":
            body = _page(*self.first, following=self.next_href)
            return httpx.Response(200, json=body, headers={"ETag": '"same"'})
        if request.url.path == "/rolie/page2.json":
            return httpx.Response(self.second_status, json=_page(*self.second))
        return super().__call__(request)


@pytest.mark.usefixtures("engine")
def test_an_advisory_only_on_page_two_is_ingested_and_can_be_retracted(session, poll):
    site = PagedSite(["alsa-2099_0007.json"], ["rhsa-2099_0001.json"])
    result = poll(site)
    assert (result["status"], result["documents"], result["skipped"]) == ("ok", 2, 0)
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0

    # The first page is unchanged, ETag included, and the second one is still looked at.
    site.second = []
    assert poll(site)["retracted"] == 1
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    site.second = ["rhsa-2099_0001.json"]
    assert poll(site)["documents"] == 1
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize(
    "broken",
    [
        {"second_status": 503},
        {"next_href": "https://evil.test/page2.json"},
        {"next_href": "white.json"},
        {"next_href": 7},
    ],
)
def test_an_unfinished_walk_ingests_what_it_read_and_never_retracts(session, poll, broken):
    site = PagedSite(["alsa-2099_0007.json"], ["rhsa-2099_0001.json"])
    poll(site)
    for name, value in broken.items():
        setattr(site, name, value)
    site.first = ["rhsa-vex-2099_30001.json"]
    site.documents["rhsa-vex-2099_30001.json"] = _raw("rhsa-vex-2099_30001.json")
    result = poll(site)
    assert (result["status"], result["documents"], result["retracted"]) == ("ok", 1, 0)
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0


@pytest.mark.usefixtures("engine")
def test_page_two_is_read_after_an_upgrade_whose_cursor_is_already_past_it(session, poll):
    session.add(IntelSource(name=poll.source, cursor=f"2099-06-01T00:00:00+00:00|{FEED_URL}"))
    session.flush()
    site = PagedSite(["alsa-2099_0007.json"], ["rhsa-2099_0001.json"])
    assert poll(site)["documents"] == 1, "only the first page was read before the ledger"
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


def test_rolie_pages_are_never_requested_conditionally():
    site = Pages({FEED_URL: _page("a.json", following="page2.json"), PAGE_TWO: _page("b.json")})
    for _ in range(2):
        site.listing()
    sent = {name.lower() for request in site.requests for name in request.headers}
    assert not sent & {"if-none-match", "if-modified-since"}


def test_a_first_page_may_redirect_within_its_origin():
    moved = f"https://{PROVIDER}/v2/one.json"
    site = Pages(
        {
            FEED_URL: moved,
            moved: _page("a.json", following="two.json"),
            f"https://{PROVIDER}/v2/two.json": _page("b.json"),
        }
    )
    assert site.listing() == (["a.json", "b.json"], True)


OFF_ORIGIN = [
    "https://evil.test/listing",
    f"http://{PROVIDER}/listing",
    f"https://{PROVIDER}:8443/listing",
]


@pytest.mark.parametrize("target", OFF_ORIGIN)
@pytest.mark.parametrize("hops", [0, 1])
def test_a_first_page_redirect_off_its_origin_is_never_requested(target, hops):
    middle = f"https://{PROVIDER}/moved.json"
    route = {FEED_URL: middle, middle: target} if hops else {FEED_URL: target}
    site = Pages({**route, target: _page("a.json")})
    with pytest.raises(feeds.RedirectRefused):
        site.listing()
    assert site.asked == list(route)


class RedirectingSite(Site):
    """Sends the given paths elsewhere; any other origin serves a valid but wrong listing."""

    def __init__(self, documents: dict[str, bytes]):
        super().__init__(documents)
        self.redirects: dict[str, str] = {}
        self.strayed: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if (url.scheme, url.host, url.port) != ("https", PROVIDER, None):
            self.strayed.append(str(url))
            if url.path == "/metadata.json":
                return httpx.Response(200, json=self.metadata())
            if url.path == "/listing":
                return httpx.Response(200, json=_page("rhsa-vex-2099_30001.json"))
            return httpx.Response(200, text=f'"{VEX}","2099-05-01T00:00:00Z"\n')
        if url.path in self.redirects:
            return httpx.Response(302, headers={"Location": self.redirects[url.path]})
        return super().__call__(request)


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("target", OFF_ORIGIN)
def test_a_feed_redirected_off_its_origin_retracts_nothing_and_others_are_read(
    session, poll, target
):
    feed_only = "rolie/rhsa-2099_0001.json"
    site = RedirectingSite({feed_only: _raw("rhsa-2099_0001.json"), ALSA: _raw(ALSA[5:])})
    poll(site)
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0

    site.redirects["/rolie/white.json"] = target
    site.documents[VEX] = _raw(VEX[5:])
    with structlog.testing.capture_logs() as logs:
        result = poll(site)
    assert (result["status"], result["documents"], result["retracted"]) == ("ok", 1, 0)
    assert site.strayed == []
    assert _row(session, poll, feed_only).retracted_at is None
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, VEX).last_read_at is not None, "the directory is still read"
    [refusal] = [line for line in logs if line["event"] == "intel.csaf_listing_refused"]
    assert refusal["listing"] == FEED_URL

    site.redirects.clear()
    del site.documents[feed_only]
    assert poll(site)["retracted"] == 1


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize(
    "target",
    ["https://evil.test/changes.csv", f"http://{PROVIDER}/csaf/changes.csv"],
)
def test_a_changes_file_redirected_off_its_origin_retracts_nothing(session, poll, target):
    feed_only = "rolie/rhsa-vex-2099_30001.json"
    site = RedirectingSite({RHSA: _raw(RHSA[5:]), ALSA: _raw(ALSA[5:])})
    poll(site)

    site.redirects["/csaf/changes.csv"] = target
    site.documents[feed_only] = _raw("rhsa-vex-2099_30001.json")
    result = poll(site)
    assert (result["status"], result["documents"], result["retracted"]) == ("ok", 1, 0)
    assert site.strayed == []
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, feed_only).last_read_at is not None, "the feed is still read"


@pytest.mark.usefixtures("engine")
def test_a_changes_file_may_redirect_within_its_origin(session, poll):
    site = RedirectingSite({RHSA: _raw(RHSA[5:]), ALSA: _raw(ALSA[5:])})
    poll(site)
    site.redirects["/csaf/changes.csv"] = "/moved/changes.csv"
    site.files["/moved/changes.csv"] = f'"{ALSA}","2099-01-01T00:00:00Z"\n'.encode()
    assert poll(site)["retracted"] == 1


@pytest.mark.parametrize(
    ("target", "found"),
    [("https://cdn.test/metadata.json", True), ("http://cdn.test/metadata.json", False)],
)
def test_provider_metadata_may_redirect_to_another_host_only_over_https(target, found):
    site = RedirectingSite({})
    site.redirects["/.well-known/csaf/provider-metadata.json"] = target
    with httpx.Client(transport=httpx.MockTransport(site), follow_redirects=True) as client:
        if found:
            assert feeds.discover_csaf_provider(client, METADATA_URL)[1] == site.metadata()
        else:
            with pytest.raises(feeds.FeedError, match="non-https"):
                feeds.discover_csaf_provider(client, METADATA_URL)
    assert site.strayed == ([target] if found else [])


ELSEWHERE = [
    "https://evil.test/file",
    f"http://{PROVIDER}/file",
    f"https://{PROVIDER}:8443/file",
]
NOWHERE = ["https://[x/file", f"https://{PROVIDER}:99999/file", ""]


class Rerouted(RedirectingSite):
    """Any other origin serves the genuine document, so only the redirect rule can refuse it."""

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if (url.scheme, url.host, url.port) != ("https", PROVIDER, None):
            self.strayed.append(str(url))
            return httpx.Response(200, content=self.files["/file"])
        if self.redirects.get(url.path) == "":
            return httpx.Response(302)
        return super().__call__(request)


def _rerouted(suffix: str, target: str) -> Rerouted:
    site = Rerouted({RHSA: _raw(RHSA[5:]), ALSA: _raw(ALSA[5:])})
    site.redirects[f"/csaf/{RHSA}{suffix}"] = target
    document = site.documents[RHSA]
    site.files["/file"] = {
        "": document,
        ".sha256": _sha(document),
        ".sha512": _sha(document, "sha512"),
        ".asc": b"signature",
    }[suffix]
    return site


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("target", ELSEWHERE + NOWHERE)
@pytest.mark.parametrize("suffix", ["", ".sha256", ".sha512", ".asc"])
def test_a_document_or_companion_with_a_refused_redirect_is_rejected_and_retried(
    session, poll, suffix, target
):
    site = _rerouted(suffix, target)
    result = poll(site)
    assert (result["status"], result["rejected"], result["retracted"]) == ("ok", 1, 0)
    assert site.strayed == []
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0, "the other document is still read"
    assert _row(session, poll, RHSA).integrity == "rejected"

    poll(site)
    assert len(_audits(session, "CSAF_DOCUMENT_REJECTED")) == 1
    site.redirects.clear()
    assert (poll(site)["rejected"], _ranges(session, "csaf:RHSA-2099:0001") > 0) == (0, True)


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("suffix", ["", ".sha256"])
def test_a_refused_redirect_never_retracts_a_document_already_read(session, poll, suffix):
    site = _rerouted(suffix, ELSEWHERE[0])
    target = site.redirects.copy()
    site.redirects.clear()
    poll(site)
    site.redirects |= target
    site.stamps[RHSA] = "2099-04-01T00:00:00Z"
    result = poll(site)
    assert (result["rejected"], result["retracted"]) == (1, 0)
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0
    assert _row(session, poll, RHSA).retracted_at is None


@pytest.mark.usefixtures("engine")
def test_a_looping_document_redirect_does_not_block_the_others(session, poll):
    site = _rerouted("", f"/csaf/{RHSA}")
    result = poll(site)
    assert (result["status"], result["rejected"], result["documents"]) == ("ok", 1, 2)
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0


@pytest.mark.usefixtures("engine")
def test_documents_and_companions_may_redirect_within_their_origin(session, poll):
    document = _raw(RHSA[5:])
    site = Rerouted({RHSA: document})
    for suffix, body in (("", document), (".sha256", _sha(document))):
        site.redirects[f"/csaf/{RHSA}{suffix}"] = f"/moved{suffix}"
        site.files[f"/moved{suffix}"] = body
    result = poll(site)
    assert (result["rejected"], result["integrity"]) == (0, {"hashed": 1})
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("moved", [False, True])
def test_a_missing_hash_is_still_only_unverified(session, poll, moved):
    site = Rerouted({RHSA: _raw(RHSA[5:])})
    if moved:
        site.redirects[f"/csaf/{RHSA}.sha256"] = "/nothing-here"
    result = poll(site)
    assert (result["rejected"], result["integrity"]) == (0, {"unverified": 1})
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize(
    ("target", "status"),
    [("https://keys.test/file", "signed"), ("http://keys.test/file", "rejected")],
)
def test_a_provider_key_may_redirect_to_another_host_only_over_https(
    session, poll, monkeypatch, target, status
):
    def verify(doc, signature, keys, pins, **kwargs):
        if list(keys) == [b"public key"]:
            return openpgp.Verdict(openpgp.VERIFIED, "ok", PIN)
        return openpgp.Verdict(openpgp.UNVERIFIED, "no provider public key was fetched")

    monkeypatch.setattr(openpgp, "verify_detached", verify)
    site = Rerouted({RHSA: _raw(RHSA[5:])})
    site.files |= {f"/csaf/{RHSA}.asc": b"signature", "/file": b"public key"}
    site.metadata_extra = {"public_openpgp_keys": [{"url": KEY_URL, "fingerprint": PIN}]}
    site.redirects["/keys/signing.asc"] = target
    poll(site)
    assert _row(session, poll, RHSA).integrity == status
    assert site.strayed == ([target] if status == "signed" else [])


class Failing(Site):
    """Answers some paths with a status, a body or a transport error instead of the real file."""

    def __init__(self, documents: dict[str, bytes]):
        super().__init__(documents)
        self.failures: dict[str, int | bytes | type[Exception]] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        failure = self.failures.get(request.url.path)
        if failure is None:
            return super().__call__(request)
        self.requested.append(request.url.path)
        if isinstance(failure, int):
            return httpx.Response(failure)
        if isinstance(failure, bytes):
            return httpx.Response(200, content=failure)
        raise failure("no answer")


UNAVAILABLE = [500, 503, 429, 401, 403, httpx.ReadTimeout, httpx.ConnectError]
OVERSIZED = b"0" * 20000


def _failing(*names: str) -> Failing:
    return Failing(_site(*names).documents)


@pytest.fixture
def small_limit(monkeypatch):
    monkeypatch.setattr(feeds, "CSAF_MAX_DOCUMENT_BYTES", 10000)


@pytest.mark.usefixtures("engine")
def test_a_hash_that_recovers_with_a_mismatch_was_never_ingested_unverified(session, poll):
    site = _failing(RHSA)
    companion = f"/csaf/{RHSA}.sha256"
    site.files[companion] = _sha(b"tampered")
    site.failures[companion] = 503

    first = poll(site)
    assert (first["status"], first["new"], first["integrity"]) == ("ok", 0, {})
    row = _row(session, poll, RHSA)
    assert row.integrity == "unreadable" and "503" in row.integrity_detail
    assert row.source_record is None
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    assert "503" in session.get(IntelSource, poll.source).last_error

    site.failures.clear()
    second = poll(site)
    assert (second["rejected"], second["new"]) == (1, 0)
    row = _row(session, poll, RHSA)
    assert row.integrity == "rejected" and "sha256 mismatch" in row.integrity_detail
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("failure", UNAVAILABLE)
@pytest.mark.parametrize("suffix", [".sha256", ".sha512", ".asc"])
def test_an_unavailable_companion_leaves_the_document_for_a_later_poll(
    session, poll, suffix, failure
):
    site = _failing(RHSA, ALSA)
    site.failures[f"/csaf/{RHSA}{suffix}"] = failure
    result = poll(site)
    assert (result["status"], result["rejected"], result["skipped"]) == ("ok", 0, 1)
    assert _row(session, poll, RHSA).integrity == "unreadable"
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0, "the other document is still read"

    site.failures.clear()
    assert poll(site)["integrity"] == {"unverified": 1}
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine")
def test_an_unavailable_companion_keeps_what_an_earlier_revision_said(session, poll):
    site = _failing(RHSA)
    poll(site)
    site.stamps[RHSA] = "2099-04-01T00:00:00Z"
    site.failures[f"/csaf/{RHSA}.sha256"] = 503
    assert poll(site)["retracted"] == 0
    row = _row(session, poll, RHSA)
    assert (row.integrity, row.retracted_at) == ("unreadable", None)
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine", "small_limit")
@pytest.mark.parametrize("body", [OVERSIZED, b"", b" \n"])
@pytest.mark.parametrize("suffix", [".sha256", ".asc"])
def test_an_unusable_companion_rejects_the_document(session, poll, suffix, body):
    site = Failing({RHSA: _raw(RHSA[5:])})
    site.failures[f"/csaf/{RHSA}{suffix}"] = body
    assert poll(site)["rejected"] == 1
    assert _row(session, poll, RHSA).integrity == "rejected"
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("status", [404, 410])
def test_a_companion_confirmed_absent_leaves_the_document_unverified(session, poll, status):
    site = _failing(RHSA)
    for suffix in (".sha256", ".sha512", ".asc"):
        site.failures[f"/csaf/{RHSA}{suffix}"] = status
    assert poll(site)["integrity"] == {"unverified": 1}


@pytest.mark.usefixtures("engine")
def test_a_companion_that_never_recovers_does_not_starve_the_others(session, poll):
    first = "2099/aaa-stuck.json"
    site = _failing(ALSA, RHSA, VEX)
    site.documents[first] = _raw("rhsa-2099_0001.json")
    site.failures[f"/csaf/{first}.sha256"] = 503
    assert [poll(site, limit=1)["status"] for _ in range(5)] == ["ok"] * 5
    for name in (ALSA, RHSA, VEX):
        assert _row(session, poll, name).integrity == "unverified", name
    assert site.requested.count(f"/csaf/{first}") == 2, "once, then once nothing was unread"


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize(
    ("failure", "status", "tried"), [(httpx.ReadTimeout, "failed", 5), (503, "ok", 8)]
)
def test_only_a_run_of_unanswered_integrity_requests_ends_the_poll(
    session, poll, failure, status, tried
):
    names = [f"2099/doc-{n}.json" for n in range(8)]
    site = Failing({name: _raw("rhsa-2099_0001.json") for name in names})
    site.failures = {f"/csaf/{name}.sha256": failure for name in names}
    result = poll(site)
    assert (result["status"], result["documents"]) == (status, tried)
    assert [_row(session, poll, n).last_read_at is not None for n in names].count(True) == tried

    site.requested.clear()
    poll(site, limit=1)
    if tried < len(names):
        assert f"/csaf/{names[tried]}" in site.requested, "an unread document goes first"


OTHER_KEY_URL = f"https://{PROVIDER}/keys/other.asc"


@pytest.mark.usefixtures("engine", "small_limit")
@pytest.mark.parametrize("other_key_verifies", [False, True])
@pytest.mark.parametrize(
    ("failure", "status"),
    [
        *[(failure, "unreadable") for failure in UNAVAILABLE],
        (OVERSIZED, "rejected"),
        (b"", "rejected"),
        (404, "unreadable"),
        (410, "unreadable"),
    ],
)
def test_an_unread_key_matters_only_when_no_other_key_verifies(
    session, poll, monkeypatch, failure, status, other_key_verifies
):
    signer = b"other key" if other_key_verifies else b"signing key"

    def verify(doc, signature, keys, pins, **kwargs):
        if signer in list(keys):
            return openpgp.Verdict(openpgp.VERIFIED, "ok", PIN)
        return openpgp.Verdict(openpgp.UNVERIFIED, "no fetched provider key matches")

    monkeypatch.setattr(openpgp, "verify_detached", verify)
    site = Failing({RHSA: _raw(RHSA[5:])})
    site.files |= {
        f"/csaf/{RHSA}.asc": b"signature",
        "/keys/signing.asc": b"signing key",
        "/keys/other.asc": b"other key",
    }
    site.metadata_extra = {
        "public_openpgp_keys": [
            {"url": KEY_URL, "fingerprint": PIN},
            {"url": OTHER_KEY_URL, "fingerprint": "B" * 40},
        ]
    }
    site.failures["/keys/signing.asc"] = failure
    poll(site)
    expected = "signed" if other_key_verifies else status
    assert _row(session, poll, RHSA).integrity == expected
    assert (_ranges(session, "csaf:RHSA-2099:0001") > 0) == other_key_verifies

    if not other_key_verifies:
        site.failures.clear()
        assert poll(site)["integrity"] == {"signed": 1}


def _signed_site(*signed: str, unsigned: tuple[str, ...] = ()) -> Failing:
    site = Failing({name: _raw("rhsa-2099_0001.json") for name in signed})
    site.documents |= _site(*unsigned).documents
    site.files = {f"/csaf/{name}.asc": b"signature" for name in signed}
    site.files["/keys/signing.asc"] = b"signing key"
    site.metadata_extra = {"public_openpgp_keys": [{"url": KEY_URL, "fingerprint": PIN}]}
    return site


def _verifies_with(monkeypatch, key: bytes, status: str = openpgp.VERIFIED) -> None:
    def verify(doc, signature, keys, pins, **kwargs):
        if key in list(keys):
            return openpgp.Verdict(status, "judged by a fetched key", PIN)
        return openpgp.Verdict(openpgp.UNVERIFIED, "no fetched provider key matches")

    monkeypatch.setattr(openpgp, "verify_detached", verify)


@pytest.mark.usefixtures("engine")
def test_a_signed_document_waits_for_a_published_key_that_is_missing(session, poll, monkeypatch):
    _verifies_with(monkeypatch, b"signing key")
    site = _signed_site(RHSA)
    site.failures["/keys/signing.asc"] = 404

    with structlog.testing.capture_logs() as logs:
        first = poll(site)
    assert (first["status"], first["new"], first["integrity"]) == ("ok", 0, {})
    row = _row(session, poll, RHSA)
    assert (row.integrity, row.source_record) == ("unreadable", None)
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
    last_error = session.get(IntelSource, poll.source).last_error
    for shown in (row.integrity_detail, last_error):
        assert KEY_URL in shown and PIN in shown
    [warning] = [entry for entry in logs if entry["event"] == "intel.csaf_key_unread"]
    assert warning["fingerprint"] == PIN and KEY_URL in warning["error"]

    site.failures.clear()
    assert poll(site)["integrity"] == {"signed": 1}
    assert site.requested.count("/keys/signing.asc") == 2, "fetched again on the next poll"
    assert _row(session, poll, RHSA).integrity == "signed"
    assert _ranges(session, "csaf:RHSA-2099:0001") > 0


@pytest.mark.usefixtures("engine")
@pytest.mark.parametrize("failure", [404, httpx.ReadTimeout])
def test_a_missing_key_is_not_an_outage_and_leaves_unsigned_documents_alone(
    session, poll, monkeypatch, failure
):
    _verifies_with(monkeypatch, b"signing key")
    held = [f"2099/aaa-{n}.json" for n in range(intel_jobs.CSAF_MAX_NO_ANSWER + 2)]
    site = _signed_site(*held, unsigned=(ALSA,))
    site.failures["/keys/signing.asc"] = failure
    site.stamps = {name: "2099-01-01T00:00:00Z" for name in held}
    site.stamps[ALSA] = "2099-02-01T00:00:00Z"

    result = poll(site)
    assert (result["status"], result["skipped"]) == ("ok", len(held))
    assert result["integrity"] == {"unverified": 1}
    assert _ranges(session, "csaf:ALSA-2099:0007") > 0
    assert site.requested.count("/keys/signing.asc") == 1, "fetched once a poll"


@pytest.mark.usefixtures("engine")
def test_a_signature_bad_under_a_fetched_key_is_rejected_despite_a_missing_one(
    session, poll, monkeypatch
):
    _verifies_with(monkeypatch, b"signing key", openpgp.BAD)
    site = _signed_site(RHSA)
    site.metadata_extra["public_openpgp_keys"].append(
        {"url": OTHER_KEY_URL, "fingerprint": "B" * 40}
    )
    assert poll(site)["rejected"] == 1
    assert site.requested.count("/keys/other.asc") == 1
    row = _row(session, poll, RHSA)
    assert row.integrity == "rejected" and "signature rejected" in row.integrity_detail
    assert _ranges(session, "csaf:RHSA-2099:0001") == 0
