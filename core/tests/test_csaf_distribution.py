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
from sqlalchemy import select

from athena.config import Settings
from athena.db.models import AffectedRange, AuditEvent, CsafDocument, IntelSource, Job
from athena.intel import csaf, csaf_integrity, feeds, openpgp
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
        self.requested: list[str] = []

    def _stamp(self, name: str, index: int) -> str:
        return "not a date" if name in self.garbled_rows else f"2099-01-0{index + 1}T00:00:00Z"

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
            return site(httpx.Request(request.method, request.url.copy_with(host=PROVIDER)))

        monkeypatch.setattr(
            feeds,
            "http_client",
            lambda timeout=None: httpx.Client(transport=httpx.MockTransport(rehost)),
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
    assert poll(site)["documents"] == 2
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
