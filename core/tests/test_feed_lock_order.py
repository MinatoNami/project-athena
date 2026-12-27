from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import event, text

from athena.intel import csaf, csaf_ledger
from athena.intel.ingest import apply_epss, apply_kev, in_lock_order, upsert_advisory
from athena.intel.model import NormalisedAdvisory

LOW, HIGH = "CVE-2026-90001", "CVE-2026-90002"
WAIT = 1.0

pytestmark = pytest.mark.usefixtures("engine")


def _advisory(vulnerability_id: str, source: str) -> NormalisedAdvisory:
    return NormalisedAdvisory(
        id=vulnerability_id, source=source, source_record=f"{source}:{vulnerability_id}",
        summary=source,
    )


@pytest.fixture
def scope():
    from athena.db.base import session_scope

    def clean() -> None:
        with session_scope() as session:
            for statement in (
                "DELETE FROM csaf_document WHERE provider = 'csaf:lock-test'",
                "DELETE FROM job WHERE key LIKE 'CVE-2026-9000%'",
                "DELETE FROM vulnerability WHERE id LIKE 'CVE-2026-9000%'",
            ):
                session.execute(text(statement))

    clean()
    yield session_scope
    clean()


def _seed(scope, *sources: str) -> None:
    with scope() as session:
        for source in sources:
            for vulnerability_id in (LOW, HIGH):
                upsert_advisory(session, _advisory(vulnerability_id, source))


def _overlap(scope, writes_to: str, *writers) -> None:
    """Run writers at once, each pausing after its first write until the other has made one too.

    Writers that take the rows in different orders then hold one row each and deadlock. Writers that
    agree on an order cannot both get that far, so the pause times out and they finish in turn.
    """
    meet = threading.Barrier(len(writers))

    def run(writer) -> None:
        paused = False

        def pause(conn, cursor, statement, parameters, context, executemany) -> None:
            nonlocal paused
            if paused or not any(verb in statement for verb in writes_to.split("|")):
                return
            paused = True
            try:
                meet.wait(WAIT)
            except threading.BrokenBarrierError:
                pass

        with scope() as session:
            connection = session.connection()
            event.listen(connection, "after_cursor_execute", pause)
            try:
                writer(session)
            finally:
                event.remove(connection, "after_cursor_execute", pause)

    with ThreadPoolExecutor(len(writers)) as pool:
        for future in [pool.submit(run, writer) for writer in writers]:
            future.result(timeout=30)


VULNERABILITY_WRITES = "INSERT INTO vulnerability |UPDATE vulnerability |FOR NO KEY UPDATE"


def _feed(source: str, *ids: str):
    def write(session) -> None:
        for advisory in in_lock_order(_advisory(i, source) for i in ids):
            upsert_advisory(session, advisory)

    return write


def test_two_feeds_adding_the_same_new_advisories_do_not_deadlock(scope):
    _overlap(scope, VULNERABILITY_WRITES, _feed("a", LOW, HIGH), _feed("b", HIGH, LOW))


def test_epss_does_not_deadlock_with_a_feed(scope):
    _seed(scope, "seed")
    scores = {HIGH: (0.2, 0.2), LOW: (0.1, 0.1)}
    _overlap(
        scope, VULNERABILITY_WRITES, _feed("a", LOW, HIGH), lambda s: apply_epss(s, scores)
    )


def test_kev_does_not_deadlock_with_a_feed(scope):
    _seed(scope, "seed")
    entries = [{"cveID": HIGH}, {"cveID": LOW}, {"vendorProject": "no id"}]
    _overlap(scope, VULNERABILITY_WRITES, _feed("a", LOW, HIGH), lambda s: apply_kev(s, entries))


def test_a_csaf_document_that_drops_one_advisory_and_adds_another_does_not_deadlock(
    scope, monkeypatch
):
    _seed(scope, "seed")
    record = "csaf:lock-test"
    with scope() as session:
        dropped = _advisory(LOW, "csaf")
        dropped.source_record = record
        upsert_advisory(session, dropped)
    monkeypatch.setattr(csaf, "recorded_vulnerabilities", lambda session, source_record: {LOW})
    kept = _advisory(HIGH, "csaf")
    kept.source_record = record
    parsed = csaf.ParsedDocument(
        source_record=record, modified_at=None, withdrawn_at=None, advisories=[kept]
    )
    monkeypatch.setattr(csaf, "parse", lambda document: parsed)

    outcomes = {}
    _overlap(
        scope,
        VULNERABILITY_WRITES,
        _feed("a", LOW, HIGH),
        lambda s: outcomes.update(csaf.ingest_document(s, {})),
    )
    assert set(outcomes) == {LOW, HIGH}


def test_retracting_several_csaf_documents_locks_every_advisory_in_order(scope, monkeypatch):
    from datetime import UTC, datetime

    from athena.db.models import CsafDocument

    affected = {"csaf:first": {HIGH}, "csaf:second": {LOW}}
    _seed(scope, "seed")
    with scope() as session:
        for name in ("first", "second"):
            session.add(
                CsafDocument(
                    provider="csaf:lock-test", url=f"https://example.test/{name}.json",
                    source_record=f"csaf:{name}",
                )
            )
    monkeypatch.setattr(
        csaf, "recorded_vulnerabilities", lambda session, source_record: affected[source_record]
    )
    other = csaf.IndexEntry(url="https://example.test/other.json", updated=datetime.now(UTC))
    _overlap(
        scope,
        VULNERABILITY_WRITES,
        _feed("a", LOW, HIGH),
        lambda s: csaf_ledger.retract_missing(s, "csaf:lock-test", [other]),
    )


def test_two_feeds_queueing_the_same_advisories_do_not_deadlock(scope):
    from athena.workers.intel_jobs import _queue_correlation

    _overlap(
        scope,
        "INSERT INTO job ",
        lambda s: _queue_correlation(s, [LOW, HIGH]),
        lambda s: _queue_correlation(s, [HIGH, LOW, HIGH]),
    )
    with scope() as session:
        queued = session.execute(
            text("SELECT count(*) FROM job WHERE kind = 'correlate.advisory' AND key IN (:a, :b)"),
            {"a": LOW, "b": HIGH},
        ).scalar_one()
    assert queued == 2


def test_the_osv_and_nvd_polls_write_each_batch_in_lock_order(scope, monkeypatch):
    from athena.workers import intel_jobs

    written: list[str] = []

    def upsert(session, advisory):
        written.append(advisory.id)
        return "unchanged"

    advisories = [_advisory(HIGH, "x"), _advisory(LOW, "x")]
    monkeypatch.setattr(intel_jobs, "upsert_advisory", upsert)
    monkeypatch.setattr(intel_jobs, "record_source_result", lambda *a, **k: None)
    monkeypatch.setattr(intel_jobs.feeds, "fetch_osv_ecosystem", lambda *a, **k: iter([{}]))
    monkeypatch.setattr(intel_jobs, "parse_many", lambda records: (advisories, 0))
    intel_jobs.poll_osv({"ecosystem": "PyPI"})

    class Client:
        def window(self, params, *, page_size):
            yield {}

    monkeypatch.setattr(intel_jobs, "nvd_client", lambda http: Client())
    monkeypatch.setattr(intel_jobs.nvd, "parse_page", lambda page: (advisories, 0))
    intel_jobs.poll_nvd({"windows": 1})

    assert written == [LOW, HIGH, LOW, HIGH]
