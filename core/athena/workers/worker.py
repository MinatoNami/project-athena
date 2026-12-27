from __future__ import annotations

import signal
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import structlog

from athena.audit import record
from athena.config import get_settings
from athena.control import Halted
from athena.db.base import session_scope
from athena.nodes.fleet import INGEST_KIND
from athena.queue import (
    claim,
    finish,
    get_handler,
    handlers,  # noqa: F401
    publish,
    release,
    renew,
)
from athena.workers import (
    cloud,
    compromise_jobs,  # noqa: F401
    connector_jobs,  # noqa: F401
    detect,  # noqa: F401
    image,
    intel_jobs,  # noqa: F401
    investigate,  # noqa: F401
    node_ingest,
    node_status_jobs,  # noqa: F401
    notify_jobs,  # noqa: F401
    patch_jobs,
    reporting_jobs,  # noqa: F401
    repository,
    rescore,  # noqa: F401
    runtime_jobs,  # noqa: F401
    selfwatch_jobs,  # noqa: F401
    suppression_jobs,  # noqa: F401
    telemetry_jobs,  # noqa: F401
    verify_jobs,  # noqa: F401
)

log = structlog.get_logger(__name__)
_stop = threading.Event()
HALT_RETRY_SECONDS = 30
CLAIM_CHECKED_KINDS = (
    "triage.finding",
    patch_jobs.PREPARE_JOB,
    cloud.SCAN_CLOUD,
    repository.SCAN_REPOSITORY,
    image.SCAN_IMAGE,
)


def _heartbeat(job_id: int, generation: int, done: threading.Event) -> None:
    interval = max(1.0, get_settings().job_lease_seconds / 3)
    while not done.wait(interval):
        try:
            with session_scope() as session:
                if not renew(session, job_id=job_id, generation=generation):
                    log.warning("job.lease_lost", job_id=job_id, generation=generation)
                    return
        except Exception as exc:  # noqa: BLE001
            log.warning("job.lease_renew_failed", job_id=job_id, error=str(exc))


def _execute(kind: str, payload: dict, job_id: int, generation: int):
    done = threading.Event()
    beat = threading.Thread(target=_heartbeat, args=(job_id, generation, done), daemon=True)
    beat.start()
    try:
        return get_handler(kind)(payload)
    finally:
        done.set()
        beat.join()


def _install_signal_handlers() -> None:
    def handle(signum, _frame):
        log.info("shutdown.signal", signal=signum)
        _stop.set()

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)


def _run_one() -> bool:
    from athena.db.models import Job

    with session_scope() as session:
        job = claim(session)
        if job is None:
            return False
        job_id, kind, payload = job.id, job.kind, dict(job.payload)
        generation = job.claim_generation
        if kind in CLAIM_CHECKED_KINDS:
            payload["job_id"] = str(job_id)
            payload["claim_generation"] = generation

    log.info("job.start", job_id=job_id, kind=kind)
    started = time.monotonic()

    try:
        result = _execute(kind, payload, job_id, generation)
    except Halted as exc:
        with session_scope() as session:
            released = release(
                session, job_id=job_id, generation=generation, delay_seconds=HALT_RETRY_SECONDS
            )
        if released:
            log.info("job.held_by_halt", job_id=job_id, kind=kind, reason=str(exc))
        else:
            log.warning("job.lease_lost", job_id=job_id, generation=generation)
        return True
    except Exception as exc:  # noqa: BLE001
        with session_scope() as session:
            j = session.get(Job, job_id)
            if j is not None and finish(
                session,
                j,
                succeeded=False,
                error=f"{type(exc).__name__}: {exc}",
                generation=generation,
            ):
                record(
                    session,
                    actor="system:worker",
                    action="JOB_FAILED",
                    subject=f"job:{job_id}",
                    detail={"kind": kind, "error": str(exc), "attempt": j.attempts},
                )
                publish(session, topic="jobs", subject_id=str(job_id))
                if kind == INGEST_KIND and j.finished_at is not None:
                    node_ingest.announce_abandoned(session, payload)
        log.warning("job.failed", job_id=job_id, kind=kind, error=str(exc))
        return True

    with session_scope() as session:
        j = session.get(Job, job_id)
        if j is not None and finish(
            session, j, succeeded=True, result=result, generation=generation
        ):
            publish(session, topic="jobs", subject_id=str(job_id))
    log.info("job.done", job_id=job_id, kind=kind, ms=round((time.monotonic() - started) * 1000))
    return True


def run() -> None:
    settings = get_settings()
    _install_signal_handlers()
    log.info("worker.start", concurrency=settings.worker_concurrency)

    def loop() -> None:
        while not _stop.is_set():
            try:
                if not _run_one():
                    _stop.wait(settings.poll_interval_seconds)
            except Exception as exc:  # noqa: BLE001
                log.error("worker.loop_error", error=str(exc))
                _stop.wait(settings.poll_interval_seconds)

    with ThreadPoolExecutor(max_workers=settings.worker_concurrency) as pool:
        for _ in range(settings.worker_concurrency):
            pool.submit(loop)
        while not _stop.is_set():
            time.sleep(0.2)
    log.info("worker.stopped")
