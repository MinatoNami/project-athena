from __future__ import annotations

import uuid

from athena.queue import claim, enqueue, finish


def test_enqueue_is_idempotent_on_kind_and_key(session):
    first = enqueue(session, kind="system.echo", key="dedup-probe", payload={"n": 1})
    session.flush()
    second = enqueue(session, kind="system.echo", key="dedup-probe", payload={"n": 2})

    assert first is not None
    assert second is None, "the same kind+key must not enqueue twice"


def test_claim_returns_a_job_then_leases_it(session):
    enqueue(session, kind="system.echo", key="claim-probe", payload={})
    session.commit()

    job = claim(session, kinds=["system.echo"])
    assert job is not None
    assert job.attempts == 1
    assert job.lease_until is not None


def test_failed_job_retries_until_attempts_are_exhausted(session):
    from athena.db.models import Job

    created = enqueue(
        session, kind="system.fail", key=f"retry-probe-{uuid.uuid4()}", max_attempts=2
    )
    assert created is not None
    job_id = created.id
    session.commit()

    job = session.get(Job, job_id)
    job.attempts = 1
    finish(session, job, succeeded=False, error="first failure")
    assert job.finished_at is None, "a job with attempts remaining must be rescheduled"
    assert job.run_after is not None, "a retry must be delayed by backoff"

    job.attempts = 2
    finish(session, job, succeeded=False, error="second failure")
    assert job.finished_at is not None, "exhausted attempts must terminate the job"
    assert job.succeeded is False
    assert job.last_error == "second failure"


def test_a_finished_job_does_not_reserve_its_key_forever(session):
    key = f"hourly-poll-{uuid.uuid4()}"

    first = enqueue(session, kind="system.echo", key=key)
    assert first is not None
    session.commit()

    assert enqueue(session, kind="system.echo", key=key) is None, "still pending"

    job = session.get(type(first), first.id)
    finish(session, job, succeeded=True, result={})
    session.commit()

    again = enqueue(session, kind="system.echo", key=key)
    assert again is not None, "a completed job must free its key for the next cycle"
    assert again.id != first.id


def test_a_failed_job_also_frees_its_key_once_exhausted(session):
    key = f"failing-poll-{uuid.uuid4()}"

    first = enqueue(session, kind="system.fail", key=key, max_attempts=1)
    assert first is not None
    session.commit()

    job = session.get(type(first), first.id)
    job.attempts = 1
    finish(session, job, succeeded=False, error="boom")
    session.commit()

    assert enqueue(session, kind="system.fail", key=key) is not None


def test_one_kind_cannot_occupy_every_worker_slot(session, monkeypatch):
    from athena.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "worker_concurrency", 3, raising=False)
    cap = settings.worker_concurrency - 1

    marker = uuid.uuid4()
    for i in range(5):
        enqueue(session, kind="system.sleep", key=f"flood-{marker}-{i}", priority=1)
    enqueue(session, kind="system.echo", key=f"other-{marker}", priority=9)
    session.commit()

    claimed = []
    for _ in range(cap):
        job = claim(session, kinds=["system.sleep"])
        assert job is not None
        claimed.append(job)
    session.commit()

    nxt = claim(session)
    assert nxt is not None, "the pool must not stall while one kind is saturated"
    assert nxt.kind == "system.echo", f"expected the starved kind, got {nxt.kind}"


def test_renew_extends_the_lease_of_the_current_claim(session):
    from sqlalchemy import text

    from athena.queue import renew

    enqueue(session, kind="system.lease_probe", key=f"renew-{uuid.uuid4()}")
    session.commit()
    job = claim(session, kinds=["system.lease_probe"])
    session.execute(
        text("UPDATE job SET lease_until = now() + interval '1 second' WHERE id = :id"),
        {"id": job.id},
    )
    session.commit()

    assert renew(session, job_id=job.id, generation=job.claim_generation) is True
    session.commit()
    session.refresh(job)
    remaining = session.execute(
        text("SELECT extract(epoch FROM lease_until - now()) FROM job WHERE id = :id"),
        {"id": job.id},
    ).scalar()
    assert remaining > 60


def test_renew_refuses_once_another_claim_holds_the_job(session):
    from athena.queue import renew

    enqueue(session, kind="system.lease_probe", key=f"renew-stale-{uuid.uuid4()}")
    session.commit()
    job = claim(session, kinds=["system.lease_probe"])
    stale = job.claim_generation
    job.claim_generation = stale + 1
    session.commit()

    assert renew(session, job_id=job.id, generation=stale) is False


def test_renew_refuses_a_finished_job(session):
    from athena.queue import renew

    enqueue(session, kind="system.lease_probe", key=f"renew-done-{uuid.uuid4()}")
    session.commit()
    job = claim(session, kinds=["system.lease_probe"])
    assert finish(session, job, succeeded=True, generation=job.claim_generation) is True
    session.commit()

    assert renew(session, job_id=job.id, generation=job.claim_generation) is False


def test_finish_from_a_stale_claim_leaves_the_job_alone(session):
    enqueue(session, kind="system.lease_probe", key=f"stale-finish-{uuid.uuid4()}")
    session.commit()
    job = claim(session, kinds=["system.lease_probe"])
    stale = job.claim_generation
    job.claim_generation = stale + 1
    session.commit()

    assert finish(session, job, succeeded=True, result={"from": "stale"}, generation=stale) is False
    session.commit()
    session.refresh(job)
    assert job.finished_at is None and job.result is None


def test_a_job_that_outlives_its_lease_is_not_claimed_twice(session, monkeypatch):
    import threading

    from athena.config import get_settings
    from athena.db.models import Job
    from athena.workers import worker

    monkeypatch.setattr(get_settings(), "job_lease_seconds", 3, raising=False)
    kind = "system.long"
    created = enqueue(session, kind=kind, key=f"long-{uuid.uuid4()}")
    job_id = created.id
    session.commit()

    started, release, seen = threading.Event(), threading.Event(), []

    def long_handler(_payload):
        started.set()
        release.wait(20)
        return {"ok": True}

    monkeypatch.setattr(worker, "get_handler", lambda _kind: long_handler)
    monkeypatch.setattr(worker, "claim", lambda s: claim(s, kinds=[kind]))
    runner = threading.Thread(target=worker._run_one)
    runner.start()
    assert started.wait(10)

    deadline = threading.Event()
    deadline.wait(7)
    seen.append(claim(session, kinds=[kind]))
    session.commit()
    release.set()
    runner.join(20)

    assert seen == [None], "a job whose handler is still running must keep its lease"
    session.expire_all()
    job = session.get(Job, job_id)
    assert job.succeeded is True and job.attempts == 1


def _claimed_with_expired_lease(session, kind):
    from sqlalchemy import text

    enqueue(session, kind=kind, key=f"release-{uuid.uuid4()}")
    session.commit()
    job = claim(session, kinds=[kind])
    assert job is not None and job.attempts == 1
    session.execute(
        text("UPDATE job SET lease_until = now() - interval '1 second' WHERE id = :id"),
        {"id": job.id},
    )
    session.commit()
    return job.id


def test_release_returns_only_the_current_unfinished_claim(session):
    from athena.db.models import Job
    from athena.queue import release

    job_id = _claimed_with_expired_lease(session, "system.release_probe")

    assert release(session, job_id=job_id, generation=2, delay_seconds=30) is False
    assert release(session, job_id=job_id, generation=1, delay_seconds=30) is True
    session.commit()
    session.expire_all()
    job = session.get(Job, job_id)
    assert job.attempts == 0 and job.lease_until is None

    finish(session, job, succeeded=True)
    session.commit()
    assert release(session, job_id=job_id, generation=1, delay_seconds=30) is False


def test_a_halted_attempt_cannot_undo_a_reclaim_that_commits_while_it_releases(
    session, monkeypatch
):
    import threading
    import time

    from sqlalchemy import text

    from athena.control import Halted
    from athena.db.base import session_scope
    from athena.db.models import Job
    from athena.workers import worker

    kind = "system.halt_race_probe"
    job_id = _claimed_with_expired_lease(session, kind)

    def halted(_payload):
        raise Halted("drill")

    monkeypatch.setattr(worker, "claim", lambda other: other.get(Job, job_id))
    monkeypatch.setattr(worker, "get_handler", lambda _kind: halted)
    stale = threading.Thread(target=worker._run_one)

    with session_scope() as reclaiming:
        reclaimed = claim(reclaiming, kinds=[kind])
        assert reclaimed is not None and reclaimed.id == job_id and reclaimed.attempts == 2
        lease = reclaimed.lease_until
        owner = reclaiming.execute(text("SELECT pg_backend_pid()")).scalar()
        stale.start()
        deadline = time.monotonic() + 10
        blocked = 0
        while not blocked and time.monotonic() < deadline:
            blocked = session.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE :owner = ANY(pg_blocking_pids(pid))"
                ),
                {"owner": owner},
            ).scalar()
            session.rollback()
            time.sleep(0.02)
        assert blocked, "the stale attempt never reached the reclaimed row"
    stale.join(timeout=10)
    assert not stale.is_alive()

    session.expire_all()
    job = session.get(Job, job_id)
    assert job.attempts == 2
    assert job.lease_until == lease
    assert job.finished_at is None
    finish(session, job, succeeded=True, generation=2)
    session.commit()


def test_a_stale_claim_cannot_touch_a_job_that_a_halt_handed_back(session, monkeypatch):
    import threading

    from sqlalchemy import text

    from athena.config import get_settings
    from athena.control import Halted
    from athena.db.models import Job
    from athena.workers import worker

    monkeypatch.setattr(get_settings(), "job_lease_seconds", 3, raising=False)
    kind = "system.reused_attempt_probe"
    job_id = enqueue(session, kind=kind, key=f"reused-{uuid.uuid4()}").id
    session.commit()

    started, wake, renewed, complete = (threading.Event() for _ in range(4))
    renewals = []
    real_renew = worker.renew

    def stalled_renew(other, **claimed):
        wake.wait(20)
        renewals.append(real_renew(other, **claimed))
        renewed.set()
        return renewals[-1]

    def stalled(_payload):
        started.set()
        complete.wait(20)
        return {"from": "stale"}

    def halted(_payload):
        raise Halted("drill")

    handlers = iter([stalled, halted])
    monkeypatch.setattr(worker, "renew", stalled_renew)
    monkeypatch.setattr(worker, "get_handler", lambda _kind: next(handlers))
    monkeypatch.setattr(worker, "claim", lambda other: claim(other, kinds=[kind]))

    stale = threading.Thread(target=worker._run_one)
    stale.start()
    try:
        assert started.wait(10)
        session.execute(
            text("UPDATE job SET lease_until = now() - interval '1 second' WHERE id = :id"),
            {"id": job_id},
        )
        session.commit()
        assert worker._run_one() is True, "the second worker must reclaim the expired job"

        wake.set()
        assert renewed.wait(10)
        session.expire_all()
        job = session.get(Job, job_id)
        assert renewals[0] is False, "a stale claim renewed a job it no longer holds"
        assert job.attempts == 1 and job.lease_until is None
        session.commit()
    finally:
        wake.set()
        complete.set()
        stale.join(20)
    assert not stale.is_alive()

    session.expire_all()
    job = session.get(Job, job_id)
    assert job.finished_at is None and job.result is None, "a stale claim finished the job"
    assert job.attempts == 1 and job.lease_until is None
