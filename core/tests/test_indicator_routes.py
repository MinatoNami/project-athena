from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete
from sqlalchemy.orm import Session

from athena.api.app import create_app
from athena.api.auth import SESSION_COOKIE, hash_token
from athena.db.models import Indicator, IndicatorMatch, Session_, User
from athena.intel.indicators import Observable, build, match_indicators, sync_record


@pytest.fixture
def viewer(engine):
    with Session(engine) as s:
        user = User(
            email=f"ioc-{uuid.uuid4().hex[:8]}@example.test",
            password_hash=secrets.token_hex(16),
            role="viewer",
        )
        s.add(user)
        s.flush()
        token = secrets.token_urlsafe(32)
        s.add(
            Session_(
                user_id=user.id,
                token_hash=hash_token(token),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        s.commit()
        user_id = user.id
    yield TestClient(create_app(), cookies={SESSION_COOKIE: token})
    with Session(engine) as s:
        s.execute(delete(User).where(User.id == user_id))
        s.commit()


@pytest.fixture
def seeded(engine):
    ref = f"route-{uuid.uuid4().hex}"
    domain = f"route-{uuid.uuid4().hex[:8]}.test"
    now = datetime.now(UTC)
    with Session(engine) as s:
        sync_record(
            s,
            "opencti",
            ref,
            [
                build(
                    source="opencti",
                    source_ref=ref,
                    kind="domain",
                    value=domain,
                    valid_from=now - timedelta(days=1),
                    attack_ids=("T1071.004",),
                ),
                build(
                    source="opencti",
                    source_ref=ref,
                    kind="ipv4",
                    value="192.0.2.77",
                    valid_from=now - timedelta(days=60),
                    valid_until=now - timedelta(days=1),
                ),
            ],
        )
        match_indicators(s, [Observable("domain", domain, f"event:{uuid.uuid4()}")])
        s.commit()
        ids = [i.id for i in s.query(Indicator).filter_by(source_ref=ref)]
    yield ref, domain
    with Session(engine) as s:
        s.execute(delete(IndicatorMatch).where(IndicatorMatch.indicator_id.in_(ids)))
        s.execute(delete(Indicator).where(Indicator.id.in_(ids)))
        s.commit()


def test_a_viewer_lists_indicators_by_state_and_reads_one_with_attack_context(viewer, seeded):
    ref, domain = seeded
    active = viewer.get("/api/v1/indicators", params={"source": "opencti", "state": "active"})
    assert active.status_code == 200, active.text
    mine = [i for i in active.json()["items"] if i["source_ref"] == ref]
    assert [i["value"] for i in mine] == [domain]
    expired = viewer.get("/api/v1/indicators", params={"value": "192.0.2.77", "state": "expired"})
    assert [i["status"] for i in expired.json()["items"] if i["source_ref"] == ref] == ["expired"]

    detail = viewer.get(f"/api/v1/indicators/{mine[0]['id']}").json()
    assert detail["attack_version"] == "20"
    assert detail["techniques"][0]["name"] == "DNS"
    assert detail["techniques"][0]["countermeasures"]
    assert len(detail["matches"]) == 1
    assert detail["matches"][0]["match_kind"] == "exact"


def test_bad_filters_and_unknown_ids(viewer):
    assert viewer.get("/api/v1/indicators", params={"type": "ja3"}).status_code == 422
    assert viewer.get("/api/v1/indicators", params={"state": "bogus"}).status_code == 422
    assert viewer.get("/api/v1/indicators/999999999").status_code == 404
