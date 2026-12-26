from __future__ import annotations

import secrets
import uuid

import pytest
from fastapi import HTTPException

from athena.api.routers.kind_findings import get_kind_finding, list_kind_findings
from athena.codefindings import CodeObservation, record_code_scan
from athena.db.models import Asset, Node
from athena.findings.kinds import FindingSpec, Subject, record_finding, resolve_absent

pytestmark = pytest.mark.usefixtures("engine")


def _list(session, **kwargs):
    args = {"kind": None, "asset_id": None, "state": "open", "limit": 200}
    return list_kind_findings(**{**args, **kwargs}, _=None, session=session)


@pytest.fixture
def estate(session):
    repo = Asset(
        kind="repository",
        identity_key=f"github.com/acme/{uuid.uuid4()}",
        display_name="acme/api",
    )
    host = Asset(kind="host", identity_key=f"h-{uuid.uuid4()}", display_name="build-01")
    session.add_all([repo, host])
    session.flush()
    node = Node(asset_id=host.id, display_name="node-1", public_key=secrets.token_bytes(32))
    session.add(node)
    session.flush()
    record_code_scan(
        session,
        asset=repo,
        kind="secret",
        tool="gitleaks",
        tool_version="1",
        status="succeeded",
        observations=[
            CodeObservation(
                kind="secret",
                rule_id="aws-key",
                title="AWS key <script>",
                severity="critical",
                path="app/settings.py",
                line=4,
                fingerprint="f1",
                detail={"redacted": True},
            )
        ],
    )
    record_finding(
        session,
        FindingSpec(
            kind="exposure",
            subject=Subject(node_id=node.id),
            key="ssh",
            title="SSH open",
            severity="low",
        ),
    )
    session.flush()
    return repo, host, node


def test_open_findings_of_every_kind_are_listed_most_severe_first(session, estate):
    repo, host, _ = estate
    scoped = _list(session, asset_id=str(repo.id))
    [secret] = scoped["findings"]
    assert secret["kind"] == "secret" and secret["class_uid"] == 2006
    assert secret["source"]["path"] == "app/settings.py" and secret["source"]["line"] == 4
    assert "code" not in secret["detail"] and secret["detail"]["redacted"] is True
    assert secret["subject"]["asset"]["display_name"] == "acme/api"
    assert scoped["open_counts"]["secret"] == {"critical": 1}

    by_node = _list(session, asset_id=str(host.id))
    assert [f["kind"] for f in by_node["findings"]] == ["exposure"]
    assert by_node["findings"][0]["subject"]["node"]["display_name"] == "node-1"


def test_the_limit_is_applied_in_order_and_the_total_stays_full(session, estate):
    _, host, node = estate
    for key, severity in (("a", "medium"), ("b", "high"), ("c", "informational"), ("d", "high")):
        record_finding(
            session,
            FindingSpec(
                kind="exposure",
                subject=Subject(node_id=node.id),
                key=key,
                title=f"t-{key}",
                severity=severity,
            ),
        )
    session.flush()
    everything = _list(session, state="all")
    assert [f["severity"] for f in everything["findings"]] == [
        "critical", "high", "high", "medium", "low", "informational"
    ]
    assert [f["title"] for f in everything["findings"][1:3]] == ["t-b", "t-d"]

    page = _list(session, state="all", limit=2)
    assert page["total"] == everything["total"] == 6
    assert [f["id"] for f in page["findings"]] == [f["id"] for f in everything["findings"][:2]]


def test_kind_and_state_filter(session, estate):
    repo, _, _ = estate
    assert _list(session, asset_id=str(repo.id), kind="exposure")["findings"] == []
    record_code_scan(
        session,
        asset=repo,
        kind="secret",
        tool="gitleaks",
        tool_version="1",
        status="succeeded",
        observations=[],
    )
    assert _list(session, asset_id=str(repo.id))["findings"] == []
    [closed] = _list(session, asset_id=str(repo.id), state="closed")["findings"]
    assert closed["state"] == "resolved" and closed["open"] is False
    assert len(_list(session, asset_id=str(repo.id), state="all")["findings"]) == 1


@pytest.mark.parametrize(
    "kwargs",
    [{"kind": "vulnerability"}, {"kind": "nonsense"}, {"state": "gone"}],
)
def test_bad_filters_are_refused(session, kwargs):
    with pytest.raises(HTTPException) as refused:
        _list(session, **kwargs)
    assert refused.value.status_code == 422


def test_one_finding_carries_guidance_and_history(session, estate):
    repo, _, node = estate
    [secret] = _list(session, asset_id=str(repo.id))["findings"]
    one = get_kind_finding(secret["id"], _=None, session=session)
    assert one["guidance"]["summary"].startswith("Rotate the credential")
    assert one["history"] == []

    resolve_absent(
        session, kind="exposure", subject=Subject(node_id=node.id), present=set(), complete=True
    )
    [exposure] = _list(session, kind="exposure", state="closed", asset_id=str(node.asset_id))[
        "findings"
    ]
    detail = get_kind_finding(exposure["id"], _=None, session=session)
    assert detail["guidance"] is None
    assert [h["action"] for h in detail["history"]] == ["FINDING_RESOLVED"]


def test_unknown_or_vulnerability_ids_are_not_found(session):
    for finding_id in ("not-a-uuid", str(uuid.uuid4())):
        with pytest.raises(HTTPException) as missing:
            get_kind_finding(finding_id, _=None, session=session)
        assert missing.value.status_code == 404
