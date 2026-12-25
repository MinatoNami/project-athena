from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from athena_executor.actions.base import ActionRequest
from athena_executor.actions.delegated import IndicatorBlockAction, PackagePinAction
from athena_executor.actions.host_plans import HostPlanError, indicator_plan, pin_plan
from athena_executor.credentials import ApplyContext, EgressUnavailable
from athena_executor.grants import VerifiedGrant
from athena_executor.http import ProviderUnreachable, ProxiedTransport, proxied
from athena_executor.registry import ActionRegistry, default_registry
from athena_executor.runner import Runner, RunStatus, plan_digest

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)
NODE = "node:5d1f0b8e-1c2a-4e3b-9f4d-6a7b8c9d0e1f"
REPO = "github.com/acme/shop"


def grant(action: str, target: str, plan: Any, parameters: dict[str, Any]) -> VerifiedGrant:
    return VerifiedGrant(
        action=action,
        target=target,
        parameters=parameters,
        dry_run_hash=plan_digest(plan),
        key_id="k",
        nonce="n",
        issued_at=NOW,
        expires_at=NOW + timedelta(minutes=5),
        payload={"grant_id": "6f1c1b8e-6d55-4b7c-9d0a-1f7e9a0c2b11"},
    )


class Helper:
    def __init__(self, present: bool = True) -> None:
        self.present = present
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def perform(self, node_id: str, verb: str, parameters: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls.append((node_id, verb, dict(parameters)))
        return {"present": self.present}


def run(action, target: str, parameters: dict[str, Any]):
    plan = action.plan(ActionRequest(target, parameters))
    return Runner(ActionRegistry([action])).run(grant(action.name, target, plan, parameters))


def test_an_indicator_block_maps_to_the_helper_firewall_verb():
    helper = Helper()
    result = run(
        IndicatorBlockAction(helper), NODE, {"indicator": "8.8.4.4", "direction": "outbound"}
    )

    assert result.status is RunStatus.VERIFIED
    assert helper.calls == [
        (
            NODE.removeprefix("node:"),
            "host.firewall_block",
            {"cidr": "8.8.4.4/32", "direction": "outbound"},
        )
    ]


def test_a_block_the_helper_cannot_confirm_is_removed_again():
    helper = Helper(present=False)
    result = run(
        IndicatorBlockAction(helper), NODE, {"indicator": "45.33.0.0/16", "direction": "both"}
    )

    assert result.status is RunStatus.ROLLED_BACK
    assert [verb for _, verb, _ in helper.calls] == ["host.firewall_block", "host.firewall_unblock"]


@pytest.mark.parametrize(
    "indicator",
    [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.0/16",
        "169.254.169.254",
        "0.0.0.0/0",
        "8.0.0.0/8",
        "224.0.0.1",
        "8.8.8.0/16",
        "2001:db8::1",
        "2606:4700::/32",
        "not-an-ip",
        "",
        12,
    ],
)
def test_an_indicator_outside_scope_is_refused(indicator):
    with pytest.raises(HostPlanError):
        indicator_plan(NODE, {"indicator": indicator, "direction": "inbound"})


def test_an_indicator_block_names_a_node_and_a_direction():
    with pytest.raises(HostPlanError):
        indicator_plan("asset:1", {"indicator": "8.8.8.8", "direction": "inbound"})
    with pytest.raises(HostPlanError):
        indicator_plan(NODE, {"indicator": "8.8.8.8", "direction": "sideways"})
    with pytest.raises(HostPlanError):
        indicator_plan(NODE, {"indicator": "8.8.8.8", "direction": "inbound", "ttl": 5})


class Forge:
    def __init__(self, stays_open: bool = True) -> None:
        self.stays_open = stays_open
        self.opened: list[tuple[str, str, str]] = []
        self.closed: list[tuple[str, str]] = []

    def check(self, request: ActionRequest) -> None:
        return None

    def open(self, request: ActionRequest) -> Mapping[str, Any]:
        parameters = request.parameters
        self.opened.append((request.target, parameters["branch"], parameters["diff_sha256"]))
        return {"number": 17}

    def is_open(self, request: ActionRequest, opened: Any) -> bool:
        return self.stays_open and opened == {"number": 17}

    def reference(self, request: ActionRequest, opened: Any) -> Any:
        return opened

    def close(self, request: ActionRequest, opened: Any) -> None:
        self.closed.append((request.target, request.parameters["branch"]))


PIN = {
    "branch": "athena/pin/pypi/agent-framework-1.26.0",
    "diff_sha256": "a" * 64,
    "ecosystem": "pypi",
    "package": "agent-framework",
    "from_version": "1.26.1",
    "to_version": "1.26.0",
}


def test_a_pin_opens_a_pull_request_to_the_clean_version():
    forge = Forge()
    result = run(PackagePinAction(forge), REPO, PIN)

    assert result.status is RunStatus.VERIFIED
    assert forge.opened == [(REPO, PIN["branch"], PIN["diff_sha256"])]


def test_rolling_back_a_pin_closes_the_pull_request_and_never_reinstalls():
    forge = Forge(stays_open=False)
    result = run(PackagePinAction(forge), REPO, PIN)

    assert result.status is RunStatus.ROLLED_BACK
    assert forge.closed == [(REPO, PIN["branch"])]
    plan = pin_plan(REPO, PIN)
    assert plan["refused_versions"] == ["1.26.1"]
    assert plan["rollback"] == {"close_pull_request": True, "reinstall_previous": False}


def test_a_pin_to_the_installed_version_is_refused():
    with pytest.raises(HostPlanError, match="differ"):
        pin_plan(REPO, {**PIN, "to_version": "1.26.1"})
    with pytest.raises(HostPlanError):
        pin_plan(REPO, {**PIN, "ecosystem": "apk"})


def test_delegated_actions_register_only_with_their_interface():
    registry = default_registry(host=Helper(), pulls=Forge())
    assert {"indicator.block", "package.pin"} <= registry.names()


def test_the_proxied_transport_is_https_only_and_needs_a_grant_allowlist():
    with pytest.raises(ProviderUnreachable):
        ProxiedTransport("http://g:@proxy:3129").request("GET", "http://x.example/", headers={})
    with pytest.raises(EgressUnavailable):
        proxied(ApplyContext("g", {}, egress_proxy="proxy:3129"))
    assert proxied(ApplyContext("g", {"egress": ["a.example:443"]}, egress_proxy="proxy:3129"))
