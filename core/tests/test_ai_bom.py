from __future__ import annotations

import json
import pathlib
import uuid

import pytest

from athena.aiassets.discover import discover
from athena.aiassets.service import ScannerReport, record_repository_scan
from athena.db.models import Asset
from athena.export import sbom_for
from athena.export.cyclonedx import SPEC_VERSION

FIELDS = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "cyclonedx" / "bom-1.7-fields.json").read_text()
)
FAKE_KEY = "sk-" + "proj" + "Y1x2W3v4U5t6S7r8Q9p0"


def check_cyclonedx_1_7(bom: dict) -> list[str]:
    problems: list[str] = []

    def keys(obj: dict, allowed: str, where: str) -> None:
        extra = set(obj) - set(FIELDS[allowed])
        if extra:
            problems.append(f"{where}: unknown fields {sorted(extra)}")

    def props(obj: dict, where: str) -> None:
        for prop in obj.get("properties", []):
            keys(prop, "property", f"{where}.properties")
            if not isinstance(prop.get("value", ""), str):
                problems.append(f"{where}: property value is not a string")

    if bom.get("specVersion") != FIELDS["specVersion"]:
        problems.append("specVersion")
    keys(bom, "bom", "bom")
    keys(bom["metadata"], "metadata", "metadata")
    keys(bom["metadata"]["tools"], "tools", "metadata.tools")
    props(bom["metadata"], "metadata")
    refs: set[str] = set()
    for i, component in enumerate(
        bom.get("components", [])
        + [bom["metadata"]["component"]]
        + bom["metadata"]["tools"]["components"]
    ):
        where = f"components[{i}]"
        keys(component, "component", where)
        if missing := set(FIELDS["component_required"]) - set(component):
            problems.append(f"{where}: missing {sorted(missing)}")
        if component.get("type") not in FIELDS["component_types"]:
            problems.append(f"{where}: type {component.get('type')!r}")
        for digest in component.get("hashes", []):
            keys(digest, "hash", f"{where}.hashes")
            if digest.get("alg") not in FIELDS["hash_algorithms"]:
                problems.append(f"{where}: hash alg")
        props(component, where)
        if "bom-ref" in component:
            refs.add(component["bom-ref"])
    for i, service in enumerate(bom.get("services", [])):
        where = f"services[{i}]"
        keys(service, "service", where)
        if missing := set(FIELDS["service_required"]) - set(service):
            problems.append(f"{where}: missing {sorted(missing)}")
        if not all(isinstance(e, str) for e in service.get("endpoints", [])):
            problems.append(f"{where}: endpoints")
        props(service, where)
        refs.add(service["bom-ref"])
    for i, dependency in enumerate(bom.get("dependencies", [])):
        keys(dependency, "dependency", f"dependencies[{i}]")
        if {dependency["ref"], *dependency.get("dependsOn", [])} - refs:
            problems.append(f"dependencies[{i}]: dangling ref")
    return problems


def test_the_vendored_field_list_is_for_the_version_athena_emits():
    assert SPEC_VERSION == FIELDS["specVersion"] == "1.7"
    assert "machine-learning-model" in FIELDS["component_types"]


def test_the_checker_rejects_unknown_fields():
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {
            "tools": {"components": []},
            "component": {"type": "service", "name": "x", "bogus": 1},
        },
    }
    problems = check_cyclonedx_1_7(bom)
    assert any("type 'service'" in p for p in problems)
    assert any("bogus" in p for p in problems)


@pytest.mark.usefixtures("engine")
def test_ai_assets_are_exported_as_ai_bom_components_and_services(session, tmp_path):
    repo = Asset(kind="repository", identity_key=f"repo:{uuid.uuid4()}", display_name="acme/app")
    session.add(repo)
    session.flush()
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                        "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                    },
                    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                    "remote": {
                        "type": "http",
                        "url": f"https://mcp.example.com/mcp?key={FAKE_KEY}",
                        "headers": {"Authorization": "Bearer ${TOKEN}"},
                    },
                }
            }
        )
    )
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"model": "claude-opus-5-5"}))
    (tmp_path / "AGENTS.md").write_text("Run tests.")
    record_repository_scan(
        session, asset=repo, discovery=discover(tmp_path), scanner=ScannerReport(status=None)
    )
    session.flush()

    bom = sbom_for(session, repo)
    assert check_cyclonedx_1_7(bom) == []
    assert FAKE_KEY not in json.dumps(bom)

    services = {s["name"]: s for s in bom["services"]}
    assert set(services) == {"github", "fetch", "remote"}
    remote = services["remote"]
    assert remote["endpoints"] == ["https://mcp.example.com/mcp"] and remote["authenticated"]
    github_props = {p["name"]: p["value"] for p in services["github"]["properties"]}
    assert github_props["athena:mcp:transport"] == "stdio"
    assert github_props["athena:mcp:package_pinned"] == "true"
    assert github_props["athena:mcp:env_key"] == "GITHUB_TOKEN"

    by_type: dict[str, list] = {}
    for component in bom["components"]:
        by_type.setdefault(component["type"], []).append(component)
    assert [c["name"] for c in by_type["machine-learning-model"]] == ["claude-opus-5-5"]
    files = {c["name"]: c for c in by_type["file"]}
    assert set(files) == {".claude/settings.json", "AGENTS.md"}
    assert files["AGENTS.md"]["hashes"][0]["alg"] == "SHA-256"
    packages = {c["name"]: c for c in by_type["application"]}
    assert packages["@modelcontextprotocol/server-github"]["purl"] == (
        "pkg:npm/@modelcontextprotocol/server-github@2025.4.8"
    )
    assert "purl" not in packages["mcp-server-fetch"]

    depends = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert depends[services["github"]["bom-ref"]] == [
        packages["@modelcontextprotocol/server-github"]["bom-ref"]
    ]
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["athena:ai_assets"] == "6"


@pytest.mark.usefixtures("engine")
def test_an_asset_without_ai_assets_exports_a_valid_1_7_bom(session):
    host = Asset(kind="host", identity_key=f"machine-id:{uuid.uuid4()}", display_name="h")
    session.add(host)
    session.flush()
    bom = sbom_for(session, host)
    assert check_cyclonedx_1_7(bom) == []
    assert "services" not in bom and "dependencies" not in bom
