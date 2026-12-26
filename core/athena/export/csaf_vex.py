from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from athena import __version__
from athena.db.models import Asset, Component, Finding, Suppression, Vulnerability
from athena.export.cyclonedx import component_purl
from athena.export.openvex import JUSTIFICATION, NOT_AFFECTED_CODES, product_id, vex_inputs
from athena.export.schema_check import csaf_schema_errors, csaf_vex_profile_errors

CSAF_VERSIONS = ("2.0", "2.1")
DEFAULT_VERSION = "2.0"
SCHEMA_URL_21 = "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json"
TLP_URL = "https://www.first.org/tlp/"
TLP_LABELS = {
    "2.0": {
        "CLEAR": "WHITE",
        "WHITE": "WHITE",
        "GREEN": "GREEN",
        "AMBER": "AMBER",
        "AMBER+STRICT": "AMBER",
        "RED": "RED",
    },
    "2.1": {
        "CLEAR": "CLEAR",
        "WHITE": "CLEAR",
        "GREEN": "GREEN",
        "AMBER": "AMBER",
        "AMBER+STRICT": "AMBER+STRICT",
        "RED": "RED",
    },
}
PUBLISHER_CATEGORIES = {
    "2.0": {"coordinator", "discoverer", "other", "translator", "user", "vendor"},
    "2.1": {"coordinator", "discoverer", "multiplier", "other", "translator", "user", "vendor"},
}
PURL_PATTERN = {
    "2.0": re.compile(r"^pkg:[A-Za-z\.\-\+][A-Za-z0-9\.\-\+]*/.+"),
    "2.1": re.compile(r"^pkg:[a-z][a-z0-9\.\-]*\/.+"),
}
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")

STATUS_NOTE = (
    "Statuses are Athena's records for each product. known_not_affected and the suppression "
    "parts of known_affected come from a person's recorded decision. under_investigation "
    "covers matches by version that no person has confirmed, including those Athena's "
    "automated investigation judged not to apply. fixed means Athena verified the resolution."
)


class CsafExportError(RuntimeError):
    pass


class NothingToExport(CsafExportError):
    pass


def _stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _asset_pid(asset: Asset) -> str:
    return f"CSAFPID-ASSET-{asset.id}"


def _component_pid(component: Component) -> str:
    return f"CSAFPID-COMPONENT-{component.id}"


def _installed_pid(asset: Asset, component: Component) -> str:
    return f"CSAFPID-{asset.id}-{component.id}"


def _helper(purl: str | None, version: str) -> dict[str, Any]:
    if not purl or not PURL_PATTERN[version].match(purl):
        return {}
    if version == "2.0":
        return {"product_identification_helper": {"purl": purl}}
    return {"product_identification_helper": {"purls": [purl]}}


def _product_tree(inputs: list[dict[str, Any]], version: str) -> dict[str, Any]:
    assets: dict[str, dict[str, Any]] = {}
    components: dict[str, dict[str, Any]] = {}
    links: dict[str, dict[str, Any]] = {}
    for item in inputs:
        asset, component = item["asset"], item["component"]
        apid, cpid = _asset_pid(asset), _component_pid(component)
        assets.setdefault(
            apid,
            {
                "name": asset.display_name or str(asset.id),
                "product_id": apid,
                **_helper(product_id(asset), version),
            },
        )
        label = f"{component.name} {component.version}"
        components.setdefault(
            cpid,
            {"name": label, "product_id": cpid, **_helper(component_purl(component), version)},
        )
        ipid = _installed_pid(asset, component)
        full_name = {"name": f"{label} in {asset.display_name or asset.id}", "product_id": ipid}
        if version == "2.0":
            links.setdefault(
                ipid,
                {
                    "category": "default_component_of",
                    "full_product_name": full_name,
                    "product_reference": cpid,
                    "relates_to_product_reference": apid,
                },
            )
        else:
            links.setdefault(
                ipid,
                {
                    "beginning_product_reference": cpid,
                    "full_product_name": full_name,
                    "subpaths": [
                        {"category": "default_component_of", "next_product_reference": apid}
                    ],
                },
            )
    tree: dict[str, Any] = {
        "full_product_names": [
            *(assets[k] for k in sorted(assets)),
            *(components[k] for k in sorted(components)),
        ]
    }
    tree["relationships" if version == "2.0" else "product_paths"] = [
        links[k] for k in sorted(links)
    ]
    return tree


def _decided(suppression: Suppression) -> str:
    return (
        f"Decided by {suppression.created_by} on "
        f"{suppression.created_at.date().isoformat()} ({suppression.reason_code})"
    )


def product_status(
    *,
    finding: Finding,
    vulnerability: Vulnerability,
    suppression: Suppression | None,
    verdict: str | None,
    action: str | None,
    component: Component,
    version: str = DEFAULT_VERSION,
) -> tuple[str, dict[str, Any] | None]:
    if finding.state == "resolved":
        return "fixed", None
    if suppression is not None:
        if suppression.reason_code in NOT_AFFECTED_CODES:
            flag = JUSTIFICATION.get(suppression.reason_code)
            return "known_not_affected", {
                "flag": flag,
                "impact": f"{suppression.reason} {_decided(suppression)}.",
            }
        until = (
            f" until {suppression.expires_at.date().isoformat()}" if suppression.expires_at else ""
        )
        if suppression.reason_code == "accepted_risk":
            category = "no_fix_planned"
        elif version == "2.1":
            category = "fix_planned"
        else:
            category = "vendor_fix" if finding.fixed_version else "none_available"
        return "known_affected", {
            "category": category,
            "details": (
                f"{suppression.reason_code.replace('_', ' ').capitalize()}{until}: "
                f"{suppression.reason} {_decided(suppression)}."
            ),
        }
    if vulnerability.malicious:
        return "known_affected", {
            "category": "mitigation",
            "details": action or "Published malware: remove it and treat the asset as compromised.",
        }
    if verdict == "applicable":
        return "known_affected", {
            "category": "vendor_fix" if finding.fixed_version else "none_available",
            "details": action
            or (
                f"Upgrade {component.name} to {finding.fixed_version}."
                if finding.fixed_version
                else "No fixed version has been published yet."
            ),
        }
    return "under_investigation", None


def _identifiers(vulnerability: Vulnerability) -> dict[str, Any]:
    names = [vulnerability.id, *sorted(vulnerability.aliases or [])]
    cve = next((n for n in names if CVE.match(n)), None)
    others = [n for n in dict.fromkeys(names) if n != cve]
    out: dict[str, Any] = {}
    if cve:
        out["cve"] = cve
    if others:
        out["ids"] = [
            {"system_name": n.split("-", 1)[0] if "-" in n else "Athena", "text": n} for n in others
        ]
    return out


def _vulnerability(
    vulnerability: Vulnerability, items: list[dict[str, Any]], version: str
) -> dict[str, Any]:
    status: dict[str, set[str]] = {}
    flags: dict[str, list[str]] = {}
    threats: list[dict[str, Any]] = []
    remediations: list[dict[str, Any]] = []
    for item in items:
        pid = _installed_pid(item["asset"], item["component"])
        state, extra = product_status(
            finding=item["finding"],
            vulnerability=vulnerability,
            suppression=item["suppression"],
            verdict=item["verdict"],
            action=item["action"],
            component=item["component"],
            version=version,
        )
        if pid in {p for ids in status.values() for p in ids}:
            continue
        status.setdefault(state, set()).add(pid)
        if state == "known_not_affected" and extra:
            if extra["flag"]:
                flags.setdefault(extra["flag"], []).append(pid)
            threats.append({"category": "impact", "details": extra["impact"], "product_ids": [pid]})
        elif state == "known_affected" and extra:
            remediations.append(
                {"category": extra["category"], "details": extra["details"], "product_ids": [pid]}
            )

    notes = [{"category": "general", "text": STATUS_NOTE}]
    if vulnerability.summary and vulnerability.summary.strip():
        notes.insert(0, {"category": "summary", "text": vulnerability.summary.strip()})
    entry: dict[str, Any] = {
        **_identifiers(vulnerability),
        "notes": notes,
        "product_status": {k: sorted(v) for k, v in sorted(status.items())},
    }
    if flags:
        entry["flags"] = [
            {"label": label, "product_ids": sorted(pids)} for label, pids in sorted(flags.items())
        ]
    if vulnerability.kev:
        threats.insert(
            0,
            {
                "category": "exploit_status",
                "details": "Listed in CISA's Known Exploited Vulnerabilities catalogue.",
                "product_ids": sorted({p for ids in status.values() for p in ids}),
            },
        )
    if threats:
        entry["threats"] = threats
    if remediations:
        entry["remediations"] = remediations
    return entry


def csaf_vex_document(
    session: Session,
    *,
    version: str = DEFAULT_VERSION,
    asset_id: str | None = None,
    vulnerability_id: str | None = None,
    settings: Any | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if version not in CSAF_VERSIONS:
        raise CsafExportError(f"unsupported CSAF version {version!r}")
    if settings is None:
        from athena.config import get_settings

        settings = get_settings()
    category = settings.csaf_publisher_category
    if category not in PUBLISHER_CATEGORIES[version]:
        raise CsafExportError(f"publisher category {category!r} is not valid for CSAF {version}")
    tlp = TLP_LABELS[version].get(settings.csaf_tlp_label.strip().upper())
    if tlp is None:
        raise CsafExportError(f"unknown TLP label {settings.csaf_tlp_label!r}")

    inputs = vex_inputs(session, asset_id=asset_id, vulnerability_id=vulnerability_id)
    if not inputs:
        raise NothingToExport("No vulnerability findings match")

    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in inputs:
        grouped.setdefault(item["vulnerability"].id, []).append(item)
    vulnerabilities = [
        _vulnerability(items[0]["vulnerability"], items, version)
        for _, items in sorted(grouped.items())
    ]
    tree = _product_tree(inputs, version)

    moment = _stamp(now or datetime.now(UTC))
    digest = hashlib.sha256(
        json.dumps([tree, vulnerabilities], sort_keys=True).encode()
    ).hexdigest()[:16]
    scope = "the estate" if not asset_id else f"asset {asset_id}"
    if vulnerability_id:
        scope += f", {vulnerability_id}"
    document: dict[str, Any] = {
        "category": "csaf_vex",
        "csaf_version": version,
        "distribution": {"tlp": {"label": tlp, "url": TLP_URL}},
        "lang": "en",
        "notes": [
            {
                "category": "general",
                "text": f"Generated by Athena {__version__} from its findings and "
                "recorded human decisions.",
            }
        ],
        "publisher": {
            "category": category,
            "name": settings.csaf_publisher_name,
            "namespace": settings.csaf_publisher_namespace,
        },
        "title": f"Athena VEX for {scope}",
        "tracking": {
            "current_release_date": moment,
            "generator": {
                "date": moment,
                "engine": {"name": "Athena", "version": __version__},
            },
            "id": f"athena-vex-{moment.replace(':', '').replace('-', '')}-{digest}",
            "initial_release_date": moment,
            "revision_history": [
                {"date": moment, "number": "1", "summary": "Generated by Athena."}
            ],
            "status": "final",
            "version": "1",
        },
    }
    out: dict[str, Any] = {}
    if version == "2.1":
        out["$schema"] = SCHEMA_URL_21
    out.update({"document": document, "product_tree": tree, "vulnerabilities": vulnerabilities})
    return out


def validation_errors(document: dict[str, Any], version: str) -> list[str]:
    return [*csaf_schema_errors(document, version), *csaf_vex_profile_errors(document)]


__all__ = [
    "CSAF_VERSIONS",
    "DEFAULT_VERSION",
    "CsafExportError",
    "NothingToExport",
    "csaf_vex_document",
    "product_status",
    "validation_errors",
]
