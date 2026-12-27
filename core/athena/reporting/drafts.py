from __future__ import annotations

from datetime import datetime
from typing import Any

from athena.reporting.regimes import (
    CRA,
    DISCLAIMER,
    EARLY_WARNING,
    EXPLOITED_VULNERABILITY,
    FINAL_REPORT,
    NIS2,
    NOTIFICATION,
    REGIME_NAMES,
    STAGE_NAMES,
    TRIGGER_NAMES,
    final_report_basis,
)

TO_COMPLETE = "[for a person to complete]"

PROMPTS: dict[tuple[str, str, str], tuple[str, ...]] = {
    (CRA, EXPLOITED_VULNERABILITY, EARLY_WARNING): (
        "Member States where you know the product has been made available",
    ),
    (CRA, EXPLOITED_VULNERABILITY, NOTIFICATION): (
        "General information about the affected product",
        "General nature of the exploit and of the vulnerability",
        "Corrective or mitigating measures taken, and those users can take",
        "How sensitive you consider the notified information to be",
    ),
    (CRA, EXPLOITED_VULNERABILITY, FINAL_REPORT): (
        "Description of the vulnerability, including its severity and impact",
        "Information on any malicious actor that exploited it, where available",
        "Details of the security update or other corrective measures made available",
    ),
    (CRA, "severe_incident", EARLY_WARNING): (
        "Whether the incident is suspected of being caused by unlawful or malicious acts",
        "Member States where you know the product has been made available",
    ),
    (CRA, "severe_incident", NOTIFICATION): (
        "Nature of the incident and an initial assessment of it",
        "Corrective or mitigating measures taken, and those users can take",
        "How sensitive you consider the notified information to be",
    ),
    (CRA, "severe_incident", FINAL_REPORT): (
        "Detailed description of the incident, including its severity and impact",
        "Type of threat or root cause that likely triggered it",
        "Applied and ongoing mitigation measures",
    ),
    (NIS2, "significant_incident", EARLY_WARNING): (
        "Whether the incident is suspected of being caused by unlawful or malicious acts",
        "Whether it could have a cross-border impact",
    ),
    (NIS2, "significant_incident", NOTIFICATION): (
        "Update to the early warning",
        "Initial assessment of the incident, including its severity and impact",
        "Indicators of compromise, where available",
    ),
    (NIS2, "significant_incident", FINAL_REPORT): (
        "Detailed description of the incident, including its severity and impact",
        "Type of threat or root cause that likely triggered it",
        "Applied and ongoing mitigation measures",
        "Cross-border impact, where applicable",
    ),
}


def _when(moment: datetime | None) -> str:
    return moment.isoformat(timespec="minutes") if moment else "not yet known"


def _finding_lines(finding: dict[str, Any]) -> list[str]:
    lines = []
    if finding.get("vulnerability_id"):
        ids = ", ".join([finding["vulnerability_id"], *finding.get("aliases", [])])
        lines.append(f"Vulnerability: {ids}")
    if finding.get("title"):
        lines.append(f"Finding: {finding['title']}")
    if finding.get("severity") or finding.get("cvss_score") is not None:
        score = (
            f" (CVSS {finding['cvss_score']:g})" if finding.get("cvss_score") is not None else ""
        )
        lines.append(f"Severity: {finding.get('severity') or 'unknown'}{score}")
    if finding.get("kev"):
        lines.append("Listed in CISA's Known Exploited Vulnerabilities catalogue")
    if finding.get("malicious"):
        lines.append("Published as malicious code")
    if finding.get("asset"):
        lines.append(f"Affected asset: {finding['asset']}")
    if finding.get("component"):
        lines.append(f"Affected component: {finding['component']}")
    if finding.get("fixed_version"):
        lines.append(f"Fixed upstream in: {finding['fixed_version']}")
    lines.append(f"Athena finding state: {finding.get('state', 'unknown')}")
    lines.append(f"First seen by Athena: {_when(finding.get('first_seen'))}")
    return lines


def draft_text(
    *,
    stage: str,
    regime: str,
    trigger: str,
    title: str,
    summary: str,
    aware_at: datetime,
    due_at: datetime | None,
    product_name: str | None,
    destination: str,
    corrective_measure_at: datetime | None,
    finding: dict[str, Any] | None,
) -> str:
    out = [f"# {STAGE_NAMES[stage]}: {title}", ""]
    out.append(f"- Regime: {REGIME_NAMES[regime]}")
    out.append(f"- Trigger: {TRIGGER_NAMES[trigger]}")
    if product_name:
        out.append(f"- Product: {product_name}")
    out.append(f"- Became aware: {_when(aware_at)}")
    if stage == FINAL_REPORT and due_at is None:
        out.append(f"- Due: not yet running; it starts {final_report_basis(trigger)}")
    else:
        out.append(f"- Due: {_when(due_at)}")
    if regime == CRA and trigger == EXPLOITED_VULNERABILITY:
        out.append(f"- Corrective or mitigating measure available: {_when(corrective_measure_at)}")
    out.append(
        f"- Destination: {destination}"
        if destination
        else "- Destination: none configured; a person must decide where this goes"
    )
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append(summary.strip() or TO_COMPLETE)
    out.append("")
    if finding:
        out.append("## What Athena recorded")
        out.append("")
        out.extend(f"- {line}" for line in _finding_lines(finding))
        out.append("")
    out.append("## For a person to complete")
    out.append("")
    out.extend(f"- {prompt}: {TO_COMPLETE}" for prompt in PROMPTS[(regime, trigger, stage)])
    out.append("")
    out.append(f"_{DISCLAIMER}_")
    return "\n".join(out) + "\n"


__all__ = ["PROMPTS", "TO_COMPLETE", "draft_text"]
