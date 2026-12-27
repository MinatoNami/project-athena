from __future__ import annotations

from typing import Any

MAX_CELL = 300
NOT_AVAILABLE = "not available"
EXECUTOR_COLUMNS = ["Type", "Id", "What", "Finding", "State", "Verification", "Rollback"]
_SPECIAL = frozenset("\\`*_{}[]()<>#!|~&")
_LEADING = frozenset("-+=")


def md(value: Any, *, limit: int = MAX_CELL) -> str:
    if value is None or value == "":
        return NOT_AVAILABLE
    text = " ".join(str(value).split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    escaped = "".join(f"\\{c}" if c in _SPECIAL else c for c in text)
    return f"\\{escaped}" if escaped[0] in _LEADING else escaped


def _row(cells: list[Any]) -> str:
    return "| " + " | ".join(md(c) for c in cells) + " |"


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += [_row(r) for r in rows]
    return out


def _screen(screen: dict[str, Any]) -> str:
    if not screen.get("complete"):
        return "screening incomplete"
    if screen.get("flagged"):
        return "flagged: " + ", ".join(screen.get("rules") or [])
    return "screened"


def _chain_line(chain: dict[str, Any]) -> str:
    status = chain.get("status")
    if status == "intact":
        return (
            f"Audit chain: intact from seq {chain['first_seq']} to {chain['last_seq']} "
            f"({chain['checked']} events checked)."
        )
    if status == "broken":
        return (
            f"Audit chain: **broken** at seq {chain['broken_at']} ({md(chain['reason'])}). "
            "Treat this timeline as untrustworthy."
        )
    return "Audit chain: not verified, because no audit events cover this report."


def render_markdown(report: dict[str, Any]) -> str:
    scope = report["scope"]
    lines = [
        "# Close-out report",
        "",
        f"- Basis: {md(scope['basis'])}",
        f"- Primary finding: {md(scope['primary_finding_id'])}",
        f"- Window: {md(scope['window_start'])} to "
        f"{md(scope['window_end']) if scope['window_end'] else 'still open'}",
        f"- Generated: {md(report['generated_at'])}",
        f"- Content hash: {md(report['content_hash'])}",
        "",
        md(scope["note"], limit=1000),
    ]
    if scope["missing_related"]:
        lines += [
            "",
            "Related findings not found: " + ", ".join(md(m) for m in scope["missing_related"]),
        ]

    status = report["status"]
    lines += [
        "",
        "## Status",
        "",
        "All findings are closed."
        if status["closed"]
        else f"{len(status['open_findings'])} finding(s) are still open.",
        "",
        "## Findings",
        "",
    ]
    lines += _table(
        [
            "Finding",
            "Kind",
            "Title",
            "Severity",
            "State",
            "Time to mitigate (days)",
            "Time to remediate (days)",
        ],
        [
            [
                f["id"],
                f["kind"],
                f["title"],
                f["severity"],
                f["state"],
                f["time_to_mitigate_days"],
                f["time_to_remediate_days"],
            ]
            for f in report["findings"]
        ],
    )

    timeline = report["timeline"]
    lines += ["", "## Timeline", "", _chain_line(timeline["chain"]), ""]
    if timeline["events"]:
        lines += _table(
            ["Seq", "At", "Actor", "Action", "Subject"],
            [
                [e["seq"], e["at"], e["actor"], e["action"], e["subject"]]
                for e in timeline["events"]
            ],
        )
    else:
        lines.append("No audit events recorded.")
    if timeline["truncated"]:
        lines += ["", "The timeline was truncated; the JSON form has the same limit."]

    lines += ["", "## Actions"]
    for source in report["actions"]:
        lines += ["", f"### {md(source['source'])}", ""]
        if not source["available"]:
            lines.append(f"Not available. {md(source['note'], limit=1000)}")
            continue
        if not source["items"]:
            lines.append(f"None recorded. {md(source['note'], limit=1000)}")
            continue
        if source["source"] == "executor":
            lines += _table(EXECUTOR_COLUMNS, [_executor_row(i) for i in source["items"]])
            continue
        keys = sorted({k for item in source["items"] for k in item})
        lines += _table(keys, [[item.get(k) for k in keys] for item in source["items"]])

    evidence = report["evidence"]
    lines += ["", "## Evidence", ""]
    if evidence["items"]:
        lines += _table(
            ["Observed", "Finding", "Kind", "Claim", "Source", "Hash"],
            [
                [
                    e["observed_at"],
                    e["finding_id"],
                    e["kind"],
                    e["claim"],
                    e["source_ref"],
                    e["content_hash"],
                ]
                for e in evidence["items"]
            ],
        )
    else:
        lines.append("No evidence records.")
    if evidence["investigations"]:
        lines += ["", "### Investigations", ""]
        lines += _table(
            ["At", "Verdict", "Confidence", "Model", "Rationale"],
            [
                [i["created_at"], i["verdict"], i["verdict_confidence"], i["model"], i["rationale"]]
                for i in evidence["investigations"]
            ],
        )
    telemetry = evidence["telemetry"]
    lines += ["", "### Telemetry", "", md(telemetry["note"], limit=1000)]
    if telemetry["events"]:
        lines += [""]
        lines += _table(
            ["At", "Source", "Host", "Class", "Product", "Screen", "Referenced by"],
            [
                [
                    e["time"],
                    e["source_id"],
                    e["hostname"],
                    e["class_uid"],
                    e["product"],
                    _screen(e["screen"]),
                    ", ".join(e["referenced_by"]),
                ]
                for e in telemetry["events"]
            ],
        )
    if telemetry["missing"]:
        lines += ["", "Not found:", ""]
        lines += _table(
            ["Event", "At", "Referenced by"],
            [[m["id"], m["time"], ", ".join(m["referenced_by"])] for m in telemetry["missing"]],
        )
    if telemetry["truncated"]:
        lines += ["", "The telemetry list was truncated; the JSON form has the same limit."]

    attack = report["attack"]
    catalogue = attack["catalogue"]
    lines += ["", "## ATT&CK techniques", ""]
    if not catalogue["available"]:
        lines += [md(catalogue["note"], limit=1000), ""]
    if attack["techniques"]:
        lines += _table(
            ["Technique", "Name", "Tactics", "Countermeasures"],
            [
                [
                    t["id"],
                    t["name"],
                    ", ".join(t["tactics"]) or None,
                    ", ".join(t["countermeasures"]) or None,
                ]
                for t in attack["techniques"]
            ],
        )
    else:
        lines.append(md(attack["note"], limit=1000))

    lines += ["", "## D3FEND countermeasures", ""]
    if attack["countermeasures"]:
        lines += _table(
            ["Countermeasure", "Name", "For techniques", "Declared by"],
            [
                [
                    c["id"],
                    c["name"],
                    ", ".join(c["for_techniques"]) or None,
                    ", ".join(c["declared_by"]) or None,
                ]
                for c in attack["countermeasures"]
            ],
        )
    else:
        lines.append(
            "None suggested or declared."
            if catalogue["available"]
            else "Not available without the catalogue, unless declared on a finding."
        )
    return "\n".join(lines) + "\n"


def _executor_row(item: dict[str, Any]) -> list[Any]:
    if item.get("type") == "playbook_run":
        steps = item.get("steps") or []
        done = sum(1 for st in steps if st.get("outcome") == "success")
        return [
            "playbook run",
            item.get("id"),
            f"{item.get('name')} v{item.get('version')}",
            item.get("finding_id"),
            item.get("state"),
            f"{done} of {len(steps)} steps succeeded",
            None,
        ]
    runs = item.get("verification_runs") or []
    rollback = item.get("rollback") or {}
    return [
        "change",
        item.get("id"),
        f"{item.get('action')} on {item.get('target')}",
        item.get("finding_id"),
        f"{item.get('state')} (health {item.get('health_state')})",
        ", ".join(str(r.get("state")) for r in runs) or "none",
        "rolled back"
        if rollback.get("rolled_back")
        else ("requested" if rollback.get("requested_at") else None),
    ]
