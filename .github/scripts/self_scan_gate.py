#!/usr/bin/env python3
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

MAX_EXCEPTION_DAYS = 90
REQUIRED_EXCEPTION_FIELDS = ("id", "package", "reason", "approved_by", "expires")
VULN_ID = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+$")


class GateError(Exception):
    pass


@dataclass(frozen=True)
class Finding:
    source: str
    package: str
    version: str
    ids: frozenset[str]

    @property
    def primary_id(self) -> str:
        cves = sorted(i for i in self.ids if i.startswith("CVE-"))
        return cves[0] if cves else sorted(self.ids)[0]

    @property
    def malicious(self) -> bool:
        return any(i.startswith("MAL-") for i in self.ids)


@dataclass(frozen=True)
class AllowlistEntry:
    id: str
    package: str
    reason: str
    approved_by: str
    expires: dt.date

    def covers(self, finding: Finding) -> bool:
        return self.id in finding.ids and self.package == finding.package


@dataclass
class Verdict:
    blocking: list[tuple[Finding, str]] = field(default_factory=list)
    accepted: list[tuple[Finding, AllowlistEntry]] = field(default_factory=list)
    other: list[Finding] = field(default_factory=list)
    packages_scanned: int = 0


def load_json(path: Path, what: str) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise GateError(f"{what} {path} does not exist") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateError(f"{what} {path} is unreadable: {exc}") from exc


def load_allowlist(path: Path, today: dt.date) -> list[AllowlistEntry]:
    document = load_json(path, "allowlist")
    if not isinstance(document, dict) or not isinstance(document.get("exceptions"), list):
        raise GateError(f"allowlist {path} must be an object with an 'exceptions' list")
    problems: list[str] = []
    entries: list[AllowlistEntry] = []
    seen: set[tuple[str, str]] = set()
    latest_allowed = today + dt.timedelta(days=MAX_EXCEPTION_DAYS)
    for index, raw in enumerate(document["exceptions"]):
        label = f"exception #{index + 1}"
        if not isinstance(raw, dict):
            problems.append(f"{label} is not an object")
            continue
        missing = [
            name
            for name in REQUIRED_EXCEPTION_FIELDS
            if not isinstance(raw.get(name), str) or not raw[name].strip()
        ]
        if missing:
            problems.append(f"{label} is missing {', '.join(missing)}")
            continue
        unknown = sorted(set(raw) - set(REQUIRED_EXCEPTION_FIELDS))
        if unknown:
            problems.append(f"{label} has unknown fields {', '.join(unknown)}")
            continue
        vuln_id = raw["id"].strip()
        label = f"{label} ({vuln_id} in {raw['package']})"
        if not VULN_ID.fullmatch(vuln_id):
            problems.append(f"{label} has a malformed id")
            continue
        if vuln_id.startswith("MAL-"):
            problems.append(f"{label}: malicious packages cannot be allowlisted")
            continue
        try:
            expires = dt.date.fromisoformat(raw["expires"].strip())
        except ValueError:
            problems.append(f"{label} has an expiry that is not YYYY-MM-DD")
            continue
        if expires < today:
            problems.append(f"{label} expired on {expires.isoformat()}")
            continue
        if expires > latest_allowed:
            problems.append(
                f"{label} expires {expires.isoformat()}, more than "
                f"{MAX_EXCEPTION_DAYS} days ahead (latest allowed {latest_allowed.isoformat()})"
            )
            continue
        key = (vuln_id, raw["package"].strip())
        if key in seen:
            problems.append(f"{label} is listed twice")
            continue
        seen.add(key)
        entries.append(
            AllowlistEntry(
                id=vuln_id,
                package=raw["package"].strip(),
                reason=raw["reason"].strip(),
                approved_by=raw["approved_by"].strip(),
                expires=expires,
            )
        )
    if problems:
        raise GateError("allowlist is invalid:\n  " + "\n  ".join(problems))
    return entries


def load_kev(path: Path) -> frozenset[str]:
    document = load_json(path, "KEV catalogue")
    vulns = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(vulns, list) or not vulns:
        raise GateError(
            f"KEV catalogue {path} lists no vulnerabilities; refusing to treat it as clean"
        )
    cves = frozenset(
        v["cveID"].strip() for v in vulns if isinstance(v, dict) and isinstance(v.get("cveID"), str)
    )
    if not cves:
        raise GateError(f"KEV catalogue {path} has no cveID entries")
    return cves


def osv_findings(path: Path) -> tuple[list[Finding], int]:
    document = load_json(path, "OSV-Scanner report")
    results = document.get("results") if isinstance(document, dict) else None
    if not isinstance(results, list):
        raise GateError(f"OSV-Scanner report {path} has no 'results' list")
    findings: list[Finding] = []
    packages = 0
    for result in results:
        source = (result.get("source") or {}).get("path", str(path))
        for entry in result.get("packages") or []:
            packages += 1
            pkg = entry.get("package") or {}
            for vuln in entry.get("vulnerabilities") or []:
                ids = {vuln.get("id", "")} | set(vuln.get("aliases") or [])
                ids = {i for i in ids if isinstance(i, str) and i}
                if ids:
                    findings.append(
                        Finding(
                            source=source,
                            package=str(pkg.get("name", "")),
                            version=str(pkg.get("version", "")),
                            ids=frozenset(ids),
                        )
                    )
    if packages == 0:
        raise GateError(
            f"OSV-Scanner report {path} lists no packages; a scan that saw nothing is not clean"
        )
    return findings, packages


def trivy_findings(path: Path) -> tuple[list[Finding], int]:
    document = load_json(path, "Trivy report")
    results = document.get("Results") if isinstance(document, dict) else None
    if not isinstance(results, list) or not results:
        raise GateError(f"Trivy report {path} has no Results; a scan that saw nothing is not clean")
    artifact = document.get("ArtifactName", str(path))
    findings: list[Finding] = []
    packages = 0
    for result in results:
        target = f"{artifact}:{result.get('Target', '')}"
        packages += len(result.get("Packages") or [])
        for vuln in result.get("Vulnerabilities") or []:
            ids = {vuln.get("VulnerabilityID", "")} | set(vuln.get("VendorIDs") or [])
            ids = {i for i in ids if isinstance(i, str) and i}
            if ids:
                findings.append(
                    Finding(
                        source=target,
                        package=str(vuln.get("PkgName", "")),
                        version=str(vuln.get("InstalledVersion", "")),
                        ids=frozenset(ids),
                    )
                )
    if packages == 0:
        raise GateError(
            f"Trivy report {path} lists no packages; an image with no package inventory is not clean"
        )
    return findings, packages


def judge(findings: list[Finding], kev: frozenset[str], allowlist: list[AllowlistEntry]) -> Verdict:
    verdict = Verdict()
    for finding in findings:
        if finding.malicious:
            verdict.blocking.append((finding, "malicious package"))
            continue
        kev_ids = sorted(finding.ids & kev)
        if not kev_ids:
            verdict.other.append(finding)
            continue
        accepted = next((e for e in allowlist if e.covers(finding)), None)
        if accepted:
            verdict.accepted.append((finding, accepted))
        else:
            verdict.blocking.append((finding, f"CISA KEV {', '.join(kev_ids)}"))
    return verdict


def describe(finding: Finding) -> str:
    return f"{finding.primary_id} {finding.package}@{finding.version} ({finding.source})"


def render(verdict: Verdict) -> str:
    lines = [f"Packages scanned: {verdict.packages_scanned}"]
    lines.append(f"Blocking findings (KEV-listed or malicious): {len(verdict.blocking)}")
    lines += [f"  - {describe(f)}: {why}" for f, why in verdict.blocking]
    lines.append(f"Accepted by the allowlist: {len(verdict.accepted)}")
    lines += [
        f"  - {describe(f)}: until {e.expires.isoformat()}, approved by {e.approved_by}: {e.reason}"
        for f, e in verdict.accepted
    ]
    lines.append(f"Other findings (not release-blocking): {len(verdict.other)}")
    lines += [f"  - {describe(f)}" for f in sorted(verdict.other, key=describe)]
    return "\n".join(lines)


def write_summary(text: str) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write("## Self-scan gate\n\n```\n" + text + "\n```\n")


def parse_today(value: str | None) -> dt.date:
    if not value:
        return dt.datetime.now(dt.UTC).date()
    return dt.date.fromisoformat(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="self_scan_gate")
    parser.add_argument("--today", help="override today's date (YYYY-MM-DD), for tests")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check-allowlist", help="fail on expired or malformed exceptions")
    check.add_argument("--allowlist", type=Path, required=True)

    gate = commands.add_parser("gate", help="fail on KEV-listed or malicious findings")
    gate.add_argument("--allowlist", type=Path, required=True)
    gate.add_argument("--kev", type=Path, required=True)
    gate.add_argument("--osv", type=Path, action="append", default=[])
    gate.add_argument("--trivy", type=Path, action="append", default=[])

    args = parser.parse_args(argv)
    try:
        today = parse_today(args.today)
        allowlist = load_allowlist(args.allowlist, today)
        if args.command == "check-allowlist":
            print(f"allowlist ok: {len(allowlist)} exception(s), none expired")
            return 0
        if not args.osv and not args.trivy:
            raise GateError("no scanner reports given; nothing scanned is not clean")
        kev = load_kev(args.kev)
        findings: list[Finding] = []
        packages = 0
        for path in args.osv:
            found, count = osv_findings(path)
            findings += found
            packages += count
        for path in args.trivy:
            found, count = trivy_findings(path)
            findings += found
            packages += count
        verdict = judge(findings, kev, allowlist)
        verdict.packages_scanned = packages
    except GateError as exc:
        print(f"self-scan gate: {exc}", file=sys.stderr)
        write_summary(f"FAILED: {exc}")
        return 1

    text = render(verdict)
    print(text)
    write_summary(text)
    if verdict.blocking:
        print(
            f"self-scan gate: {len(verdict.blocking)} KEV-listed or malicious "
            "finding(s) block this build",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
