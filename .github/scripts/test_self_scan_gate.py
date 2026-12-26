from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import self_scan_gate as gate  # noqa: E402

TODAY = "2027-01-10"
REPO_ROOT = Path(__file__).resolve().parents[2]


def exception(**overrides):
    entry = {
        "id": "CVE-2024-0001",
        "package": "left-pad",
        "reason": "not reachable: build-time only",
        "approved_by": "security-lead",
        "expires": "2027-02-01",
    }
    entry.update(overrides)
    return entry


def osv_report(*packages):
    return {
        "results": [
            {
                "source": {"path": "/src/web/package-lock.json", "type": "lockfile"},
                "packages": list(packages),
            }
        ]
    }


def osv_package(name, version="1.0.0", vulns=()):
    return {
        "package": {"name": name, "version": version, "ecosystem": "npm"},
        "vulnerabilities": [{"id": vid, "aliases": list(aliases)} for vid, aliases in vulns],
    }


def trivy_report(*vulns, packages=3):
    return {
        "SchemaVersion": 2,
        "ArtifactName": "athena-core.tar",
        "Results": [
            {
                "Target": "athena-core (debian 12)",
                "Packages": [{"Name": f"p{i}"} for i in range(packages)],
                "Vulnerabilities": [
                    {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": "1"}
                    for vid, pkg in vulns
                ],
            }
        ],
    }


KEV = {"vulnerabilities": [{"cveID": "CVE-2024-0001"}, {"cveID": "CVE-2023-9999"}]}


class GateCase(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)

    def tearDown(self):
        self._dir.cleanup()

    def write(self, name, document):
        path = self.dir / name
        path.write_text(json.dumps(document) if not isinstance(document, str) else document)
        return path

    def run_gate(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = gate.main(["--today", TODAY, *args])
        return code, out.getvalue(), err.getvalue()

    def allowlist(self, *entries):
        return self.write("allowlist.json", {"exceptions": list(entries)})

    def gate_args(self, allowlist, osv=(), trivy=(), kev=None):
        args = [
            "gate",
            "--allowlist",
            str(allowlist),
            "--kev",
            str(kev or self.write("kev.json", KEV)),
        ]
        for path in osv:
            args += ["--osv", str(path)]
        for path in trivy:
            args += ["--trivy", str(path)]
        return args


class AllowlistTests(GateCase):
    def test_empty_allowlist_passes(self):
        code, out, _ = self.run_gate("check-allowlist", "--allowlist", str(self.allowlist()))
        self.assertEqual(code, 0)
        self.assertIn("0 exception(s)", out)

    def test_current_entry_passes(self):
        code, _, _ = self.run_gate(
            "check-allowlist", "--allowlist", str(self.allowlist(exception()))
        )
        self.assertEqual(code, 0)

    def test_entry_expiring_today_still_passes(self):
        path = self.allowlist(exception(expires=TODAY))
        self.assertEqual(self.run_gate("check-allowlist", "--allowlist", str(path))[0], 0)

    def test_expired_entry_fails(self):
        path = self.allowlist(exception(expires="2027-01-09"))
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("expired on 2027-01-09", err)

    def test_expiry_beyond_ninety_days_fails(self):
        path = self.allowlist(exception(expires="2027-04-11"))
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("more than 90 days ahead", err)

    def test_expiry_exactly_ninety_days_ahead_passes(self):
        path = self.allowlist(exception(expires="2027-04-10"))
        self.assertEqual(self.run_gate("check-allowlist", "--allowlist", str(path))[0], 0)

    def test_malformed_expiry_fails(self):
        path = self.allowlist(exception(expires="next month"))
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("not YYYY-MM-DD", err)

    def test_missing_fields_fail(self):
        entry = exception()
        del entry["reason"]
        entry["approved_by"] = "  "
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(self.allowlist(entry)))
        self.assertEqual(code, 1)
        self.assertIn("missing reason, approved_by", err)

    def test_unknown_field_fails(self):
        path = self.allowlist(exception(severity="low"))
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("unknown fields severity", err)

    def test_malicious_package_cannot_be_allowlisted(self):
        path = self.allowlist(exception(id="MAL-2025-1234"))
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("malicious packages cannot be allowlisted", err)

    def test_duplicate_entry_fails(self):
        path = self.allowlist(exception(), exception())
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("listed twice", err)

    def test_every_problem_is_reported_at_once(self):
        path = self.allowlist(exception(expires="2020-01-01"), exception(id="MAL-1", package="x"))
        _, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertIn("expired", err)
        self.assertIn("malicious", err)

    def test_wrong_shape_fails(self):
        path = self.write("allowlist.json", [exception()])
        code, _, err = self.run_gate("check-allowlist", "--allowlist", str(path))
        self.assertEqual(code, 1)
        self.assertIn("'exceptions' list", err)

    def test_missing_allowlist_fails(self):
        code, _, err = self.run_gate(
            "check-allowlist", "--allowlist", str(self.dir / "absent.json")
        )
        self.assertEqual(code, 1)
        self.assertIn("does not exist", err)

    def test_repository_allowlist_is_valid_today(self):
        code, _, err = gate_main_quiet(
            ["check-allowlist", "--allowlist", str(REPO_ROOT / ".github/self-scan-allowlist.json")]
        )
        self.assertEqual(code, 0, err)


def gate_main_quiet(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = gate.main(args)
    return code, out.getvalue(), err.getvalue()


class GateTests(GateCase):
    def test_clean_report_passes(self):
        osv = self.write("osv.json", osv_report(osv_package("vue")))
        code, out, _ = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        self.assertEqual(code, 0)
        self.assertIn("Packages scanned: 1", out)

    def test_ordinary_vulnerability_is_reported_but_does_not_block(self):
        osv = self.write(
            "osv.json",
            osv_report(osv_package("vue", vulns=[("GHSA-aaaa-bbbb-cccc", ["CVE-2025-1111"])])),
        )
        code, out, _ = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        self.assertEqual(code, 0)
        self.assertIn("Other findings (not release-blocking): 1", out)
        self.assertIn("CVE-2025-1111 vue@1.0.0", out)

    def test_kev_listed_alias_blocks(self):
        osv = self.write(
            "osv.json",
            osv_report(osv_package("left-pad", vulns=[("GHSA-xxxx-yyyy-zzzz", ["CVE-2024-0001"])])),
        )
        code, out, err = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        self.assertEqual(code, 1)
        self.assertIn("CISA KEV CVE-2024-0001", out)
        self.assertIn("block this build", err)

    def test_malicious_package_blocks(self):
        osv = self.write(
            "osv.json", osv_report(osv_package("evil-pkg", vulns=[("MAL-2025-42", [])]))
        )
        code, out, _ = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        self.assertEqual(code, 1)
        self.assertIn("MAL-2025-42 evil-pkg@1.0.0", out)
        self.assertIn("malicious package", out)

    def test_malicious_alias_blocks(self):
        osv = self.write(
            "osv.json",
            osv_report(osv_package("evil-pkg", vulns=[("GHSA-mmmm-aaaa-llll", ["MAL-2025-7"])])),
        )
        self.assertEqual(self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))[0], 1)

    def test_allowlisted_kev_finding_passes_and_is_listed(self):
        osv = self.write(
            "osv.json",
            osv_report(osv_package("left-pad", vulns=[("GHSA-xxxx-yyyy-zzzz", ["CVE-2024-0001"])])),
        )
        code, out, _ = self.run_gate(*self.gate_args(self.allowlist(exception()), osv=[osv]))
        self.assertEqual(code, 0)
        self.assertIn("Accepted by the allowlist: 1", out)
        self.assertIn("approved by security-lead", out)

    def test_allowlist_entry_for_another_package_does_not_cover(self):
        osv = self.write(
            "osv.json",
            osv_report(
                osv_package("right-pad", vulns=[("GHSA-xxxx-yyyy-zzzz", ["CVE-2024-0001"])])
            ),
        )
        code, _, _ = self.run_gate(*self.gate_args(self.allowlist(exception()), osv=[osv]))
        self.assertEqual(code, 1)

    def test_expired_allowlist_fails_the_gate_even_when_findings_are_clean(self):
        osv = self.write("osv.json", osv_report(osv_package("vue")))
        code, _, err = self.run_gate(
            *self.gate_args(self.allowlist(exception(expires="2026-12-31")), osv=[osv])
        )
        self.assertEqual(code, 1)
        self.assertIn("expired", err)

    def test_kev_finding_in_trivy_image_report_blocks(self):
        trivy = self.write("trivy.json", trivy_report(("CVE-2023-9999", "openssl")))
        code, out, _ = self.run_gate(*self.gate_args(self.allowlist(), trivy=[trivy]))
        self.assertEqual(code, 1)
        self.assertIn("CVE-2023-9999 openssl@1 (athena-core.tar:athena-core (debian 12))", out)

    def test_findings_from_all_reports_are_combined(self):
        osv = self.write("osv.json", osv_report(osv_package("vue")))
        trivy = self.write("trivy.json", trivy_report(("CVE-2025-1", "zlib"), packages=4))
        code, out, _ = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv], trivy=[trivy]))
        self.assertEqual(code, 0)
        self.assertIn("Packages scanned: 5", out)

    def test_osv_report_with_no_packages_fails(self):
        osv = self.write("osv.json", {"results": []})
        code, _, err = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        self.assertEqual(code, 1)
        self.assertIn("saw nothing is not clean", err)

    def test_trivy_report_with_no_results_fails(self):
        trivy = self.write("trivy.json", {"SchemaVersion": 2, "ArtifactName": "x"})
        code, _, err = self.run_gate(*self.gate_args(self.allowlist(), trivy=[trivy]))
        self.assertEqual(code, 1)
        self.assertIn("saw nothing is not clean", err)

    def test_trivy_target_with_no_packages_fails_even_beside_a_clean_osv_report(self):
        osv = self.write("osv.json", osv_report(osv_package("vue")))
        trivy = self.write("trivy.json", trivy_report(packages=0))
        code, _, err = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv], trivy=[trivy]))
        self.assertEqual(code, 1)
        self.assertIn("no package inventory", err)

    def test_missing_report_fails(self):
        code, _, err = self.run_gate(
            *self.gate_args(self.allowlist(), osv=[self.dir / "absent.json"])
        )
        self.assertEqual(code, 1)
        self.assertIn("does not exist", err)

    def test_truncated_report_fails(self):
        osv = self.write("osv.json", '{"results": [')
        code, _, err = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        self.assertEqual(code, 1)
        self.assertIn("unreadable", err)

    def test_no_reports_fails(self):
        code, _, err = self.run_gate(*self.gate_args(self.allowlist()))
        self.assertEqual(code, 1)
        self.assertIn("nothing scanned is not clean", err)

    def test_empty_kev_catalogue_fails_closed(self):
        osv = self.write("osv.json", osv_report(osv_package("vue")))
        kev = self.write("kev.json", {"vulnerabilities": []})
        code, _, err = self.run_gate(*self.gate_args(self.allowlist(), osv=[osv], kev=kev))
        self.assertEqual(code, 1)
        self.assertIn("lists no vulnerabilities", err)

    def test_summary_is_written_for_github(self):
        summary = self.dir / "summary.md"
        osv = self.write("osv.json", osv_report(osv_package("vue")))
        previous = os.environ.get("GITHUB_STEP_SUMMARY")
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        try:
            self.run_gate(*self.gate_args(self.allowlist(), osv=[osv]))
        finally:
            if previous is None:
                del os.environ["GITHUB_STEP_SUMMARY"]
            else:
                os.environ["GITHUB_STEP_SUMMARY"] = previous
        self.assertIn("Self-scan gate", summary.read_text())


if __name__ == "__main__":
    unittest.main()
