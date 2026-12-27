from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
SELF_SCAN = (ROOT / ".github/workflows/self-scan.yml").read_text(encoding="utf-8")
OVERRIDE = (ROOT / "deploy/compose.release.yaml").read_text(encoding="utf-8")
COMPOSE = (ROOT / "deploy/compose.yaml").read_text(encoding="utf-8")


def override_image(service: str) -> str | None:
    match = re.search(rf"^  {re.escape(service)}:\n    image: \"\$\{{(\w+):\?", OVERRIDE, re.M)
    return match.group(1) if match else None


class ReleaseOverrideTests(unittest.TestCase):
    def test_every_locally_tagged_service_is_pinned_to_a_verified_digest(self):
        services = re.findall(r"^  ([a-z-]+):\n(?:    .*\n)*?    (?:<<: \*core|image: athena-)", COMPOSE, re.M)
        self.assertIn("egress-proxy", services)
        self.assertIn("executor-egress", services)
        for service in services:
            if service not in {"executor", "web"}:
                self.assertEqual(override_image(service), "ATHENA_CORE_IMAGE", service)

    def test_release_pulls_every_digest_pinned_service(self):
        deploy = (ROOT / "deploy/deploy.sh").read_text(encoding="utf-8")
        pull = re.search(r"release_compose\) pull ([a-z -]+)\"", deploy)
        self.assertIsNotNone(pull)
        pulled = set(pull.group(1).split())
        for service in re.findall(r"^  ([a-z-]+):\n    image: ", OVERRIDE, re.M):
            self.assertIn(service, pulled)


class ExecutorEgressIsolationTests(unittest.TestCase):
    @staticmethod
    def networks(service: str) -> set[str]:
        block = re.search(rf"^  {service}:\n(?:    .*\n|\n)*?    networks: \[([^\]]*)\]", COMPOSE, re.M)
        assert block, service
        return {name.strip() for name in block.group(1).split(",")}

    def test_worker_shares_no_network_with_executor_egress(self):
        self.assertFalse(self.networks("worker") & self.networks("executor-egress"))

    def test_executor_shares_a_network_with_executor_egress(self):
        self.assertTrue(self.networks("executor") & self.networks("executor-egress"))

    def test_executor_and_web_use_their_own_images(self):
        self.assertEqual(override_image("executor"), "ATHENA_EXECUTOR_IMAGE")
        self.assertEqual(override_image("web"), "ATHENA_WEB_IMAGE")


def compose_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(["docker", "compose", "version"], capture_output=True, check=False)
    return probe.returncode == 0


@unittest.skipUnless(compose_available(), "docker compose is not installed")
class RenderedReleaseComposeTests(unittest.TestCase):
    def test_no_athena_service_keeps_a_local_tag(self):
        digests = {
            component: f"ghcr.io/example/athena-{component}@sha256:{digit * 64}"
            for component, digit in (("core", "a"), ("executor", "b"), ("web", "c"))
        }
        rendered = subprocess.run(
            [
                "docker", "compose", "--env-file", ".env.example",
                "-f", "compose.yaml", "-f", "compose.release.yaml",
                "--profile", "*", "config", "--format", "json",
            ],
            cwd=ROOT / "deploy",
            env={**os.environ, **{f"ATHENA_{c.upper()}_IMAGE": i for c, i in digests.items()}},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rendered.returncode, 0, rendered.stderr)
        services = json.loads(rendered.stdout)["services"]
        images = {name: service["image"] for name, service in services.items()}
        for name in ("migrate", "api", "worker", "scheduler", "egress-proxy"):
            self.assertEqual(images[name], digests["core"], name)
        self.assertEqual(images["executor"], digests["executor"])
        self.assertEqual(images["web"], digests["web"])
        local = {name: image for name, image in images.items() if image.startswith("athena-")}
        self.assertEqual(local, {})


class ReleaseImageProvenanceTests(unittest.TestCase):
    def test_release_does_not_rebuild_images(self):
        self.assertNotIn("build-push-action", RELEASE)
        self.assertNotIn("docker build", RELEASE)

    def test_release_pushes_the_archive_that_was_scanned(self):
        self.assertIn("export-images: true", RELEASE)
        self.assertIn("scanned-image-${{ matrix.component }}", RELEASE)
        self.assertIn("sha256sum --check --strict", RELEASE)
        self.assertIn("is not the scanned image", RELEASE)
        self.assertIn("docker load", RELEASE)

    def test_self_scan_exports_the_archive_trivy_read(self):
        self.assertIn("export-images:", SELF_SCAN)
        self.assertIn("scanned-image-${{ matrix.component }}", SELF_SCAN)
        self.assertIn('cp "$RUNNER_TEMP/self-scan/$COMPONENT.tar"', SELF_SCAN)
        self.assertRegex(SELF_SCAN, r"--input \"/scan/\$COMPONENT\.tar\"")


class ReleaseNodeBinaryTests(unittest.TestCase):
    NODE_JOB = RELEASE.split("\n  node:\n", 1)[1].split("\n  publish:\n", 1)[0]

    def test_agent_and_helper_are_built_for_every_supported_architecture(self):
        self.assertIn("binary: [athena-node, athena-helper]", self.NODE_JOB)
        self.assertIn("goos: [linux, darwin]", self.NODE_JOB)
        self.assertIn("goarch: [amd64, arm64]", self.NODE_JOB)
        self.assertIn("GOOS: ${{ matrix.goos }}", self.NODE_JOB)
        self.assertRegex(
            self.NODE_JOB, r"exclude:\n\s+- \{ binary: athena-helper, goos: darwin \}\n"
        )
        self.assertIn('"./cmd/$BINARY"', self.NODE_JOB)
        for binary in ("athena-node", "athena-helper"):
            self.assertTrue((ROOT / "node/cmd" / binary / "main.go").is_file())

    def test_each_binary_is_signed_attested_and_published_with_its_bundle(self):
        self.assertIn("ARTIFACT: ${{ matrix.binary }}-${{ matrix.goos }}-${{ matrix.goarch }}", self.NODE_JOB)
        self.assertIn("subject-path: dist/${{ env.ARTIFACT }}", self.NODE_JOB)
        self.assertIn(
            'cosign sign-blob --yes --bundle "dist/$ARTIFACT.sigstore.json" "dist/$ARTIFACT"',
            self.NODE_JOB,
        )
        self.assertIn(
            'name: "release-${{ matrix.binary }}-${{ matrix.goos }}-${{ matrix.goarch }}"',
            self.NODE_JOB,
        )
        self.assertIn("pattern: release-*", RELEASE)
        self.assertIn("sha256sum athena-node-linux-* athena-node-darwin-* athena-helper-linux-*", RELEASE)


if __name__ == "__main__":
    unittest.main()
