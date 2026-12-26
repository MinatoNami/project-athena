from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIB = REPO_ROOT / "deploy/scripts/release-verify.sh"
IDENTITY = REPO_ROOT / "deploy/release-identity.env"
DEPLOY = REPO_ROOT / "deploy/deploy.sh"
INSTALL_NODE = REPO_ROOT / "deploy/node/install-node.sh"
DIGEST = "sha256:" + "ab" * 32
SIGNER = (
    "https://github.com/MinatoNami/project-athena/.github/workflows/release.yml@refs/tags/v1.2.3"
)

STUB = textwrap.dedent(
    """\
    #!/usr/bin/env bash
    printf '%s\\n' "$(basename "$0") $*" >> "$STUB_LOG"
    name="$(basename "$0")"
    if [[ "$name" == gh && "$1" == release && "$2" == download ]]; then
        while [[ $# -gt 0 ]]; do
            [[ "$1" == --dir ]] && dir="$2"
            shift
        done
        cp "$STUB_MANIFEST" "$dir/athena-images.txt"
        printf '{}' > "$dir/athena-images.txt.sigstore.json"
        exit 0
    fi
    if [[ "$name" == ssh ]]; then
        [[ "$*" == *"bash -s"* ]] && printf 'OK\\tDocker 27\\t50\\tnone\\n'
        exit 0
    fi
    if [[ "$name" == gh && "$1" == attestation ]]; then
        exit "${STUB_EXIT_GH_ATTESTATION:-0}"
    fi
    var="STUB_EXIT_$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')"
    exit "${!var:-0}"
    """
)


def manifest(registry="ghcr.io/minatonami", components=("core", "executor", "web")):
    return "".join(f"{c} {registry}/athena-{c}@{DIGEST}\n" for c in components)


class ShellCase(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.dir = Path(self._dir.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.log = self.dir / "calls.log"
        self.log.touch()
        self.manifest = self.dir / "manifest.txt"
        self.manifest.write_text(manifest())
        self.stub("ssh", "rsync", "logger")
        self.hidden: set[str] = set()

    def tearDown(self):
        self._dir.cleanup()

    def stub(self, *names):
        for name in names:
            path = self.bin / name
            path.write_text(STUB)
            path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def hide(self, *names):
        self.hidden.update(names)

    def system_path(self):
        if not self.hidden:
            return "/usr/bin:/bin"
        system = self.dir / "system"
        system.mkdir(exist_ok=True)
        for directory in (Path("/usr/bin"), Path("/bin")):
            for entry in directory.iterdir():
                target = system / entry.name
                if entry.name in self.hidden or target.exists() or target.is_symlink():
                    continue
                target.symlink_to(entry)
        return str(system)

    def calls(self):
        return self.log.read_text().splitlines()

    def env(self, **extra):
        env = {
            "PATH": f"{self.bin}:{self.system_path()}",
            "HOME": str(self.dir),
            "USER": "tester",
            "STUB_LOG": str(self.log),
            "STUB_MANIFEST": str(self.manifest),
            "TERM": "dumb",
        }
        env.update(extra)
        return env

    def run_lib(self, script, **env):
        source = f"set -u\n. {LIB}\n{script}\n"
        return subprocess.run(  # noqa: S603
            ["bash", "-c", source],  # noqa: S607
            capture_output=True,
            text=True,
            env=self.env(**env),
            check=False,
        )

    def run_script(self, script, *args, **env):
        return subprocess.run(  # noqa: S603
            ["bash", str(script), *args],  # noqa: S607
            capture_output=True,
            text=True,
            env=self.env(**env),
            check=False,
            cwd=self.dir,
        )


class IdentityTests(ShellCase):
    def test_repository_identity_loads(self):
        result = self.run_lib(f"release_identity_load {IDENTITY} && release_signer_identity v1.2.3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, SIGNER)

    def test_identity_names_the_release_workflow_in_this_repository(self):
        values = dict(line.split("=", 1) for line in IDENTITY.read_text().split())
        workflow = REPO_ROOT / values["ATHENA_RELEASE_WORKFLOW"]
        self.assertTrue(workflow.is_file(), workflow)
        self.assertIn("cosign sign", workflow.read_text())
        self.assertIn("release-identity.env", workflow.read_text())

    def test_regexp_escapes_dots_and_pins_tag_refs(self):
        result = self.run_lib(f"release_identity_load {IDENTITY} && release_signer_identity_regexp")
        self.assertEqual(
            result.stdout,
            r"^https://github\.com/MinatoNami/project-athena/\.github/workflows/release\.yml"
            r"@refs/tags/v[0-9][A-Za-z0-9._-]*$",
        )

    def write_identity(self, text):
        path = self.dir / "identity.env"
        path.write_text(text)
        return path

    def test_unknown_key_is_rejected(self):
        path = self.write_identity(IDENTITY.read_text() + "ATHENA_RELEASE_EXTRA=x\n")
        result = self.run_lib(f"release_identity_load {path}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown key 'ATHENA_RELEASE_EXTRA'", result.stderr)

    def test_missing_value_is_rejected(self):
        text = IDENTITY.read_text().replace("ATHENA_RELEASE_REPOSITORY=MinatoNami/", "X=")
        result = self.run_lib(f"release_identity_load {self.write_identity(text)}")
        self.assertNotEqual(result.returncode, 0)

    def test_workflow_outside_github_workflows_is_rejected(self):
        text = IDENTITY.read_text().replace(".github/workflows/release.yml", "release.yml")
        result = self.run_lib(f"release_identity_load {self.write_identity(text)}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ATHENA_RELEASE_WORKFLOW", result.stderr)

    def test_missing_identity_file_fails(self):
        result = self.run_lib(f"release_identity_load {self.dir / 'absent.env'}")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing or unreadable", result.stderr)

    def test_non_release_tag_is_rejected(self):
        result = self.run_lib(f"release_identity_load {IDENTITY} && release_identity_args main")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a release tag", result.stderr)


class ManifestTests(ShellCase):
    def read(self, text):
        self.manifest.write_text(text)
        return self.run_lib(
            f"release_identity_load {IDENTITY} && release_read_manifest {self.manifest}"
        )

    def test_valid_manifest_lists_every_component(self):
        result = self.read(manifest())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, manifest())

    def test_missing_component_fails(self):
        result = self.read(manifest(components=("core", "web")))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not list the executor image", result.stderr)

    def test_other_registry_fails(self):
        result = self.read(manifest(registry="ghcr.io/attacker"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pinned by digest", result.stderr)

    def test_tag_instead_of_digest_fails(self):
        result = self.read(manifest().replace(f"@{DIGEST}", ":v1.2.3", 1))
        self.assertNotEqual(result.returncode, 0)

    def test_duplicate_component_fails(self):
        result = self.read(manifest() + manifest(components=("web",)))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("listed twice", result.stderr)

    def test_extra_field_fails(self):
        result = self.read(manifest().replace("\n", " extra\n", 1))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("malformed line", result.stderr)


class VerifyTests(ShellCase):
    def blob(self):
        artifact = self.dir / "athena-node-linux-amd64"
        artifact.write_bytes(b"\x7fELF")
        bundle = self.dir / "athena-node-linux-amd64.sigstore.json"
        bundle.write_text("{}")
        return artifact, bundle

    def test_blob_verification_pins_exact_identity_for_a_tag(self):
        self.stub("cosign")
        artifact, bundle = self.blob()
        result = self.run_lib(
            f"release_identity_load {IDENTITY} && release_verify_blob {artifact} {bundle} v1.2.3"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            f"cosign verify-blob --bundle {bundle} --certificate-identity {SIGNER} "
            f"--certificate-oidc-issuer https://token.actions.githubusercontent.com {artifact}",
            self.calls(),
        )

    def test_blob_verification_without_tag_uses_the_tag_regexp(self):
        self.stub("cosign")
        artifact, bundle = self.blob()
        result = self.run_lib(
            f"release_identity_load {IDENTITY} && release_verify_blob {artifact} {bundle}"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--certificate-identity-regexp ^https://github\\.com/", self.calls()[0])

    def test_rejected_signature_fails(self):
        self.stub("cosign")
        artifact, bundle = self.blob()
        result = self.run_lib(
            f"release_identity_load {IDENTITY} && release_verify_blob {artifact} {bundle} v1.2.3",
            STUB_EXIT_COSIGN="1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not signed by MinatoNami/project-athena", result.stderr)

    def test_missing_cosign_fails_closed(self):
        artifact, bundle = self.blob()
        result = self.run_lib(
            f"release_identity_load {IDENTITY} && release_verify_blob {artifact} {bundle} v1.2.3"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("'cosign' is not installed", result.stderr)

    def test_missing_bundle_fails_closed(self):
        self.stub("cosign")
        artifact, bundle = self.blob()
        bundle.unlink()
        result = self.run_lib(
            f"release_identity_load {IDENTITY} && release_verify_blob {artifact} {bundle} v1.2.3"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("signature bundle", result.stderr)
        self.assertEqual(self.calls(), [])

    def image(self, **env):
        ref = f"ghcr.io/minatonami/athena-core@{DIGEST}"
        return ref, self.run_lib(
            f"release_identity_load {IDENTITY} && release_verify_image {ref} v1.2.3", **env
        )

    def test_image_needs_signature_and_provenance(self):
        self.stub("cosign", "gh")
        ref, result = self.image()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertIn(
            f"cosign verify --certificate-identity {SIGNER} "
            f"--certificate-oidc-issuer https://token.actions.githubusercontent.com {ref}",
            calls,
        )
        self.assertIn(
            f"gh attestation verify oci://{ref} --repo MinatoNami/project-athena "
            "--signer-workflow MinatoNami/project-athena/.github/workflows/release.yml "
            "--source-ref refs/tags/v1.2.3 "
            "--cert-oidc-issuer https://token.actions.githubusercontent.com --bundle-from-oci",
            calls,
        )

    def test_image_without_provenance_fails(self):
        self.stub("cosign", "gh")
        _, result = self.image(STUB_EXIT_GH_ATTESTATION="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no SLSA provenance", result.stderr)

    def test_unsigned_image_fails_before_provenance(self):
        self.stub("cosign", "gh")
        _, result = self.image(STUB_EXIT_COSIGN="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(c.startswith("gh ") for c in self.calls()))

    def test_image_without_gh_fails_closed(self):
        self.stub("cosign")
        self.hide("gh")
        _, result = self.image()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("'gh' is not installed", result.stderr)


class NodeInstallCase(ShellCase):
    def setUp(self):
        super().setUp()
        self.binary = self.dir / "athena-node"
        self.binary.write_bytes(b"\x7fELF")
        (self.dir / "athena-node.sigstore.json").write_text("{}")

    def install(self, *args, **env):
        base = ["--core", "https://core.test", "--token", "t", "--binary", str(self.binary)]
        return self.run_script(INSTALL_NODE, *base, *args, **env)

    def assert_reached_install(self, result):
        if os.geteuid() != 0:
            self.assertIn("run as root", result.stderr)


class InstallNodeTests(NodeInstallCase):
    def test_signed_binary_is_verified_before_install(self):
        self.stub("cosign")
        result = self.install("--release-tag", "v1.2.3")
        self.assertIn("verified", result.stdout)
        self.assertTrue(any(SIGNER in c for c in self.calls()))
        self.assert_reached_install(result)

    def test_unsigned_binary_is_refused(self):
        self.stub("cosign")
        result = self.install(STUB_EXIT_COSIGN="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing to install", result.stderr)
        self.assertNotIn("run as root", result.stderr)

    def test_missing_cosign_is_refused(self):
        result = self.install()
        self.assertEqual(result.returncode, 1)
        self.assertIn("'cosign' is not installed", result.stderr)
        self.assertIn("refusing to install", result.stderr)

    def test_missing_bundle_is_refused(self):
        self.stub("cosign")
        (self.dir / "athena-node.sigstore.json").unlink()
        result = self.install()
        self.assertEqual(result.returncode, 1)
        self.assertIn("signature bundle", result.stderr)

    def test_missing_identity_file_is_refused(self):
        self.stub("cosign")
        result = self.install("--identity-file", str(self.dir / "absent.env"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing to install an unverified agent", result.stderr)

    def test_skip_verify_is_loud_and_logged(self):
        result = self.install("--skip-verify", "air-gapped site")
        self.assertIn("RELEASE VERIFICATION SKIPPED", result.stderr)
        self.assertIn("air-gapped site", result.stderr)
        logged = [c for c in self.calls() if c.startswith("logger ")]
        self.assertEqual(len(logged), 1)
        self.assertIn("-t athena-release-verify", logged[0])
        self.assertIn("air-gapped site", logged[0])
        self.assertFalse(any(c.startswith("cosign") for c in self.calls()))
        self.assert_reached_install(result)

    def test_skip_verify_needs_a_reason(self):
        result = self.install("--skip-verify")
        self.assertEqual(result.returncode, 2)
        self.assertIn("needs a reason", result.stderr)


HELPER_STUB = """#!/usr/bin/env bash
printf 'helper %s\\n' "$*" >> "$STUB_LOG"
while [[ $# -gt 0 ]]; do
    [[ "$1" == --config ]] && printf 'config %s\\n' "$(cat "$2")" >> "$STUB_LOG"
    shift
done
exit "${STUB_EXIT_HELPER:-0}"
"""


class InstallHelperTests(NodeInstallCase):
    """The host is first changed after the root check, so a refusal that never
    reaches it has changed nothing."""

    def setUp(self):
        super().setUp()
        self.helper = self.dir / "athena-helper-linux-amd64"
        self.helper.write_text(HELPER_STUB)
        self.helper_bundle = self.dir / "athena-helper-linux-amd64.sigstore.json"
        self.helper_bundle.write_text("{}")
        self.key = self.dir / "grant.pub"
        self.key.write_text("key")

    def install(self, *args, **env):
        return super().install(
            "--with-helper", "--helper-binary", str(self.helper),
            "--grant-public-key", str(self.key), *args, **env,
        )

    def assert_nothing_changed(self, result, code=1):
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn("run as root", result.stderr)
        self.assertNotIn("created service account", result.stdout)

    def test_both_binaries_are_verified_against_the_release_identity(self):
        self.stub("cosign")
        result = self.install("--release-tag", "v1.2.3")
        verified = [c for c in self.calls() if c.startswith("cosign verify-blob")]
        self.assertEqual(len(verified), 2, verified)
        self.assertTrue(all(SIGNER in c for c in verified))
        self.assertIn(f"--bundle {self.helper_bundle}", verified[1])
        self.assert_reached_install(result)

    def test_an_unsigned_helper_changes_nothing(self):
        cosign = self.bin / "cosign"
        cosign.write_text('#!/usr/bin/env bash\n[[ "$*" != *athena-helper* ]]\n')
        cosign.chmod(0o755)
        result = self.install()
        self.assertIn("refusing to install " + str(self.helper), result.stderr)
        self.assert_nothing_changed(result)
        self.assertFalse(any(c.startswith("helper ") for c in self.calls()))

    def test_a_skip_is_logged_for_each_binary(self):
        result = self.install("--skip-verify", "air-gapped site")
        logged = [c for c in self.calls() if c.startswith("logger ")]
        self.assertEqual(len(logged), 2, logged)
        self.assert_reached_install(result)

    def test_a_missing_helper_bundle_changes_nothing(self):
        self.stub("cosign")
        self.helper_bundle.unlink()
        result = self.install()
        self.assertIn("signature bundle", result.stderr)
        self.assert_nothing_changed(result)

    def test_a_grant_key_or_config_the_helper_refuses_changes_nothing(self):
        self.stub("cosign")
        result = self.install(STUB_EXIT_HELPER="1")
        self.assertIn("refused its grant key or configuration", result.stderr)
        self.assert_nothing_changed(result)

    def test_a_malformed_action_changes_nothing(self):
        self.stub("cosign")
        result = self.install("--helper-actions", "host.service_stop,rm -rf")
        self.assertIn("bad helper action", result.stderr)
        self.assert_nothing_changed(result, code=2)

    def test_the_staged_config_holds_the_chosen_actions(self):
        self.stub("cosign")
        self.install("--helper-actions", "host.service_stop,indicator.block")
        self.assertIn('config {"actions":["host.service_stop","indicator.block"]}', self.calls())
        self.install()
        self.assertIn("config {}", self.calls())


class DeployTests(ShellCase):
    def deploy(self, *args, **env):
        return self.run_script(DEPLOY, "--host", "box.test", "--yes", "--dry-run", "--allow-dirty", *args, **env)

    def test_skip_verify_without_release_is_refused(self):
        result = self.deploy("--skip-verify", "x")
        self.assertEqual(result.returncode, 1)
        self.assertIn("only applies to --release", result.stderr)

    def test_release_needs_a_tag(self):
        result = self.deploy("--release", "main")
        self.assertEqual(result.returncode, 1)
        self.assertIn("needs a tag", result.stderr)

    def test_verified_release_deploys_images_by_digest(self):
        self.stub("cosign", "gh")
        result = self.deploy("--release", "v1.2.3")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("core: signature and SLSA provenance verified", result.stdout)
        pull = re.search(r"^.*-f compose\.release\.yaml pull (.+)$", result.stdout, re.M)
        self.assertIsNotNone(pull, result.stdout)
        for component in ("core", "executor", "web"):
            image = f"ATHENA_{component.upper()}_IMAGE=ghcr.io/minatonami/athena-{component}@{DIGEST}"
            self.assertIn(image, pull.group(0))
        override = (REPO_ROOT / "deploy/compose.release.yaml").read_text(encoding="utf-8")
        pinned = re.findall(r"^  ([a-z-]+):$", override, re.M)
        self.assertIn("executor-egress", pinned)
        self.assertCountEqual(re.findall(r"[a-z-]+", pull.group(1)), pinned)
        self.assertIn("up -d --no-build", result.stdout)
        self.assertNotIn("docker compose build", result.stdout)
        verified = [c for c in self.calls() if c.startswith("cosign verify ")]
        self.assertEqual(len(verified), 3)

    def test_unsigned_manifest_stops_the_deploy(self):
        self.stub("cosign", "gh")
        result = self.deploy("--release", "v1.2.3", STUB_EXIT_COSIGN="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Not deploying", result.stderr)
        self.assertNotIn("Syncing source", result.stdout)
        self.assertNotIn("pull", result.stdout)

    def test_image_without_provenance_stops_the_deploy(self):
        self.stub("cosign", "gh")
        result = self.deploy("--release", "v1.2.3", STUB_EXIT_GH_ATTESTATION="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("The core image failed verification. Not deploying.", result.stderr)

    def test_manifest_pointing_elsewhere_stops_the_deploy(self):
        self.stub("cosign", "gh")
        self.manifest.write_text(manifest(registry="docker.io/someone"))
        result = self.deploy("--release", "v1.2.3")
        self.assertEqual(result.returncode, 1)
        self.assertIn("malformed", result.stderr)

    def test_missing_tools_stop_the_deploy(self):
        self.stub("gh")
        result = self.deploy("--release", "v1.2.3")
        self.assertEqual(result.returncode, 1)
        self.assertIn("'cosign' is not installed", result.stderr)

    def test_skip_verify_deploys_unverified_and_logs_it(self):
        self.stub("gh")
        result = self.deploy("--release", "v1.2.3", "--skip-verify", "air-gapped site")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RELEASE VERIFICATION SKIPPED", result.stderr)
        self.assertTrue(any(c.startswith("logger ") for c in self.calls()))
        self.assertIn("compose.release.yaml pull", result.stdout)



def docker_available():
    if os.environ.get("CI"):
        return True
    if shutil.which("docker") is None:
        return False
    return (
        subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0  # noqa: S603, S607
    )


@unittest.skipUnless(docker_available(), "docker is not running")
class InstallNodeAsRootTests(unittest.TestCase):
    """Runs the installer as root in a throwaway container, with systemd and the agent stubbed."""

    IMAGE = "debian:12-slim"
    PREPARE = textwrap.dedent(
        """\
        set -eu
        printf '#!/bin/sh\\nexit 0\\n' > /usr/local/bin/systemctl
        printf '#!/bin/sh\\nexit 0\\n' > /tmp/agent
        chmod 0755 /usr/local/bin/systemctl /tmp/agent
        mkdir -p /etc/systemd/system
        printf 'root only\\n' > /etc/victim
        chmod 0600 /etc/victim
        """
    )
    ENROLLED = textwrap.dedent(
        """\
        useradd --system --no-create-home athena-node
        install -d -m 0700 -o athena-node -g athena-node /var/lib/athena-node
        printf '{}' > /var/lib/athena-node/node.json
        """
    )
    INSTALL = "bash /deploy/node/install-node.sh --binary /tmp/agent --skip-verify test"
    REPORT = textwrap.dedent(
        """\

        echo "victim: $(cat /etc/victim) $(stat -c %a /etc/victim)"
        echo "record: $(stat -c '%U %a %F' /etc/athena-node/binary-provenance)"
        echo "directory: $(stat -c '%U %a' /etc/athena-node) $(ls -A /etc/athena-node)"
        cat /etc/athena-node/binary-provenance
        if runuser -u athena-node -- sh -c ': > /etc/athena-node/x' 2>/dev/null; then echo WRITABLE; fi
        if [ -e /var/lib/athena-node/binary-provenance ] || [ -L /var/lib/athena-node/binary-provenance ]
        then echo "old path: present"; else echo "old path: gone"; fi
        """
    )

    def install(self, setup, *args):
        script = self.PREPARE + setup + " ".join([self.INSTALL, *args]) + self.REPORT
        result = subprocess.run(  # noqa: S603
            [  # noqa: S607
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{REPO_ROOT / 'deploy'}:/deploy:ro", self.IMAGE, "bash", "-c", script,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("victim: root only 600", result.stdout)
        self.assertIn("record: root 644 regular file", result.stdout)
        self.assertIn("directory: root 755 binary-provenance\n", result.stdout)
        self.assertIn("UNVERIFIED sha256", result.stdout)
        self.assertNotIn("WRITABLE", result.stdout)
        return result

    def test_upgrade_does_not_follow_a_symlink_planted_by_the_agent(self):
        link = "runuser -u athena-node -- ln -s /etc/victim /var/lib/athena-node/binary-provenance\n"
        self.assertIn("old path: gone", self.install(self.ENROLLED + link).stdout)

    def test_upgrade_removes_the_record_an_earlier_install_left(self):
        old = "echo VERIFIED > /var/lib/athena-node/binary-provenance\n"
        self.assertIn("old path: gone", self.install(self.ENROLLED + old).stdout)

    def test_agent_cannot_block_an_upgrade_with_a_directory_at_the_old_path(self):
        block = "runuser -u athena-node -- mkdir /var/lib/athena-node/binary-provenance\n"
        result = self.install(self.ENROLLED + block)
        self.assertIn("could not remove the old", result.stderr)

    def test_new_host_gets_a_root_owned_record(self):
        result = self.install("", "--core", "https://core.example", "--token", "t")
        self.assertIn("old path: gone", result.stdout)


if __name__ == "__main__":
    unittest.main()
