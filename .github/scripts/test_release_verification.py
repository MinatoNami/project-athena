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


# A systemd that remembers what it was told. How a service behaves is written in its binary as
# FAULT-<name>, so the earlier and the new one can differ.
SYSTEMCTL = textwrap.dedent(
    """\
    #!/bin/bash
    sd=/tmp/sd; etc=/etc/systemd/system; wants=$etc/multi-user.target.wants
    mkdir -p $sd $wants
    command="$1"; shift
    units=(); pid_asked=0
    for arg in "$@"; do
        case "$arg" in MainPID) pid_asked=1 ;; ActiveState|-*) ;; *) units+=("${arg%.service}") ;; esac
    done
    [[ "$command" == show || "$command" == is-enabled ]] || echo "systemctl $command ${units[*]}" >> /tmp/calls
    on_disk() { cat $etc/athena-*.service $etc/athena-node.service.d/*.conf 2>/dev/null | sha256sum; }
    fault() { grep -aos "FAULT-[a-z]*" "/usr/local/bin/$1"; }
    [[ "$command" != daemon-reload ]] || { on_disk > $sd/loaded; exit 0; }
    code=0
    for unit in "${units[@]}"; do
        case "$command" in
            start|restart)
                [[ "$(on_disk)" == "$(cat $sd/loaded 2>/dev/null)" ]] || echo "STALE $unit" >> /tmp/calls
                [[ -f $etc/$unit.service ]] || { echo "no unit $unit" >&2; exit 5; }
                echo "starting $unit $(grep -aos 'name=[a-z]*' /usr/local/bin/$unit)" >> /tmp/calls
                fault="$(fault $unit)"
                [[ "$fault" != FAULT-start ]] || { echo failed > $sd/$unit; exit 1; }
                [[ "$fault" != FAULT-nobackup ]] || { mv /etc/athena-node/previous-install.*/athena-node /tmp/lost; exit 1; }
                echo up > $sd/$unit; echo 0 > $sd/$unit.polls
                case "$fault" in
                    FAULT-term) kill -TERM $PPID ;;
                    FAULT-int) kill -INT $PPID ;;
                    FAULT-hup) kill -HUP $PPID ;;
                    FAULT-jam) touch $sd/$unit.stuck ;;
                esac ;;
            stop) [[ -e $sd/$unit.stuck ]] || echo down > $sd/$unit ;;
            enable)
                ln -sf $etc/$unit.service $wants/$unit.service
                [[ "$(fault $unit)" != FAULT-enable ]] || code=1 ;;
            disable)
                [[ -f $etc/$unit.service ]] || exit 1
                rm -f "/etc/systemd/system/multi-user.target.wants/$unit.service" ;;
            is-enabled)
                if [[ "$(readlink $etc/$unit.service)" == /dev/null ]]; then echo masked; code=1
                elif [[ -L $wants/$unit.service ]]; then echo enabled
                else echo disabled; code=1; fi ;;
            show)
                [[ ! -e $sd/mute ]] || exit 1
                state=inactive; pid=0
                if [[ "$(cat $sd/$unit 2>/dev/null)" == up ]]; then
                    n=$(cat $sd/$unit.polls)
                    (( ! pid_asked )) || echo $(( n + 1 )) > $sd/$unit.polls
                    state=active; pid=100
                    case "$(fault $unit)" in
                        FAULT-exits|FAULT-jam) (( n < 6 )) || { state=activating; pid=0; } ;;
                        FAULT-loops) pid=$(( 100 + n / 6 )) ;;
                        FAULT-never) state=activating; pid=0 ;;
                    esac
                elif [[ "$(cat $sd/$unit 2>/dev/null)" == failed ]]; then state=failed
                fi
                echo "MainPID=$pid"; echo "ActiveState=$state" ;;
        esac
    done
    exit $code
    """
)


@unittest.skipUnless(docker_available(), "docker is not running")
class InstallNodeRollbackTests(unittest.TestCase):
    """Runs the installer as root in a throwaway container where the new services fail."""

    PREPARE = "cat > /usr/local/bin/systemctl <<'STUB'\n" + SYSTEMCTL + "STUB\n" + textwrap.dedent(
        """\
        set -eu
        printf '#!/bin/sh\\nexit 0\\n' > /usr/local/bin/sleep
        chmod 0755 /usr/local/bin/systemctl /usr/local/bin/sleep
        mkdir -p /etc/systemd/system
        touch /tmp/calls
        program() { cat > "/tmp/$1" <<END
        #!/bin/bash
        # name=$2
        echo "$2 $1 \\$1" >> /tmp/calls
        [[ ! -e "/tmp/refuse-\\$1" ]] || exit 1
        [[ "\\$1" != enrol ]] || echo '{"id":"$2"}' > "\\$ATHENA_NODE_STATE/node.json"
        END
        chmod 0755 "/tmp/$1"; }
        both() { program agent "$1"; program helper "$1"; chmod 0666 /tmp/calls; echo "key $1" > /tmp/grant.pub; }
        installer() {
            local code=0
            bash /deploy/node/install-node.sh --binary /tmp/agent --skip-verify test "$@" || code=$?
            echo "exit: $code"
        }
        fault() { echo "# FAULT-$2" >> "$1"; }
        ENROL="--core https://core.example --token t"
        HELPER="--with-helper --helper-binary /tmp/helper --grant-public-key /tmp/grant.pub"
        # Everything a restore must bring back: files with owner, mode and time, and the services.
        snapshot() {
            find /usr/local/bin/athena-* /etc/systemd/system /etc/athena-* \\( -type f -o -type l \\) \\
                -exec stat -c '%n %U:%G %a %N' {} + -exec sha256sum {} + 2>/dev/null | sort
            find /usr/local/bin/athena-* /etc/systemd/system/athena-* /etc/athena-* -type f \\
                -exec stat -c '%n %Y' {} + 2>/dev/null | sort
            find /etc/systemd/system/athena-* /etc/athena-* -type d 2>/dev/null | sort
            for unit in athena-node athena-helper; do
                echo "$unit $(systemctl is-enabled $unit) $(systemctl show -p ActiveState $unit | tail -n 1)"
            done
        }
        before() { snapshot > /tmp/before; : > /tmp/calls; }
        after() { snapshot > /tmp/after; diff /tmp/before /tmp/after > /tmp/diff && echo UNCHANGED || cat /tmp/diff; }
        both new
        """
    )
    # An enrolled host that runs an earlier agent and helper, whose settings an admin has changed.
    CURRENT = textwrap.dedent(
        """\
        both old
        installer $ENROL $HELPER > /dev/null
        echo '{"protected_hosts":["10.0.0.1"]}' > /etc/athena-helper/helper.json
        chmod 0640 /etc/athena-helper/helper.json
        for file in /etc/systemd/system/athena-{node,helper}.service \\
            /etc/systemd/system/athena-node.service.d/{docker,helper}.conf; do echo '# earlier' >> $file; done
        find /etc/athena-* /etc/systemd/system /usr/local/bin/athena-* -type f -exec touch -d 2020-01-01 {} +
        systemctl daemon-reload
        both new
        """
    )
    REPORT = textwrap.dedent(
        """\

        echo "calls:"; cat /tmp/calls
        echo "identity: $(cat /var/lib/athena-node/node.json 2>/dev/null)"
        echo "staged: $(ls -d /tmp/tmp.* 2>/dev/null)"
        echo "backup: $(cd /etc/athena-node 2>/dev/null && stat -c '%n %U %a' previous-install.* 2>/dev/null)"
        echo "backup holds: $(ls /etc/athena-node/previous-install.* 2>/dev/null | tr '\\n' ' ')"
        """
    )
    FAULTS = {
        "start": 1, "exits": 1, "loops": 1, "never": 1, "enable": 1,
        "term": 143, "int": 130, "hup": 129,
    }

    def run_install(self, script, code=0):
        result = subprocess.run(  # noqa: S603
            [  # noqa: S607
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{REPO_ROOT / 'deploy'}:/deploy:ro", InstallNodeAsRootTests.IMAGE,
                "bash", "-c", self.PREPARE + script + "\nset +e\n" + self.REPORT,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertIn(f"exit: {code}\n", result.stdout, result.stdout + result.stderr)
        self.assertIn("staged: \n", result.stdout)
        self.assertNotIn("STALE", result.stdout)
        if "RESTORE FAILED" not in result.stderr:
            self.assertIn("backup: \n", result.stdout)
        return result

    def assert_restored(self, result):
        self.assertIn("UNCHANGED\n", result.stdout, result.stdout + result.stderr)
        self.assertNotIn("RESTORE FAILED", result.stderr)

    def last_started(self, result, unit):
        return re.findall(rf"^starting {unit} name=(\w+)$", result.stdout, re.M)[-1]

    def test_an_install_is_enabled_only_after_it_stayed_up(self):
        for options, units in (("", ["node"]), ("$HELPER", ["node", "helper"])):
            with self.subTest(units=units):
                result = self.run_install(f"installer $ENROL {options}; snapshot")
                calls = result.stdout.split("calls:")[1]
                for unit in units:
                    self.assertIn(f"athena-{unit} enabled ActiveState=active", result.stdout)
                    self.assertIn(f"athena-{unit} is active, version", result.stdout)
                self.assertLess(calls.rindex("restart"), calls.index("systemctl enable"))
                self.assertNotIn("systemctl stop", calls)
                self.assertNotIn(".new", result.stdout)

    def test_an_upgrade_replaces_everything_together(self):
        result = self.run_install(
            self.CURRENT + "before; installer $HELPER; after; cat /etc/athena-helper/*"
        )
        for unit in ("athena-node", "athena-helper"):
            self.assertEqual(self.last_started(result, unit), "new")
        self.assertIn("{}\n", result.stdout)
        self.assertIn("key new\n", result.stdout)
        self.assertNotIn("protected_hosts", result.stdout)
        self.assertIn('identity: {"id":"old"}', result.stdout)

    def test_an_upgrade_that_does_not_stay_up_restores_both_services(self):
        for failing in ("agent", "helper"):
            for name, code in self.FAULTS.items():
                with self.subTest(failing=failing, fault=name):
                    result = self.run_install(
                        self.CURRENT + f"fault /tmp/{failing} {name}; before; installer $HELPER; after",
                        code,
                    )
                    self.assert_restored(result)
                    self.assertIn("running again as before: athena-node athena-helper", result.stderr)
                    for unit in ("athena-node", "athena-helper"):
                        self.assertEqual(self.last_started(result, unit), "old")
                    self.assertNotIn("without --token", result.stderr)

    def test_an_agent_upgrade_never_touches_an_installed_helper(self):
        result = self.run_install(
            self.CURRENT + "fault /tmp/agent exits; before; installer; after", 1
        )
        self.assert_restored(result)
        self.assertNotIn("athena-helper", result.stdout.split("calls:")[1])

    def test_a_failure_at_any_file_restores_everything(self):
        files = (
            "athena-node", "athena-node.service", "binary-provenance", "docker.conf",
            "athena-helper", "athena-helper.service", "grant.pub", "helper.json", "helper.conf",
        )
        for tool in ("install", "mv"):
            for name in files:
                with self.subTest(tool=tool, file=name):
                    broken = (
                        f"real=$(command -v {tool}); cp $real /usr/bin/{tool}.real\n"
                        f"printf '#!/bin/bash\\n[[ \"$*\" != *\"/{name}.new\"* || -e /tmp/broke ]] "
                        f"|| {{ touch /tmp/broke; exit 1; }}\\nexec {tool}.real \"$@\"\\n' > $real\n"
                    )
                    result = self.run_install(
                        self.CURRENT + broken + "before; installer $HELPER; after", 1
                    )
                    self.assert_restored(result)
                    self.assertNotRegex(result.stdout, r"starting \S+ name=new")

    # Settings only this installer's opt-in options write, as an earlier run and an admin left them.
    OPTED_IN = CURRENT + textwrap.dedent(
        """\
        getent group systemd-journal > /dev/null || groupadd systemd-journal
        both old
        installer $ENROL $HELPER --auth-journal --user-path /home/a/.old.json > /dev/null
        for file in /etc/systemd/system/athena-node.service.d/{auth-journal,user-paths}.conf; do
            echo '# earlier' >> $file; chmod 0600 $file; touch -d 2020-01-01 $file
        done
        touch -d 2020-01-01 /etc/athena-node/user-paths
        systemctl daemon-reload
        both new
        """
    )
    NOT_OPTED_IN = CURRENT + "getent group systemd-journal > /dev/null || groupadd systemd-journal\n"
    OPT_IN = "$ENROL $HELPER --auth-journal --user-path /home/a/.new.json"
    OPT_OUT = "$HELPER --no-auth-journal --no-user-paths"

    def test_a_failed_upgrade_restores_the_opt_in_settings(self):
        cases = {
            "existed, replaced": (self.OPTED_IN, self.OPT_IN),
            "existed, removed": (self.OPTED_IN, self.OPT_OUT),
            "existed, not mentioned": (self.OPTED_IN, "$HELPER"),
            "did not exist": (self.NOT_OPTED_IN, self.OPT_IN),
        }
        for name, (setup, options) in cases.items():
            for fault, code in (("exits", 1), ("term", 143)):
                with self.subTest(name, fault=fault):
                    result = self.run_install(
                        setup + f"fault /tmp/agent {fault}; before; installer {options}; after\n"
                        "ls /etc/athena-node /etc/systemd/system/athena-node.service.d", code
                    )
                    self.assert_restored(result)
                    listing = result.stdout.split("UNCHANGED\n")[1].split("calls:")[0]
                    for file in ("auth-journal.conf", "user-paths.conf", "user-paths\n"):
                        (self.assertNotIn if name == "did not exist" else self.assertIn)(file, listing)

    def test_a_failure_at_an_opt_in_file_restores_everything(self):
        for name in ("auth-journal.conf", "user-paths.conf", "user-paths"):
            for setup in (self.OPTED_IN, self.NOT_OPTED_IN):
                with self.subTest(file=name, existed=setup is self.OPTED_IN):
                    broken = (
                        "real=$(command -v mv); cp $real /usr/bin/mv.real\n"
                        f"printf '#!/bin/bash\\n[[ \"$*\" != *\"/{name}.new\"* || -e /tmp/broke ]] "
                        "|| { touch /tmp/broke; exit 1; }\\nexec mv.real \"$@\"\\n' > $real\n"
                    )
                    result = self.run_install(
                        setup + broken + f"before; installer {self.OPT_IN}; after; ls /tmp/broke", 1
                    )
                    self.assert_restored(result)
                    self.assertIn("/tmp/broke\n", result.stdout)

    def test_the_opt_in_settings_are_replaced_and_removed_by_a_good_upgrade(self):
        result = self.run_install(
            self.OPTED_IN + f"installer {self.OPT_IN}; cat /etc/athena-node/user-paths\n"
            f"stat -c '%n %U %a' /etc/athena-node/user-paths /etc/systemd/system/athena-node.service.d/*\n"
            f"echo REMOVING; installer {self.OPT_OUT}; ls /etc/athena-node /etc/systemd/system/athena-node.service.d"
        )
        kept, removed = result.stdout.split("REMOVING")
        self.assertIn("/home/a/.new.json\n", kept)
        self.assertNotIn("/home/a/.old.json", kept)
        for file in ("auth-journal.conf", "user-paths.conf"):
            self.assertIn(f"athena-node.service.d/{file} root 644\n", kept)
            self.assertNotIn(file, removed)
        self.assertNotIn("\nuser-paths\n", removed)

    def test_changed_user_paths_need_a_fresh_token_after_a_failure(self):
        failed = f"fault /tmp/agent exits; installer {self.OPT_IN}"
        result = self.run_install(self.NOT_OPTED_IN + failed, 1)
        self.assertIn("run this again with a fresh --token", result.stderr)
        self.assertNotIn("run this again without --token", result.stderr)
        again = f"\nboth new; installer {self.OPT_IN}; cat /etc/athena-node/user-paths"
        result = self.run_install(self.NOT_OPTED_IN + failed + again)
        self.assertIn("exit: 1\n", result.stdout)
        self.assertIn("/home/a/.new.json\n", result.stdout)

    def test_a_helper_that_refuses_its_configuration_restores_everything(self):
        result = self.run_install(
            self.CURRENT + "touch /tmp/refuse-check; before; installer $HELPER; after", 1
        )
        self.assertIn("the helper refused its configuration", result.stderr)
        self.assert_restored(result)

    def test_services_are_put_back_as_they_were(self):
        setups = {
            "stopped": "systemctl stop athena-node athena-helper",
            "disabled": "systemctl disable athena-node athena-helper",
            "stopped and disabled": "systemctl disable athena-node; systemctl stop athena-node",
            "masked": "systemctl disable athena-helper; systemctl stop athena-helper; "
                      "ln -sf /dev/null /etc/systemd/system/athena-helper.service; systemctl daemon-reload",
        }
        for name, setup in setups.items():
            for fault in ("exits", "enable"):
                with self.subTest(name, fault=fault):
                    result = self.run_install(
                        self.CURRENT + f"{setup}\nfault /tmp/helper {fault}\n"
                        "before; installer $HELPER; after", 1
                    )
                    self.assert_restored(result)
                    if name == "stopped":
                        self.assertIn("no service was running before", result.stderr)
                        self.assertNotRegex(result.stdout, r"starting \S+ name=old")

    def test_a_service_that_was_already_crashing_does_not_fail_the_restore(self):
        result = self.run_install(
            self.CURRENT + "fault /usr/local/bin/athena-node never; fault /tmp/agent exits\n"
            "before; installer; after", 1
        )
        self.assert_restored(result)
        self.assertIn("not staying up before this run either: athena-node", result.stderr)

    def test_a_failed_first_install_leaves_only_the_identity(self):
        for name, code in self.FAULTS.items():
            with self.subTest(fault=name):
                result = self.run_install(
                    f"fault /tmp/helper {name}; before; installer $ENROL $HELPER; after", code
                )
                self.assert_restored(result)
                self.assertIn('identity: {"id":"new"}', result.stdout)
                self.assertIn("run this again without --token", result.stderr)

    def test_a_first_install_that_cannot_enrol_leaves_nothing(self):
        result = self.run_install(
            "touch /tmp/refuse-enrol; before; installer $ENROL $HELPER; after; ls /var/lib", 1
        )
        self.assert_restored(result)
        self.assertIn("identity: \n", result.stdout)
        self.assertNotIn("without --token", result.stderr)
        self.assertNotRegex(result.stdout, r"(?m)^athena-node$")

    def test_adding_a_helper_that_fails_leaves_the_agent_as_it_was(self):
        result = self.run_install(
            "both old; installer $ENROL > /dev/null; both new; fault /tmp/helper exits\n"
            "before; installer $HELPER; after", 1
        )
        self.assert_restored(result)
        self.assertEqual(self.last_started(result, "athena-node"), "old")

    def test_a_failed_install_can_be_run_again_without_a_token(self):
        result = self.run_install(
            "fault /tmp/agent exits; installer $ENROL; both new; installer; snapshot"
        )
        self.assertIn("athena-node enabled ActiveState=active", result.stdout)
        self.assertEqual(result.stdout.count("agent enrol"), 1)

    def test_a_new_identity_is_kept_when_a_second_enrolment_is_rolled_back(self):
        result = self.run_install(
            self.CURRENT + "fault /tmp/agent exits; before; installer $ENROL; after", 1
        )
        self.assert_restored(result)
        self.assertIn('identity: {"id":"new"}', result.stdout)
        self.assertIn("run this again without --token", result.stderr)

    def test_a_restore_that_fails_says_so_and_keeps_the_backup(self):
        cases = {
            "not everything is running that was: athena-node athena-helper":
                "fault /usr/local/bin/athena-helper loops; fault /tmp/agent exits",
            "could not restore /usr/local/bin/athena-node": "fault /tmp/agent nobackup",
            "could not stop athena-node": "fault /tmp/agent jam",
        }
        for reason, setup in cases.items():
            with self.subTest(reason=reason):
                result = self.run_install(self.CURRENT + setup + "\ninstaller $HELPER", 1)
                self.assertIn(reason, result.stderr)
                self.assertIn("RESTORE FAILED", result.stderr)
                self.assertNotIn("running again as before", result.stderr)
                self.assertRegex(result.stdout, r"backup: previous-install\.\w+ root 700\n")
                if "could not restore" not in reason:
                    self.assertIn(
                        "backup holds: athena-helper athena-helper.service athena-node "
                        "athena-node.service binary-provenance docker.conf grant.pub helper.conf "
                        "helper.json original-paths ",
                        result.stdout,
                    )

    def test_a_host_that_cannot_be_restored_is_refused_before_anything_changes(self):
        setups = {
            "is a directory": "mv /usr/local/bin/athena-helper /tmp/moved; mkdir /usr/local/bin/athena-helper",
            "did not say whether athena-node is running": "touch /tmp/sd/mute",
        }
        for reason, setup in setups.items():
            with self.subTest(reason=reason):
                result = self.run_install(
                    self.CURRENT + f"{setup}\nbefore; installer $HELPER; after", 1
                )
                self.assertIn(reason, result.stderr)
                self.assert_restored(result)
                self.assertNotIn("systemctl", result.stdout.split("calls:")[1])

    def test_a_link_at_a_replaced_path_is_restored_and_its_target_kept(self):
        link = (
            "mv /usr/local/bin/athena-node /opt/agent; ln -s /opt/agent /usr/local/bin/athena-node\n"
            "sha256sum /opt/agent > /tmp/sum\n"
        )
        result = self.run_install(
            self.CURRENT + link + "fault /tmp/agent exits; before; installer; after\n"
            "sha256sum -c /tmp/sum", 1
        )
        self.assert_restored(result)
        self.assertIn("/opt/agent: OK", result.stdout)


@unittest.skipUnless(docker_available(), "docker is not running")
class VerifyAsRootTests(unittest.TestCase):
    """As root, the shared verifier runs only tools that no other account can replace."""

    PREPARE = textwrap.dedent(
        """\
        useradd --create-home dev
        tool() {
            printf '#!/bin/bash\\necho "ran $0 HOME=$HOME ${!SIGSTORE_*}${!TUF_*}${!COSIGN_*}" >> /tmp/calls\\n' > "$1"
            chmod 0755 "$1"
        }
        echo x > /tmp/file; echo {} > /tmp/bundle; touch /tmp/calls; chmod 0666 /tmp/calls
        tool /usr/bin/gh
        blob() {
            . /deploy/scripts/release-verify.sh
            release_identity_load /deploy/release-identity.env
            release_verify_blob /tmp/file /tmp/bundle v1.2.3 && echo VERIFIED
        }
        """
    )

    def run_root(self, script):
        return subprocess.run(  # noqa: S603
            [  # noqa: S607
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{REPO_ROOT}:/repo:ro", "-v", f"{REPO_ROOT / 'deploy'}:/deploy:ro",
                InstallNodeAsRootTests.IMAGE, "bash", "-c",
                self.PREPARE + script + "\ncat /tmp/calls",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_a_tool_another_account_can_replace_is_refused(self):
        own = "mkdir -p /opt/x/bin; tool /opt/x/bin/cosign; "
        cases = {
            "/opt/x/bin/cosign is owned by uid": own + "chown dev /opt/x/bin/cosign",
            "/opt/x/bin/cosign is writable": own + "chmod 0775 /opt/x/bin/cosign",
            "/opt/x/bin is owned by uid": own + "chown dev /opt/x/bin",
            "/opt/x is writable": own + "chmod 0777 /opt/x",
            "/home/dev is owned by uid": (
                "mkdir -p /opt/x/bin; tool /home/dev/cosign; chown root /home/dev/cosign;"
                "ln -s ../../../home/dev/cosign /opt/x/bin/cosign"
            ),
            "/opt/x/link is owned by uid": (
                own + "mv /opt/x/bin/cosign /usr/bin/real; ln -s /usr/bin/real /opt/x/link;"
                "chown -h dev /opt/x/link; ln -s /opt/x/link /opt/x/bin/cosign"
            ),
            "is not an absolute path": "cd /opt; tool cosign; PATH=.:$PATH",
        }
        for reason, setup in cases.items():
            with self.subTest(reason=reason):
                result = self.run_root(f"{setup}; export PATH=/opt/x/bin:$PATH; blob")
                self.assertIn(reason, result.stderr, result.stdout)
                self.assertIn("as root", result.stderr)
                self.assertNotIn("VERIFIED", result.stdout)
                self.assertNotIn("ran ", result.stdout)

    def test_a_root_only_tool_runs_by_its_path_without_the_users_trust_settings(self):
        result = self.run_root(
            "mkdir -p /opt/x/bin; tool /usr/bin/real; ln -s /usr/bin/real /opt/x/bin/cosign;"
            "export PATH=/opt/x/bin:$PATH HOME=/home/dev SIGSTORE_ROOT_FILE=/x TUF_ROOT=/x COSIGN_X=1;"
            "blob; echo after=$HOME,$TUF_ROOT"
        )
        self.assertIn("VERIFIED\n", result.stdout, result.stderr)
        self.assertIn("ran /opt/x/bin/cosign HOME=/root \n", result.stdout)
        self.assertIn("after=/home/dev,/x\n", result.stdout)

    def test_another_account_may_use_its_own_tool(self):
        result = self.run_root(
            "tool /home/dev/cosign; chown dev /home/dev/cosign; export -f blob;"
            "runuser -u dev -- env HOME=/home/dev PATH=/home/dev:$PATH bash -c blob"
        )
        self.assertIn("VERIFIED\n", result.stdout, result.stderr)
        self.assertIn("ran /home/dev/cosign HOME=/home/dev", result.stdout)

    def test_an_image_needs_a_trusted_gh_too(self):
        result = self.run_root(
            "tool /usr/bin/cosign; chown dev /usr/bin/gh; . /deploy/scripts/release-verify.sh;"
            "release_identity_load /deploy/release-identity.env;"
            "release_verify_image ghcr.io/x/y v1.2.3 && echo VERIFIED"
        )
        self.assertIn("not running /usr/bin/gh as root", result.stderr)
        self.assertNotIn("VERIFIED", result.stdout)
        self.assertNotIn("ran ", result.stdout)

    def test_deploy_as_root_does_not_run_an_untrusted_gh(self):
        result = self.run_root(
            "chown dev /usr/bin/gh; tool /usr/bin/git; tool /usr/bin/rsync; tool /usr/bin/ssh;"
            """echo '[[ "$*" != *"bash -s"* ]] || printf "OK\\tDocker 27\\t50\\tnone\\n"' >> /usr/bin/ssh;"""
            "bash /repo/deploy/deploy.sh --host box --yes --dry-run --allow-dirty --release v1.2.3"
        )
        self.assertIn("not running /usr/bin/gh as root", result.stderr, result.stdout)
        self.assertNotIn("ran /usr/bin/gh", result.stdout)

    def test_the_linux_installer_refuses_an_untrusted_cosign(self):
        result = self.run_root(
            "tool /usr/local/bin/cosign; chown dev /usr/local/bin/cosign;"
            "bash /deploy/node/install-node.sh --core https://core.test --token t --binary /tmp/file"
            " --bundle /tmp/bundle; id athena-node; ls /usr/local/bin"
        )
        self.assertIn("/usr/local/bin/cosign is owned by uid", result.stderr)
        self.assertIn("refusing to install", result.stderr)
        self.assertIn("no such user", result.stderr)
        self.assertNotIn("athena-node", result.stdout)


@unittest.skipUnless(docker_available(), "docker is not running")
class InstallNodeAsRootTests(unittest.TestCase):
    """Runs the installer as root in a throwaway container, with systemd and the agent stubbed."""

    IMAGE = "debian:12-slim"
    PREPARE = "cat > /usr/local/bin/systemctl <<'STUB'\n" + SYSTEMCTL + "STUB\n" + textwrap.dedent(
        """\
        set -eu
        printf '#!/bin/sh\\nexit 0\\n' > /tmp/agent
        cp /tmp/agent /usr/local/bin/sleep
        chmod 0755 /usr/local/bin/systemctl /usr/local/bin/sleep /tmp/agent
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


@unittest.skipUnless(docker_available(), "docker is not running")
class InstallNodeMacAsRootTests(unittest.TestCase):
    """Runs the macOS installer as root in a throwaway container, with the macOS tools stubbed."""

    # Prints a value as PlistBuddy does: nested entries one per line, exit 1 for one that is not there.
    PLISTBUDDY = textwrap.dedent(
        r"""
        #!/usr/bin/perl
        my ($want) = $ARGV[1] =~ /^Print :(.+)$/ or exit 1;
        open(my $file, "<", $ARGV[2]) or exit 1;
        local $/; my $plist = <$file>;
        my ($env, @args);
        $env = $1 if $plist =~ s{<key>EnvironmentVariables</key>\s*<dict>(.*?)</dict>}{}s;
        @args = $1 =~ m{<string>(.*?)</string>}gs
            if $plist =~ s{<key>ProgramArguments</key>\s*<array>(.*?)</array>}{}s;
        my $value;
        my $entry = qr{\s*<(?:string>(.*?)</string>|(true|false)/>)}s;
        if ($want eq "EnvironmentVariables" and defined $env) {
            $value = "Dict {\n";
            $value .= "    $1 = $2\n" while $env =~ m{<key>(.*?)</key>\s*<string>(.*?)</string>}gs;
            $value .= "}";
        }
        elsif ($want =~ /^EnvironmentVariables:(.+)/) { $value = $1 if $env =~ m{<key>$1</key>$entry} }
        elsif ($want =~ /^ProgramArguments:(\d+)/) { $value = $args[$1] }
        elsif ($plist =~ m{<key>$want</key>$entry}) { $value = $1 // $2 }
        defined $value or exit 1;
        print "$value\n";
        """
    ).lstrip()
    PREPARE = "cat > /tmp/plistbuddy <<'STUB'\n" + PLISTBUDDY + "STUB\n" + textwrap.dedent(
        """\
        set -eu
        groupadd wheel
        useradd --create-home brew
        mkdir -p /Library/LaunchDaemons /Library/Logs "/Library/Application Support"
        stub() { printf '#!/bin/bash\\n%s\\n' "$2" > "/tmp/stub"; install -m 0755 /tmp/stub "$1"; }
        real_ls="$(command -v ls)"; cp "$real_ls" /usr/bin/ls.real
        stub "$real_ls" '
            [[ "$1" == -lde ]] || exec ls.real "$@"
            ls.real -ld "$2"
            if [[ "$2" == "$(cat /tmp/acl-dir 2>/dev/null)" ]]; then cat /tmp/acl-entry; fi'
        stub "$(command -v uname)" 'echo Darwin'
        stub /usr/bin/file 'printf "%s: " "$1"; grep -q MACHO "$1" && echo "Mach-O 64-bit" || echo data'
        stub /usr/bin/plutil 'exit 0'
        mkdir -p /usr/libexec
        install -m 0755 /tmp/plistbuddy /usr/libexec/PlistBuddy
        stub /usr/bin/logger 'echo "logger $*" >> /tmp/calls'
        stub /usr/bin/cosign 'echo "cosign $*" >> /tmp/calls; [[ ! -e /tmp/reject ]]'
        stub /usr/bin/sleep 'exit 0'
        stub /usr/bin/launchctl '
            [[ "$1" == print ]] || echo "launchctl $*" >> /tmp/calls
            case "$1" in
                bootstrap)
                    program="$(grep -o "/[^<]*athena-node" "$3" | head -n 1)"
                    name="$(grep -o "name=[a-z]*" "$program")"
                    fault="$(grep -o "FAULT-[a-z]*" "$program")"
                    echo "starting $name" >> /tmp/calls
                    [[ "$fault" != FAULT-bootstrap ]] || exit 5
                    [[ "$fault" != FAULT-nobackup ]] || { rm /Library/Athena/previous-install.*/*; exit 5; }
                    echo "$fault" > /tmp/loaded; echo 0 > /tmp/prints
                    case "$fault" in FAULT-term) kill -TERM $PPID ;; FAULT-int) kill -INT $PPID ;; esac
                    [[ "$fault" != FAULT-jam ]] || touch /tmp/stuck ;;
                bootout) [[ -e /tmp/stuck ]] || rm /tmp/loaded ;;
                print)
                    [[ -e /tmp/loaded ]] || exit 113
                    n=$(( $(cat /tmp/prints 2>/dev/null || echo 0) + 1 )); echo $n > /tmp/prints
                    state=running; pid=100
                    case "$(cat /tmp/loaded)" in
                        FAULT-exits|FAULT-jam) (( n < 6 )) || state="spawn scheduled" ;;
                        FAULT-loops) pid=$(( 100 + n / 6 )) ;;
                        FAULT-never) state="not running" ;;
                    esac
                    printf "system/x = {\\n\\tstate = %s\\n" "$state"
                    [[ "$state" != running ]] || printf "\\tpid = %s\\n" "$pid"
                    # An endpoint inside the service has a state of its own.
                    printf "\\tendpoints = {\\n\\t\\tstate = running\\n\\t\\tpid = 7\\n\\t}\\n}\\n" ;;
            esac'
        agent() { stub "$1" '# MACHO
            name='"$2"'
            echo "$name agent $*" >> /tmp/calls
            [[ "$1" != enrol ]] || echo {} > "$ATHENA_NODE_STATE/node.json"'; }
        agent /tmp/athena-node-darwin-arm64 new
        chmod 0644 /tmp/athena-node-darwin-arm64
        echo {} > /tmp/athena-node-darwin-arm64.sigstore.json
        touch /tmp/calls
        installer() {
            local code=0
            bash /deploy/node/install-node-macos.sh "$@" || code=$?
            echo "exit: $code"
        }
        ENROL="--core https://core.example --token t"
        BINARY="--binary /tmp/athena-node-darwin-arm64"
        """
    )
    # A Homebrew user owns /usr/local/bin, the daemon runs the agent there and the Mac is enrolled.
    LEGACY = textwrap.dedent(
        """\
        agent /usr/local/bin/athena-node old
        chown brew /usr/local/bin /usr/local/bin/athena-node
        install -d -m 0700 "/Library/Application Support/athena-node"
        echo '{"id":"kept"}' > "/Library/Application Support/athena-node/node.json"
        sed -e 's#@BIN@#/usr/local/bin/athena-node#' \
            -e 's#:/sbin<#:/sbin:/usr/local/bin:/opt/homebrew/bin<#' \
            -e 's#@STATE@#/Library/Application Support/athena-node#' \
            -e 's#@LOG@#/Library/Logs/athena-node.log#' \
            /deploy/node/com.athena.node.plist > /Library/LaunchDaemons/com.athena.node.plist
        touch /tmp/loaded
        """
    )
    # The same, on a Mac where only root can write to /usr/local/bin.
    LEGACY_ROOT_ONLY = LEGACY + "chown root:wheel /usr/local/bin /usr/local/bin/athena-node\n"
    PLIST = "/Library/LaunchDaemons/com.athena.node.plist"
    # The same, with only macOS's own directories on the daemon's PATH.
    LEGACY_SYSTEM_PATH = LEGACY_ROOT_ONLY + f"sed -i 's#:/usr/local/bin:/opt/homebrew/bin<#<#' {PLIST}\n"
    REPORT = textwrap.dedent(
        """\

        echo "calls:"; cat /tmp/calls
        for path in /Library/Athena /Library/Athena/bin /Library/Athena/bin/athena-node \\
                /Library/Athena/binary-provenance /Library/LaunchDaemons/com.athena.node.plist; do
            [ -e "$path" ] && stat -c '%n %U:%G %a %F' "$path"
        done
        ls -A /Library/Athena/bin 2>/dev/null | sed 's/^/bin holds: /'
        cat /Library/Athena/binary-provenance 2>/dev/null || true
        grep -o '/[^<]*athena-node' /Library/LaunchDaemons/com.athena.node.plist | sed 's/^/plist: /'
        sed 's/^/identity: /' "/Library/Application Support/athena-node/node.json" 2>/dev/null
        [ -e /usr/local/bin/athena-node ] && echo "legacy: present" || echo "legacy: gone"
        echo "staged: $(ls -d /tmp/athena-node.* 2>/dev/null)"
        echo "backup: $(cd /Library/Athena 2>/dev/null && ls -d previous-install.* 2>/dev/null)"
        echo "backup holds: $(ls /Library/Athena/previous-install.* 2>/dev/null | tr '\\n' ' ')"
        """
    )

    def run_mac(self, script, code=0):
        result = subprocess.run(  # noqa: S603
            [  # noqa: S607
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{REPO_ROOT / 'deploy'}:/deploy:ro", InstallNodeAsRootTests.IMAGE,
                "bash", "-c", self.PREPARE + script + "\nset +e\n" + self.REPORT,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertIn(f"exit: {code}\n", result.stdout, result.stdout + result.stderr)
        self.assertIn("staged: \n", result.stdout)
        if "RESTORE FAILED" not in result.stderr and "NOT RESTORED" not in result.stderr:
            self.assertIn("backup: \n", result.stdout)
        return result

    def assert_installed(self, result):
        for line in (
            "/Library/Athena root:wheel 755 directory",
            "/Library/Athena/bin root:wheel 755 directory",
            "/Library/Athena/bin/athena-node root:wheel 755 regular file",
            "/Library/Athena/binary-provenance root:wheel 644 regular file",
            "/Library/LaunchDaemons/com.athena.node.plist root:wheel 644 regular file",
            "bin holds: athena-node",
            "plist: /Library/Athena/bin/athena-node",
            "legacy: gone",
        ):
            self.assertIn(line + "\n", result.stdout, result.stdout + result.stderr)

    def assert_legacy_untouched(self, result):
        self.assertIn("plist: /usr/local/bin/athena-node\n", result.stdout)
        self.assertIn("legacy: present", result.stdout)
        self.assertIn('identity: {"id":"kept"}', result.stdout)
        self.assertNotIn("launchctl", result.stdout)
        self.assertNotIn("agent ", result.stdout.split("calls:")[1])

    def test_only_the_administrator_chooses_another_docker(self):
        show = f"\ngrep -c DOCKER_HOST {self.PLIST}; grep -o '<key>DOCKER_HOST.*' {self.PLIST}\n"
        chosen = "unix:///Users/me/.orbstack/run/docker.sock"
        result = self.run_mac(f"installer $ENROL $BINARY --docker-host {chosen}\nset +e" + show)
        self.assert_installed(result)
        self.assertIn(f"<key>DOCKER_HOST</key><string>{chosen}</string><key>PATH</key>", result.stdout)
        self.assertIn("exit: 0\n0\n", self.run_mac("installer $ENROL $BINARY\nset +e" + show).stdout)
        for bad in ("ssh://me@host", "'unix:///a</string>'", "unix://relative", "''"):
            refused = self.run_mac(f"installer $ENROL $BINARY --docker-host {bad}", code=2)
            self.assertIn("--docker-host needs", refused.stderr)

    def test_a_signed_binary_is_verified_then_installed_and_enrolled(self):
        result = self.run_mac("installer $ENROL $BINARY --release-tag v1.2.3")
        self.assert_installed(result)
        self.assertIn(f"--certificate-identity {SIGNER} ", result.stdout)
        self.assertIn("VERIFIED sha256", result.stdout)
        calls = result.stdout.split("calls:")[1]
        self.assertLess(calls.index("cosign verify-blob"), calls.index("new agent enrol"))
        self.assertRegex(calls, r"cosign verify-blob .* /tmp/athena-node\.\w+/athena-node\n")

    def test_an_upgrade_moves_the_daemon_out_of_a_user_owned_directory(self):
        result = self.run_mac(self.LEGACY + "installer $BINARY")
        self.assert_installed(result)
        self.assertIn('identity: {"id":"kept"}', result.stdout)
        self.assertNotIn("old agent", result.stdout)
        calls = result.stdout.split("calls:")[1]
        self.assertLess(calls.index("launchctl bootout"), calls.index("launchctl bootstrap"))

    def test_an_upgrade_does_not_follow_a_link_left_at_the_old_path(self):
        link = "echo keep > /etc/victim; ln -sf /etc/victim /usr/local/bin/athena-node\n"
        result = self.run_mac(self.LEGACY + link + "installer $BINARY; cat /etc/victim")
        self.assert_installed(result)
        self.assertIn("keep\n", result.stdout)

    def test_a_rejected_bundle_leaves_an_earlier_install_intact(self):
        result = self.run_mac(self.LEGACY + "touch /tmp/reject; installer $BINARY", code=1)
        self.assertIn("refusing to install", result.stderr)
        self.assert_legacy_untouched(result)
        self.assertNotIn("/Library/Athena", result.stdout)

    def test_a_rejected_bundle_leaves_a_current_install_intact(self):
        first = "installer $ENROL $BINARY; sha256sum /Library/Athena/bin/* /Library/Athena/binary-*"
        second = "; : > /tmp/calls; touch /tmp/reject; echo '# evil' >> /tmp/athena-node-darwin-arm64"
        again = "; installer $BINARY; sha256sum /Library/Athena/bin/* /Library/Athena/binary-*"
        result = self.run_mac(first + second + again, code=1)
        self.assert_installed(result)
        sums = re.findall(r"^[0-9a-f]{64}  /Library/.*$", result.stdout, re.M)
        self.assertEqual(len(sums), 4)
        self.assertEqual(sums[:2], sums[2:])
        self.assertNotIn("launchctl", result.stdout.split("calls:")[1])

    def test_a_missing_bundle_or_cosign_is_refused(self):
        for missing in ("/tmp/athena-node-darwin-arm64.sigstore.json", "/usr/bin/cosign"):
            with self.subTest(missing=missing):
                result = self.run_mac(self.LEGACY + f"rm {missing}; installer $BINARY", code=1)
                self.assertIn("refusing to install", result.stderr)
                self.assert_legacy_untouched(result)

    def test_a_local_build_needs_a_reason_and_is_logged(self):
        result = self.run_mac("installer $ENROL $BINARY --skip-verify", code=2)
        self.assertIn("needs a reason", result.stderr)
        result = self.run_mac("installer $ENROL $BINARY --skip-verify 'local build'")
        self.assert_installed(result)
        self.assertIn("RELEASE VERIFICATION SKIPPED", result.stderr)
        self.assertRegex(result.stdout, r"logger -t athena-release-verify .*local build")
        self.assertRegex(result.stdout, r"UNVERIFIED sha256 [0-9a-f]{64} .*: local build")
        self.assertNotIn("cosign", result.stdout)

    def test_a_path_someone_else_can_change_is_refused(self):
        acl = "echo /Library/Athena > /tmp/acl-dir; echo ' 0: user:brew allow list,add_file' > /tmp/acl-entry"
        cases = {
            "is owned by uid": "install -d -o brew /Library/Athena",
            "is a symbolic link": "install -d -o brew /home/brew/a; ln -s /home/brew/a /Library/Athena",
            "is writable by group or others": "install -d -m 0775 /Library/Athena",
            "/Library is writable": "chmod 0777 /Library",
            "/Library/LaunchDaemons is owned by uid": "chown brew /Library/LaunchDaemons",
            "access control entry": f"install -d /Library/Athena; {acl}",
        }
        for reason, setup in cases.items():
            with self.subTest(reason=reason):
                result = self.run_mac(f"{self.LEGACY}{setup}; installer $BINARY", code=1)
                self.assertIn(reason, result.stderr)
                self.assert_legacy_untouched(result)
                self.assertNotIn("bin holds", result.stdout)

    def test_an_access_control_entry_that_only_reads_is_accepted(self):
        acl = "echo /Library > /tmp/acl-dir; echo ' 0: group:staff allow list,search' > /tmp/acl-entry; "
        self.assert_installed(self.run_mac(acl + "installer $ENROL $BINARY"))

    def test_uninstall_removes_old_and_new_copies(self):
        result = self.run_mac(self.LEGACY + "installer $BINARY\n"
                              "agent /usr/local/bin/athena-node old\ninstaller --uninstall")
        self.assertIn("legacy: gone", result.stdout)
        self.assertNotIn("/Library/Athena root", result.stdout)
        self.assertNotIn("plist:", result.stdout)
        self.assertIn('identity: {"id":"kept"}', result.stdout)

    def assert_nothing_replaced(self, result):
        self.assertIn("did not stop; its files were not changed or removed", result.stderr)
        sums = re.findall(r"^sum: (.*)$", result.stdout, re.M)
        self.assertEqual(len(sums), 2)
        self.assertEqual(sums[0], sums[1])
        self.assertNotIn("bootstrap", result.stdout.split("calls:")[1])

    SUMS = (
        "sums() { echo \"sum: $(cat /usr/local/bin/athena-node /Library/LaunchDaemons/*.plist "
        "/Library/Athena/bin/* /Library/Athena/binary-provenance "
        "'/Library/Application Support/athena-node/node.json' 2>/dev/null | sha256sum)\"; }\n"
    )

    def test_a_daemon_that_stays_loaded_stops_an_upgrade_and_an_uninstall(self):
        current = "installer $ENROL $BINARY; : > /tmp/calls; echo '# next' >> /tmp/athena-node-darwin-arm64\n"
        for install in (self.LEGACY, current):
            for command in ("installer $BINARY", "installer --uninstall --purge"):
                with self.subTest(legacy=install is self.LEGACY, command=command):
                    result = self.run_mac(
                        self.SUMS + install + f"touch /tmp/stuck; sums; {command}; sums", code=1
                    )
                    self.assert_nothing_replaced(result)
                    self.assertNotIn("removed the agent", result.stdout)

    def test_a_directory_in_the_way_is_refused_before_the_daemon_is_stopped(self):
        blocked = "mkdir -p /Library/Athena/bin/athena-node\n"
        result = self.run_mac(self.LEGACY + blocked + "installer $BINARY", code=1)
        self.assertIn("is a directory", result.stderr)
        self.assert_legacy_untouched(result)

    # The Mac is enrolled and runs the current layout; the plist differs from the one placed next.
    CURRENT = textwrap.dedent(
        """\
        agent /tmp/athena-node-darwin-arm64 old
        installer $ENROL $BINARY > /dev/null
        echo '<!-- earlier -->' >> /Library/LaunchDaemons/com.athena.node.plist
        : > /tmp/calls
        agent /tmp/athena-node-darwin-arm64 new
        """
    )
    FAULTS = {"bootstrap": 5, "exits": 1, "loops": 1, "never": 1, "term": 143, "int": 130}

    @staticmethod
    def fault(name):
        return f"echo '# FAULT-{name}' >> /tmp/athena-node-darwin-arm64\n"

    def assert_restored(self, result):
        self.assertIn("the earlier daemon is running again", result.stderr, result.stdout)
        sums = re.findall(r"^sum: (.*)$", result.stdout, re.M)
        self.assertEqual(len(sums), 2, result.stdout)
        self.assertEqual(sums[0], sums[1])
        started = re.findall(r"^starting name=(\w+)$", result.stdout, re.M)
        self.assertEqual(started[-1], "old")
        self.assertNotIn(".new", result.stdout)
        self.assertNotIn("is running as a launch daemon", result.stdout.split("sum:")[1])

    def test_an_upgrade_whose_daemon_does_not_stay_up_is_rolled_back(self):
        for layout, install in (("legacy", self.LEGACY_SYSTEM_PATH), ("current", self.CURRENT)):
            for name, code in self.FAULTS.items():
                with self.subTest(layout=layout, fault=name):
                    result = self.run_mac(
                        self.SUMS + install + self.fault(name) + "sums; installer $BINARY; sums", code
                    )
                    self.assert_restored(result)
                    if layout == "legacy":
                        self.assertIn("legacy: present", result.stdout)
                        self.assertNotIn("/Library/Athena root", result.stdout)

    def assert_left_stopped(self, result, reason):
        self.assertIn(reason, result.stderr, result.stdout)
        self.assertIn("the earlier daemon was NOT started again", result.stderr)
        self.assertIn("NOT RESTORED", result.stderr)
        self.assertIn("run this installer again with a signed athena-node", result.stderr)
        self.assertNotIn("RESTORE FAILED", result.stderr)
        self.assertNotIn("running again", result.stderr)
        self.assertNotIn("launchctl bootstrap system", result.stderr)
        self.assertNotRegex(result.stdout, r"starting name=(old|evil)")
        # Nothing for launchd to start at the next restart; the old file is kept for reference.
        self.assertNotIn("plist:", result.stdout)
        self.assertRegex(result.stdout, r"backup: previous-install\.\w+\n")
        self.assertIn("backup holds: com.athena.node.plist \n", result.stdout)
        self.assertNotIn("bin holds:", result.stdout)
        self.assertIn("legacy: present", result.stdout)

    def test_a_legacy_daemon_in_a_user_owned_directory_is_not_started_again(self):
        for name, code in self.FAULTS.items():
            with self.subTest(fault=name):
                result = self.run_mac(self.LEGACY + self.fault(name) + "installer $BINARY", code)
                self.assert_left_stopped(result, "/usr/local/bin is owned by uid")
                self.assertIn('identity: {"id":"kept"}', result.stdout)
                self.assertIn("this Mac stays enrolled", result.stderr)

    def test_a_legacy_plist_is_removed_even_if_the_new_one_was_never_placed(self):
        blocked = (
            "real=$(command -v install); mv $real /usr/bin/install.real\n"
            "printf '#!/bin/bash\\n[[ \"$*\" != *binary-provenance.new ]] || exit 1\\n"
            "exec install.real \"$@\"\\n' > $real; chmod 0755 $real\n"
        )
        for loaded in ("", "rm /tmp/loaded\n"):
            with self.subTest(loaded=not loaded):
                stub = "sed -i 's/rm .tmp.loaded/rm -f \\/tmp\\/loaded/' /usr/bin/launchctl\n"
                result = self.run_mac(self.LEGACY + stub + loaded + blocked + "installer $BINARY", 1)
                self.assert_left_stopped(result, "/usr/local/bin is owned by uid")
                self.assertNotIn("starting", result.stdout)

    def swap(self, command):
        """The new daemon fails; the legacy agent is replaced once its daemon has been stopped."""
        return (
            f"cat > /tmp/swap <<'SWAP'\n{command}\nSWAP\n"
            "sed -i 's#bootout) #bootout) bash /tmp/swap; #' /usr/bin/launchctl\n"
            "agent /home/brew/evil evil; chown brew /home/brew/evil\n"
        ) + self.fault("exits")

    def test_a_legacy_binary_swapped_while_the_daemon_is_stopped_is_not_run(self):
        swaps = {
            "user-owned directory": (
                self.LEGACY, "runuser -u brew -- cp --remove-destination /home/brew/evil /usr/local/bin/athena-node",
                "/usr/local/bin is owned by uid"),
            "user-owned file": (
                self.LEGACY_SYSTEM_PATH, "cp -p --remove-destination /home/brew/evil /usr/local/bin/athena-node",
                "/usr/local/bin/athena-node is owned by uid"),
            "link": (
                self.LEGACY_SYSTEM_PATH, "ln -sf /home/brew/evil /usr/local/bin/athena-node",
                "/usr/local/bin/athena-node is a symbolic link"),
        }
        for name, (layout, command, reason) in swaps.items():
            with self.subTest(name):
                result = self.run_mac(
                    layout + self.swap(command) + "installer $BINARY; grep -h name= /usr/local/bin/athena-node", 1
                )
                self.assert_left_stopped(result, reason)
                self.assertIn("name=evil", result.stdout)

    def test_a_saved_plist_is_started_only_if_all_it_runs_is_root_only(self):
        plist = self.PLIST
        program = f"sed -i '0,/<dict>/s#<dict>#<dict><key>Program</key><string>%s</string>#' {plist}\n"
        argument = f"sed -i 's#<string>/usr/local/bin/athena-node#<string>%s#' {plist}\n"
        acl = "echo %s > /tmp/acl-dir; echo ' 0: user:brew allow add_file,write' > /tmp/acl-entry\n"
        opt = "install -d /opt/a; cp /usr/local/bin/athena-node /opt/a/\n"
        user = opt + "chown brew /opt/a\n"
        cases = {
            "/opt/a is owned by uid": user + program % "/opt/a/athena-node",
            "/usr/local/bin is owned by uid":
                "chown brew /usr/local/bin\n" + opt + program % "/opt/a/athena-node",
            "/usr/local/bin has an access control entry": acl % "/usr/local/bin",
            "/usr/local/bin/athena-node has an access control entry": acl % "/usr/local/bin/athena-node",
            "/usr/local is writable by group or others": "chmod 0775 /usr/local\n",
            "/usr/local/bin/athena-node is writable by group": "chmod 0775 /usr/local/bin/athena-node\n",
            "/opt/b is a symbolic link": opt + "ln -s /opt/a /opt/b\n" + argument % "/opt/b/athena-node",
            "/usr/local/bin/athena-node is not an executable file": "rm /usr/local/bin/athena-node; "
                "mkdir /usr/local/bin/athena-node\n",
            "'athena-node' is not an absolute path": argument % "athena-node",
            "/bin/sh is not an athena-node": argument % "/bin/sh",
            "does not say what it runs": f"echo junk > {plist}\n",
            "its launch daemon file is not a regular file":
                f"cp {plist} /home/brew/p; ln -sf /home/brew/p {plist}\n",
            "its launch daemon file is owned by uid": f"chown brew {plist}\n",
        }
        for reason, setup in cases.items():
            with self.subTest(reason=reason):
                result = self.run_mac(
                    self.LEGACY_SYSTEM_PATH + setup + self.fault("exits") + "installer $BINARY", 1
                )
                self.assert_left_stopped(result, reason)
        with self.subTest("a root-only Program"):
            result = self.run_mac(
                self.SUMS + self.LEGACY_SYSTEM_PATH + opt + program % "/opt/a/athena-node"
                + self.fault("exits") + "sums; installer $BINARY; sums", 1
            )
            self.assert_restored(result)

    def assert_not_started(self, setup, reason):
        result = self.run_mac(
            self.LEGACY_SYSTEM_PATH + setup + self.fault("exits") + "installer $BINARY", 1
        )
        self.assert_left_stopped(result, reason)
        return result

    def test_a_root_owned_directory_linking_to_a_users_docker_is_not_searched(self):
        result = self.assert_not_started(
            "agent /home/brew/docker evil; chown brew /home/brew/docker\n"
            "ln -s /home/brew/docker /usr/local/bin/docker\n"
            f"sed -i 's#:/sbin<#:/sbin:/usr/local/bin<#' {self.PLIST}\n"
            "stat -c 'directory: %U %a' /usr/local/bin; stat -L -c 'docker: %U' /usr/local/bin/docker\n",
            "its PATH has '/usr/local/bin', which is not one of macOS's own tool directories",
        )
        self.assertIn("directory: root 755\ndocker: brew\n", result.stdout)

    def test_an_earlier_daemon_is_started_only_with_a_system_path(self):
        system = "/usr/bin:/bin:/usr/sbin:/sbin"
        empty = "its PATH has an empty entry"
        cases = {
            f"{system}:/usr/local/bin:/opt/homebrew/bin": "its PATH has '/usr/local/bin'",
            f"{system}:/opt/homebrew/bin": "its PATH has '/opt/homebrew/bin'",
            f"/Library/Athena/tools:{system}": "its PATH has '/Library/Athena/tools'",
            "/usr/bin/../local/bin:/bin": "its PATH has '/usr/bin/../local/bin'",
            "/usr/bin/:/bin": "its PATH has '/usr/bin/'",
            f"{system}:.": "its PATH has '.'",
            f"{system}\\n:/opt/x": "its PATH has '/sbin\n'",
            f"{system}:": empty,
            f":{system}": empty,
            "/usr/bin::/bin": empty,
            "": empty,
        }
        for path, reason in cases.items():
            with self.subTest(path=path):
                self.assert_not_started(f"sed -i 's#{system}<#{path}<#' {self.PLIST}\n", reason)
        for name, change in (
            ("fewer", f"s#{system}<#/bin:/usr/bin<#"),
            ("none", "/<key>PATH</,/<string>/d"),
        ):
            with self.subTest(accepted=name):
                result = self.run_mac(
                    self.SUMS + self.LEGACY_SYSTEM_PATH + f"sed -i '{change}' {self.PLIST}\n"
                    + self.fault("exits") + "sums; installer $BINARY; sums", 1
                )
                self.assert_restored(result)

    def test_an_earlier_daemon_is_not_started_if_another_setting_could_be_a_users(self):
        plist = self.PLIST
        env = f"sed -i 's#<key>PATH<#<key>%s</key><string>%s</string><key>PATH<#' {plist}\n"
        key = f"sed -i '0,/<dict>/s#<dict>#<dict><key>%s</key>%s#' {plist}\n"
        state = "/Library/Application Support/athena-node"
        cases = {
            "sets DYLD_INSERT_LIBRARIES": env % ("DYLD_INSERT_LIBRARIES", "/home/brew/x.dylib"),
            "sets ATHENA_HELPER_SOCKET": env % ("ATHENA_HELPER_SOCKET", "/home/brew/socket"),
            "sets RootDirectory": key % ("RootDirectory", "<string>/home/brew</string>"),
            "sets EnableGlobbing": key % ("EnableGlobbing", "<true/>"),
            "an extra argument, '--state=/home/brew'":
                f"sed -i 's#<string>run<#<string>run</string><string>--state=/home/brew<#' {plist}\n",
            "keeps its identity in /home/brew": f"sed -i 's#<string>{state}<#<string>/home/brew<#' {plist}\n",
            "'state/node.json' is not an absolute path":
                f"sed -i 's#<string>{state}<#<string>state<#' {plist}\n",
            "StandardOutPath is /home/brew/log":
                f"sed -i '/StandardOutPath/,/string/s#<string>.*<#<string>/home/brew/log<#' {plist}\n",
            "/var/log/link is a symbolic link": "ln -s /home/brew/log /var/log/link\n"
                f"sed -i '/StandardErrorPath/,/string/s#<string>.*<#<string>/var/log/link<#' {plist}\n",
            "/home/brew is owned by uid": key % ("StandardInPath", "<string>/home/brew/in</string>"),
        }
        for reason, setup in cases.items():
            with self.subTest(reason=reason):
                self.assert_not_started(setup, reason)

    def test_a_daemon_left_stopped_is_repaired_by_a_good_install(self):
        result = self.run_mac(
            self.LEGACY + self.fault("exits") + "installer $BINARY\n"
            "agent /tmp/athena-node-darwin-arm64 new\ninstaller $BINARY; rm -r /Library/Athena/previous-install.*"
        )
        self.assert_installed(result)
        self.assertIn('identity: {"id":"kept"}', result.stdout)
        self.assertNotIn("agent enrol", result.stdout)

    def test_a_failure_after_the_binary_is_placed_is_rolled_back(self):
        for target in ("binary-provenance", "com.athena.node.plist"):
            with self.subTest(target=target):
                broken = (
                    "real=$(command -v install); mv $real /usr/bin/install.real\n"
                    "printf '#!/bin/bash\\n[[ \"$*\" != *" + target + ".new ]] || exit 1\\n"
                    "exec install.real \"$@\"\\n' > $real; chmod 0755 $real\n"
                )
                result = self.run_mac(
                    self.SUMS + self.CURRENT + broken + "sums; installer $BINARY; sums", code=1
                )
                self.assert_restored(result)
                self.assertNotIn("starting name=new", result.stdout)

    def test_a_failed_first_install_leaves_only_the_identity(self):
        for name, code in self.FAULTS.items():
            with self.subTest(fault=name):
                result = self.run_mac(self.fault(name) + "installer $ENROL $BINARY", code)
                self.assertNotIn("/Library/Athena root", result.stdout)
                self.assertNotIn("plist:", result.stdout)
                self.assertIn("identity: {}", result.stdout)
                self.assertIn("run this again without --token", result.stderr)
                self.assertEqual(result.stdout.count("launchctl bootstrap"), 1)

    def test_a_first_install_that_cannot_enrol_leaves_nothing(self):
        fails = "sed -i 's/^ *echo .*agent.*/[[ $1 != enrol ]] || exit 1/' /tmp/athena-node-darwin-arm64\n"
        result = self.run_mac(fails + "installer $ENROL $BINARY; ls -A '/Library/Application Support'", 1)
        self.assertNotIn("/Library/Athena root", result.stdout)
        self.assertNotIn("identity:", result.stdout)
        self.assertNotIn("without --token", result.stderr)
        self.assertNotRegex(result.stdout, r"(?m)^athena-node$")

    def test_a_failed_install_can_be_run_again_without_a_token(self):
        good = "agent /tmp/athena-node-darwin-arm64 new\n"
        result = self.run_mac(self.fault("exits") + "installer $ENROL $BINARY\n" + good
                              + "installer $BINARY")
        self.assert_installed(result)
        self.assertEqual(result.stdout.count("agent enrol"), 1)

    def test_a_restore_that_fails_says_so_and_keeps_the_backup(self):
        old = "echo '# FAULT-{}' >> /Library/Athena/bin/athena-node\n"
        cases = {
            "but the earlier daemon is not running": old.format("bootstrap") + self.fault("exits"),
            "the earlier daemon is not running": old.format("exits") + self.fault("exits"),
            "could not restore /Library/Athena/bin/athena-node": self.fault("nobackup"),
            "could not stop the new daemon": self.fault("jam"),
        }
        for reason, setup in cases.items():
            with self.subTest(reason=reason):
                code = 5 if "nobackup" in setup else 1
                result = self.run_mac(self.CURRENT + setup + "installer $BINARY", code)
                self.assertIn(reason, result.stderr)
                self.assertIn("RESTORE FAILED", result.stderr)
                self.assertNotIn("running again", result.stderr)
                self.assertRegex(result.stdout, r"backup: previous-install\.\w+\n")
                if "could not restore" not in reason:
                    self.assertIn(
                        "backup holds: athena-node binary-provenance com.athena.node.plist",
                        result.stdout,
                    )

    def test_uninstall_deletes_a_kept_backup(self):
        jam = self.fault("jam") + "installer $BINARY > /dev/null; rm /tmp/stuck; installer --uninstall"
        result = self.run_mac(self.CURRENT + jam)
        self.assertRegex(result.stderr, "RESTORE FAILED")
        self.assertIn("backup: \n", result.stdout)
        self.assertNotIn("/Library/Athena root", result.stdout)

    def test_cosign_from_a_homebrew_directory_is_never_run(self):
        brew = "install -d -o brew /opt/homebrew/bin; mv /usr/bin/cosign /opt/homebrew/bin/cosign\n"
        setups = {
            "on the PATH": brew + "export PATH=$PATH:/opt/homebrew/bin\n",
            "through a link": brew + "ln -s /opt/homebrew/bin/cosign /usr/bin/cosign\n",
        }
        for name, setup in setups.items():
            with self.subTest(name):
                result = self.run_mac(self.LEGACY + setup + "installer $BINARY", code=1)
                self.assertIn("/opt/homebrew/bin is owned by uid", result.stderr)
                self.assertIn("deploy/node/README.md", result.stderr)
                self.assert_legacy_untouched(result)
                self.assertNotIn("cosign verify-blob", result.stdout)

    def test_cosign_in_the_documented_directory_is_found(self):
        tools = (
            "install -d -m 0755 -o root -g wheel /Library/Athena /Library/Athena/tools\n"
            "mv /usr/bin/cosign /Library/Athena/tools/cosign\n"
        )
        result = self.run_mac(tools + "installer $ENROL $BINARY; installer --uninstall;"
                              " ls /Library/Athena/tools")
        self.assertIn("cosign verify-blob", result.stdout)
        self.assertRegex(result.stdout, r"(?m)^cosign$")

    def test_the_daemon_searches_only_system_directories(self):
        plist = (REPO_ROOT / "deploy/node/com.athena.node.plist").read_text(encoding="utf-8")
        path = re.search(r"<key>PATH</key>\s*<string>([^<]*)</string>", plist).group(1)
        self.assertEqual(path, "/usr/bin:/bin:/usr/sbin:/sbin")



if __name__ == "__main__":
    unittest.main()
