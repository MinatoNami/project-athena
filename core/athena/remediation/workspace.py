from __future__ import annotations

import hashlib
import json
import pathlib
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any

import structlog
from sqlalchemy import select
from sqlalchemy.orm import Session

from athena.approvals.host_plans import HostPlanError, pin_plan
from athena.config import Settings, get_settings
from athena.db.models import Asset, AssetComponent, Component, Finding, Vulnerability
from athena.findings.kinds import VULNERABILITY
from athena.inventory.identity import AssetKind, IdentityError, normalise_repository_url
from athena.remediation.classify import RemediationClass, plan_for
from athena.remediation.dedupe import (
    EquivalentPullRequest,
    ForgeReader,
    ForgeUnavailable,
    OpenPullRequest,
    candidates,
    missing_from,
    same_diff,
)
from athena.remediation.source import source_for
from athena.remediation.upgrade import (
    GO_SUM,
    GOLANG,
    NPM,
    PYPI,
    SUPPORTED_ECOSYSTEMS,
    EditPlan,
    ManifestEdit,
    Upgrade,
    UpgradeRefused,
    apply_edits,
    go_sum_has,
    npm_lock_version,
    npm_test_script,
    plan_upgrade,
    python_install_arguments,
    read_text,
    same_manifest,
)
from athena.scanners.egress import HTTPS_PORT, Destination, EgressAllowlist
from athena.scanners.git import CheckoutError, clone
from athena.scanners.sandbox import Mount, SandboxError, SandboxResult, SandboxSpec, run_sandboxed

log = structlog.get_logger(__name__)

ACTION = "forge.open_pull_request"
FETCH_PURPOSE = "remediation.fetch"
MAX_DIFF_BYTES = 1_000_000
LOG_TAIL = 4000
WORKSPACE_MEMORY = "2g"

PROPOSED = "proposed"
BLOCKED = "blocked"
LINKED = "linked"
FAILED = "failed"

PASSED = "passed"
TESTS_FAILED = "failed"
NO_TESTS = "no_tests"
TIMED_OUT = "timed_out"
NOT_RUN = "not_run"

DETERMINISTIC = "deterministic"
SUGGESTED = "suggested"

REGISTRIES: dict[str, tuple[str, ...]] = {
    NPM: ("registry.npmjs.org",),
    PYPI: ("pypi.org", "files.pythonhosted.org"),
    GOLANG: ("proxy.golang.org", "sum.golang.org"),
}

_CHECKOUT = re.compile(r"checkout-[0-9a-f]{12}")
_BRANCH_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


class NotPatchable(ValueError):
    pass


@dataclass(frozen=True)
class PatchTarget:
    finding_id: uuid.UUID
    asset_id: uuid.UUID
    upgrade: Upgrade
    repository: str
    clone_url: str
    base_branch: str | None
    manifest_hint: str | None = None
    advisory_revision: int | None = None


@dataclass(frozen=True)
class ScopeCheck:
    ok: bool
    changed: tuple[str, ...]
    problems: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "changed": list(self.changed), "problems": list(self.problems)}


@dataclass(frozen=True)
class TestRun:
    outcome: str
    exit_code: int | None
    log: str


@dataclass
class WorkspaceOutcome:
    status: str
    branch: str
    reason: str | None = None
    base_commit: str | None = None
    project_dir: str | None = None
    plan: dict[str, Any] | None = None
    diff: str | None = None
    diff_sha256: str | None = None
    scope: ScopeCheck | None = None
    tests: TestRun | None = None
    dry_run: dict[str, Any] | None = None
    digest: str | None = None
    linked: dict[str, Any] | None = None
    dedupe_checked: bool = False
    drafted_by: str = DETERMINISTIC
    evidence: list[dict[str, Any]] = field(default_factory=list)


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def dry_run_plan(*, repository: str, branch: str, diff_sha256: str) -> dict[str, str]:
    return {"action": ACTION, "target": repository, "branch": branch, "diff_sha256": diff_sha256}


def dry_run_digest(*, repository: str, branch: str, diff_sha256: str) -> str:
    plan = dry_run_plan(repository=repository, branch=branch, diff_sha256=diff_sha256)
    return hashlib.sha256(canonical_json(plan)).hexdigest()


def pin_parameters(*, branch: str, diff_sha256: str, upgrade: Upgrade) -> dict[str, str]:
    return {
        "branch": branch,
        "diff_sha256": diff_sha256,
        "ecosystem": upgrade.ecosystem,
        "package": upgrade.package,
        "from_version": upgrade.from_version,
        "to_version": upgrade.to_version,
    }


def pin_dry_run_plan(
    *, repository: str, branch: str, diff_sha256: str, upgrade: Upgrade
) -> dict[str, Any]:
    return pin_plan(
        repository, pin_parameters(branch=branch, diff_sha256=diff_sha256, upgrade=upgrade)
    )


def plan_digest(plan: Any) -> str:
    return hashlib.sha256(canonical_json(plan)).hexdigest()


def diff_digest(diff: str) -> str:
    return hashlib.sha256(diff.encode("utf-8")).hexdigest()


def pull_request_title(upgrade: Upgrade) -> str:
    return f"Update {upgrade.package} from {upgrade.from_version} to {upgrade.to_version}"[:256]


def pull_request_body(upgrade: Upgrade, finding_id: uuid.UUID | str) -> str:
    return (
        f"Athena upgrades `{upgrade.package}` ({upgrade.ecosystem}) from "
        f"`{upgrade.from_version}` to `{upgrade.to_version}`, the first version that fixes "
        f"finding `{finding_id}`.\n\n"
        "Only the manifest and its lockfile changed, the edit matches the deterministic plan, "
        "and the project's tests passed in an isolated workspace with no network.\n\n"
        "Review the change before merging; Athena does not merge pull requests."
    )


def branch_name(upgrade: Upgrade, *, base: str | None, manifests: Sequence[str]) -> str:
    """The branch for one upgrade of one project: two projects in a repository never share it."""
    scope = hashlib.sha256(canonical_json([base, sorted(manifests)])).hexdigest()[:10]
    return f"{branch_stem(upgrade)}-{scope}"


def branch_stem(upgrade: Upgrade) -> str:
    """The start of the branch name, known before the project to edit has been found."""
    package = _BRANCH_UNSAFE.sub("-", upgrade.package).strip("-.") or "package"
    version = _BRANCH_UNSAFE.sub("-", upgrade.to_version).strip("-.") or "fixed"
    kind = f"pin/{upgrade.ecosystem}" if upgrade.exact else upgrade.ecosystem
    name = f"athena/{kind}/{package}-{version}"
    while ".." in name:
        name = name.replace("..", ".")
    return name.removesuffix(".lock")


def registry_egress(ecosystem: str, subject: str) -> EgressAllowlist:
    return EgressAllowlist(
        purpose=FETCH_PURPOSE,
        destinations=tuple(Destination(host=h, port=HTTPS_PORT) for h in REGISTRIES[ecosystem]),
        subject=subject,
    )


def patch_target(session: Session, finding: Finding) -> PatchTarget:
    if finding.kind != VULNERABILITY or finding.component_id is None or finding.asset_id is None:
        raise NotPatchable("only a vulnerable dependency can be patched in a workspace")
    if not finding.fixed_version:
        raise NotPatchable("no fixed version is known for this finding")
    asset = session.get(Asset, finding.asset_id)
    component = session.get(Component, finding.component_id)
    if asset is None or component is None:
        raise NotPatchable("the finding's asset or component no longer exists")
    if asset.tombstoned_at is not None:
        raise NotPatchable("the asset is tombstoned")
    ecosystem = (component.ecosystem or "").lower()
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise NotPatchable(f"the patch workspace does not edit {ecosystem or 'unknown'} manifests")

    placement = session.execute(
        select(AssetComponent.scope, AssetComponent.install_path).where(
            AssetComponent.asset_id == finding.asset_id,
            AssetComponent.component_id == finding.component_id,
        )
    ).first()
    vulnerability = (
        session.get(Vulnerability, finding.vulnerability_id) if finding.vulnerability_id else None
    )
    source = source_for(session, asset)
    plan = plan_for(
        ecosystem=ecosystem,
        package=component.name,
        installed_version=component.version,
        fixed_version=finding.fixed_version,
        asset_kind=asset.kind,
        asset_name=asset.display_name,
        scope=placement.scope if placement else None,
        fix_channel=finding.fix_channel,
        source=source,
        malicious=bool(vulnerability and vulnerability.malicious),
    )
    if plan.klass != RemediationClass.DEPENDENCY:
        raise NotPatchable(
            plan.blocked_by or f"a {plan.klass} finding is not fixed by a manifest upgrade"
        )
    if source is None or not source.clone_url:
        raise NotPatchable("no source repository with a clone URL is known for this asset")

    try:
        repository = normalise_repository_url(source.clone_url)
    except IdentityError:
        repository = source.repository
    hint = placement.install_path if placement and asset.kind == AssetKind.REPOSITORY else None
    return PatchTarget(
        finding_id=finding.id,
        asset_id=asset.id,
        upgrade=Upgrade(
            ecosystem=ecosystem,
            package=component.name,
            from_version=component.version,
            to_version=finding.fixed_version,
        ),
        repository=repository,
        clone_url=source.clone_url,
        base_branch=source.default_branch,
        manifest_hint=hint,
        advisory_revision=finding.advisory_revision,
    )


MALICIOUS_KIND = "malicious_package"
_CLEAN_VERSION = re.compile(r"^v?[0-9A-Za-z][0-9A-Za-z.+_~-]{0,99}$")


def known_malicious(session: Session, *, ecosystem: str, package: str, version: str) -> bool:
    row = session.execute(
        select(Finding.id)
        .join(Component, Component.id == Finding.component_id)
        .outerjoin(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .where(
            Component.name == package,
            Component.version == version,
            Component.ecosystem.ilike(ecosystem),
            (Finding.kind == MALICIOUS_KIND) | (Vulnerability.malicious.is_(True)),
        )
        .limit(1)
    ).first()
    return row is not None


def pin_target(session: Session, finding: Finding, clean_version: str) -> PatchTarget:
    if finding.component_id is None or finding.asset_id is None:
        raise NotPatchable("only a dependency finding can be pinned")
    vulnerability = (
        session.get(Vulnerability, finding.vulnerability_id) if finding.vulnerability_id else None
    )
    if finding.kind != MALICIOUS_KIND and not (vulnerability and vulnerability.malicious):
        raise NotPatchable("a pin replaces a malicious version; upgrade a vulnerable one instead")
    if not isinstance(clean_version, str) or not _CLEAN_VERSION.fullmatch(clean_version):
        raise NotPatchable("the clean version is not a version")
    asset = session.get(Asset, finding.asset_id)
    component = session.get(Component, finding.component_id)
    if asset is None or component is None:
        raise NotPatchable("the finding's asset or component no longer exists")
    if asset.tombstoned_at is not None:
        raise NotPatchable("the asset is tombstoned")
    ecosystem = (component.ecosystem or "").lower()
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise NotPatchable(f"the patch workspace does not edit {ecosystem or 'unknown'} manifests")
    if clean_version == component.version:
        raise NotPatchable("the clean version is the malicious version that is installed")
    if known_malicious(session, ecosystem=ecosystem, package=component.name, version=clean_version):
        raise NotPatchable(f"{component.name} {clean_version} is itself a known malicious version")
    placement = session.execute(
        select(AssetComponent.scope, AssetComponent.install_path).where(
            AssetComponent.asset_id == finding.asset_id,
            AssetComponent.component_id == finding.component_id,
        )
    ).first()
    if placement is not None and placement.scope == "transitive":
        raise NotPatchable("a transitive dependency is pinned through the package that needs it")
    source = source_for(session, asset)
    if source is None or not source.clone_url:
        raise NotPatchable("no source repository with a clone URL is known for this asset")
    hint = placement.install_path if placement and asset.kind == AssetKind.REPOSITORY else None
    return PatchTarget(
        finding_id=finding.id,
        asset_id=asset.id,
        upgrade=Upgrade(
            ecosystem=ecosystem,
            package=component.name,
            from_version=component.version,
            to_version=clean_version,
            exact=True,
        ),
        repository=source.repository,
        clone_url=source.clone_url,
        base_branch=source.default_branch,
        manifest_hint=hint,
        advisory_revision=finding.advisory_revision,
    )


class _Workspace:
    def __init__(self, target: PatchTarget, outcome: WorkspaceOutcome, settings: Settings):
        self.target = target
        self.outcome = outcome
        self.settings = settings
        self.ecosystem = target.upgrade.ecosystem
        self.checkout: str | None = None

    @property
    def deps(self) -> str:
        return f"{self.checkout}-deps"

    @property
    def root(self) -> pathlib.Path:
        return pathlib.Path(self.settings.work_dir) / str(self.checkout)

    def job_mounts(self) -> list[Mount]:
        """This job's checkout and dependency directory, never the volume they share."""
        return [self._job_mount(str(self.checkout), False), self._job_mount(self.deps, False)]

    def _job_mount(self, directory: str, read_only: bool) -> Mount:
        return Mount(
            volume=self.settings.work_volume,
            target=f"/work/{directory}",
            read_only=read_only,
            subpath=directory,
        )

    def project_path(self, plan: EditPlan) -> str:
        base = f"/work/{self.checkout}"
        return base if plan.project_dir in ("", ".") else f"{base}/{plan.project_dir}"

    def image(self) -> str:
        return {
            NPM: self.settings.node_image,
            PYPI: self.settings.python_image,
            GOLANG: self.settings.golang_image,
        }[self.ecosystem]

    def toolchain_env(self) -> dict[str, str]:
        deps = f"/work/{self.deps}"
        env = {"HOME": "/tmp"}  # noqa: S108
        if self.ecosystem == NPM:
            env |= {
                "npm_config_cache": f"{deps}/npm-cache",
                "npm_config_update_notifier": "false",
                "npm_config_fund": "false",
                "npm_config_audit": "false",
            }
        elif self.ecosystem == PYPI:
            env |= {
                "PIP_CACHE_DIR": f"{deps}/pip-cache",
                "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        else:
            env |= {
                "GOPATH": f"{deps}/gopath",
                "GOMODCACHE": f"{deps}/gopath/pkg/mod",
                "GOCACHE": f"{deps}/gocache",
                "GOTOOLCHAIN": "local",
                "CGO_ENABLED": "0",
            }
        return env

    def run(self, step: str, spec: SandboxSpec) -> SandboxResult:
        result = run_sandboxed(spec)
        self.outcome.evidence.append(
            {
                "step": step,
                "image": spec.image,
                "command": list(spec.command),
                "network": "egress" if spec.egress is not None else "none",
                "egress_purpose": spec.egress.purpose if spec.egress is not None else None,
                "destinations": [str(d) for d in spec.egress.destinations] if spec.egress else [],
                "egress_run": str(result.egress_run) if result.egress_run else None,
                "exit_code": result.exit_code,
                "outcome": "timeout" if result.timed_out else ("ok" if result.ok else "failed"),
            }
        )
        return result

    def toolchain(
        self,
        step: str,
        plan: EditPlan,
        command: list[str],
        *,
        fetch: bool,
        extra_env: dict[str, str] | None = None,
    ) -> SandboxResult:
        timeout = self.settings.patch_fetch_timeout if fetch else self.settings.patch_test_timeout
        return self.run(
            step,
            SandboxSpec(
                image=self.image(),
                command=command,
                mounts=self.job_mounts(),
                egress=registry_egress(self.ecosystem, self.target.repository) if fetch else None,
                timeout=timeout,
                memory=WORKSPACE_MEMORY,
                workdir=self.project_path(plan),
                env=self.toolchain_env() | (extra_env or {}),
            ),
        )

    def git(self, step: str, arguments: list[str], *, writable: bool = False) -> SandboxResult:
        return self.run(
            step,
            SandboxSpec(
                image=self.settings.git_image,
                command=[
                    "--no-optional-locks",
                    "-c",
                    "safe.directory=*",
                    "-c",
                    "core.quotepath=true",
                    "-C",
                    f"/work/{self.checkout}",
                    *arguments,
                ],
                # Repository code has run by now and may have rewritten .git/config, so git
                # sees no more of the volume than that code did.
                mounts=[self._job_mount(str(self.checkout), not writable)],
                timeout=120,
                env={"HOME": "/tmp", "GIT_CONFIG_NOSYSTEM": "1"},  # noqa: S108
            ),
        )

    def cleanup(self) -> None:
        if not self.checkout or not _CHECKOUT.fullmatch(self.checkout):
            return
        try:
            run_sandboxed(
                SandboxSpec(
                    image=self.image(),
                    command=["rm", "-rf", "--", f"/work/{self.checkout}", f"/work/{self.deps}"],
                    mounts=[
                        Mount(volume=self.settings.work_volume, target="/work", read_only=False)
                    ],
                    timeout=300,
                )
            )
        except SandboxError as exc:
            log.warning("patch_workspace.cleanup_failed", checkout=self.checkout, error=str(exc))


def changed_paths(porcelain: str) -> tuple[str, ...]:
    entries = porcelain.split("\0")
    paths: list[str] = []
    skip = False
    for entry in entries:
        if skip:
            skip = False
            continue
        if len(entry) < 4:
            continue
        status, path = entry[:2], entry[3:]
        paths.append(path)
        if "R" in status or "C" in status:
            skip = True
    return tuple(sorted(set(paths)))


def check_scope(
    root: pathlib.Path, plan: EditPlan, changed: Sequence[str], *, diff: str
) -> ScopeCheck:
    problems: list[str] = []
    expected = plan.expected_paths
    upgrade = plan.upgrade
    if not changed:
        problems.append("the upgrade changed nothing")
    for path in changed:
        if path not in expected:
            problems.append(f"{path} changed but is not part of the upgrade")
    if len(diff.encode("utf-8")) > MAX_DIFF_BYTES:
        problems.append(f"the diff is larger than {MAX_DIFF_BYTES} bytes")
    for edit in plan.edits:
        try:
            actual = read_text(root, edit.path)
        except UpgradeRefused as exc:
            problems.append(str(exc))
            continue
        if actual is None:
            problems.append(f"{edit.path} disappeared")
        elif not same_manifest(edit.path, actual, edit.after):
            problems.append(f"{edit.path} differs from the planned upgrade of {upgrade.package}")
    for lock in plan.lockfiles:
        try:
            text = read_text(root, lock)
        except UpgradeRefused as exc:
            problems.append(str(exc))
            continue
        if text is None:
            problems.append(f"{lock} is missing after the lockfile update")
        elif upgrade.ecosystem == NPM:
            locked = npm_lock_version(text, upgrade.package)
            if locked != upgrade.to_version:
                problems.append(
                    f"{lock} resolves {upgrade.package} to {locked or 'nothing'}, "
                    f"not {upgrade.to_version}"
                )
        elif upgrade.ecosystem == GOLANG and lock.endswith(GO_SUM):
            if not go_sum_has(text, upgrade.package, upgrade.to_version):
                problems.append(
                    f"{lock} has no checksum for {upgrade.package} {upgrade.to_version}"
                )
    return ScopeCheck(ok=not problems, changed=tuple(changed), problems=tuple(problems))


def _test_outcome(ecosystem: str, result: SandboxResult) -> str:
    if result.timed_out:
        return TIMED_OUT
    if ecosystem == PYPI and result.exit_code == 5:
        return NO_TESTS
    if not result.ok:
        return TESTS_FAILED
    if ecosystem == GOLANG:
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        if not any(line.startswith("ok") for line in lines):
            return NO_TESTS
    return PASSED


def _tail(result: SandboxResult) -> str:
    return (result.stdout[-LOG_TAIL:] + "\n" + result.stderr[-LOG_TAIL:]).strip()


def prepare_workspace(
    target: PatchTarget,
    *,
    forge: ForgeReader | None = None,
    suggestion: Sequence[ManifestEdit] | None = None,
    settings: Settings | None = None,
) -> WorkspaceOutcome:
    settings = settings or get_settings()
    upgrade = target.upgrade
    outcome = WorkspaceOutcome(status=FAILED, branch=branch_stem(upgrade))
    open_prs: list[OpenPullRequest] | None = None
    if forge is not None:
        try:
            open_prs = list(forge.open_pull_requests(target.repository))
        except ForgeUnavailable as exc:
            outcome.evidence.append(
                {"step": "dedupe", "outcome": "unchecked", "reason": str(exc)[:300]}
            )
        else:
            outcome.dedupe_checked = True
            outcome.evidence.append(
                {"step": "dedupe", "outcome": "checked", "open_pull_requests": len(open_prs)}
            )

    workspace = _Workspace(target, outcome, settings)
    try:
        return _prepare(workspace, target, outcome, forge, open_prs, suggestion)
    except UpgradeRefused as exc:
        outcome.status, outcome.reason = BLOCKED, str(exc)
    except (CheckoutError, SandboxError) as exc:
        outcome.status, outcome.reason = FAILED, str(exc)[:500]
    finally:
        workspace.cleanup()
    return outcome


def _equivalent(
    forge: ForgeReader,
    open_prs: list[OpenPullRequest],
    target: PatchTarget,
    outcome: WorkspaceOutcome,
    plan: EditPlan,
    base: str,
) -> EquivalentPullRequest | None:
    """An open pull request whose own files fix this project, not one that is only named alike."""
    for candidate in candidates(
        open_prs, upgrade=target.upgrade, branch=outcome.branch, base=base
    ):
        pull = candidate.pull_request
        at = (target.repository, pull.head_commit)
        problem = missing_from(plan, partial(forge.read_file, *at), partial(forge.path_kind, *at))
        outcome.evidence.append(
            {
                "step": "dedupe",
                "outcome": "different" if problem else "equivalent",
                "pull_request": pull.number,
                "commit": pull.head_commit,
                "matched_by": candidate.matched_by,
                "files": list(plan.version_files),
                "reason": problem,
            }
        )
        if problem is None:
            return candidate
    return None


def _link(outcome: WorkspaceOutcome, match: EquivalentPullRequest) -> WorkspaceOutcome:
    outcome.status = LINKED
    outcome.linked = match.as_dict()
    outcome.reason = (
        f"an equivalent pull request is already open (#{match.pull_request.number}, "
        f"matched by {match.matched_by})"
    )
    return outcome


def _block(outcome: WorkspaceOutcome, reason: str) -> WorkspaceOutcome:
    outcome.status, outcome.reason = BLOCKED, reason
    return outcome


def _prepare(
    workspace: _Workspace,
    target: PatchTarget,
    outcome: WorkspaceOutcome,
    forge: ForgeReader | None,
    open_prs: list[OpenPullRequest] | None,
    suggestion: Sequence[ManifestEdit] | None,
) -> WorkspaceOutcome:
    settings = workspace.settings
    upgrade = target.upgrade
    checkout, commit = clone(
        target.clone_url, work_volume=settings.work_volume, ref=target.base_branch
    )
    workspace.checkout = checkout
    (pathlib.Path(settings.work_dir) / workspace.deps).mkdir(mode=0o700)
    outcome.base_commit = commit or None
    root = workspace.root

    plan = plan_upgrade(root, upgrade, hint=target.manifest_hint)
    outcome.project_dir = plan.project_dir
    outcome.plan = plan.as_dict()
    outcome.branch = branch_name(
        upgrade, base=target.base_branch, manifests=[edit.path for edit in plan.edits]
    )
    base = target.base_branch
    if forge is not None and open_prs:
        try:
            base = base or forge.default_branch(target.repository)
            match = _equivalent(forge, open_prs, target, outcome, plan, base)
        except ForgeUnavailable as exc:
            outcome.dedupe_checked = False
            outcome.evidence.append(
                {"step": "dedupe", "outcome": "unchecked", "reason": str(exc)[:300]}
            )
        else:
            if match is not None:
                return _link(outcome, match)
    if suggestion is not None:
        outcome.drafted_by = SUGGESTED
        apply_edits(root, suggestion)
    else:
        apply_edits(root, plan.edits)

    lock_command = _lock_command(plan)
    if lock_command:
        # `-mod=mod` is refused in a go.work workspace, and go.sum belongs to this module alone.
        # The later steps keep the workspace, so the tests run on what the project really builds.
        alone = {"GOWORK": "off"} if upgrade.ecosystem == GOLANG else None
        locked = workspace.toolchain("lock", plan, lock_command, fetch=True, extra_env=alone)
        if not locked.ok:
            return _block(
                outcome,
                f"the lockfile could not be updated ({locked.diagnosis}): "
                f"{locked.stderr.strip()[-300:]}",
            )

    status = workspace.git("status", ["status", "--porcelain=v1", "-z", "--untracked-files=all"])
    if not status.ok:
        raise SandboxError(f"git status failed ({status.diagnosis})")
    changed = changed_paths(status.stdout)
    untracked = sorted(
        path
        for path in changed
        if path in plan.expected_paths and f"?? {path}" in status.stdout.split("\0")
    )
    if untracked:
        added = workspace.git("intent", ["add", "--intent-to-add", "--", *untracked], writable=True)
        if not added.ok:
            raise SandboxError(f"git add --intent-to-add failed ({added.diagnosis})")
    diffed = workspace.git(
        "diff",
        [
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            "--full-index",
            "--binary",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--diff-algorithm=myers",
            "HEAD",
            "--",
        ],
    )
    if not diffed.ok:
        raise SandboxError(f"git diff failed ({diffed.diagnosis})")
    outcome.diff = diffed.stdout
    outcome.diff_sha256 = diff_digest(diffed.stdout)
    outcome.scope = check_scope(root, plan, changed, diff=diffed.stdout)
    if not outcome.scope.ok:
        outcome.tests = TestRun(outcome=NOT_RUN, exit_code=None, log="")
        return _block(
            outcome, "the diff is outside the planned upgrade: " + "; ".join(outcome.scope.problems)
        )

    install = workspace.toolchain(
        "install", plan, _install_command(workspace, root, plan), fetch=True
    )
    if not install.ok:
        outcome.tests = TestRun(outcome=NOT_RUN, exit_code=None, log=_tail(install))
        return _block(outcome, f"dependencies could not be installed ({install.diagnosis})")

    test_command = _test_command(root, plan)
    if test_command is None:
        outcome.tests = TestRun(outcome=NO_TESTS, exit_code=None, log="")
        return _block(outcome, "the project declares no tests, so the upgrade is unverified")
    tested = workspace.toolchain(
        "test", plan, test_command, fetch=False, extra_env=_test_env(workspace, plan)
    )
    outcome.tests = TestRun(
        outcome=_test_outcome(upgrade.ecosystem, tested),
        exit_code=None if tested.timed_out else tested.exit_code,
        log=_tail(tested),
    )
    if outcome.tests.outcome != PASSED:
        return _block(outcome, f"the project's tests did not pass ({outcome.tests.outcome})")

    if upgrade.exact:
        try:
            outcome.dry_run = pin_dry_run_plan(
                repository=target.repository,
                branch=outcome.branch,
                diff_sha256=outcome.diff_sha256,
                upgrade=upgrade,
            )
        except HostPlanError as exc:
            return _block(outcome, f"the pin cannot be planned: {exc}")
        outcome.digest = plan_digest(outcome.dry_run)
    else:
        outcome.dry_run = dry_run_plan(
            repository=target.repository, branch=outcome.branch, diff_sha256=outcome.diff_sha256
        )
        outcome.digest = dry_run_digest(
            repository=target.repository, branch=outcome.branch, diff_sha256=outcome.diff_sha256
        )
    if open_prs and base:
        match = same_diff(open_prs, diff_sha256=outcome.diff_sha256, base=base)
        if match is not None:
            return _link(outcome, match)
    outcome.status, outcome.reason = PROPOSED, None
    return outcome


def _lock_command(plan: EditPlan) -> list[str] | None:
    ecosystem = plan.upgrade.ecosystem
    if ecosystem == NPM and plan.lockfiles:
        return [
            "npm",
            "install",
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ]
    if ecosystem == GOLANG:
        return ["go", "list", "-mod=mod", "-deps", "-test", "./..."]
    return None


def _install_command(workspace: _Workspace, root: pathlib.Path, plan: EditPlan) -> list[str]:
    ecosystem = plan.upgrade.ecosystem
    if ecosystem == NPM:
        verb = "ci" if plan.lockfiles else "install"
        return ["npm", verb, "--ignore-scripts", "--no-audit", "--no-fund"]
    if ecosystem == PYPI:
        return [
            "python",
            "-m",
            "pip",
            "install",
            "--no-input",
            "--target",
            f"/work/{workspace.deps}/site",
            *python_install_arguments(root, plan),
        ]
    return ["go", "mod", "download"]


def _test_command(root: pathlib.Path, plan: EditPlan) -> list[str] | None:
    ecosystem = plan.upgrade.ecosystem
    if ecosystem == NPM:
        manifest = next(e.path for e in plan.edits)
        text = read_text(root, manifest) or ""
        return ["npm", "test", "--ignore-scripts"] if npm_test_script(text) else None
    if ecosystem == PYPI:
        return ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    return ["go", "test", "-mod=readonly", "./..."]


def _test_env(workspace: _Workspace, plan: EditPlan) -> dict[str, str]:
    if plan.upgrade.ecosystem == PYPI:
        return {"PYTHONPATH": f"/work/{workspace.deps}/site:{workspace.project_path(plan)}"}
    if plan.upgrade.ecosystem == GOLANG:
        return {"GOPROXY": "off", "GOFLAGS": "-mod=readonly"}
    return {}
