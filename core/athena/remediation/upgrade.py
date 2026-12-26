from __future__ import annotations

import json
import os
import pathlib
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import partial
from typing import Any

from athena.inventory.purl import normalise_name
from athena.scanners.manifests import SKIP_DIRS
from athena.versions.compare import UncomparableVersions, compare

NPM = "npm"
PYPI = "pypi"
GOLANG = "golang"
SUPPORTED_ECOSYSTEMS = (NPM, PYPI, GOLANG)

MAX_MANIFEST_BYTES = 2_000_000
MAX_SEARCH_FILES = 5000

NPM_MANIFEST = "package.json"
NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json")
NPM_FOREIGN_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
NPM_PLACEHOLDER_TEST = 'echo "Error: no test specified" && exit 1'

PYPROJECT = "pyproject.toml"
PYTHON_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")
PYTHON_TEST_REQUIREMENTS = (
    "requirements-dev.txt",
    "requirements-test.txt",
    "requirements_dev.txt",
    "requirements_test.txt",
    "dev-requirements.txt",
    "test-requirements.txt",
)
PYTHON_TEST_EXTRAS = ("test", "tests", "dev")

GO_MOD = "go.mod"
GO_SUM = "go.sum"
GO_WORK = "go.work"
MAX_GO_WORK_MODULES = 100
GO_VENDORED = "vendor/modules.txt"
DIRECTORY = "directory"
FILE = "file"
LINK = "link"
"""A symlink or a submodule: what lies behind it is not part of the commit that was read."""
GO_VENDORS_SINCE = 14
GO_REQUIRES_ALL_SINCE = 17

_REQUIREMENTS_FILE = re.compile(
    r"^(?:[A-Za-z0-9_.-]*[-_])?requirements(?:[-_.][A-Za-z0-9_.-]*)?\.txt$"
)
_NPM_SPEC = re.compile(
    r"^(?P<op>\^|~|>=|=|v)?(?P<version>\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$"
)
_REQUIREMENT = re.compile(
    r"^(?P<lead>\s*)(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?P<extras>\s*\[[^\]]*\])?(?P<gap>\s*)(?P<spec>[^;#]*?)"
    r"(?P<tail>\s*(?:;[^#]*?)?\s*(?:\s#.*)?)$"
)
_CLAUSE = re.compile(r"^(?P<op>===|==|~=|>=|<=|!=|<|>)\s*(?P<version>[^\s,]+)$")
_GO_REQUIRE = re.compile(
    r"^(?P<lead>\s*(?:require\s+)?)(?P<module>[^\s()]+)(?P<gap>\s+)(?P<version>v[^\s/]+)"
    r"(?P<tail>\s*(?://.*)?)$"
)
_GO_VERSION = re.compile(r"v\d+\.\d+\.\d+[0-9A-Za-z.+-]*")
_GO_TOKEN = re.compile(r'//.*|"[^"]*"|`[^`]*`|[()]|(?:(?!//)[^\s()"`])+')


class UpgradeRefused(ValueError):
    pass


@dataclass(frozen=True)
class Upgrade:
    ecosystem: str
    package: str
    from_version: str
    to_version: str
    exact: bool = False


@dataclass(frozen=True)
class ManifestEdit:
    path: str
    before: str
    after: str


@dataclass(frozen=True)
class EditPlan:
    upgrade: Upgrade
    project_dir: str
    edits: tuple[ManifestEdit, ...]
    lockfiles: tuple[str, ...] = ()

    @property
    def expected_paths(self) -> frozenset[str]:
        return frozenset([edit.path for edit in self.edits] + list(self.lockfiles))

    @property
    def version_files(self) -> tuple[str, ...]:
        """The files that decide which version is installed; go.sum only holds checksums."""
        locks = [lock for lock in self.lockfiles if not lock.endswith(GO_SUM)]
        return tuple([edit.path for edit in self.edits] + locks)

    def as_dict(self) -> dict[str, Any]:
        return {
            "project_dir": self.project_dir,
            "manifests": [edit.path for edit in self.edits],
            "lockfiles": list(self.lockfiles),
        }


def _join(directory: str, name: str) -> str:
    return name if directory in ("", ".") else f"{directory}/{name}"


def _inside(root: pathlib.Path, relative: str) -> pathlib.Path:
    if relative.startswith("/") or "\\" in relative:
        raise UpgradeRefused(f"refusing an unusable path {relative!r}")
    parts = pathlib.PurePosixPath(relative).parts
    if any(part in ("..", "") for part in parts):
        raise UpgradeRefused(f"refusing a path outside the checkout: {relative!r}")
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise UpgradeRefused(f"{relative} goes through a symlink; it is not edited")
    return current


def read_text(root: pathlib.Path, relative: str) -> str | None:
    path = _inside(root, relative)
    if not path.exists():
        return None
    if not path.is_file():
        raise UpgradeRefused(f"{relative} is not a regular file")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise UpgradeRefused(f"{relative} is larger than {MAX_MANIFEST_BYTES} bytes")
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UpgradeRefused(f"{relative} is not UTF-8 text") from exc


def path_kind(root: pathlib.Path, relative: str) -> str | None:
    path = _inside(root, relative)
    if not path.exists():
        return None
    return DIRECTORY if path.is_dir() else FILE


def write_text(root: pathlib.Path, relative: str, text: str) -> None:
    path = _inside(root, relative)
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "wb") as handle:
        handle.write(text.encode("utf-8"))


def apply_edits(root: pathlib.Path, edits: Iterable[ManifestEdit]) -> None:
    for edit in edits:
        current = read_text(root, edit.path)
        if current != edit.before:
            raise UpgradeRefused(
                f"{edit.path} no longer matches the content the edit was planned on"
            )
        write_text(root, edit.path, edit.after)


def _walk(root: pathlib.Path) -> Iterator[str]:
    seen = 0
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in SKIP_DIRS and not (pathlib.Path(directory) / d).is_symlink()
        )
        for name in sorted(filenames):
            seen += 1
            if seen > MAX_SEARCH_FILES:
                return
            path = pathlib.Path(directory) / name
            if path.is_symlink():
                continue
            yield path.relative_to(root).as_posix()


def _parent(relative: str) -> str:
    parent = pathlib.PurePosixPath(relative).parent.as_posix()
    return "." if parent in ("", ".") else parent


def _is_manifest(ecosystem: str, name: str) -> bool:
    if ecosystem == NPM:
        return name == NPM_MANIFEST
    if ecosystem == PYPI:
        return name == PYPROJECT or bool(_REQUIREMENTS_FILE.match(name))
    return name == GO_MOD


def plan_upgrade(root: pathlib.Path, upgrade: Upgrade, *, hint: str | None = None) -> EditPlan:
    ecosystem = upgrade.ecosystem.lower()
    if ecosystem not in SUPPORTED_ECOSYSTEMS:
        raise UpgradeRefused(f"the patch workspace does not edit {ecosystem} manifests yet")
    if ecosystem == GOLANG and upgrade.package == "stdlib":
        raise UpgradeRefused(
            "a Go standard library fix needs a toolchain upgrade, not a go.mod edit"
        )

    declaring: dict[str, list[str]] = {}
    for relative in _walk(root):
        name = pathlib.PurePosixPath(relative).name
        if not _is_manifest(ecosystem, name):
            continue
        try:
            text = read_text(root, relative)
        except UpgradeRefused:
            continue
        if text is not None and _declares(ecosystem, name, text, upgrade.package):
            declaring.setdefault(_parent(relative), []).append(relative)

    if not declaring:
        raise UpgradeRefused(
            f"no {ecosystem} manifest in the repository declares {upgrade.package} directly"
        )
    hinted = _parent(hint.lstrip("/")) if hint else None
    if hinted in declaring:
        project_dir = hinted
    elif len(declaring) == 1:
        project_dir = next(iter(declaring))
    else:
        raise UpgradeRefused(
            f"{upgrade.package} is declared in {len(declaring)} project directories "
            f"({', '.join(sorted(declaring))}); choosing one is not deterministic"
        )

    builder = {NPM: _plan_npm, PYPI: _plan_python, GOLANG: _plan_go}[ecosystem]
    return builder(root, project_dir, sorted(declaring[project_dir]), upgrade)


def _declares(ecosystem: str, name: str, text: str, package: str) -> bool:
    try:
        if ecosystem == NPM:
            data = json.loads(text)
            return isinstance(data, dict) and any(
                isinstance(data.get(s), dict) and package in data[s] for s in NPM_SECTIONS
            )
        if ecosystem == PYPI:
            if name == PYPROJECT:
                return bool(_pyproject_requirements(tomllib.loads(text), package))
            return any(_requirement_matches(line, package) for line in text.splitlines())
        return any(module == package for module, _ in _go_requirements(text))
    except (ValueError, tomllib.TOMLDecodeError):
        return False


def _present(root: pathlib.Path, project_dir: str, names: Iterable[str]) -> list[str]:
    found = []
    for name in names:
        relative = _join(project_dir, name)
        path = _inside(root, relative)
        if path.exists() or path.is_symlink():
            found.append(relative)
    return found


def _plan_npm(
    root: pathlib.Path, project_dir: str, manifests: list[str], upgrade: Upgrade
) -> EditPlan:
    foreign = _present(root, project_dir, NPM_FOREIGN_LOCKS)
    if foreign:
        raise UpgradeRefused(
            f"{', '.join(foreign)} is not an npm lockfile; only npm projects are upgraded"
        )
    relative = _join(project_dir, NPM_MANIFEST)
    before = read_text(root, relative) or ""
    after = npm_edit(before, upgrade)
    return EditPlan(
        upgrade=upgrade,
        project_dir=project_dir,
        edits=(ManifestEdit(path=relative, before=before, after=after),),
        lockfiles=tuple(_present(root, project_dir, NPM_LOCKS)),
    )


def npm_edit(text: str, upgrade: Upgrade) -> str:
    package, target = upgrade.package, upgrade.to_version
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UpgradeRefused(f"package.json is not valid JSON: {exc}") from exc
    sections = [s for s in NPM_SECTIONS if isinstance(data.get(s), dict) and package in data[s]]
    if not sections:
        raise UpgradeRefused(f"package.json does not declare {package}")
    expected = json.loads(text)
    after = text
    for section in sections:
        spec = data[section][package]
        match = _NPM_SPEC.match(spec.strip()) if isinstance(spec, str) else None
        if match is None:
            raise UpgradeRefused(
                f"{package} is declared as {spec!r} in {section}; only exact, ^, ~ and >= "
                "versions are rewritten"
            )
        op = "" if upgrade.exact or match["op"] in (None, "v") else match["op"]
        replacement = f"{op}{target}"
        expected[section][package] = replacement
        pattern = re.compile(rf'("{re.escape(package)}"\s*:\s*)"{re.escape(spec)}"')
        after = pattern.sub(lambda m, r=replacement: f'{m.group(1)}"{r}"', after)
    try:
        parsed = json.loads(after)
    except ValueError as exc:
        raise UpgradeRefused("the package.json edit did not produce valid JSON") from exc
    if parsed != expected:
        raise UpgradeRefused(
            f"{package} appears elsewhere in package.json with the same version; "
            "the edit would not be limited to its declarations"
        )
    if after == text:
        raise UpgradeRefused(f"package.json already declares {package} {target}")
    return after


def npm_declared_specs(text: str, package: str) -> dict[str, str]:
    data = json.loads(text)
    return {
        section: data[section][package]
        for section in NPM_SECTIONS
        if isinstance(data.get(section), dict) and package in data[section]
    }


def npm_lock_version(text: str, package: str) -> str | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    packages = data.get("packages")
    if isinstance(packages, dict):
        entry = packages.get(f"node_modules/{package}")
        if isinstance(entry, dict):
            return entry.get("version")
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        entry = dependencies.get(package)
        if isinstance(entry, dict):
            return entry.get("version")
    return None


def npm_test_script(text: str) -> str | None:
    try:
        scripts = json.loads(text).get("scripts") or {}
    except (ValueError, AttributeError):
        return None
    script = scripts.get("test") if isinstance(scripts, dict) else None
    if not isinstance(script, str) or not script.strip() or script.strip() == NPM_PLACEHOLDER_TEST:
        return None
    return script


def _requirement_matches(line: str, package: str) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", "-")):
        return False
    match = _REQUIREMENT.match(line.rstrip("\r\n").rstrip("\\").rstrip())
    return bool(match) and normalise_name(PYPI, match["name"]) == normalise_name(PYPI, package)


def rewrite_specifier(spec: str, target: str, *, exact: bool = False) -> str:
    if exact:
        return f"=={target}"
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    if not clauses:
        return f">={target}"
    rewritten = []
    for clause in clauses:
        match = _CLAUSE.match(clause)
        if match is None or "*" in match["version"]:
            raise UpgradeRefused(f"the version clause {clause!r} is not rewritten automatically")
        op = match["op"]
        if op in ("==", "==="):
            rewritten.append(f"=={target}")
        elif op in (">=", ">"):
            rewritten.append(f">={target}")
        elif op == "~=":
            rewritten.append(f"~={target}")
        else:
            rewritten.append(clause)
    return (", " if ", " in spec else ",").join(rewritten)


def rewrite_requirement(requirement: str, upgrade: Upgrade) -> str:
    if "@" in requirement.split(";", 1)[0] or "://" in requirement:
        raise UpgradeRefused(f"{upgrade.package} is installed from a direct reference")
    match = _REQUIREMENT.match(requirement)
    if match is None:
        raise UpgradeRefused(f"cannot parse the requirement {requirement!r}")
    spec = match["spec"].strip()
    new_spec = rewrite_specifier(spec, upgrade.to_version, exact=upgrade.exact)
    gap = match["gap"] if spec else ""
    return f"{match['lead']}{match['name']}{match['extras'] or ''}{gap}{new_spec}{match['tail']}"


def requirements_edit(text: str, upgrade: Upgrade, *, path: str) -> str:
    lines = text.splitlines(keepends=True)
    out = []
    changed = False
    for line in lines:
        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        if not _requirement_matches(body, upgrade.package):
            out.append(line)
            continue
        if body.rstrip().endswith("\\") or "--hash" in body:
            raise UpgradeRefused(
                f"{path} pins {upgrade.package} with hashes; regenerating them needs a lock tool"
            )
        new = rewrite_requirement(body, upgrade)
        changed = changed or new != body
        out.append(new + ending)
    if not changed:
        raise UpgradeRefused(f"{path} already allows only {upgrade.package} {upgrade.to_version}")
    return "".join(out)


def _pyproject_requirements(
    data: dict[str, Any], package: str
) -> list[tuple[tuple[str, ...], str]]:
    found: list[tuple[tuple[str, ...], str]] = []
    project = data.get("project") or {}
    groups: list[tuple[tuple[str, ...], Any]] = [
        (("project", "dependencies"), project.get("dependencies"))
    ]
    for extra, values in sorted((project.get("optional-dependencies") or {}).items()):
        groups.append((("project", "optional-dependencies", extra), values))
    for group, values in sorted((data.get("dependency-groups") or {}).items()):
        groups.append((("dependency-groups", group), values))
    for location, values in groups:
        if not isinstance(values, list):
            continue
        for value in values:
            if isinstance(value, str) and _requirement_matches(value, package):
                found.append((location, value))
    return found


def _locate(data: dict[str, Any], location: tuple[str, ...]) -> list[Any]:
    node: Any = data
    for key in location:
        node = node[key]
    return node


def pyproject_edit(text: str, upgrade: Upgrade, *, path: str) -> str:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UpgradeRefused(f"{path} is not valid TOML: {exc}") from exc
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for table in ("dependencies", "dev-dependencies"):
        if any(
            normalise_name(PYPI, k) == normalise_name(PYPI, upgrade.package)
            for k in (poetry.get(table) or {})
        ):
            raise UpgradeRefused(
                f"{path} declares {upgrade.package} through Poetry, which is not edited"
            )
    found = _pyproject_requirements(data, upgrade.package)
    if not found:
        raise UpgradeRefused(f"{path} does not declare {upgrade.package}")
    expected = tomllib.loads(text)
    after = text
    for location, value in found:
        new = rewrite_requirement(value, upgrade)
        values = _locate(expected, location)
        values[values.index(value)] = new
        for quote in ('"', "'"):
            after = after.replace(f"{quote}{value}{quote}", f"{quote}{new}{quote}")
    try:
        parsed = tomllib.loads(after)
    except tomllib.TOMLDecodeError as exc:
        raise UpgradeRefused(f"the {path} edit did not produce valid TOML") from exc
    if parsed != expected:
        raise UpgradeRefused(
            f"the requirement for {upgrade.package} appears elsewhere in {path}; "
            "the edit would not be limited to its declarations"
        )
    if after == text:
        raise UpgradeRefused(f"{path} already allows only {upgrade.package} {upgrade.to_version}")
    return after


def _plan_python(
    root: pathlib.Path, project_dir: str, manifests: list[str], upgrade: Upgrade
) -> EditPlan:
    locks = _present(root, project_dir, PYTHON_LOCKS)
    if locks:
        raise UpgradeRefused(
            f"{', '.join(locks)} would need regenerating with its own tool, which the workspace "
            "does not run yet"
        )
    edits = []
    for relative in manifests:
        before = read_text(root, relative) or ""
        if relative.endswith(PYPROJECT):
            after = pyproject_edit(before, upgrade, path=relative)
        else:
            after = requirements_edit(before, upgrade, path=relative)
        edits.append(ManifestEdit(path=relative, before=before, after=after))
    return EditPlan(upgrade=upgrade, project_dir=project_dir, edits=tuple(edits))


def python_install_arguments(root: pathlib.Path, plan: EditPlan) -> list[str]:
    arguments: list[str] = []
    requirement_files = [e.path for e in plan.edits if not e.path.endswith(PYPROJECT)]
    for name in PYTHON_TEST_REQUIREMENTS:
        relative = _join(plan.project_dir, name)
        if relative not in requirement_files and read_text(root, relative) is not None:
            requirement_files.append(relative)
    for relative in requirement_files:
        arguments += ["-r", _relative_to_project(relative, plan.project_dir)]
    pyproject = _join(plan.project_dir, PYPROJECT)
    text = read_text(root, pyproject)
    if text is not None and any(e.path == pyproject for e in plan.edits):
        extras = sorted(
            set((tomllib.loads(text).get("project") or {}).get("optional-dependencies") or {})
            & set(PYTHON_TEST_EXTRAS)
        )
        arguments.append(f".[{','.join(extras)}]" if extras else ".")
    return arguments


def _relative_to_project(relative: str, project_dir: str) -> str:
    if project_dir in ("", "."):
        return relative
    return relative[len(project_dir) + 1 :]


def go_version(version: str) -> str:
    return version if version.startswith("v") else f"v{version}"


def _go_directives(text: str) -> Iterator[tuple[int, str, list[str]]]:
    """Each go.mod directive as (line index, verb, arguments), inline or inside a block."""
    block: str | None = None
    for index, line in enumerate(text.splitlines()):
        tokens = [t.strip('"`') for t in _GO_TOKEN.findall(line) if not t.startswith("//")]
        if not tokens:
            continue
        if block is not None:
            if tokens[0] == ")":
                block = None
            else:
                yield index, block, tokens
        elif tokens[1:] == ["("]:
            block = tokens[0]
        else:
            yield index, tokens[0], tokens[1:]


def _go_requirements(text: str) -> Iterator[tuple[str, str]]:
    for _, verb, arguments in _go_directives(text):
        if verb == "require" and len(arguments) == 2:
            yield arguments[0], arguments[1]


def _go_override(text: str, module: str, version: str) -> str | None:
    """Why requiring `version` of the module does not decide what is built, or None.

    A replacement limited to one version counts too: go.mod alone does not say which version the
    build selects.
    """
    for _, verb, arguments in _go_directives(text):
        if verb == "replace" and module in arguments:
            return f"replaces {module}; the replacement decides its version"
        if verb == "exclude" and arguments == [module, go_version(version)]:
            return f"excludes {module} {go_version(version)}; Go ignores a requirement on it"
    return None


def _go_syntax_problem(text: str) -> str | None:
    """What keeps a go.mod or go.work from being read with certainty, or None."""
    in_block = False
    for number, line in enumerate(text.splitlines(), start=1):
        tokens = [t for t in _GO_TOKEN.findall(line) if not t.startswith("//")]
        if _GO_TOKEN.sub("", line).strip() or any(t[0] == '"' and "\\" in t for t in tokens):
            return f"line {number} is not understood"
        if in_block:
            in_block = tokens[:1] != [")"]
        else:
            in_block = tokens[1:] == ["("]
    return "a block is not closed" if in_block else None


def _go_work_uses(text: str, package: str) -> list[str]:
    """The directories a go.work uses; refuses one that replaces the package or is malformed."""
    problem = _go_syntax_problem(text)
    if problem:
        raise UpgradeRefused(f"cannot be read ({problem})")
    uses = []
    for index, verb, arguments in _go_directives(text):
        if verb == "use" and len(arguments) == 1:
            uses.append(arguments[0])
        elif verb == "replace" and re.fullmatch(
            r"\S+( v\S+)? => \S+( v\S+)?", " ".join(a.replace(" ", "_") for a in arguments)
        ):
            if package in arguments:
                raise UpgradeRefused(f"replaces {package}; the replacement decides its version")
        elif verb not in ("go", "toolchain", "godebug"):
            raise UpgradeRefused(f"cannot be read (line {index + 1} is not understood)")
    return uses


def go_build_problem(
    path: str,
    text: str,
    upgrade: Upgrade,
    read: Callable[[str], str | None],
    kind: Callable[[str], str | None],
) -> str | None:
    """Why the go.mod at `path` does not settle which copy of the package Go builds, or None.

    Go works in workspace mode whenever a go.work lies in the project directory or above it. Its
    replacements, and the replacements, exclusions and requirements of every module it uses, then
    decide the build. A vendor directory of the project or of the workspace is built instead of
    the module go.mod requires. `read` returns a file of the same commit and `kind` says whether a
    path in it is a DIRECTORY, a FILE or a LINK; neither is asked for a path outside the
    repository, and both return None only for a path that does not exist.
    """
    package = upgrade.package
    versions = [version for module, version in _go_requirements(text) if module == package]
    selected = versions or [go_version(upgrade.to_version)]
    for version in selected:
        override = _go_override(text, package, version)
        if override:
            return f"{path} {override}"

    project = directory = _parent(path)
    vendored = _join(project, GO_VENDORED)
    try:
        listed = (
            None if _go_before(text, GO_VENDORS_SINCE) else _go_vendor_list(vendored, read, kind)
        )
    except UpgradeRefused as exc:
        return str(exc)
    # Outside a workspace, Go ignores a vendor directory that was made for one.
    if listed is not None and not _go_vendors_a_workspace(listed):
        problem = _go_vendor_problem(listed, upgrade, versions, {project: text})
        if problem:
            return f"{vendored} {problem}"

    while (work := read(_join(directory, GO_WORK))) is None:
        if directory == ".":
            return None
        directory = _parent(directory)
    work_path = _join(directory, GO_WORK)
    try:
        uses = _go_work_uses(work, package)
    except UpgradeRefused as exc:
        return f"{work_path} {exc}"
    if len(uses) > MAX_GO_WORK_MODULES:
        return f"{work_path} uses more than {MAX_GO_WORK_MODULES} modules"

    members = set()
    for use in uses:
        member = posixpath.normpath(posixpath.join(directory, use))
        if use.startswith("/") or "\\" in use or member.split("/")[0] == "..":
            return f"{work_path} uses {use}, which is outside the repository"
        members.add(member)
    if project not in members:
        return f"{work_path} does not use {project}, so Go does not build that project with it"
    modules = {project: text}
    for member in sorted(members - {project}):
        found = read(_join(member, GO_MOD))
        problem = _go_member_problem(_join(member, GO_MOD), found, package, versions, selected)
        if problem or found is None:
            return f"{work_path} uses {member}: {problem}"
        modules[member] = found

    vendored = _join(directory, GO_VENDORED)
    try:
        listed = _go_vendor_list(vendored, read, kind)
    except UpgradeRefused as exc:
        return str(exc)
    # Go ignores a vendor directory without a list or made for a single module here, but not
    # because of the version in go.work: toolchains since 1.22 use a workspace's vendor directory
    # below `go 1.22` too.
    if listed is not None and _go_vendors_a_workspace(listed):
        problem = _go_vendor_problem(listed, upgrade, versions, modules, (directory, work))
        if problem:
            return f"{vendored} {problem}"
    return None


def _go_vendor_list(
    path: str, read: Callable[[str], str | None], kind: Callable[[str], str | None]
) -> str | None:
    """The vendor/modules.txt at `path`, or None when there is no vendor directory.

    Go treats a vendor directory without the file as one that lists nothing, so it reads as empty.
    """
    listed = read(path)
    if listed is not None:
        return listed
    vendor = _parent(path)
    found = kind(vendor)
    if found == LINK:
        raise UpgradeRefused(f"{vendor} is a link, so what Go builds from it cannot be checked")
    return "" if found == DIRECTORY else None


def _go_before(text: str, minor: int) -> bool:
    """Whether a go.mod names a Go version before 1.`minor`; without one, Go acts like a later."""
    named = [args[0] for _, verb, args in _go_directives(text) if verb == "go" and args]
    found = [re.match(r"1\.(\d+)", version) for version in named]
    return bool(found) and all(match and int(match[1]) < minor for match in found)


def _go_vendors_a_workspace(text: str) -> bool:
    header = text.partition("\n")[0]
    return header.startswith("## ") and "workspace" in [e.strip() for e in header[3:].split(";")]


_GoModule = tuple[str, str]
"""A module path and version; no version stands for all of them, or for a local directory."""


@dataclass(frozen=True)
class _Vendored:
    explicit: frozenset[_GoModule]
    replaced: dict[_GoModule, _GoModule]
    listed: dict[str, list[str]]
    held: dict[str, list[str]]
    """The versions of each module that the directory holds packages of."""


def _go_vendored(text: str) -> _Vendored:
    """Read a vendor/modules.txt as Go does, but refuse any line Go would skip over."""
    explicit: set[_GoModule] = set()
    replaced: dict[_GoModule, _GoModule] = {}
    listed: dict[str, list[str]] = {}
    held: dict[str, list[str]] = {}
    module: _GoModule | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        words = line.split()
        if line.startswith("## "):
            if module and "explicit" in [entry.strip() for entry in line[3:].split(";")]:
                explicit.add(module)
            continue
        if not words:
            continue
        if len(words) == 1 and words[0][0] != "#":
            path, version = module or ("", "")
            if version and version not in held.setdefault(path, []):
                held[path].append(version)
            continue
        old, arrow, new = " ".join(words[1:]).partition(" => ")
        sides = [old.split(), new.split()] if arrow else [old.split()]
        if (
            not line.startswith("# ")
            or any(len(side) not in (1, 2) for side in sides)
            or any(len(side) == 2 and not _GO_VERSION.fullmatch(side[1]) for side in sides)
            or (not arrow and len(sides[0]) != 2)
        ):
            raise UpgradeRefused(f"cannot be read (line {number} is not understood)")
        module = _go_module(sides[0])
        if module[1]:
            listed.setdefault(module[0], []).append(module[1])
        if arrow:
            replaced[module] = _go_module(sides[1])
    return _Vendored(frozenset(explicit), replaced, listed, held)


def _go_module(words: list[str]) -> _GoModule:
    return words[0], words[1] if len(words) == 2 else ""


def _go_replacements(text: str, moved: Callable[[str], str]) -> dict[_GoModule, _GoModule]:
    found: dict[_GoModule, _GoModule] = {}
    for _, verb, arguments in _go_directives(text):
        if verb != "replace":
            continue
        arrow = arguments.index("=>") if "=>" in arguments else 0
        old, new = arguments[:arrow], arguments[arrow + 1 :]
        if len(old) not in (1, 2) or len(new) not in (1, 2):
            raise UpgradeRefused("cannot be compared with a replace line that is not understood")
        target = _go_module(new) if len(new) == 2 else (moved(new[0]), "")
        if found.setdefault(_go_module(old), target) != target:
            raise UpgradeRefused(f"cannot be compared with two replacements of {old[0]}")
    return found


def _go_vendor_problem(
    text: str,
    upgrade: Upgrade,
    versions: list[str],
    modules: dict[str, str],
    workspace: tuple[str, str] | None = None,
) -> str | None:
    """Why Go would not build the upgraded package from this vendor/modules.txt, or None.

    `modules` holds the go.mod of every main module by its directory, and `workspace` the go.work
    and its directory. Go refuses to build when any requirement or replacement in them differs
    from the list, also of an unrelated module. A list that agrees shows what the vendor directory
    claims to hold, not that its source files match.
    """
    try:
        vendored = _go_vendored(text)
        problem = _go_vendor_mismatch(vendored, modules, workspace)
    except UpgradeRefused as exc:
        return str(exc)
    if problem:
        return f"{problem}, so Go refuses to build from it"

    package, target = upgrade.package, go_version(upgrade.to_version)
    # A pin usually goes back to an earlier version, so a later one is no better than an older one.
    accepted = versions or ([target] if upgrade.exact else [])
    for version in vendored.held.get(package, []):
        if accepted and version not in accepted:
            wanted = " or ".join(accepted)
        elif not upgrade.exact and _go_older(version, target):
            wanted = f"{target} or later"
        else:
            continue
        return f"holds {package} {version}, not {wanted}; Go builds the vendored copy"
    return None


def _go_older(version: str, than: str) -> bool:
    try:
        return compare(GOLANG, version.lstrip("v"), than.lstrip("v")) < 0
    except UncomparableVersions:
        return True


def _go_vendor_mismatch(
    vendored: _Vendored, modules: dict[str, str], workspace: tuple[str, str] | None
) -> str | None:
    """The first difference that Go's own vendor consistency check reports, or None."""
    required: set[_GoModule] = set()
    names: set[str] = set()
    for directory, text in modules.items():
        path = _join(directory, GO_MOD)
        problem = _go_syntax_problem(text)
        if problem:
            raise UpgradeRefused(f"cannot be compared with {path} ({problem})")
        names |= {args[0] for _, verb, args in _go_directives(text) if verb == "module" and args}
        for module in _go_requirements(text):
            required.add(module)
            if module in vendored.explicit:
                continue
            name, version = module
            others = vendored.listed.get(name, [])
            if version in others:
                return f"lists {name} {version} without marking it explicit; {path} requires it"
            if others:
                return f"lists {name} {', '.join(others)}, not {version}; {path} requires that one"
            return f"does not list {name} {version}, which {path} requires"
    # Since Go 1.17 the go.mod of a single module names everything it builds, indirect or not.
    complete = workspace is None and not any(
        _go_before(text, GO_REQUIRES_ALL_SINCE) for text in modules.values()
    )
    for name, version in ((name, v) for name, held in vendored.held.items() for v in held):
        if (name, version) in required:
            continue
        if complete or (name, version) in vendored.explicit:
            return f"holds {name} {version}, which no go.mod requires"

    def moved(directory: str) -> Callable[[str], str]:
        def relative(target: str) -> str:
            """A local replacement as `go work vendor` writes it: relative to the go.work."""
            if workspace is None or target.startswith("/"):
                return target
            path = posixpath.relpath(posixpath.join(directory, target), workspace[0])
            return path if path.split("/")[0] in (".", "..") else f"./{path}"

        return relative

    first = _go_replacements(workspace[1], str) if workspace else {}
    others = [_go_replacements(text, moved(directory)) for directory, text in modules.items()]

    def replacement(module: _GoModule) -> _GoModule | None:
        name, version = module
        if name in names and not version:
            return None
        found = {
            table.get(module) or table[(name, "")]
            for table in ([first] if first.keys() & {module, (name, "")} else others)
            if module in table or (name, "") in table
        }
        if len(found) > 1:
            raise UpgradeRefused(f"cannot be compared with two replacements of {name}")
        return next(iter(found), None)

    for module in sorted({*first, *(m for table in others for m in table), *vendored.replaced}):
        wanted, actual = replacement(module), vendored.replaced.get(module)
        if wanted != actual:
            name = " ".join(module).strip()
            if actual is None:
                return f"does not list {name} as replaced, but it is"
            if wanted is None:
                return f"lists {name} as replaced, but it is not"
            return f"lists {name} as replaced by another target"
    return None


def _go_member_problem(
    path: str, text: str | None, package: str, versions: list[str], selected: list[str]
) -> str | None:
    if text is None:
        return f"{path} is missing"
    problem = _go_syntax_problem(text)
    if problem:
        return f"{path} cannot be read ({problem})"
    if any(verb == "module" and args == [package] for _, verb, args in _go_directives(text)):
        return f"{path} is a local copy of {package}, which Go builds whatever is required"
    for version in selected:
        override = _go_override(text, package, version)
        if override:
            return f"{path} {override}"
    for module, required in _go_requirements(text):
        if module != package:
            continue
        for version in versions:
            try:
                higher = compare(GOLANG, required.lstrip("v"), version.lstrip("v")) > 0
            except UncomparableVersions:
                higher = True
            if higher:
                return f"{path} requires {package} {required}, which Go selects over {version}"
    return None


def go_requirements(text: str) -> dict[str, str]:
    return dict(_go_requirements(text))


def go_mod_edit(text: str, upgrade: Upgrade, *, path: str) -> str:
    module, target = upgrade.package, go_version(upgrade.to_version)
    override = _go_override(text, module, target)
    if override:
        raise UpgradeRefused(f"{path} {override}")
    required = {
        index
        for index, verb, arguments in _go_directives(text)
        if verb == "require" and arguments[:1] == [module]
    }
    out = []
    edited = 0
    for index, line in enumerate(text.splitlines(keepends=True)):
        body = line.rstrip("\r\n")
        ending = line[len(body) :]
        match = _GO_REQUIRE.match(body) if index in required else None
        if match and match["module"] == module:
            body = f"{match['lead']}{module}{match['gap']}{target}{match['tail']}"
            edited += 1
        out.append(body + ending)
    if edited != 1:
        raise UpgradeRefused(f"{path} requires {module} {edited} times; expected exactly once")
    after = "".join(out)
    if after == text:
        raise UpgradeRefused(f"{path} already requires {module} {target}")
    return after


def go_sum_has(text: str, module: str, version: str) -> bool:
    prefix = f"{module} {go_version(version)} "
    return any(line.startswith(prefix) for line in text.splitlines())


def _plan_go(
    root: pathlib.Path, project_dir: str, manifests: list[str], upgrade: Upgrade
) -> EditPlan:
    relative = _join(project_dir, GO_MOD)
    before = read_text(root, relative) or ""
    after = go_mod_edit(before, upgrade, path=relative)

    problem = go_build_problem(
        relative, after, upgrade, partial(read_text, root), partial(path_kind, root)
    )
    if problem:
        raise UpgradeRefused(problem)
    return EditPlan(
        upgrade=upgrade,
        project_dir=project_dir,
        edits=(ManifestEdit(path=relative, before=before, after=after),),
        lockfiles=(_join(project_dir, GO_SUM),),
    )


def same_manifest(relative: str, actual: str, planned: str) -> bool:
    name = pathlib.PurePosixPath(relative).name
    try:
        if name == NPM_MANIFEST:
            return json.loads(actual) == json.loads(planned)
        if name == PYPROJECT:
            return tomllib.loads(actual) == tomllib.loads(planned)
        if name == GO_MOD:
            return _go_semantics(actual) == _go_semantics(planned)
    except (ValueError, tomllib.TOMLDecodeError):
        return False
    return actual.splitlines() == planned.splitlines()


def declared_floors(relative: str, text: str, upgrade: Upgrade) -> list[str | None]:
    """The lowest version each declaration of the package allows; None where it cannot be told."""
    name, package = pathlib.PurePosixPath(relative).name, upgrade.package
    try:
        if name in NPM_LOCKS:
            locked = npm_lock_version(text, package)
            return [locked] if locked else []
        if name == NPM_MANIFEST:
            found = [
                _NPM_SPEC.match(spec.strip()) if isinstance(spec, str) else None
                for spec in npm_declared_specs(text, package).values()
            ]
            return [match["version"] if match else None for match in found]
        if name == GO_MOD:
            return [
                None if _go_override(text, package, version) else version.removeprefix("v")
                for module, version in _go_requirements(text)
                if module == package
            ]
        if name == PYPROJECT:
            requirements = [r for _, r in _pyproject_requirements(tomllib.loads(text), package)]
        else:
            requirements = [r for r in text.splitlines() if _requirement_matches(r, package)]
        return [_requirement_floor(requirement) for requirement in requirements]
    except (ValueError, TypeError, AttributeError):
        return [None]


def _requirement_floor(requirement: str) -> str | None:
    match = _REQUIREMENT.match(requirement.rstrip("\\ "))
    for clause in (match["spec"] if match else "").strip().strip("()").split(","):
        parsed = _CLAUSE.match(clause.strip())
        if parsed and parsed["op"] in ("==", "===", "~=", ">=") and "*" not in parsed["version"]:
            return parsed["version"]
    return None


def _go_semantics(text: str) -> list[str]:
    return [" ".join(line.split()) for line in text.splitlines() if line.strip()]
