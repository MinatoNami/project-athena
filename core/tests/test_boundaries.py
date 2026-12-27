from __future__ import annotations

import ast
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
CORE_PACKAGE = REPO / "core" / "athena"
INVESTIGATION = CORE_PACKAGE / "investigation"
REMEDIATION = CORE_PACKAGE / "remediation"
EXECUTOR_PACKAGE = REPO / "executor" / "athena_executor"
EXECUTOR_ACTIONS = EXECUTOR_PACKAGE / "actions"

SHELL_ALLOWED_ACTION_MODULES: frozenset[str] = frozenset()

SHELL_MODULES = {"subprocess", "pty", "pexpect", "sh", "plumbum", "asyncio.subprocess"}
ASYNCIO_SHELL_CALLS = {"create_subprocess_exec", "create_subprocess_shell"}

FORBIDDEN = [
    (EXECUTOR_PACKAGE, "athena", "the executor must not import core"),
    (REPO / "executor", "athena.llm", "the executor must not be able to reach the AI layer"),
    (REPO / "executor", "athena.investigation", "the executor must not reason"),
    (INVESTIGATION, "athena.execution", "investigation must not execute"),
    (INVESTIGATION, "athena.executor", "investigation must not execute"),
    (EXECUTOR_ACTIONS, "athena", "executor actions must not import core"),
]

APPLY_PATH_NAME_MARKERS = ("approv", "remediat")
APPLY_PATH_FORBIDDEN = ("athena.llm", "athena.investigation")


def _module_name(py: pathlib.Path) -> str:
    parts = [py.stem] if py.name != "__init__.py" else []
    folder = py.parent
    while (folder / "__init__.py").exists():
        parts.insert(0, folder.name)
        folder = folder.parent
    return ".".join(parts)


def _package_of(py: pathlib.Path) -> str:
    name = _module_name(py)
    return name if py.name == "__init__.py" else name.rpartition(".")[0]


def _resolve_from(py: pathlib.Path, node: ast.ImportFrom) -> str | None:
    if node.level == 0:
        return node.module
    package = _package_of(py).split(".") if _package_of(py) else []
    if node.level - 1 > len(package):
        return None
    base = package[: len(package) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])]) or None


def _imports_of(py: pathlib.Path) -> set[str]:
    modules: set[str] = set()
    tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = _resolve_from(py, node)
            if module:
                modules.add(module)
                modules.update(f"{module}.{a.name}" for a in node.names if a.name != "*")
        elif _is_dynamic_import(node):
            modules.add(node.args[0].value)
    return modules


def _python_files(path: pathlib.Path) -> list[pathlib.Path]:
    return [path] if path.is_file() else sorted(path.rglob("*.py"))


def _imported_modules(path: pathlib.Path) -> set[str]:
    modules: set[str] = set()
    for py in _python_files(path):
        modules |= _imports_of(py)
    return modules


def _core_file(module: str) -> pathlib.Path | None:
    parts = module.split(".")
    if parts[0] != "athena":
        return None
    candidate = CORE_PACKAGE.parent.joinpath(*parts)
    if (candidate / "__init__.py").exists():
        return candidate / "__init__.py"
    if candidate.with_suffix(".py").exists():
        return candidate.with_suffix(".py")
    return None


def _with_parent_packages(module: str) -> list[str]:
    parts = module.split(".")
    return [".".join(parts[:n]) for n in range(1, len(parts) + 1)]


def _transitive_core_imports(roots: list[pathlib.Path]) -> dict[str, str]:
    reached: dict[str, str] = {}
    pending: list[tuple[str, str]] = []
    for root in roots:
        for py in _python_files(root):
            pending.append((_module_name(py), _module_name(py)))
    while pending:
        module, via = pending.pop()
        for name in _with_parent_packages(module):
            if name in reached or _core_file(name) is None:
                continue
            reached[name] = via
            pending.extend((imported, name) for imported in _imports_of(_core_file(name)))
    return reached


def _apply_path_roots() -> list[pathlib.Path]:
    return sorted(
        path
        for path in CORE_PACKAGE.rglob("*")
        if (path.suffix == ".py" or (path / "__init__.py").exists())
        and "__pycache__" not in path.parts
        and any(marker in path.stem.lower() for marker in APPLY_PATH_NAME_MARKERS)
    )


def _is_dynamic_import(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call) or not node.args:
        return False
    first = node.args[0]
    if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
        return False
    func = node.func
    return (isinstance(func, ast.Name) and func.id == "__import__") or (
        isinstance(func, ast.Attribute) and func.attr == "import_module"
    )


def _is_os_exec(name: str) -> bool:
    return name in {"system", "popen", "fork", "forkpty"} or name.startswith(
        ("exec", "spawn", "posix_spawn")
    )


def _shell_reach(source: str) -> set[str]:
    tree = ast.parse(source)
    found: set[str] = set()
    aliases = {"os": "os", "asyncio": "asyncio"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in SHELL_MODULES or alias.name.split(".")[0] in SHELL_MODULES:
                    found.add(alias.name)
                if alias.name in ("os", "asyncio"):
                    aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module in SHELL_MODULES or node.module.split(".")[0] in SHELL_MODULES:
                found.add(node.module)
            for alias in node.names:
                if node.module == "os" and _is_os_exec(alias.name):
                    found.add(f"os.{alias.name}")
                if node.module == "asyncio" and alias.name in ASYNCIO_SHELL_CALLS | {"subprocess"}:
                    found.add(f"asyncio.{alias.name}")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            module = aliases.get(node.value.id)
            if module == "os" and _is_os_exec(node.attr):
                found.add(f"os.{node.attr}")
            if module == "asyncio" and node.attr in ASYNCIO_SHELL_CALLS | {"subprocess"}:
                found.add(f"asyncio.{node.attr}")
        elif _is_dynamic_import(node) and node.args[0].value.split(".")[0] in SHELL_MODULES:
            found.add(node.args[0].value)
    return found


@pytest.mark.parametrize(("root", "forbidden", "why"), FORBIDDEN)
def test_forbidden_import(root: pathlib.Path, forbidden: str, why: str) -> None:
    if not root.exists():
        pytest.skip(f"{root.name} does not exist yet")
    offenders = {
        m for m in _imported_modules(root)
        if m == forbidden or m.startswith(forbidden + ".")
    }
    assert not offenders, f"{root.name} imports {offenders}: {why}"


def test_executor_declares_no_model_dependency() -> None:
    text = (REPO / "executor" / "pyproject.toml").read_text(encoding="utf-8").lower()
    for banned in ("anthropic", "openai", "litellm", "langchain", "athena-core"):
        assert banned not in text.split("[tool.")[0], f"executor must not depend on {banned}"


def _action_modules() -> dict[str, pathlib.Path]:
    return {
        ".".join(py.relative_to(EXECUTOR_PACKAGE.parent).with_suffix("").parts): py
        for py in EXECUTOR_ACTIONS.rglob("*.py")
    }


def test_executor_action_modules_exist() -> None:
    assert "athena_executor.actions.noop" in _action_modules()


@pytest.mark.parametrize("module", sorted(_action_modules()))
def test_action_modules_have_no_shell(module: str) -> None:
    if module in SHELL_ALLOWED_ACTION_MODULES:
        pytest.skip(f"{module} is allowlisted for a shell")
    source = _action_modules()[module].read_text(encoding="utf-8")
    reach = _shell_reach(source)
    assert not reach, (
        f"{module} reaches a shell through {sorted(reach)}; an action gets one only by being"
        " named in SHELL_ALLOWED_ACTION_MODULES"
    )


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess",
        "import subprocess as sp",
        "from subprocess import run",
        "import pty",
        "import os\nos.system('id')",
        "import os as o\no.popen('id')",
        "from os import execv",
        "import os\nos.posix_spawn('/bin/sh', [], {})",
        "import asyncio\nasyncio.create_subprocess_shell('id')",
        "from asyncio import create_subprocess_exec",
        "from asyncio.subprocess import PIPE",
        "import importlib\nimportlib.import_module('subprocess')",
        "__import__('subprocess')",
    ],
)
def test_shell_detector_catches_the_usual_routes(source: str) -> None:
    assert _shell_reach(source)


def test_shell_detector_allows_harmless_os_use() -> None:
    assert not _shell_reach("import os\nos.path.join('a', 'b')\nos.environ.get('X')")


def test_dynamic_imports_count_as_imports(tmp_path: pathlib.Path) -> None:
    (tmp_path / "m.py").write_text("import importlib\nimportlib.import_module('athena.llm')")
    assert "athena.llm" in _imported_modules(tmp_path)


def test_remediation_is_on_the_apply_path() -> None:
    assert REMEDIATION in _apply_path_roots()


@pytest.mark.parametrize(
    "root", _apply_path_roots(), ids=lambda p: str(p.relative_to(CORE_PACKAGE))
)
def test_apply_path_never_reaches_the_ai_layer_or_investigation(root: pathlib.Path) -> None:
    reached = _transitive_core_imports([root])
    offenders = {
        module: via
        for module, via in reached.items()
        if any(module == f or module.startswith(f + ".") for f in APPLY_PATH_FORBIDDEN)
    }
    assert not offenders, (
        f"{root.relative_to(CORE_PACKAGE)} reaches {offenders} (module: imported by); approval"
        " and remediation code must not depend on the model or on investigation"
    )


def test_relative_imports_are_resolved(tmp_path: pathlib.Path) -> None:
    package = tmp_path / "athena" / "remediation"
    package.mkdir(parents=True)
    (tmp_path / "athena" / "__init__.py").write_text("")
    (package / "__init__.py").write_text("")
    (package / "apply.py").write_text("from ..llm import gateway\nfrom . import plan\n")
    imported = _imported_modules(package / "apply.py")
    assert {"athena.llm", "athena.llm.gateway", "athena.remediation.plan"} <= imported


def test_from_package_import_submodule_counts_as_the_submodule(tmp_path: pathlib.Path) -> None:
    (tmp_path / "m.py").write_text("from athena import investigation")
    assert "athena.investigation" in _imported_modules(tmp_path)


def test_transitive_walk_follows_core_imports() -> None:
    reached = _transitive_core_imports([CORE_PACKAGE / "api" / "routers" / "findings.py"])
    assert "athena.db.models" in reached
    assert "athena" in reached


def test_transitive_walk_sees_a_reach_into_the_ai_layer() -> None:
    reached = _transitive_core_imports([CORE_PACKAGE / "workers" / "investigate.py"])
    assert "athena.investigation" in reached
    assert "athena.llm" in reached


SIGNER_PACKAGE = CORE_PACKAGE / "signer"
MANDATE_PRIVATE_KEY_NAME = re.compile(
    r"mandate[\W_]*(private|signing|secret)[\W_]*key", re.IGNORECASE
)
PRIVATE_KEY_LOADERS = frozenset(
    {
        "load_pem_private_key",
        "load_der_private_key",
        "load_ssh_private_key",
        "Ed25519PrivateKey",
        "from_private_bytes",
        "private_bytes",
        "task_signing_key",
    }
)


def _outside_the_signer() -> list[pathlib.Path]:
    return [
        py
        for py in _python_files(CORE_PACKAGE)
        if SIGNER_PACKAGE not in py.parents and "__pycache__" not in py.parts
    ]


def _private_key_loads(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Name) and node.id in PRIVATE_KEY_LOADERS:
            found.add(node.id)
        elif isinstance(node, ast.Attribute) and node.attr in PRIVATE_KEY_LOADERS:
            found.add(node.attr)
        elif isinstance(node, ast.alias) and node.name.rpartition(".")[2] in PRIVATE_KEY_LOADERS:
            found.add(node.name)
    return found


def _mandate_key_offences(source: str) -> set[str]:
    offences = {match.group(0) for match in MANDATE_PRIVATE_KEY_NAME.finditer(source)}
    if "mandate" in source.lower():
        offences |= _private_key_loads(source)
    return offences


def test_no_core_module_outside_the_signer_touches_a_mandate_private_key() -> None:
    offenders = {
        str(py.relative_to(CORE_PACKAGE)): sorted(found)
        for py in _outside_the_signer()
        if (found := _mandate_key_offences(py.read_text(encoding="utf-8")))
    }
    assert not offenders, (
        f"{offenders}: only the signer service holds the mandate private key; workers "
        "verify mandates with the pinned public key"
    )


def test_the_mandate_module_is_checked() -> None:
    assert CORE_PACKAGE / "investigation" / "mandate.py" in _outside_the_signer()


@pytest.mark.parametrize(
    "source",
    [
        "MANDATE_PRIVATE_KEY_FILE = '/run/secrets/mandate'",
        "path = settings.mandate_signing_key_file",
        "key = os.environ['ATHENA_MANDATE_SECRET_KEY']",
        "from cryptography.hazmat.primitives.serialization import load_pem_private_key\n"
        "def sign_mandate(raw): return load_pem_private_key(raw, None)",
        "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
        "mandate_key = ed25519.Ed25519PrivateKey.generate()",
        "from athena.nodes.keys import task_signing_key\nmandate = task_signing_key().sign(b'')",
    ],
)
def test_mandate_key_detector_catches_the_usual_routes(source: str) -> None:
    assert _mandate_key_offences(source)


@pytest.mark.parametrize(
    "source",
    [
        "from cryptography.hazmat.primitives.serialization import load_pem_public_key\n"
        "mandate_public_key_file = None\nkey = load_pem_public_key(b'')",
        "from cryptography.hazmat.primitives.serialization import load_pem_private_key\n"
        "node_key = load_pem_private_key(b'', None)",
    ],
)
def test_mandate_key_detector_allows_public_keys_and_unrelated_private_keys(source: str) -> None:
    assert not _mandate_key_offences(source)


SIGNER_PACKAGE = REPO / "core" / "athena_signer"
PRIVATE_KEY_MARKERS = ("grant_private_key", "mandate_private_key")
KEY_SCANNED_ROOTS = (CORE_PACKAGE, EXECUTOR_PACKAGE, REPO / "core" / "evals", SIGNER_PACKAGE)


def test_only_the_signer_references_the_private_key_paths() -> None:
    offenders = []
    for root in KEY_SCANNED_ROOTS:
        for py in _python_files(root):
            if SIGNER_PACKAGE in py.parents:
                continue
            source = py.read_text(encoding="utf-8")
            offenders.extend(
                f"{py.relative_to(REPO)}: {marker}"
                for marker in PRIVATE_KEY_MARKERS
                if marker in source
            )
    assert offenders == []
    signer_files = _python_files(SIGNER_PACKAGE)
    signer_sources = "".join(py.read_text(encoding="utf-8") for py in signer_files)
    assert all(marker in signer_sources for marker in PRIVATE_KEY_MARKERS)


def test_core_never_imports_the_signer() -> None:
    reached = {
        module
        for py in _python_files(CORE_PACKAGE)
        for module in _imports_of(py)
        if module == "athena_signer" or module.startswith("athena_signer.")
    }
    assert reached == set()


def test_only_the_signer_service_mounts_private_keys() -> None:
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8"))
    holders = {
        name: {
            secret if isinstance(secret, str) else secret.get("source")
            for secret in service.get("secrets", [])
        }
        & set(PRIVATE_KEY_MARKERS)
        for name, service in compose["services"].items()
    }
    assert {name for name, keys in holders.items() if keys} == {"signer"}
    assert holders["signer"] == set(PRIVATE_KEY_MARKERS)
    signer = compose["services"]["signer"]
    assert signer["networks"] == ["private"]
    assert signer["environment"]["ATHENA_DB_USER"] == "athena_signer"
    assert "ports" not in signer
    assert "master_key" not in signer["secrets"]


def test_each_signer_caller_holds_only_its_own_secret() -> None:
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8"))
    callers = {"signer_api_secret": "api", "signer_worker_secret": "worker"}
    holders = {
        name: {
            secret if isinstance(secret, str) else secret.get("source")
            for secret in service.get("secrets", [])
        }
        & set(callers)
        for name, service in compose["services"].items()
    }
    assert {name: keys for name, keys in holders.items() if keys} == {
        "api": {"signer_api_secret"},
        "worker": {"signer_worker_secret"},
        "signer": set(callers),
    }
    for secret, caller in callers.items():
        environment = compose["services"][caller]["environment"]
        assert environment["ATHENA_SIGNER_CALLER"] == caller
        assert environment["ATHENA_SIGNER_SECRET_FILE"] == f"/run/secrets/{secret}"


def test_the_worker_and_the_sandbox_runner_resolve_the_same_scanner_images() -> None:
    from athena.config import Settings

    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8"))
    expected = {
        f"ATHENA_{name.upper()}" for name in Settings.model_fields if name.endswith("_image")
    }
    for service in ("worker", "sandbox-runner"):
        environment = compose["services"][service]["environment"]
        images = {key: value for key, value in environment.items() if key.endswith("_IMAGE")}
        assert images == {key: f"${{{key}:-}}" for key in expected}, service


def test_only_the_bootstrap_step_holds_the_superuser_password() -> None:
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8"))
    services = compose["services"]
    holders = {
        name
        for name, service in services.items()
        if "db_password"
        in {s if isinstance(s, str) else s.get("source") for s in service.get("secrets", [])}
    }
    assert holders == {"db", "db-bootstrap"}
    migrate = services["migrate"]
    assert migrate["environment"]["ATHENA_DB_USER"] == "athena_migrate"
    password_file = migrate["environment"]["ATHENA_DB_PASSWORD_FILE"]
    assert password_file.endswith("/migrate_db_password")
    assert migrate["depends_on"]["db-bootstrap"]["condition"] == "service_completed_successfully"
    assert services["db-bootstrap"]["command"] == ["db-bootstrap"]


EXECUTOR_KEY_MARKERS = ("executor_private_key", "EXECUTOR_PRIVATE_KEY")
CORE_SEALING_MODULE = CORE_PACKAGE / "executor_credentials.py"
OPENING_CALLS = {
    "decrypt",
    "exchange_and_open",
    "from_private_bytes",
    "load_pem_private_key",
    "load_der_private_key",
    "load_ssh_private_key",
}


def test_core_never_imports_the_executor() -> None:
    reached = {
        module
        for root in (CORE_PACKAGE, SIGNER_PACKAGE)
        for py in _python_files(root)
        for module in _imports_of(py)
        if module == "athena_executor" or module.startswith("athena_executor.")
    }
    assert reached == set()


def test_only_the_executor_references_its_private_key_path() -> None:
    offenders = [
        f"{py.relative_to(REPO)}: {marker}"
        for root in (CORE_PACKAGE, REPO / "core" / "evals", SIGNER_PACKAGE)
        for py in _python_files(root)
        for marker in EXECUTOR_KEY_MARKERS
        if marker in py.read_text(encoding="utf-8")
    ]
    assert offenders == []
    executor_sources = "".join(
        py.read_text(encoding="utf-8") for py in _python_files(EXECUTOR_PACKAGE)
    )
    assert "executor_private_key" in executor_sources


def _x25519_misuse(source: str) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute):
            if node.attr in OPENING_CALLS:
                found.add(node.attr)
            if (
                isinstance(node.value, ast.Name)
                and node.value.id == "X25519PrivateKey"
                and node.attr != "generate"
            ):
                found.add(f"X25519PrivateKey.{node.attr}")
        elif isinstance(node, ast.Name) and node.id in OPENING_CALLS:
            found.add(node.id)
        elif isinstance(node, ast.ImportFrom):
            found.update(alias.name for alias in node.names if alias.name in OPENING_CALLS)
    return found


def test_core_can_seal_to_the_executor_but_has_no_code_path_to_open() -> None:
    holders = [
        py
        for root in (CORE_PACKAGE, SIGNER_PACKAGE)
        for py in _python_files(root)
        if "X25519PrivateKey" in py.read_text(encoding="utf-8")
    ]
    assert holders == [CORE_SEALING_MODULE]
    assert _x25519_misuse(CORE_SEALING_MODULE.read_text(encoding="utf-8")) == set()


@pytest.mark.parametrize(
    "source",
    [
        "aead.decrypt(nonce, data, aad)",
        "X25519PrivateKey.from_private_bytes(raw)",
        "from cryptography.hazmat.primitives.serialization import load_pem_private_key",
        "serialization.load_pem_private_key(pem, None)",
    ],
)
def test_the_opening_detector_catches_the_usual_routes(source: str) -> None:
    assert _x25519_misuse(source)


def test_only_the_executor_mounts_its_private_key() -> None:
    yaml = pytest.importorskip("yaml")
    compose = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text(encoding="utf-8"))
    holders = {
        name
        for name, service in compose["services"].items()
        for secret in service.get("secrets", [])
        if (secret if isinstance(secret, str) else secret.get("source")) == "executor_private_key"
    }
    assert holders == {"executor"}
    executor = compose["services"]["executor"]
    assert executor["networks"] == ["private", "executoregress"]
    assert "master_key" not in executor["secrets"]
    egress = compose["services"]["executor-egress"]
    assert egress["environment"]["ATHENA_DB_USER"] == "athena_executor_egress"
    assert set(egress["networks"]) == {"executoregress", "executoruplink"}
    assert compose["networks"]["executoregress"]["internal"] is True
    sharing = {
        name
        for name, service in compose["services"].items()
        if "executoregress" in service.get("networks", [])
    }
    assert sharing == {"db", "executor", "executor-egress"}
