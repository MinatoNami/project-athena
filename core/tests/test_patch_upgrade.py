from __future__ import annotations

import json
import os

import pytest

from athena.remediation.dedupe import (
    OpenPullRequest,
    candidates,
    missing_from,
    same_diff,
    title_target,
)
from athena.remediation.upgrade import (
    DIRECTORY,
    LINK,
    EditPlan,
    ManifestEdit,
    Upgrade,
    UpgradeRefused,
    declared_floors,
    go_build_problem,
    go_mod_edit,
    npm_edit,
    plan_upgrade,
    pyproject_edit,
    requirements_edit,
    rewrite_specifier,
)
from tests.forge_support import kind_in

LODASH = Upgrade("npm", "lodash", "4.17.20", "4.17.21")
REQUESTS = Upgrade("pypi", "requests", "2.31.0", "2.32.4")
XNET = Upgrade("golang", "golang.org/x/net", "0.30.0", "0.33.0")


def test_npm_edit_keeps_the_range_operator_and_formatting():
    before = (
        '{\n  "name": "app",\n  "dependencies": {\n    "lodash": "^4.17.20",\n'
        '    "lodash-es": "^4.17.20"\n  },\n  "devDependencies": {\n'
        '    "lodash": "4.17.20"\n  }\n}\n'
    )
    after = npm_edit(before, LODASH)
    assert json.loads(after)["dependencies"] == {"lodash": "^4.17.21", "lodash-es": "^4.17.20"}
    assert json.loads(after)["devDependencies"] == {"lodash": "4.17.21"}
    assert after.replace("4.17.21", "4.17.20") == before


@pytest.mark.parametrize("spec", ["*", "latest", ">=4 <5", "npm:other@1.0.0", "file:../x"])
def test_npm_edit_refuses_specs_it_cannot_rewrite_exactly(spec):
    with pytest.raises(UpgradeRefused):
        npm_edit(json.dumps({"dependencies": {"lodash": spec}}), LODASH)


def test_npm_edit_refuses_when_the_same_text_appears_outside_the_declarations():
    before = json.dumps(
        {"dependencies": {"lodash": "4.17.20"}, "overrides": {"lodash": "4.17.20"}}, indent=2
    )
    with pytest.raises(UpgradeRefused, match="elsewhere"):
        npm_edit(before, LODASH)


@pytest.mark.parametrize(
    ("spec", "rewritten"),
    [
        ("==2.31.0", "==2.32.4"),
        (">=2.0", ">=2.32.4"),
        (">=2.0,<3", ">=2.32.4,<3"),
        (">=2.0, <3", ">=2.32.4, <3"),
        ("~=2.31.0", "~=2.32.4"),
        ("", ">=2.32.4"),
    ],
)
def test_python_specifiers_raise_the_floor_to_the_fixed_version(spec, rewritten):
    assert rewrite_specifier(spec, "2.32.4") == rewritten


def test_requirements_edit_touches_only_the_matching_line():
    before = "flask==3.0.0\nRequests[socks]==2.31.0 ; python_version >= '3.8'  # pinned\nurllib3\n"
    after = requirements_edit(before, REQUESTS, path="requirements.txt")
    assert after == (
        "flask==3.0.0\nRequests[socks]==2.32.4 ; python_version >= '3.8'  # pinned\nurllib3\n"
    )


def test_requirements_with_hashes_are_refused():
    before = "requests==2.31.0 --hash=sha256:abc\n"
    with pytest.raises(UpgradeRefused, match="hashes"):
        requirements_edit(before, REQUESTS, path="requirements.txt")


def test_pyproject_edit_rewrites_dependencies_and_extras():
    before = (
        '[project]\nname = "app"\ndependencies = [\n  "requests>=2.0",\n  "flask",\n]\n\n'
        '[project.optional-dependencies]\ntest = ["requests==2.31.0", "pytest"]\n'
    )
    after = pyproject_edit(before, REQUESTS, path="pyproject.toml")
    assert '"requests>=2.32.4"' in after
    assert '"requests==2.32.4"' in after
    assert '"flask"' in after


def test_pyproject_poetry_declarations_are_refused():
    before = '[tool.poetry.dependencies]\nrequests = "^2.31"\n'
    with pytest.raises(UpgradeRefused, match="Poetry"):
        pyproject_edit(before, REQUESTS, path="pyproject.toml")


def test_go_mod_edit_rewrites_the_block_requirement():
    before = (
        "module example.com/app\n\ngo 1.27\n\nrequire (\n"
        "\tgithub.com/acme/lib v1.2.3\n\tgolang.org/x/net v0.30.0 // indirect\n)\n"
    )
    after = go_mod_edit(before, XNET, path="go.mod")
    assert "\tgolang.org/x/net v0.33.0 // indirect\n" in after
    assert "github.com/acme/lib v1.2.3" in after


def test_go_mod_edit_rewrites_a_single_line_requirement():
    before = "module m\n\nrequire golang.org/x/net v0.30.0\n"
    after = go_mod_edit(before, XNET, path="go.mod")
    assert after == "module m\n\nrequire golang.org/x/net v0.33.0\n"


def test_go_mod_replace_directive_is_refused():
    before = "module m\n\nrequire golang.org/x/net v0.30.0\n\nreplace golang.org/x/net => ../net\n"
    with pytest.raises(UpgradeRefused, match="replaces"):
        go_mod_edit(before, XNET, path="go.mod")


GO_MOD_OVERRIDES = [
    pytest.param("replace golang.org/x/net => ../net\n", id="inline"),
    pytest.param("replace (\n\tgolang.org/x/net => ./vulnerable-copy\n)\n", id="block-local"),
    pytest.param(
        "replace (\n\tgolang.org/x/net => example.com/fork/net v0.30.0\n)\n", id="block-version"
    ),
    pytest.param("replace golang.org/x/net v0.33.0 => ../net\n", id="inline-qualified"),
    pytest.param(
        "replace (\n\tgolang.org/x/net v0.33.0 => golang.org/x/net v0.30.0\n)\n",
        id="block-qualified",
    ),
    pytest.param(
        "replace ( // forks )\n\t// keep (\n\n\texample.com/a => ../a // )\n"
        "\tgolang.org/x/net => ../net // pinned\n)\n",
        id="block-comments",
    ),
    pytest.param('replace(\n\t"golang.org/x/net" => "../net"\n)\n', id="block-quoted"),
    pytest.param("exclude golang.org/x/net v0.33.0\n", id="exclude-inline"),
    pytest.param("exclude (\n\tgolang.org/x/net v0.33.0 // bad\n)\n", id="exclude-block"),
]


def _nothing(_path):
    return None


@pytest.mark.parametrize("directive", GO_MOD_OVERRIDES)
def test_a_go_mod_that_overrides_the_requirement_is_neither_planned_nor_linked(directive):
    planned = "module m\n\nrequire golang.org/x/net v0.30.0\n"
    plan = EditPlan(
        XNET, ".", (ManifestEdit("go.mod", planned, go_mod_edit(planned, XNET, path="go.mod")),)
    )
    with pytest.raises(UpgradeRefused, match="replaces|excludes"):
        go_mod_edit(planned + directive, XNET, path="go.mod")
    bumped = planned.replace("v0.30.0", "v0.33.0")
    assert missing_from(plan, {"go.mod": bumped}.get, _nothing) is None
    assert missing_from(plan, {"go.mod": bumped + directive}.get, _nothing) is not None


@pytest.mark.parametrize(
    "directive",
    [
        "replace (\n\t// golang.org/x/net => ../net\n\tgolang.org/x/net/v2 => ../net2\n)\n",
        "replace example.com/a => ../a // golang.org/x/net stays\n",
        "exclude (\n\tgolang.org/x/net v0.31.0\n)\n",
        "retract (\n\tv1.0.0 // golang.org/x/net v0.33.0\n)\n",
    ],
)
def test_go_mod_directives_about_something_else_do_not_block_the_upgrade(directive):
    before = "module m\n\n" + directive + "\nrequire golang.org/x/net v0.30.0\n"
    after = go_mod_edit(before, XNET, path="go.mod")
    assert after == before.replace("net v0.30.0", "net v0.33.0")
    assert declared_floors("go.mod", after, XNET) == ["0.33.0"]


@pytest.mark.parametrize("opening", ["require (", "require ( // direct", "require(", "require\t("])
def test_go_mod_require_blocks_are_read_however_they_open(opening):
    before = f"module m\n\n{opening}\n\t// net (\n\tgolang.org/x/net v0.30.0 // indirect\n)\n"
    assert declared_floors("go.mod", before, XNET) == ["0.30.0"]
    after = go_mod_edit(before, XNET, path="go.mod")
    assert after == before.replace("v0.30.0", "v0.33.0")


def _files(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


XNET_REPO = {
    "svc/api/go.mod": "module example.com/api\n\ngo 1.27\n\nrequire golang.org/x/net v0.30.0\n",
    "svc/lib/go.mod": "module example.com/lib\n\ngo 1.27\n",
}
USE_API = "go 1.27\n\nuse ./svc/api\n"
USE_BOTH = "go 1.27\n\nuse (\n\t./svc/api // the service\n\t./svc/lib\n)\n"
LIB = XNET_REPO["svc/lib/go.mod"]


def _workspace_result(tmp_path, files):
    """The reasons planning and dedupe each refuse this repository; None where they accept it."""
    files = {**XNET_REPO, **files}
    _files(tmp_path, files)
    before = files["svc/api/go.mod"]
    bumped = {**files, "svc/api/go.mod": before.replace("v0.30.0", "v0.33.0")}
    edit = ManifestEdit("svc/api/go.mod", before, bumped["svc/api/go.mod"])
    asked = []

    def read(path):
        asked.append(path)
        return bumped.get(path)

    def kind(path):
        assert path.endswith("vendor") and f"{path}/modules.txt" in asked
        asked.append(path)
        return kind_in(bumped, path)

    linked = missing_from(EditPlan(XNET, "svc/api", (edit,)), read, kind)
    assert not [p for p in asked if p.startswith("/") or ".." in p.split("/")]
    try:
        plan = plan_upgrade(tmp_path, XNET, hint="svc/api/go.mod")
    except UpgradeRefused as exc:
        return str(exc), linked
    assert plan.edits == (edit,)
    return None, linked


@pytest.mark.parametrize(
    ("files", "reason"),
    [
        pytest.param(
            {"go.work": USE_API + "replace golang.org/x/net => ./old\n"},
            "go.work replaces golang.org/x/net",
            id="replace",
        ),
        pytest.param(
            {"svc/go.work": "use ./api\nreplace (\n\tgolang.org/x/net => ../old // pin\n)\n"},
            "svc/go.work replaces golang.org/x/net",
            id="replace-block-in-a-middle-directory",
        ),
        pytest.param(
            {"go.work": USE_API + "replace golang.org/x/net v0.33.0 => ./old\n"},
            "go.work replaces golang.org/x/net",
            id="replace-one-version",
        ),
        pytest.param(
            {"go.work": USE_BOTH, "svc/lib/go.mod": LIB + "replace golang.org/x/net => ../old\n"},
            "svc/lib/go.mod replaces golang.org/x/net",
            id="used-module-replaces",
        ),
        pytest.param(
            {"go.work": USE_BOTH, "svc/lib/go.mod": LIB + "exclude golang.org/x/net v0.33.0\n"},
            "svc/lib/go.mod excludes golang.org/x/net v0.33.0",
            id="used-module-excludes",
        ),
        pytest.param(
            {"go.work": USE_BOTH, "svc/lib/go.mod": LIB + "require golang.org/x/net v0.35.0\n"},
            "requires golang.org/x/net v0.35.0, which Go selects over v0.33.0",
            id="used-module-requires-higher",
        ),
        pytest.param(
            {"go.work": USE_BOTH, "svc/lib/go.mod": "module golang.org/x/net\n"},
            "is a local copy of golang.org/x/net",
            id="used-module-is-the-package",
        ),
        pytest.param(
            {"go.work": "go 1.27\n\nuse ./svc/lib\n"},
            "go.work does not use svc/api",
            id="project-not-used",
        ),
        pytest.param({"go.work": "go 1.27\n"}, "does not use svc/api", id="nothing-used"),
        pytest.param(
            {"go.work": "go 1.27\nuse (\n\t./svc/api\n"}, "a block is not closed", id="unclosed"
        ),
        pytest.param(
            {"go.work": USE_API + "replace golang.org/x/net ./old\n"},
            "line 4 is not understood",
            id="replace-without-arrow",
        ),
        pytest.param(
            {"go.work": USE_API + "overlay ./x\n"}, "line 4 is not understood", id="unknown-verb"
        ),
        pytest.param(
            {"go.work": USE_API + 'use "./svc/lib\n'}, "line 4 is not understood", id="open-quote"
        ),
        pytest.param(
            {"go.work": USE_API + "use ./gone\n"}, "gone/go.mod is missing", id="missing-module"
        ),
        pytest.param(
            {"go.work": USE_BOTH, "svc/lib/go.mod": LIB + "require (\n"},
            "svc/lib/go.mod cannot be read",
            id="malformed-module",
        ),
        pytest.param(
            {"go.work": USE_API + "use ../other\n"}, "outside the repository", id="outside"
        ),
        pytest.param(
            {"go.work": USE_API + "use /srv/other\n"}, "outside the repository", id="absolute"
        ),
        pytest.param(
            {"go.work": USE_API + "".join(f"use ./m{n}\n" for n in range(100))},
            "uses more than 100 modules",
            id="too-many",
        ),
    ],
)
def test_a_go_work_that_leaves_the_build_unsettled_is_neither_planned_nor_linked(
    tmp_path, files, reason
):
    planned, linked = _workspace_result(tmp_path, files)
    assert planned and reason in planned
    assert linked == planned


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({"go.work": USE_API}, id="only-the-project"),
        pytest.param(
            {
                "go.work": USE_BOTH + "replace example.com/a v1.0.0 => ./a\n",
                "svc/lib/go.mod": LIB + "require golang.org/x/net v0.30.0\n",
            },
            id="lower-requirement-and-other-replacement",
        ),
        pytest.param(
            {
                "go.work": USE_API + "replace golang.org/x/net => ./old\n",
                "svc/api/go.work": "go 1.27\n\nuse .\n",
            },
            id="the-nearest-go-work-wins",
        ),
        pytest.param(
            {"svc/lib/go.work": "use .\nreplace golang.org/x/net => ../old\n"},
            id="a-siblings-go-work-does-not-apply",
        ),
    ],
)
def test_a_go_work_that_keeps_the_upgrade_is_planned_and_linked(tmp_path, files):
    assert _workspace_result(tmp_path, files) == (None, None)


def test_a_go_work_outside_the_repository_is_not_read(tmp_path):
    (tmp_path / "go.work").write_text("replace golang.org/x/net => ./old\n")
    assert _workspace_result(tmp_path / "repo", {}) == (None, None)


def _modules(version="v0.33.0", *, header="", net="# golang.org/x/net {}\n"):
    return header + net.format(version) + "## explicit; go 1.25.0\ngolang.org/x/net/html\n"


OTHER = "# example.com/a v1.0.0\n## explicit; go 1.20\nexample.com/a\n"
WORKSPACE = "## workspace\n"
OWN_VENDOR = "svc/api/vendor/modules.txt"
API = XNET_REPO["svc/api/go.mod"]
REQUIRE_OTHER = "require example.com/a v1.1.0\n"
LOWER = "# golang.org/x/net v0.30.0\n## explicit; go 1.25.0\n"


@pytest.mark.parametrize(
    ("files", "reason"),
    [
        pytest.param(
            {OWN_VENDOR: _modules("v0.30.0")},
            f"{OWN_VENDOR} lists golang.org/x/net v0.30.0, not v0.33.0; svc/api/go.mod requires",
            id="outdated",
        ),
        pytest.param(
            {OWN_VENDOR: _modules("v0.30.0"), "svc/api/go.mod": API.replace("1.27", "1.14")},
            "lists golang.org/x/net v0.30.0",
            id="outdated-at-the-first-version-that-vendors",
        ),
        pytest.param(
            {OWN_VENDOR: _modules("v0.30.0"), "svc/api/go.mod": API.replace("go 1.27\n", "")},
            "lists golang.org/x/net v0.30.0",
            id="outdated-without-a-go-version",
        ),
        pytest.param(
            {OWN_VENDOR: _modules("v0.30.0"), "go.work": USE_API},
            f"{OWN_VENDOR} lists golang.org/x/net v0.30.0",
            id="outdated-inside-a-workspace",
        ),
        pytest.param(
            {"vendor/modules.txt": _modules("v0.30.0", header=WORKSPACE), "go.work": USE_API},
            "vendor/modules.txt lists golang.org/x/net v0.30.0",
            id="outdated-workspace",
        ),
        pytest.param(
            {
                "vendor/modules.txt": _modules("v0.30.0", header="## go 1.21; workspace\n"),
                "go.work": USE_API.replace("1.27", "1.21"),
            },
            "vendor/modules.txt lists golang.org/x/net v0.30.0",
            id="outdated-workspace-of-an-early-go-version",
        ),
        pytest.param(
            {OWN_VENDOR: _modules(net="# golang.org/x/net {} => ../old\n")},
            "lists golang.org/x/net v0.33.0 as replaced",
            id="replaced",
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + "# golang.org/x/net => example.com/fork v0.33.0\n"},
            "lists golang.org/x/net as replaced",
            id="replaced-whatever-the-version",
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + _modules("v0.30.0")},
            "holds golang.org/x/net v0.30.0, which no go.mod requires",
            id="listed-twice",
        ),
        pytest.param(
            {OWN_VENDOR: "# example.com/a v1.0.0\nexample.com/a\n"},
            "does not list golang.org/x/net",
            id="not-listed",
        ),
        pytest.param({OWN_VENDOR: ""}, "does not list golang.org/x/net", id="empty"),
        pytest.param(
            {OWN_VENDOR: _modules("v0.35.0")},
            "lists golang.org/x/net v0.35.0, not v0.33.0",
            id="newer",
        ),
        pytest.param(
            {OWN_VENDOR: _modules().replace("explicit; ", "")},
            "lists golang.org/x/net v0.33.0 without marking it explicit",
            id="not-marked-explicit",
        ),
        pytest.param(
            {
                OWN_VENDOR: "# golang.org/x/net v0.33.0\n## explicit\n"
                "# golang.org/x/net v0.35.0\ngolang.org/x/net/html\n",
                "svc/api/go.mod": API.replace("1.27", "1.16"),
            },
            "holds golang.org/x/net v0.35.0, not v0.33.0",
            id="packages-of-a-newer-version",
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + OTHER, "svc/api/go.mod": API + REQUIRE_OTHER},
            "lists example.com/a v1.0.0, not v1.1.0",
            id="unrelated-requirement-differs",
        ),
        pytest.param(
            {OWN_VENDOR: _modules(), "svc/api/go.mod": API + REQUIRE_OTHER},
            "does not list example.com/a v1.1.0",
            id="unrelated-requirement-missing",
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + OTHER, "svc/api/go.mod": API.replace("1.27", "1.16")},
            "holds example.com/a v1.0.0, which no go.mod requires",
            id="unrelated-explicit-module-not-required",
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + OTHER.replace("explicit; ", "")},
            "holds example.com/a v1.0.0, which no go.mod requires",
            id="unrelated-module-not-required-since-go-1.17",
        ),
        pytest.param(
            {OWN_VENDOR: _modules(), "svc/api/go.mod": API + "replace example.com/b => ../b\n"},
            "does not list example.com/b as replaced",
            id="unrelated-replacement-missing",
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + "# example.com/b v1.0.0 => ../b\n"},
            "lists example.com/b v1.0.0 as replaced",
            id="unrelated-replacement-dropped",
        ),
        pytest.param(
            {
                OWN_VENDOR: _modules() + "# example.com/b => ../b\n",
                "svc/api/go.mod": API + "replace example.com/b => ../c\n",
            },
            "lists example.com/b as replaced by another target",
            id="unrelated-replacement-differs",
        ),
        pytest.param(
            {
                "vendor/modules.txt": _modules(header=WORKSPACE),
                "go.work": USE_BOTH,
                "svc/lib/go.mod": LIB + "require golang.org/x/net v0.30.0\n",
            },
            "lists golang.org/x/net v0.33.0, not v0.30.0; svc/lib/go.mod requires",
            id="workspace-without-a-lower-requirement",
        ),
        pytest.param(
            {OWN_VENDOR: "<<<<<<< HEAD\n" + _modules()}, "line 1 is not understood", id="conflict"
        ),
        pytest.param(
            {OWN_VENDOR: _modules() + "# golang.org/x/net\n"}, "is not understood", id="no-version"
        ),
        pytest.param(
            {OWN_VENDOR: _modules("latest")}, "line 1 is not understood", id="not-a-version"
        ),
    ],
)
def test_a_vendor_directory_that_was_not_refreshed_is_neither_planned_nor_linked(
    tmp_path, files, reason
):
    planned, linked = _workspace_result(tmp_path, files)
    assert planned and reason in planned
    assert linked == planned


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({OWN_VENDOR: _modules()}, id="refreshed"),
        pytest.param(
            {
                OWN_VENDOR: _modules() + "# example.com/b v1.0.0 => ../b\n## explicit\n"
                "# example.com/b => ../b\n# example.com/c v1.0.0 => example.com/d v1.2.0\n",
                "svc/api/go.mod": API + "require example.com/b v1.0.0\n"
                "replace (\n\texample.com/b => ../b\n"
                "\texample.com/c v1.0.0 => example.com/d v1.2.0\n)\n",
            },
            id="replacements-that-agree",
        ),
        pytest.param(
            {
                OWN_VENDOR: _modules() + OTHER.replace("## explicit; go 1.20\n", ""),
                "svc/api/go.mod": API.replace("1.27", "1.16"),
            },
            id="indirect-module-before-go-1.17",
        ),
        pytest.param(
            {
                "vendor/modules.txt": _modules(header=WORKSPACE + LOWER)
                + "# example.com/b => ./svc/b\n# example.com/c => ./svc/lib/c\n",
                "go.work": USE_BOTH,
                "svc/lib/go.mod": LIB + "require golang.org/x/net v0.30.0\n"
                "replace example.com/b => ../b\nreplace example.com/c => ./c\n",
            },
            id="workspace-with-a-lower-requirement-and-moved-replacements",
        ),
        pytest.param(
            {"vendor/modules.txt": _modules(header=WORKSPACE), "go.work": USE_API},
            id="refreshed-workspace",
        ),
        pytest.param(
            {"vendor/modules.txt": _modules("v0.30.0"), "go.work": USE_API},
            id="vendor-of-another-module-at-the-workspace-root",
        ),
        pytest.param(
            {"vendor/modules.txt": _modules("v0.30.0")}, id="vendor-above-the-project"
        ),
        pytest.param(
            {OWN_VENDOR: _modules("v0.30.0"), "svc/api/go.mod": API.replace("1.27", "1.13")},
            id="before-go-vendored-by-default",
        ),
    ],
)
def test_a_vendor_directory_that_go_ignores_or_that_was_refreshed_is_accepted(tmp_path, files):
    assert _workspace_result(tmp_path, files) == (None, None)


@pytest.mark.parametrize("workspace", [False, True], ids=["project", "workspace"])
@pytest.mark.parametrize(
    ("vendored", "accepted"), [("v0.34.0", False), ("v0.32.0", False), ("v0.33.0", True)]
)
def test_a_go_pin_needs_exactly_the_pinned_version_in_the_vendor_directory(
    tmp_path, vendored, accepted, workspace
):
    pin = Upgrade("golang", "golang.org/x/net", "0.34.0", "0.33.0", exact=True)
    before = "module example.com/api\n\ngo 1.27\n\nrequire golang.org/x/net v0.34.0\n"
    listed = "vendor/modules.txt" if workspace else OWN_VENDOR
    files = {listed: _modules(vendored, header=WORKSPACE if workspace else "")}
    if workspace:
        files["go.work"] = USE_API
    _files(tmp_path, {"svc/api/go.mod": before, "svc/api/go.sum": "", **files})
    if accepted:
        [edit] = plan_upgrade(tmp_path, pin, hint="svc/api/go.mod").edits
        assert "golang.org/x/net v0.33.0" in edit.after
        return
    with pytest.raises(UpgradeRefused, match=f"lists golang.org/x/net {vendored}, not v0.33.0;"):
        plan_upgrade(tmp_path, pin, hint="svc/api/go.mod")


@pytest.mark.parametrize(
    ("required", "vendored", "reason"),
    [
        ("v0.35.0", "v0.35.0", None),
        ("v0.35.0", "v0.34.0", "lists golang.org/x/net v0.34.0, not v0.35.0"),
        (None, "v0.33.0", None),
        (None, "v0.34.0", "holds golang.org/x/net v0.34.0, not v0.33.0"),
    ],
    ids=["moved-on", "moved-on-stale", "indirect", "indirect-stale"],
)
def test_a_merged_go_pin_is_held_to_what_go_mod_requires_now(required, vendored, reason):
    pin = Upgrade("golang", "golang.org/x/net", "0.34.0", "0.33.0", exact=True)
    header = "module example.com/api\n\ngo 1.16\n\n"
    text = header + (f"require golang.org/x/net {required}\n" if required else "")
    listed = f"# golang.org/x/net {vendored}\n"
    listed += "## explicit\n" if required else ""
    files = {OWN_VENDOR: listed + "golang.org/x/net/html\n"}
    problem = go_build_problem("svc/api/go.mod", text, pin, files.get, _nothing)
    assert problem is None if reason is None else problem and reason in problem


@pytest.mark.parametrize(
    "required", ["v0.33.0", "v0.35.0", None], ids=["pin", "moved-on", "indirect"]
)
def test_a_go_pin_is_not_settled_by_a_vendor_directory_without_its_list(required):
    pin = Upgrade("golang", "golang.org/x/net", "0.34.0", "0.33.0", exact=True)
    text = "module example.com/api\n\ngo 1.24\n\nrequire example.com/a v1.0.0\n"
    text += f"require golang.org/x/net {required}\n" if required else ""
    vendor = {"svc/api/vendor": DIRECTORY}.get
    problem = go_build_problem("svc/api/go.mod", text, pin, {}.get, vendor)
    assert problem and problem.startswith(f"{OWN_VENDOR} does not list ")
    assert go_build_problem("svc/api/go.mod", text, pin, {}.get, _nothing) is None


def test_a_vendor_directory_without_its_module_list_is_not_planned(tmp_path):
    planned, _ = _workspace_result(tmp_path, {"svc/api/vendor/example.com/a/a.go": "package a\n"})
    assert planned and "does not list golang.org/x/net" in planned


def test_a_go_work_that_is_a_symlink_is_refused(tmp_path):
    _files(tmp_path, {**XNET_REPO, "real": USE_API})
    os.symlink("real", tmp_path / "go.work")
    with pytest.raises(UpgradeRefused, match="symlink"):
        plan_upgrade(tmp_path, XNET)


LISTLESS = {"svc/api/vendor/example.com/a/a.go": "package a\n"}


@pytest.mark.parametrize("workspace", [{}, {"go.work": USE_API}], ids=["project", "in-workspace"])
def test_a_vendor_directory_without_its_module_list_is_neither_planned_nor_linked(
    tmp_path, workspace
):
    for found in _workspace_result(tmp_path, {**LISTLESS, **workspace}):
        assert found and f"{OWN_VENDOR} does not list golang.org/x/net v0.33.0" in found


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({"svc/api/vendor": "notes\n"}, id="a-file-named-vendor"),
        pytest.param({**LISTLESS, "svc/api/go.mod": API.replace("1.27", "1.13")}, id="before-1.14"),
        pytest.param(
            {"go.work": USE_API, "vendor/example.com/a/a.go": "package a\n"},
            id="beside-go-work-where-go-ignores-it",
        ),
    ],
)
def test_a_vendor_path_without_a_list_that_go_ignores_is_accepted(tmp_path, files):
    assert _workspace_result(tmp_path, files) == (None, None)


@pytest.mark.parametrize("vendor", ["svc/api/vendor", "vendor"])
def test_a_linked_vendor_directory_is_neither_planned_nor_linked(tmp_path, vendor):
    files = {**XNET_REPO, "go.work": USE_API, "elsewhere/a.go": "package a\n"}
    _files(tmp_path, files)
    os.symlink(tmp_path / "elsewhere", tmp_path / vendor)
    with pytest.raises(UpgradeRefused, match="symlink"):
        plan_upgrade(tmp_path, XNET, hint="svc/api/go.mod")

    text = API.replace("v0.30.0", "v0.33.0")
    reason = go_build_problem(
        "svc/api/go.mod", text, XNET, files.get, {vendor: LINK}.get
    )
    assert reason and reason.startswith(f"{vendor} is a link")


def test_plan_picks_the_only_project_that_declares_the_package(tmp_path):
    _files(
        tmp_path,
        {
            "web/package.json": json.dumps({"dependencies": {"lodash": "4.17.20"}}),
            "web/package-lock.json": "{}",
            "tools/package.json": json.dumps({"dependencies": {"left-pad": "1.0.0"}}),
            "node_modules/x/package.json": json.dumps({"dependencies": {"lodash": "4.17.20"}}),
        },
    )
    plan = plan_upgrade(tmp_path, LODASH)
    assert plan.project_dir == "web"
    assert plan.expected_paths == {"web/package.json", "web/package-lock.json"}


def test_plan_refuses_an_ambiguous_monorepo_without_a_hint(tmp_path):
    _files(
        tmp_path,
        {
            "a/package.json": json.dumps({"dependencies": {"lodash": "4.17.20"}}),
            "b/package.json": json.dumps({"dependencies": {"lodash": "4.17.20"}}),
        },
    )
    with pytest.raises(UpgradeRefused, match="2 project directories"):
        plan_upgrade(tmp_path, LODASH)
    assert plan_upgrade(tmp_path, LODASH, hint="/b/package-lock.json").project_dir == "b"


def test_plan_refuses_a_foreign_npm_lockfile(tmp_path):
    _files(
        tmp_path,
        {
            "package.json": json.dumps({"dependencies": {"lodash": "4.17.20"}}),
            "yarn.lock": "",
        },
    )
    with pytest.raises(UpgradeRefused, match="yarn.lock"):
        plan_upgrade(tmp_path, LODASH)


def test_plan_refuses_a_python_lockfile_it_cannot_regenerate(tmp_path):
    _files(tmp_path, {"requirements.txt": "requests==2.31.0\n", "uv.lock": ""})
    with pytest.raises(UpgradeRefused, match="uv.lock"):
        plan_upgrade(tmp_path, REQUESTS)


def test_plan_does_not_follow_a_symlinked_manifest(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "package.json").write_text(json.dumps({"dependencies": {"lodash": "4.17.20"}}))
    repo = tmp_path / "repo"
    repo.mkdir()
    os.symlink(outside / "package.json", repo / "package.json")
    with pytest.raises(UpgradeRefused, match="declares lodash directly"):
        plan_upgrade(repo, LODASH)


def test_plan_refuses_unsupported_ecosystems(tmp_path):
    with pytest.raises(UpgradeRefused, match="cargo"):
        plan_upgrade(tmp_path, Upgrade("cargo", "serde", "1.0.0", "1.0.1"))


def _pr(number, title, branch="feature", *, base="main", diff=None):
    return OpenPullRequest(
        number=number, title=title, head_branch=branch, base_branch=base, diff_sha256=diff
    )


def _found(prs, upgrade=LODASH, branch="athena/npm/lodash"):
    return [
        (c.pull_request.number, c.matched_by)
        for c in candidates(prs, upgrade=upgrade, branch=branch, base="main")
    ]


@pytest.mark.parametrize(
    "title",
    [
        "Update dependency lodash to v4.17.21",
        "fix(deps): update dependency lodash to v4.17.23",
        "chore(deps): update lodash to 4.18.0",
    ],
)
def test_a_renovate_pr_that_reaches_the_fix_is_a_candidate(title):
    assert _found([_pr(7, title, "renovate/lodash-4.x")]) == [(7, "title")]


@pytest.mark.parametrize(
    "title",
    [
        "Update dependency lodash to v4.17.20",
        "Update dependency lodash-es to v4.17.21",
        "Update dependency lodash",
    ],
)
def test_a_pr_that_does_not_reach_the_fix_is_not_a_candidate(title):
    assert _found([_pr(7, title)]) == []


def test_candidates_come_by_branch_then_title_and_only_for_the_same_base():
    title = "Update lodash to 4.17.21"
    prs = [
        _pr(3, title),
        _pr(9, title, "athena/npm/lodash"),
        _pr(1, title, "athena/npm/lodash", base="release-1"),
    ]
    assert _found(prs) == [(9, "branch"), (3, "title")]


def test_the_same_diff_counts_only_for_the_same_base():
    prs = [_pr(2, "x", base="release-1", diff="d" * 64), _pr(3, "x", diff="d" * 64)]
    found = same_diff(prs, diff_sha256="d" * 64, base="main")
    assert (found.pull_request.number, found.matched_by) == (3, "diff")
    assert same_diff(prs, diff_sha256="e" * 64, base="main") is None


def test_only_the_exact_version_is_equivalent_to_a_pin(tmp_path):
    pin = Upgrade("pypi", "requests", "2.32.4", "2.32.3", exact=True)
    assert _found([_pr(1, "Bump requests to 2.32.4")], pin) == []
    assert _found([_pr(2, "Pin requests to 2.32.3")], pin) == [(2, "title")]

    _files(tmp_path, {"requirements.txt": "requests>=2.31\n"})
    plan = plan_upgrade(tmp_path, pin)
    assert missing_from(plan, lambda _: "requests==2.32.3\n", _nothing) is None
    for other in ("requests==2.32.4\n", "requests>=2.32.3\n"):
        assert missing_from(plan, lambda _, text=other: text, _nothing) is not None


def test_dedupe_normalises_python_names_and_go_modules():
    assert _found([_pr(1, "Update dependency Requests to v2.33.0")], REQUESTS)
    assert _found([_pr(2, "fix(deps): update module golang.org/x/net to v0.33.0")], XNET)


@pytest.mark.parametrize(
    ("path", "text", "floors"),
    [
        ("requirements.txt", "Requests==2.32.4  # pinned\nflask==1\n", ["2.32.4"]),
        ("requirements.txt", "requests[socks]>=2.33,<3; python_version > '3'\n", ["2.33"]),
        ("requirements.txt", "requests<3\n", [None]),
        ("requirements.txt", "requests==2.*\n", [None]),
        ("requirements.txt", "requests\n", [None]),
        ("requirements.txt", "flask==1\n", []),
        ("pyproject.toml", '[project]\ndependencies = ["requests~=2.32.4"]\n', ["2.32.4"]),
        ("pyproject.toml", "not toml", [None]),
        ("a/package.json", '{"dependencies": {"requests": "^2.32.4"}}', ["2.32.4"]),
        ("a/package.json", '{"dependencies": {"requests": "latest"}}', [None]),
        ("a/package.json", "[]", [None]),
        ("go.mod", "module x\n\nrequire requests v2.32.4\n", ["2.32.4"]),
        (
            "go.mod",
            "require requests v2.32.4\nreplace requests => ../fork\n",
            [None],
        ),
    ],
)
def test_declared_floors_are_read_from_each_manifest_kind(path, text, floors):
    assert declared_floors(path, text, REQUESTS) == floors


def test_title_target_reads_the_version_after_to():
    assert title_target("Update dependency lodash to v4.17.21 (#12)") == "4.17.21"
    assert title_target("Update dependency lodash") is None
