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
    EditPlan,
    ManifestEdit,
    Upgrade,
    UpgradeRefused,
    declared_floors,
    go_mod_edit,
    npm_edit,
    plan_upgrade,
    pyproject_edit,
    requirements_edit,
    rewrite_specifier,
)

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


@pytest.mark.parametrize("directive", GO_MOD_OVERRIDES)
def test_a_go_mod_that_overrides_the_requirement_is_neither_planned_nor_linked(directive):
    planned = "module m\n\nrequire golang.org/x/net v0.30.0\n"
    plan = EditPlan(
        XNET, ".", (ManifestEdit("go.mod", planned, go_mod_edit(planned, XNET, path="go.mod")),)
    )
    with pytest.raises(UpgradeRefused, match="replaces|excludes"):
        go_mod_edit(planned + directive, XNET, path="go.mod")
    bumped = planned.replace("v0.30.0", "v0.33.0")
    assert missing_from(plan, lambda _: bumped) is None
    assert missing_from(plan, lambda _: bumped + directive) is not None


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
    assert missing_from(plan, lambda _: "requests==2.32.3\n") is None
    for other in ("requests==2.32.4\n", "requests>=2.32.3\n"):
        assert missing_from(plan, lambda _, text=other: text) is not None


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
