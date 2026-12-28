"""#567, criterion 5: the depth and token tests run in a release build too.

The stack a parse needs differs by profile, and the pass builds debug only.
The architect's read on #580 (point 4, 8110955972): the release-depth tests
get a job of their own in ``ci.yml``, ``release-depth``, on pushes to main and
on a dispatch, after the pass like the platforms, so it never adds to a pass's
jobs at once. It runs the same command as the nightly's "release depth" step.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github/workflows/ci.yml"
NEXTEST = REPO / ".config/nextest.toml"
COMMAND = "cargo nextest run --release --locked --profile release-depth"
FILTER = (
    "(package(callgate-catalog) & test(/^plan::(depth_tests|token_tests)::/))"
    " | (package(callgate-worker) & test(/^gather::tests::exe_003_/))"
)


def job() -> dict[str, Any]:
    return yaml.safe_load(CI.read_text())["jobs"]["release-depth"]


def test_ci_567_release_depth_runs_after_the_pass_on_main_and_on_a_dispatch() -> None:
    release = job()
    assert release["needs"] in ("pass", ["pass"]), release["needs"]
    assert "github.event_name != 'pull_request'" in release["if"], release["if"]
    assert "!cancelled()" in release["if"], release["if"]
    assert release["runs-on"] == "ubuntu-24.04"
    assert "continue-on-error" not in release
    steps = release["steps"]
    runs = [step.get("run") for step in steps]
    test = runs.index(COMMAND)
    # Nothing skips the test step or lets it fail green.
    assert set(steps[test]) == {"name", "run"}, steps[test]
    # The toolchain of rust-toolchain.toml and the pinned nextest come first.
    assert runs.index("rustup toolchain install") < test
    tools = [
        step.get("with", {}).get("tool", "")
        for step in steps[:test]
        if "taiki-e/install-action@" in step.get("uses", "")
    ]
    assert any(tool.startswith("cargo-nextest@") for tool in tools), tools


def test_ci_567_the_release_depth_profile_holds_the_depth_and_token_tests() -> None:
    profile = tomllib.loads(NEXTEST.read_text())["profile"]["release-depth"]
    assert profile["default-filter"] == FILTER


# One term of FILTER: a package and a test path from the start of a name.
TERM = re.compile(r"\(package\(([\w-]+)\) & test\(/\^([^/]+)/\)\)")


def paths_of(pattern: str) -> list[str]:
    """Each test path a term's pattern names, its alternations spelled out:
    `plan::(depth_tests|token_tests)::` is two paths."""
    group = re.search(r"\(([^()]*)\)", pattern)
    if group is None:
        return [pattern]
    return [
        path
        for alternative in group.group(1).split("|")
        for path in paths_of(pattern[: group.start()] + alternative + pattern[group.end() :])
    ]


def crate_source(package: str) -> Path:
    for manifest in sorted(REPO.glob("crates/*/Cargo.toml")):
        if tomllib.loads(manifest.read_text())["package"]["name"] == package:
            return manifest.parent / "src"
    raise AssertionError(f"no crate in crates/ is named {package}")


def named_in_the_sources(package: str, path: str) -> str | None:
    """Why `path` names nothing in `package`'s sources, or None if it names
    something. Each module of the path is declared in its parent, as a file
    (`mod name;`, in `name.rs` or `name/mod.rs` beside the parent) or inline
    (`mod name {`, whose text runs to the end of the parent's file here). A
    path that ends in `::` names a module with a test in it; one that ends in
    a word names a test function whose name starts with that word."""
    *modules, rest = path.split("::")
    file = crate_source(package) / "lib.rs"
    text = file.read_text()
    for module in modules:
        here = file.parent if file.name in ("lib.rs", "mod.rs") else file.with_suffix("")
        if re.search(rf"^\s*(pub(\([\w:]+\))? )?mod {module};", text, re.MULTILINE):
            candidates = [here / f"{module}.rs", here / module / "mod.rs"]
            found = [candidate for candidate in candidates if candidate.is_file()]
            if not found:
                return f"{path}: `mod {module};` has no file ({candidates[0]})"
            file = found[0]
            text = file.read_text()
        elif inline := re.search(rf"^\s*(pub(\([\w:]+\))? )?mod {module} \{{", text, re.MULTILINE):
            text = text[inline.end() :]
        else:
            return f"{path}: {file.relative_to(REPO)} declares no module {module}"
    if rest:
        if re.search(rf"\bfn {re.escape(rest)}\w*\(", text) is None:
            return f"{path}: no `fn {rest}...` in {file.relative_to(REPO)}"
    elif re.search(r"#\[(tokio::)?test\b", text) is None:
        return f"{path}: {file.relative_to(REPO)} has no test"
    return None


def test_ci_567_each_term_of_the_release_depth_filter_names_tests_in_the_sources() -> None:
    # The tester's ask on #580 (8118637789), taken in 8118672123: a term that
    # names nothing after a rename drops its tests with the release run still
    # green (nextest fails only when the whole filter matches nothing), the gap
    # the compile-fail list closed for itself in test_ci_534_hosted_pass.py.
    terms = TERM.findall(FILTER)
    assert " | ".join(f"(package({p}) & test(/^{t}/))" for p, t in terms) == FILTER, terms
    paths = [(package, path) for package, pattern in terms for path in paths_of(pattern)]
    assert paths == [
        ("callgate-catalog", "plan::depth_tests::"),
        ("callgate-catalog", "plan::token_tests::"),
        ("callgate-worker", "gather::tests::exe_003_"),
    ], paths
    gaps = [gap for package, path in paths if (gap := named_in_the_sources(package, path))]
    assert gaps == [], gaps
