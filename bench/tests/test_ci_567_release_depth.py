"""#567, criterion 5: the depth and token tests run in a release build too.

The stack a parse needs differs by profile, and the pass builds debug only.
The architect's read on #580 (point 4, 8110955972): the release-depth tests
get a job of their own in ``ci.yml``, ``release-depth``, on pushes to main and
on a dispatch, after the pass like the platforms, so it never adds to a pass's
jobs at once. It runs the same command as the nightly's "release depth" step.
"""

from __future__ import annotations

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
