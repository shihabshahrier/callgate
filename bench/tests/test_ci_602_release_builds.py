"""#602: the first 0.0.1 artifact builds.

The rulings on #602:

1. The two Linux binary jobs build `*-unknown-linux-musl` targets. Rust's own
   musl target is static, but the crates that compile C (`psm`, `aws-lc-sys`,
   `ring`, `libsqlite3-sys`, `zstd-sys`) need a C compiler for musl. The
   distribution's `musl-tools` provides it, on each architecture's native
   runner, and the `cc` crate is told about it by `CC_<target>`. There is no
   `cargo-zigbuild` (ruled on #575). Each musl binary is checked to be static
   before it is smoke-tested.
2. There is no sdist: one cannot build `callgate-schema-worker`, another
   crate's binary (ADR-019). PyPI gets the wheels only, and other platforms
   install with `cargo`. No job runs `maturin sdist`, `cargo xtask package
   --check` builds none, and release.md says wheels only.
3. An install from the crates registry takes two crates at the same version,
   `cargo install callgate-cli callgate-schema`: `callgate-cli` alone has no
   schema worker, and `serve` does not start without one (the reviewer's
   finding on #604, taken by the architect). No text a user reads names the
   one-crate command.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github/workflows/prerelease-build.yml"
PACKAGE = REPO / "xtask/src/package.rs"
RELEASE = REPO / "docs/engineering/release.md"
MUSL_TARGETS = {"x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"}
# The binaries the job builds: `callgate-cli`'s three and `callgate-schema`'s.
BINARIES = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")
# Where a user reads how to install: the repository's README, the docs, each
# crate's README (shipped inside its crate), the packages' own text and code,
# and the changelog.
INSTALL_TEXT = ("README.md", "docs", "crates/*/README.md", "packaging", "changelog.d")
# The command with `callgate-cli` alone: not followed by `callgate-schema`
# (and `callgate-schema-worker`, a binary, is not that crate). Options may
# come between `install` and the crate, each perhaps with a value that is not
# the crate (the tester's read of e5d668cf on #604, finding 2). An install
# with `--path crates/callgate-cli` names a directory, not the crate, so the
# crate's name has a space before it.
ONE_CRATE = re.compile(
    r"cargo\s+install"
    r"(?:\s+-[\w-]+(?:=\S*)?(?:\s+(?!-)(?!callgate-cli(?![\w-]))\S+)?)*"
    r"\s+callgate-cli(?![\w-])"
    r"(?!\s+callgate-schema(?![\w-]))"
)


def jobs() -> dict[str, Any]:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]


def runs(step: dict[str, Any]) -> str:
    return str(step.get("run", ""))


def musl_only(step: dict[str, Any]) -> bool:
    """Whether `step` runs for the musl targets and for no other."""
    condition = str(step.get("if", ""))
    return condition == "endsWith(matrix.target, '-linux-musl')"


def test_ci_602_each_musl_binary_job_gets_a_musl_c_compiler_before_it_builds() -> None:
    binary = jobs()["binary"]
    targets = {entry["target"]: entry for entry in binary["strategy"]["matrix"]["include"]}
    assert MUSL_TARGETS <= set(targets), sorted(targets)
    # Each on its architecture's own runner: musl-tools gives a compiler for
    # the machine it is installed on.
    assert targets["x86_64-unknown-linux-musl"]["runner"] == "ubuntu-24.04"
    assert targets["aarch64-unknown-linux-musl"]["runner"] == "ubuntu-24.04-arm"
    steps = binary["steps"]
    names = [step.get("name") for step in steps]
    build = names.index("Build")
    installs = [
        at
        for at, step in enumerate(steps)
        if re.search(r"\bapt-get install\b.*\bmusl-tools\b", runs(step))
    ]
    assert len(installs) == 1, installs
    assert installs[0] < build, (installs, build)
    assert musl_only(steps[installs[0]]), steps[installs[0]]
    # The cc crate reads `CC_<target>`, the target's dashes as underscores.
    env = steps[build].get("env", {})
    for target in sorted(MUSL_TARGETS):
        assert env.get("CC_" + target.replace("-", "_")) == "musl-gcc", (target, env)
    assert "zigbuild" not in WORKFLOW.read_text()


def test_ci_602_each_musl_binary_is_checked_to_be_static_before_its_smoke_test() -> None:
    steps = jobs()["binary"]["steps"]
    names = [step.get("name") for step in steps]
    build = names.index("Build")
    smoke = names.index("Smoke test the binary")
    checks = [at for at, step in enumerate(steps) if musl_only(step) and at not in range(build)]
    assert len(checks) == 1, checks
    at = checks[0]
    assert build < at < smoke, (build, at, smoke)
    check = runs(steps[at])
    # Every binary the job builds, by `file` and by `ldd`, refused if either
    # names an interpreter or a shared library.
    for binary in BINARIES:
        assert binary in check, binary
    assert re.search(r"\bfile\b", check), check
    assert re.search(r"\bldd\b", check), check
    assert "interpreter" in check, check
    assert "dynamically linked" in check, check
    assert "=>" in check, check
    assert set(steps[at]) == {"name", "if", "run"}, steps[at]


def test_ci_602_no_job_builds_an_sdist() -> None:
    for name, job in jobs().items():
        assert name != "sdist"
        for step in job.get("steps", []):
            assert "sdist" not in runs(step), (name, step)
            assert "sdist" not in str(step.get("with", {})), (name, step)
    # `cargo xtask package --check` builds the wheel and no sdist.
    package = PACKAGE.read_text()
    assert '"sdist"' not in package
    assert "Artifact::Sdist" not in package


def test_ci_602_release_md_says_wheels_only_with_the_reason() -> None:
    text = RELEASE.read_text()
    assert "plus sdist" not in text
    assert "plus the sdist" not in text
    assert "`sdist`" not in text
    reasons = [line for line in text.splitlines() if "sdist" in line]
    assert len(reasons) == 1, reasons
    assert "callgate-schema-worker" in reasons[0], reasons[0]


def test_ci_602_release_md_names_the_musl_c_compiler() -> None:
    # Its row for the musl targets says how they are built (ruling 1).
    rows = [line for line in RELEASE.read_text().splitlines() if "musl" in line]
    assert any("musl-tools" in row for row in rows), rows


def test_ci_602_the_changelog_says_the_sdist_is_dropped() -> None:
    fragments = sorted((REPO / "changelog.d").glob("602-*.md"))
    assert len(fragments) == 1, fragments
    assert "sdist" in fragments[0].read_text()


def install_text() -> list[Path]:
    """Every text file in `INSTALL_TEXT`, dependencies left out."""
    files: list[Path] = []
    for scope in INSTALL_TEXT:
        found = REPO.glob(scope) if "*" in scope else [REPO / scope]
        for root in found:
            paths = [root] if root.is_file() else sorted(root.rglob("*"))
            files += [
                path
                for path in paths
                if path.is_file() and "node_modules" not in path.relative_to(REPO).parts
            ]
    return files


def test_ci_602_no_text_names_the_one_crate_install() -> None:
    # Ruling 3: `cargo install callgate-cli` is always followed by
    # `callgate-schema`. Stricter than "a line that names it names
    # `callgate-schema`": the lines of the finding name
    # `callgate-schema-worker`.
    files = install_text()
    names = {path.relative_to(REPO).as_posix() for path in files}
    # Each scope was read, the READMEs and the launcher among them.
    for expected in (
        "README.md",
        "docs/engineering/release.md",
        "crates/callgate-cli/README.md",
        "crates/callgate/README.md",
        "packaging/npm/callgate/bin/callgate.js",
        "changelog.d/602-no-sdist.md",
    ):
        assert expected in names, expected
    one_crate = []
    for path in files:
        try:
            text = path.read_text()
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            if ONE_CRATE.search(line):
                one_crate.append(f"{path.relative_to(REPO).as_posix()}:{number}: {line.strip()}")
    assert not one_crate, "\n".join(one_crate)


def test_ci_602_the_one_crate_pattern_takes_options_before_the_crate() -> None:
    # The tester's read of e5d668cf on #604, finding 2: options before the
    # crate do not hide it, and a `--path` install names a directory.
    for line in (
        "cargo install callgate-cli",
        "cargo install callgate-cli --locked",
        "cargo install --locked callgate-cli",
        "cargo install -f callgate-cli",
        "cargo install --root /opt/callgate callgate-cli",
        "cargo install --version 0.0.1 --locked callgate-cli",
        "cargo install callgate-cli callgate-schema-worker",
        "`cargo install --locked callgate-cli`",
    ):
        assert ONE_CRATE.search(line), line
    for line in (
        "cargo install callgate-cli callgate-schema",
        "cargo install --locked callgate-cli callgate-schema",
        "cargo install -f callgate-cli callgate-schema   # from source",
        "cargo install --locked --path crates/callgate-cli",
        "cargo install --path crates/callgate-cli --locked",
        "cargo install callgate-schema",
    ):
        assert not ONE_CRATE.search(line), line
