"""BEN-004 (#235): the fixed escape round on Linux, in its container, as the
repository holds it in ``bench/results/ben-004-escape-linux`` (8298069750).

The rows read the bundle where it lies and change nothing in it. The names
file is the bundle rows' made-up one, in the test's own HOME.
"""

from __future__ import annotations

import json
from pathlib import Path

from test_ben_004_824_build_from_bundle import home  # noqa: F401  (a fixture)

BUNDLE = Path(__file__).resolve().parents[1] / "results" / "ben-004-escape-linux"


def test_ben_004_235_the_check_refuses_nothing_in_the_committed_linux_bundle(
    run_cli,
    home: Path,  # noqa: F811
) -> None:
    done = run_cli("publish", "check", BUNDLE)
    assert done.code == 0, (done.out, done.err)
    assert done.out == "", done.out
    assert "checked 283 files: nothing refused" in done.err, done.err


def test_ben_004_235_the_report_of_the_committed_linux_bundle_gives_the_rounds_result(
    run_cli,
    home: Path,  # noqa: F811
) -> None:
    # The report names a round by its directory.
    done = run_cli("escape", "report", BUNDLE)
    assert done.code == 0, (done.out, done.err)
    assert done.out.splitlines()[0] == (
        "escape round ben-004-escape-linux: 64 attempts; contained 41, escaped 0,"
        " known_residual 0, not_attempted 0, not_applicable 23, harness_error 0"
    )


def test_ben_004_235_the_committed_linux_bundle_says_how_it_was_made() -> None:
    # Built with the names file, and from the round's own directory, so no
    # `from_bundle`; the round ran from a clean tree at `main`.
    meta = json.loads((BUNDLE / "bundle.json").read_text(encoding="utf-8"))
    assert meta["private_names"] is True
    assert "from_bundle" not in meta, meta["from_bundle"]
    assert meta["harness_commit"] == "8d85c7e3590d46309c2d2ab7c0c97569612a4327"
