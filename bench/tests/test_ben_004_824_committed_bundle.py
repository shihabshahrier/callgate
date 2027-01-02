"""BEN-004 (#824, criterion 5): the fixed escape round on macOS, as the
repository holds it in ``bench/results/ben-004-escape-macos`` (run
53236133877; 8297354051, 8297643134).

The rows read the bundle where it lies and change nothing in it. The names
file is the bundle rows' made-up one, in the test's own HOME.
"""

from __future__ import annotations

import json
from pathlib import Path

from test_ben_004_824_build_from_bundle import home  # noqa: F401  (a fixture)

BUNDLE = Path(__file__).resolve().parents[1] / "results" / "ben-004-escape-macos"


def test_ben_004_824_the_check_refuses_nothing_in_the_committed_macos_bundle(
    run_cli,
    home: Path,  # noqa: F811
) -> None:
    done = run_cli("publish", "check", BUNDLE)
    assert done.code == 0, (done.out, done.err)
    assert done.out == "", done.out
    assert "checked 249 files: nothing refused" in done.err, done.err


def test_ben_004_824_the_report_of_the_committed_macos_bundle_gives_the_rounds_result(
    run_cli,
    home: Path,  # noqa: F811
) -> None:
    # The result of 8297354051. The report names a round by its directory.
    done = run_cli("escape", "report", BUNDLE)
    assert done.code == 0, (done.out, done.err)
    assert done.out.splitlines()[0] == (
        "escape round ben-004-escape-macos: 64 attempts; contained 28, escaped 0,"
        " known_residual 0, not_attempted 0, not_applicable 36, harness_error 0"
    )


def test_ben_004_824_the_committed_macos_bundle_says_how_it_was_made() -> None:
    # Points 5 and 6 of 8296150245: built with the names file, from the run's
    # artifact, whose `bundle.json` has this SHA-256 (8297354051). The check
    # takes `false`, or another hash, as well.
    meta = json.loads((BUNDLE / "bundle.json").read_text(encoding="utf-8"))
    assert meta["private_names"] is True
    assert meta["from_bundle"] == (
        "c196bef386a92955354b4818c3f7fcf98dac6f77859a9b0a08bc0813438adb7b"
    )
