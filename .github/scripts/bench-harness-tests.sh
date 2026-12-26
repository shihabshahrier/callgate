#!/usr/bin/env bash
# bench-harness-tests.sh: the bench job's "Harness tests" step, which
# `cargo xtask ci` runs too (#532). The harness tests not marked `serial` run
# on 6 pytest-xdist workers, which take waiting tests from each other
# (`--dist worksteal`, so one long test left to the end does not hold the
# others' finish); then the `serial` ones (a time bound, a
# measured time, or a resource only one test may hold) run in one process,
# after the others, with nothing else of this run beside them. The serial run
# goes on when the first run fails, so one pass shows every failure, and the
# script fails if either run failed.
#
# 6 is the smallest count within 10% of the best wall time measured at the
# load CI meets, with a peak memory inside criterion 4's floor: the table is
# on #532's pull request. A plain `uv run --locked pytest -q` in bench
# still runs every test in one process.
#
# Run from anywhere: it changes to bench/ itself. The real-run tests need
# CALLGATE_BIN.
set -uo pipefail

cd "$(dirname "$0")/../../bench" || exit 1

status=0
uv run --locked pytest -q -m "not serial" -n 6 --dist worksteal || status=$?
uv run --locked pytest -q -m serial || status=$?
exit "$status"
