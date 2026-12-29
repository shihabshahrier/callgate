#!/usr/bin/env bash
# Every fuzz target, run once over its own committed seeds (H11 of the
# Phase 2 gate, 8182336143 on #744; testing.md, "Fuzzing"), so a target that
# fails on one of its seeds is red in the pass and not at night. Each runs
# with its own libFuzzer flags (fuzz/flags/<target>), then `-runs=0`, which
# wins: libFuzzer runs each seed once and stops, and writes no new input.
# As in hosted-fuzz.sh (#621), what the fuzzer prints goes to a file outside
# the checkout ($RUNNER_TEMP, or a temporary directory that is removed), and
# the log gets one line per target: `seeds <target>: ok` or `failed`.
# It runs every target, then exits 1 when any failed; it exits 2 for a
# toolchain that is not nightly-YYYY-MM-DD or a target's name that is not
# [a-z0-9_]+, before running any. The targets are built before this
# (`cargo fuzz build`).
# Usage: fuzz-seeds.sh <nightly>
set -euo pipefail

nightly=${1:-}
if ! [[ $nightly =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
    echo "seeds: the toolchain is not nightly-YYYY-MM-DD"
    exit 2
fi
targets=$(cargo +"$nightly" fuzz list)
for target in $targets; do
    if ! [[ $target =~ ^[a-z0-9_]+$ ]]; then
        echo "seeds: a target's name is not [a-z0-9_]+"
        exit 2
    fi
done
out=${RUNNER_TEMP:-}
if [ -z "$out" ]; then
    out=$(mktemp -d)
    trap 'rm -rf "$out"' EXIT
fi

failed=0
for target in $targets; do
    flags=()
    if [ -f "fuzz/flags/$target" ]; then
        read -ra flags < "fuzz/flags/$target"
    fi
    if cargo +"$nightly" fuzz run "$target" "fuzz/seeds/$target" -- "${flags[@]}" -runs=0 \
        > "$out/seeds-$target.out" 2>&1; then
        echo "seeds $target: ok"
    else
        echo "seeds $target: failed"
        failed=1
    fi
done
exit "$failed"
