#!/usr/bin/env bash
# The hosted nightly's run of one fuzz target (#621; testing.md, "Fuzzing").
# The repository is public, and the targets parse untrusted input, so a
# crash's reproducer is not published before its fix:
# - what the fuzzer prints goes to a file under $RUNNER_TEMP, outside the
#   checkout, and nothing prints that file or any part of it;
# - what it writes (a crash's input under fuzz/artifacts/<target>/) stays
#   on the runner; nothing uploads it;
# - the log gets one line, from an allow list: the target, the result (ok,
#   or crash, oom, timeout or leak from the crash file's name, as
#   box-nightly.sh reads it, or failed), and the number of runs and
#   libFuzzer's seed, each only when it is all digits. A value that does
#   not match is left out, not escaped.
# It exits 1 when the fuzzer exited non-zero, so the job fails, and 2 for a
# target's name that is not [a-z0-9_]+. The target is built before this
# (`cargo fuzz build`), so the output it keeps is the fuzzer's alone.
# Usage: hosted-fuzz.sh <target>   (NIGHTLY and RUNNER_TEMP set; FUZZ_SECONDS,
# 1800 by default)
set -euo pipefail

target=${1:-}
if ! [[ $target =~ ^[a-z0-9_]+$ ]]; then
    echo "fuzz: the target's name is not [a-z0-9_]+"
    exit 2
fi
: "${NIGHTLY:?NIGHTLY is not set}"
: "${RUNNER_TEMP:?RUNNER_TEMP is not set}"
seconds=${FUZZ_SECONDS:-1800}
if ! [[ $seconds =~ ^[0-9]+$ ]]; then
    echo "fuzz: FUZZ_SECONDS is not a number"
    exit 2
fi

out=$RUNNER_TEMP/fuzz-$target.out
mkdir -p "fuzz/corpus/$target"
# The target's own libFuzzer flags (fuzz/flags/<target>), after these, so
# they win. The committed seeds are a second corpus; new inputs go to the
# first.
flags=()
if [ -f "fuzz/flags/$target" ]; then
    read -ra flags < "fuzz/flags/$target"
fi
status=0
# `${flags[@]+...}`: an empty array is unset to bash 3.2's `set -u` (macOS).
cargo +"$NIGHTLY" fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- \
    -max_total_time="$seconds" -rss_limit_mb=2048 ${flags[@]+"${flags[@]}"} > "$out" 2>&1 || status=$?

result=ok
if [ "$status" -ne 0 ]; then
    result=failed
    for kind in crash oom timeout leak; do
        if compgen -G "fuzz/artifacts/$target/$kind-*" > /dev/null; then
            result=$kind
            break
        fi
    done
fi
# libFuzzer's status lines start with `#<runs>` and a tab, and it names its
# seed once, `INFO: Seed: <n>`. The count is the last status line's (#753):
# - a run that found new inputs ends with a dictionary block whose lines
#   start with `#` too, and is not a status line;
# - a crashing input is printed as one line after the last status line, its
#   bytes 32 to 126 as they are and every other byte escaped, so it can start
#   with `#777` and a space but never holds a tab (8214942350 on #764).
# What is left: a target that itself prints raw bytes of its input, with a
# line break and a tab, could still write a line in a status line's form.
# That is the targets' matter (their messages print input escaped), not
# this script's. Each value is read whole and printed only if it is all
# digits.
runs=$(awk '/^#[0-9]+\t/ { token = substr($1, 2) } END { print token }' "$out")
seed=$(awk '/^INFO: Seed: / { print substr($0, 13); exit }' "$out")
line="fuzz $target: $result"
if [[ $runs =~ ^[0-9]+$ ]]; then
    line+=", $runs runs"
fi
if [[ $seed =~ ^[0-9]+$ ]]; then
    line+=", seed $seed"
fi
echo "$line"
if [ "$status" -ne 0 ]; then
    exit 1
fi
