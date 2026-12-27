#!/usr/bin/env bash
# The dev box's nightly checks (#83): the red-team suite, the G7 benchmarks
# against their budgets (#119), the plan's and the worker's depth tests in
# release (#567), and every cargo-fuzz target, on the latest
# main. This is the run side. It runs as ghrunner, the
# nightly's own user, and executes code from main, so it holds no GitHub
# credential and makes no GitHub call (#86). It writes
# summary.json (schema 1, below) and the crash inputs into a run directory.
# box-nightly-report.py, as another user, checks that summary and posts it.
# The units in scripts/systemd/ run both; docs/engineering/testing.md
# ("Box nightly") describes them.
#
# Usage: box-nightly.sh
#
# Settings, from the environment:
#   BOX_NIGHTLY_HOME          the run's own state: the clone, the fuzz corpus and
#                             the lock (default: ~/nightly)
#   BOX_NIGHTLY_OUT           where run directories go, one per run, named
#                             <time>-<commit> (default: /var/lib/callgate-nightly)
#   BOX_NIGHTLY_REPO          the repository to fetch main from
#                             (default: file:///srv/git/callgate.git, the box's
#                             read-only mirror)
#   BOX_NIGHTLY_FUZZ_SECONDS  how long each fuzz target runs (default: 1800)
#   BOX_NIGHTLY_JOBS          fuzz targets run at once (default: 4)
#   BOX_NIGHTLY_MIN_FREE_GB   free disk a run needs to start (default: 8)
#   BOX_NIGHTLY_CARGO, BOX_NIGHTLY_RUSTUP, BOX_NIGHTLY_GH
#                             the commands to run (default: cargo, rustup, gh);
#                             box-nightly.test.sh replaces them with fakes. gh
#                             is only asked whether it is logged in: it must not be.
#
# The toolchains are the ones the checkout names: rust-toolchain.toml for the
# workspace, the nightly and cargo-fuzz from .github/workflows/nightly.yml, and
# cargo-nextest from .github/workflows/ci.yml, so the box runs what CI would.
# Each run installs whichever is missing (a wiped ~/.cargo heals by itself).
#
# summary.json, schema 1 (box-nightly-report.py checks every field):
#   {"schema": 1, "run": "<YYYY-mm-ddTHHMMSSZ>", "commit": "<40 hex>" | null,
#    "nightly": "nightly-<date>" | null, "minutes": <n>,
#    "checks": [{"name": "...", "result": "ok" | "fail", "details": "..."}],
#    "crashes": [{"target": "...", "kind": "crash" | "oom" | "timeout" | "leak",
#                 "location": "...", "message": "...", "signature":
#                 "box-nightly-crash-<16 hex>", "input": "crashes/<target>/<file>",
#                 "log": "..."}]}
# Text fields hold no backticks and no control characters (the log keeps its
# line breaks and tabs), and are cut to the reporter's limits.
#
# Exit status:
#   0  every check passed
#   1  a check failed, or the summary could not be written
#   2  a setting is not valid
set -euo pipefail
umask 027
export LC_ALL=C GIT_TERMINAL_PROMPT=0 CARGO_TERM_COLOR=never

usage_error() {
    echo "box-nightly: error: $*" >&2
    exit 2
}
whole_number() { # whole_number <setting> <value>
    [[ $2 =~ ^[1-9][0-9]*$ ]] || usage_error "$1 must be a whole number above 0, not '$2'"
}
absolute() { # absolute <setting> <value>
    case $2 in
        /*) ;;
        *) usage_error "$1 must be an absolute path, not '$2'" ;;
    esac
}

home=${BOX_NIGHTLY_HOME:-$HOME/nightly}
out=${BOX_NIGHTLY_OUT:-/var/lib/callgate-nightly}
repo=${BOX_NIGHTLY_REPO:-file:///srv/git/callgate.git}
fuzz_seconds=${BOX_NIGHTLY_FUZZ_SECONDS:-1800}
jobs=${BOX_NIGHTLY_JOBS:-4}
min_free_gb=${BOX_NIGHTLY_MIN_FREE_GB:-8}
cargo=${BOX_NIGHTLY_CARGO:-cargo}
rustup=${BOX_NIGHTLY_RUSTUP:-rustup}
gh=${BOX_NIGHTLY_GH:-gh}

absolute BOX_NIGHTLY_HOME "$home"
absolute BOX_NIGHTLY_OUT "$out"
whole_number BOX_NIGHTLY_FUZZ_SECONDS "$fuzz_seconds"
whole_number BOX_NIGHTLY_JOBS "$jobs"
whole_number BOX_NIGHTLY_MIN_FREE_GB "$min_free_gb"
command -v jq > /dev/null || usage_error "jq is needed to write summary.json"

mkdir -p "$home" "$out"
exec 9> "$home/lock"
if ! flock -n 9; then
    echo "box-nightly: another run holds $home/lock" >&2
    exit 1
fi
# A manual run stopped with Ctrl-C stops its fuzzers too (systemd stops the
# whole unit by itself).
trap 'trap - INT TERM; kill -TERM 0 2> /dev/null; exit 1' INT TERM

started=$(date -u +%s)
run_id=$(date -u +%Y-%m-%dT%H%M%SZ)
# The reporter reads only finished runs: the directory gets its final name,
# <run>-<commit>, once summary.json is in it.
run=$out/$run_id.partial
logs=$run/logs
clone=$home/callgate
mkdir -p "$logs" "$home/corpus"
find "$out" -mindepth 1 -maxdepth 1 -type d -mtime +30 -exec rm -rf {} +

# The checks, in order: name, `ok` or `fail`, details. Crashes are JSON
# objects in $run/crashes.jsonl.
names=()
results=()
details=()
record() { # record <name> <ok|fail> <details>
    names+=("$1")
    results+=("$2")
    details+=("$(plain "$3" 500)")
}

# `text` as one line of at most `limit` characters, with no backticks and no
# control characters, as summary.json's text fields must be.
plain() { # plain <text> <limit>
    local text=${1//$'\n'/ }
    text=$(printf '%s' "$text" | tr -d '\000-\010\013-\037\177' | tr '\t`' " '")
    printf '%s' "${text:0:$2}"
}

sha=
nightly=
# Writes summary.json, gives the run directory its final name, and exits.
finish() {
    local i failed=0 status=0 checks final
    for i in "${!results[@]}"; do
        [ "${results[$i]}" = ok ] || failed=1
    done
    [ "$failed" = 0 ] || status=1
    checks=$(
        for i in "${!names[@]}"; do
            jq -cn --arg name "${names[$i]}" --arg result "${results[$i]}" --arg details "${details[$i]}" \
                '{name: $name, result: $result, details: $details}'
        done | jq -cs .
    )
    touch "$run/crashes.jsonl"
    if ! jq -n \
        --arg run "$run_id" \
        --arg commit "$sha" \
        --arg nightly "$nightly" \
        --argjson minutes "$((($(date -u +%s) - started) / 60))" \
        --argjson checks "$checks" \
        --slurpfile crashes "$run/crashes.jsonl" \
        '{schema: 1, run: $run,
          commit: (if $commit == "" then null else $commit end),
          nightly: (if $nightly == "" then null else $nightly end),
          minutes: $minutes, checks: $checks, crashes: $crashes}' \
        > "$run/summary.json.new"; then
        echo "box-nightly: error: cannot write $run/summary.json" >&2
        exit 1
    fi
    mv "$run/summary.json.new" "$run/summary.json"
    rm -f "$run/crashes.jsonl"
    final=$out/$run_id-${sha:0:7}
    [ -n "$sha" ] || final=$out/$run_id-unfetched
    mv "$run" "$final"
    jq -r '.checks[] | "\(.result)\t\(.name)\t\(.details)"' "$final/summary.json"
    echo "box-nightly: summary in $final/summary.json"
    exit "$status"
}

# The last lines of a log, for a details field.
last_lines() { # last_lines <count> <file>
    tail -n "$1" "$2" 2> /dev/null | sed "s#$clone/##g" || true
}

# No GitHub credential may be reachable from here (#86).
leaks=()
for variable in GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN CREDENTIALS_DIRECTORY; do
    [ -z "${!variable:-}" ] || leaks+=("\$$variable is set")
done
if "$gh" auth status > /dev/null 2>&1; then
    leaks+=("gh is logged in")
fi
for file in "${GH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/gh}/hosts.yml" "$HOME/.git-credentials"; do
    [ ! -r "$file" ] || leaks+=("$file is readable")
done
if [ "${#leaks[@]}" -gt 0 ]; then
    record "isolation" fail "a GitHub credential is reachable from the run: $(
        IFS=';'
        echo "${leaks[*]}"
    )"
    finish
fi

free_kb=$(df -Pk "$home" | awk 'NR == 2 { print $4 }')
free_gb=$((free_kb / 1024 / 1024))
if [ "$free_gb" -lt "$min_free_gb" ]; then
    record "disk" fail "only $free_gb GB free in $home; a run needs $min_free_gb GB"
    finish
fi

# The clone keeps ignored files (target/) between runs, so builds are
# incremental. A local mirror belongs to another user, so git is told to trust it.
trusted=()
case $repo in
    file://*) trusted=(-c "safe.directory=${repo#file://}") ;;
    /*) trusted=(-c "safe.directory=$repo") ;;
esac
if ! {
    { [ -d "$clone/.git" ] || git "${trusted[@]}" clone -q --no-checkout "$repo" "$clone"; } &&
        git -C "$clone" remote set-url origin "$repo" &&
        git "${trusted[@]}" -C "$clone" fetch -q --prune origin '+refs/heads/main:refs/remotes/origin/main' &&
        git -C "$clone" checkout -q --detach --force origin/main &&
        git -C "$clone" clean -q -ffd
} > "$logs/fetch.log" 2>&1; then
    record "fetch main" fail "$(last_lines 3 "$logs/fetch.log")"
    finish
fi
sha=$(git -C "$clone" rev-parse HEAD)

workflow=$clone/.github/workflows/nightly.yml
found=$(sed -n 's/^ *NIGHTLY: *\(nightly-[0-9-]*\) *$/\1/p' "$workflow" 2> /dev/null || true)
fuzz_version=$(sed -n '/cargo-fuzz@/{s/.*cargo-fuzz@\([0-9][0-9.]*\).*/\1/p;q;}' "$workflow" 2> /dev/null || true)
nextest_version=$(sed -n '/cargo-nextest@/{s/.*cargo-nextest@\([0-9][0-9.]*\).*/\1/p;q;}' \
    "$clone/.github/workflows/ci.yml" 2> /dev/null || true)
version='^[0-9]+\.[0-9]+\.[0-9]+$'
if ! [[ $found =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ && $fuzz_version =~ $version && $nextest_version =~ $version ]]; then
    record "toolchain" fail "cannot read one NIGHTLY toolchain and the cargo-fuzz version from .github/workflows/nightly.yml, and the cargo-nextest version from .github/workflows/ci.yml"
    finish
fi
nightly=$found
if ! {
    # The workspace toolchain, as rust-toolchain.toml names it.
    (cd "$clone" && "$rustup" toolchain install) &&
        "$rustup" toolchain install "$nightly" --profile minimal &&
        { [ "$("$cargo" +"$nightly" fuzz --version 2> /dev/null)" = "cargo-fuzz $fuzz_version" ] ||
            "$cargo" +"$nightly" install --locked "cargo-fuzz@$fuzz_version"; } &&
        { [ "$(cd "$clone" && "$cargo" nextest --version 2> /dev/null | cut -d ' ' -f 1,2)" = "cargo-nextest $nextest_version" ] ||
            (cd "$clone" && "$cargo" install --locked "cargo-nextest@$nextest_version"); }
} > "$logs/toolchain.log" 2>&1; then
    record "toolchain" fail "cannot install the toolchains, cargo-fuzz $fuzz_version and cargo-nextest $nextest_version: $(last_lines 2 "$logs/toolchain.log")"
    finish
fi

# The red-team suite (TRU-002), with the workspace's own toolchain.
redteam_status=0
(cd "$clone" && timeout --kill-after=60 3600 "$cargo" nextest run --profile redteam) \
    > "$logs/redteam.log" 2>&1 || redteam_status=$?
redteam_summary=$(sed -n 's/^ *Summary \[[^]]*\] *//p' "$logs/redteam.log" | tail -n 1)
if [ "$redteam_status" = 0 ]; then
    record "red team" ok "${redteam_summary:-passed}"
else
    redteam_failed=$(sed -n 's/^ *\(FAIL\|SIGSEGV\|SIGABRT\|SIGKILL\|TIMEOUT\) \[[^]]*\] *//p' "$logs/redteam.log" |
        sort -u | head -n 5 | paste -sd ',' - | sed 's/,/, /g' || true)
    record "red team" fail "exit $redteam_status; ${redteam_summary:-$(last_lines 2 "$logs/redteam.log")}${redteam_failed:+; failed: $redteam_failed}"
fi

# The G7 benchmarks (#119) against overview.md's budgets, in release mode.
# Their phase1.json goes with the run.
bench_status=0
(cd "$clone" && timeout --kill-after=60 3600 "$cargo" xtask bench-check) \
    > "$logs/bench.log" 2>&1 || bench_status=$?
bench_lines=$(sed -n 's/^  \(ok  \|FAIL\|info\) //p' "$logs/bench.log" | paste -sd ';' - | sed 's/;/; /g' || true)
if [ -f "$clone/target/bench/phase1.json" ]; then
    cp "$clone/target/bench/phase1.json" "$run/phase1.json"
fi
if [ "$bench_status" = 0 ]; then
    record "benchmarks" ok "${bench_lines:-within budget}"
else
    record "benchmarks" fail "exit $bench_status; ${bench_lines:-$(last_lines 2 "$logs/bench.log")}"
fi

# The plan's and the worker's depth and token tests in release mode (#567,
# criterion 5): the stack a parse needs differs by profile, and the test job
# builds debug only. The benchmarks above have built most of it.
depth_status=0
(cd "$clone" && timeout --kill-after=60 3600 "$cargo" nextest run --release --profile release-depth) \
    > "$logs/release-depth.log" 2>&1 || depth_status=$?
depth_summary=$(sed -n 's/^ *Summary \[[^]]*\] *//p' "$logs/release-depth.log" | tail -n 1)
if [ "$depth_status" = 0 ]; then
    record "release depth" ok "${depth_summary:-passed}"
else
    depth_failed=$(sed -n 's/^ *\(FAIL\|SIGSEGV\|SIGBUS\|SIGABRT\|SIGKILL\|TIMEOUT\) \[[^]]*\] *//p' "$logs/release-depth.log" |
        sort -u | head -n 5 | paste -sd ',' - | sed 's/,/, /g' || true)
    record "release depth" fail "exit $depth_status; ${depth_summary:-$(last_lines 2 "$logs/release-depth.log")}${depth_failed:+; failed: $depth_failed}"
fi

if ! target_list=$(cd "$clone" && "$cargo" +"$nightly" fuzz list 2> "$logs/fuzz-list.log"); then
    record "fuzz targets" fail "cargo fuzz list failed: $(last_lines 2 "$logs/fuzz-list.log")"
    finish
fi
if [ -z "$target_list" ]; then
    record "fuzz targets" fail "cargo fuzz list found no targets"
    finish
fi
mapfile -t targets <<< "$target_list"
for target in "${targets[@]}"; do
    if ! [[ $target =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
        record "fuzz targets" fail "cargo fuzz list printed '$target', which is not a target name"
        finish
    fi
done
if ! (cd "$clone" && "$cargo" +"$nightly" fuzz build) > "$logs/fuzz-build.log" 2>&1; then
    record "fuzz build" fail "$(last_lines 3 "$logs/fuzz-build.log")"
    finish
fi

# One target, in the background: its corpus persists in $home/corpus/<target>,
# and its exit status goes to logs/fuzz-<target>.status. The committed seeds
# (fuzz/seeds/<target>, TRU-003) are read as a second corpus; libFuzzer
# writes new inputs to the first only.
fuzz_one() { # fuzz_one <target>
    local target=$1 status=0 seeds=() flags=()
    mkdir -p "$home/corpus/$target"
    rm -rf "$clone/fuzz/artifacts/$target"
    if [ -d "$clone/fuzz/seeds/$target" ]; then
        seeds=("$clone/fuzz/seeds/$target")
    fi
    # The target's own libFuzzer flags (fuzz/flags/<target>, one line),
    # after CI's, so they win (a tighter timeout or memory cap; #338).
    if [ -f "$clone/fuzz/flags/$target" ]; then
        read -ra flags < "$clone/fuzz/flags/$target"
    fi
    (cd "$clone" && timeout --kill-after=60 $((fuzz_seconds + 900)) \
        "$cargo" +"$nightly" fuzz run "$target" "$home/corpus/$target" "${seeds[@]}" -- \
        -max_total_time="$fuzz_seconds" -rss_limit_mb=2048 "${flags[@]}") > "$logs/fuzz-$target.log" 2>&1 || status=$?
    echo "$status" > "$logs/fuzz-$target.status"
}
running=0
for target in "${targets[@]}"; do
    fuzz_one "$target" &
    running=$((running + 1))
    if [ "$running" -ge "$jobs" ]; then
        wait -n || true
        running=$((running - 1))
    fi
done
wait

# Describes a saved crash input as a crash object in $run/crashes.jsonl, and
# prints the details text for its target's check.
crash_record() { # crash_record <target> <input, relative to the run> <log>
    local target=$1 input=$2 log=$3 kind location message frame signature excerpt
    kind=$(basename "$input")
    kind=${kind%%-*}
    location=$(grep -m 1 -oE 'panicked at [^ ]+:[0-9]+:[0-9]+' "$log" | sed 's/^panicked at //' || true)
    location=${location#"$clone/"}
    message=$(grep -m 1 -A 1 'panicked at' "$log" | sed -n 2p || true)
    if [ -z "$location" ]; then
        # No panic: the sanitizer's or libFuzzer's error, and the first callgate frame.
        location=$(grep -m 1 -oE 'ERROR: [A-Za-z]+: [A-Za-z -]+' "$log" | sed 's/^ERROR: //; s/ *$//' || true)
        frame=$(grep -m 1 -oE ' in [A-Za-z0-9_:<>]*callgate[A-Za-z0-9_:<>]*' "$log" |
            sed 's/^ in //; s/::h[0-9a-f]\{16\}$//' || true)
        location="${location:-$kind}${frame:+ in $frame}"
    fi
    # The reporter puts the place in an issue title: a small character set.
    location=$(printf '%s' "$location" | tr -c 'A-Za-z0-9 _./:<>(),+=-' '?')
    location=${location:0:200}
    signature=box-nightly-crash-$(printf '%s\n%s\n%s\n' "$target" "$kind" "$location" | sha256sum | cut -c 1-16)
    excerpt=$(awk '/panicked at|ERROR: / { p = 1 } p && n++ < 60' "$log" |
        sed 's/\x1b\[[0-9;]*m//g' | sed "s#$clone/##g" | tr -d '\000-\010\013-\037\177' | tr '`' "'" | head -c 8000)
    jq -cn --arg target "$target" --arg kind "$kind" --arg location "$location" \
        --arg message "$(plain "$message" 300)" --arg signature "$signature" \
        --arg input "$input" --arg log "$excerpt" \
        '{target: $target, kind: $kind, location: $location, message: $message,
          signature: $signature, input: $input, log: $log}' >> "$run/crashes.jsonl"
    echo "$kind at $location"
}

for target in "${targets[@]}"; do
    log=$logs/fuzz-$target.log
    status=$(cat "$logs/fuzz-$target.status" 2> /dev/null || echo "unknown")
    crashes=()
    for kind in crash oom timeout leak; do
        for artifact in "$clone/fuzz/artifacts/$target/$kind"-*; do
            [ ! -f "$artifact" ] || crashes+=("$artifact")
        done
    done
    if [ "${#crashes[@]}" -gt 0 ]; then
        mkdir -p "$run/crashes/$target"
        found=()
        for artifact in "${crashes[@]}"; do
            cp "$artifact" "$run/crashes/$target/"
            found+=("$(crash_record "$target" "crashes/$target/$(basename "$artifact")" "$log")")
        done
        record "fuzz $target" fail "$(printf '%s; ' "${found[@]}" | sed 's/; $//')"
    elif [ "$status" = 0 ]; then
        runs=$(sed -n 's/^Done \([0-9]*\) runs in \([0-9]*\) second.*/\1 runs in \2 s/p' "$log" | tail -n 1)
        corpus=$(find "$home/corpus/$target" -type f | wc -l)
        record "fuzz $target" ok "${runs:-finished}; corpus of $corpus inputs"
    else
        record "fuzz $target" fail "exit $status without a crash input: $(last_lines 2 "$log")"
    fi
done
finish
