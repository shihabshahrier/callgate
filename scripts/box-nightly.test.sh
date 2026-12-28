#!/usr/bin/env bash
# Tests for box-nightly.sh, the run side: whole runs against a fixture
# repository, with fake cargo, rustup and gh commands that record what they
# are asked to do. The run writes summary.json; one case also hands a run's
# output to box-nightly-report.py, so the two sides agree on schema 1. The
# last cases check the installer's arguments (#540).
# Usage: box-nightly.test.sh
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
nightly=$scripts/box-nightly.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

fixture_repo() { # fixture_repo <dir> <nightly.yml text> [ci.yml text]
    git init -q -b main "$1"
    git -C "$1" config user.name "Ada Author"
    git -C "$1" config user.email "ada@example.com"
    git -C "$1" config commit.gpgsign false
    mkdir -p "$1/.github/workflows"
    printf '%s\n' "$2" > "$1/.github/workflows/nightly.yml"
    printf '%s\n' "${3:-jobs: {\}}" > "$1/.github/workflows/ci.yml"
    git -C "$1" add -A
    git -C "$1" commit -q -m base
}
origin=$t/origin
# shellcheck disable=SC2016 # $NIGHTLY is workflow text, not shell
fixture_repo "$origin" 'env:
  # A dated nightly.
  NIGHTLY: nightly-2026-10-31
jobs:
  fuzz:
    steps:
      - run: cargo +"$NIGHTLY" install --locked cargo-fuzz@0.13.2' '
jobs:
  test:
    steps:
      - uses: taiki-e/install-action
        with:
          tool: cargo-nextest@0.9.149,cargo-insta@1.49.0'
# Committed seeds for one target (TRU-003): read as a second corpus.
mkdir -p "$origin/fuzz/seeds/alpha"
printf 'seed' > "$origin/fuzz/seeds/alpha/valid"
# A target's own libFuzzer flags (#338): appended after CI's.
mkdir -p "$origin/fuzz/flags"
printf -- '-timeout=5 -rss_limit_mb=1024\n' > "$origin/fuzz/flags/beta"
git -C "$origin" add -A
git -C "$origin" commit -q -m seeds
fixture_repo "$t/origin-without-nightly" 'jobs: {}'

mkdir -p "$t/bin"
cat > "$t/bin/cargo" << 'EOF'
#!/usr/bin/env bash
# Fake cargo: records its arguments, and any credential it can see.
set -euo pipefail
echo "$*" >> "$FAKE/cargo.log"
env | grep -E '^(GH_TOKEN|GITHUB_TOKEN|CREDENTIALS_DIRECTORY)=' >> "$FAKE/leak.log" || true
case $1 in +*) shift ;; esac
case "$1 ${2:-}" in
    "fuzz --version") echo "cargo-fuzz ${FAKE_FUZZ_VERSION:-0.13.2}" ;;
    "nextest --version") echo "cargo-nextest ${FAKE_NEXTEST_VERSION:-0.9.149} (fake 2026-10-28)" ;;
    "install --locked") ;;
    # shellcheck disable=SC2086 # one target per word
    "fuzz list") printf '%s\n' ${FAKE_TARGETS-alpha beta gamma} ;;
    "fuzz build") exit "${FAKE_BUILD_STATUS:-0}" ;;
    "fuzz run")
        target=$3 corpus=$4
        echo "$*" >> "$FAKE/fuzz-run.log"
        if [[ " ${FAKE_CRASH:-} " == *" $target "* ]]; then
            mkdir -p "fuzz/artifacts/$target"
            printf 'boom' > "fuzz/artifacts/$target/crash-0123abcd"
            echo "INFO: Seed: 1234"
            echo "thread '<unnamed>' panicked at $PWD/${FAKE_CRASH_FILE:-crates/callgate-proto/src/sandbox.rs}:42:9:"
            printf '%b\n' "${FAKE_CRASH_MESSAGE:-frame length 7 is over the limit 4}"
            echo "==1== ERROR: libFuzzer: deadly signal"
            exit 77
        fi
        touch "$corpus/input-$target"
        echo "Done 1234 runs in 5 second(s)"
        ;;
    "xtask bench-check")
        mkdir -p target/bench
        if [ "${FAKE_BENCH:-pass}" = fail ]; then
            echo "  FAIL gate_overhead: p50 9.700 ms (budget < 1 ms), p99 14.000 ms (budget < 5 ms)"
            echo "  info gate_overhead_fsync: p50 10.100 ms, p99 20.000 ms (reported, no budget)"
            echo "  ok   tier0_latency: p50 1.200 ms (budget < 50 ms)"
            echo '{"schema": 1, "pass": false}' > target/bench/phase1.json
            exit 1
        fi
        echo "  ok   gate_overhead: p50 0.600 ms (budget < 1 ms), p99 2.000 ms (budget < 5 ms)"
        echo "  info gate_overhead_fsync: p50 10.100 ms, p99 20.000 ms (reported, no budget)"
        echo "  ok   tier0_latency: p50 1.200 ms (budget < 50 ms)"
        echo '{"schema": 1, "pass": true}' > target/bench/phase1.json
        ;;
    "nextest run")
        if [[ " $* " == *" --profile release-depth "* ]]; then
            if [ "${FAKE_RELEASE_DEPTH:-pass}" = fail ]; then
                echo "     SIGSEGV [   0.1s] callgate-catalog plan::token_tests::app_001_deep"
                echo "     Summary [   0.5s] 9 tests run: 8 passed, 1 failed, 0 skipped"
                exit 100
            fi
            echo "     Summary [   0.5s] 9 tests run: 9 passed, 0 skipped"
            exit 0
        fi
        if [ "${FAKE_REDTEAM:-pass}" = fail ]; then
            echo "        FAIL [   0.1s] callgate-exec::it redteam::escape_by_symlink"
            echo "     Summary [   0.5s] 3 tests run: 2 passed, 1 failed, 0 skipped"
            exit 100
        fi
        echo "     Summary [   0.5s] 3 tests run: 3 passed, 0 skipped"
        ;;
    *)
        echo "fake cargo: unexpected arguments: $*" >&2
        exit 3
        ;;
esac
EOF

cat > "$t/bin/rustup" << 'EOF'
#!/usr/bin/env bash
echo "$*" >> "$FAKE/rustup.log"
echo "$PWD: $*" >> "$FAKE/rustup-where.log"
EOF

cat > "$t/bin/gh" << 'EOF'
#!/usr/bin/env bash
# Fake gh: records each call; logged in only when the case says so.
echo "$*" >> "$FAKE/gh.log"
[ "$*" = "auth status" ] && [ "${FAKE_GH_LOGGED_IN:-}" = 1 ]
EOF
chmod +x "$t/bin/"*

new_case() { # prints a new case directory: the fakes' records, the run's home and out
    mktemp -d "$t/case.XXXXXX"
}

status=0
run() { # run <case> [NAME=value...]: one box-nightly.sh run; sets $status
    local dir=$1
    shift
    mkdir -p "$dir/user"
    status=0
    env -u GH_TOKEN -u GITHUB_TOKEN -u GH_CONFIG_DIR -u XDG_CONFIG_HOME -u CREDENTIALS_DIRECTORY \
        HOME="$dir/user" FAKE="$dir" BOX_NIGHTLY_HOME="$dir/home" BOX_NIGHTLY_OUT="$dir/out" \
        BOX_NIGHTLY_REPO="$origin" BOX_NIGHTLY_FUZZ_SECONDS=5 BOX_NIGHTLY_MIN_FREE_GB=1 \
        BOX_NIGHTLY_CARGO="$t/bin/cargo" BOX_NIGHTLY_RUSTUP="$t/bin/rustup" BOX_NIGHTLY_GH="$t/bin/gh" \
        "$@" "$nightly" > "$dir/out.log" 2>&1 || status=$?
}

# The newest run's summary.json.
summary() { # summary <case>
    find "$1/out" -mindepth 2 -maxdepth 2 -name summary.json | sort | tail -n 1
}
# A jq query on the newest summary, as raw text.
q() { # q <case> <query>
    jq -r "$2" "$(summary "$1")"
}

failures=0
check() { # check <description> <command...>
    if "${@:2}"; then
        echo "ok   $1"
    else
        echo "FAIL $1"
        failures=$((failures + 1))
    fi
}
is() { [ "$1" = "$2" ]; }
matches() { [[ $1 =~ $2 ]]; }
has() { grep -qF -- "$2" "$1" 2> /dev/null; }
lacks() { ! grep -qF -- "$2" "$1" 2> /dev/null; }
lines() { # lines <file> <fixed text>: how many lines of the file contain the text
    grep -cF -- "$2" "$1" 2> /dev/null || true
}

head_sha=$(git -C "$origin" rev-parse HEAD)

# A clean night.
c=$(new_case)
run "$c"
check "a clean run exits 0" is "$status" 0
check "the run directory is named by time and commit" \
    matches "$(basename "$(dirname "$(summary "$c")")")" "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{6}Z-${head_sha:0:7}$"
check "no partial run directory is left" [ -z "$(find "$c/out" -maxdepth 1 -name '*.partial')" ]
check "the summary is schema 1" is "$(q "$c" .schema)" 1
check "the summary names the commit" is "$(q "$c" .commit)" "$head_sha"
check "the summary names the workflow's nightly" is "$(q "$c" .nightly)" nightly-2026-10-31
check "the summary lists the checks in order" \
    is "$(q "$c" '[.checks[].name] | join(",")')" "red team,benchmarks,release depth,fuzz alpha,fuzz beta,fuzz gamma"
check "every check passed" is "$(q "$c" '[.checks[].result] | unique | join(",")')" ok
check "the red-team details are nextest's summary" \
    is "$(q "$c" '.checks[0].details')" "3 tests run: 3 passed, 0 skipped"
check "each target has its runs and corpus" \
    is "$(q "$c" '.checks[5].details')" "1234 runs in 5 s; corpus of 1 inputs"
check "the release depth tests run in release, with their profile" \
    has "$c/cargo.log" "nextest run --release --profile release-depth"
check "the release depth details are nextest's summary" \
    is "$(q "$c" '.checks[2].details')" "9 tests run: 9 passed, 0 skipped"
check "the benchmarks run bench-check" has "$c/cargo.log" "xtask bench-check"
check "the benchmark details are bench-check's lines" \
    is "$(q "$c" '.checks[1].details')" \
    "gate_overhead: p50 0.600 ms (budget < 1 ms), p99 2.000 ms (budget < 5 ms); gate_overhead_fsync: p50 10.100 ms, p99 20.000 ms (reported, no budget); tier0_latency: p50 1.200 ms (budget < 50 ms)"
check "phase1.json goes with the run" has "$(dirname "$(summary "$c")")/phase1.json" '"pass": true'
check "there are no crashes" is "$(q "$c" '.crashes | length')" 0
check "every target is fuzzed, with CI's flags" [ "$(lines "$c/fuzz-run.log" " -- -max_total_time=5 -rss_limit_mb=2048")" = 3 ]
check "the corpus lives outside the clone" has "$c/fuzz-run.log" "fuzz run beta $c/home/corpus/beta --"
check "a target's own flags follow CI's" \
    has "$c/fuzz-run.log" "fuzz run beta $c/home/corpus/beta -- -max_total_time=5 -rss_limit_mb=2048 -timeout=5 -rss_limit_mb=1024"
check "a target without flags gets CI's alone" \
    has "$c/fuzz-run.log" "fuzz run alpha $c/home/corpus/alpha $c/home/callgate/fuzz/seeds/alpha -- -max_total_time=5 -rss_limit_mb=2048"
check "the corpus persists" [ -f "$c/home/corpus/beta/input-beta" ]
check "a target's seeds are its second corpus" \
    has "$c/fuzz-run.log" "fuzz run alpha $c/home/corpus/alpha $c/home/callgate/fuzz/seeds/alpha --"
check "the seeds are not written to" [ "$(ls "$c/home/callgate/fuzz/seeds/alpha")" = valid ]
check "fuzzing uses the workflow's nightly" has "$c/cargo.log" "+nightly-2026-10-31 fuzz run alpha"
check "the nightly toolchain is installed" has "$c/rustup.log" "toolchain install nightly-2026-10-31 --profile minimal"
check "the workspace toolchain is installed in the clone" has "$c/rustup-where.log" "$c/home/callgate: toolchain install"
check "cargo-fuzz and cargo-nextest are not reinstalled at the right versions" lacks "$c/cargo.log" "install"
check "the red-team suite runs with its profile" has "$c/cargo.log" "nextest run --profile redteam"
check "gh is only asked whether it is logged in" is "$(sort -u "$c/gh.log")" "auth status"
check "cargo never sees a credential" [ ! -s "$c/leak.log" ]

# A crash.
c=$(new_case)
run "$c" FAKE_CRASH=beta
check "a crash exits 1" is "$status" 1
check "the crash is described" \
    is "$(q "$c" '.crashes[0] | [.target, .kind, .location, .message, .input] | join("|")')" \
    "beta|crash|crates/callgate-proto/src/sandbox.rs:42:9|frame length 7 is over the limit 4|crashes/beta/crash-0123abcd"
check "the crash has a signature" matches "$(q "$c" '.crashes[0].signature')" '^box-nightly-crash-[0-9a-f]{16}$'
check "the crash input is saved in the run" is "$(cat "$(dirname "$(summary "$c")")/crashes/beta/crash-0123abcd")" boom
check "the crash log is from the panic, without clone paths" \
    is "$(q "$c" '.crashes[0].log | split("\n")[0]')" "thread '<unnamed>' panicked at crates/callgate-proto/src/sandbox.rs:42:9:"
check "the target's check names the crash" \
    is "$(q "$c" '.checks[4] | .result + ": " + .details')" "fail: crash at crates/callgate-proto/src/sandbox.rs:42:9"
check "the other targets still pass" is "$(q "$c" '.checks[3].result')" ok

check "the reporter accepts what the run wrote" \
    env BOX_NIGHTLY_OUT="$c/out" BOX_NIGHTLY_STATE="$c/report-state" \
    python3 -I "$scripts/box-nightly-report.py" --dry-run > "$c/report.log" 2>&1
check "the reporter would open an issue for the crash" has "$c/report.log" "would post an issue: fuzz: beta crash at"
check "the reporter found nothing to refuse" lacks "$c/report.log" "did not leave a summary.json"

# A panic message and place with characters the summary must not carry.
c=$(new_case)
# shellcheck disable=SC2016 # literal backticks, as a panic message may hold them
run "$c" FAKE_CRASH=gamma FAKE_CRASH_MESSAGE='bad `code`\033[31m red\ttab' FAKE_CRASH_FILE='src/we@ird`dir/x.rs'
check "the message loses backticks and control characters" \
    is "$(q "$c" '.crashes[0].message')" "bad 'code'[31m red tab"
check "the place keeps only title characters" \
    is "$(q "$c" '.crashes[0].location')" "src/we?ird?dir/x.rs:42:9"
check "the reporter accepts the cleaned summary" \
    env BOX_NIGHTLY_OUT="$c/out" BOX_NIGHTLY_STATE="$c/report-state" \
    python3 -I "$scripts/box-nightly-report.py" --dry-run > "$c/report.log" 2>&1

# A failing red-team test.
c=$(new_case)
run "$c" FAKE_REDTEAM=fail
check "a red-team failure exits 1" is "$status" 1
check "the summary names the failing test" is "$(q "$c" '.checks[0].details')" \
    "exit 100; 3 tests run: 2 passed, 1 failed, 0 skipped; failed: callgate-exec::it redteam::escape_by_symlink"
check "the fuzz targets still run" [ "$(wc -l < "$c/fuzz-run.log")" = 3 ]
check "the release depth tests are not the red team's" is "$(q "$c" '.checks[2].result')" ok

# A depth test that ends its process in release (#567, criterion 5).
c=$(new_case)
run "$c" FAKE_RELEASE_DEPTH=fail
check "a release depth failure exits 1" is "$status" 1
check "the release depth check names the test and its signal" \
    is "$(q "$c" '.checks[2] | .result + ": " + .details')" \
    "fail: exit 100; 9 tests run: 8 passed, 1 failed, 0 skipped; failed: callgate-catalog plan::token_tests::app_001_deep"
check "the fuzz targets still run after a depth failure" [ "$(wc -l < "$c/fuzz-run.log")" = 3 ]

# No credential may be reachable.
c=$(new_case)
run "$c" FAKE_GH_LOGGED_IN=1
check "a logged-in gh stops the run" is "$(q "$c" '.checks[0] | .name + ": " + .result')" "isolation: fail"
check "it says why" has "$(summary "$c")" "gh is logged in"
check "a stopped run builds nothing" [ ! -e "$c/cargo.log" ]

c=$(new_case)
run "$c" GH_TOKEN=gho_CANARYtoken
# shellcheck disable=SC2016 # the summary names the variable, with its $
check "a token in the environment stops the run" has "$(summary "$c")" '$GH_TOKEN is set'
check "the token's value is not written" lacks "$(summary "$c")" "CANARY"

c=$(new_case)
mkdir -p "$c/user/.config/gh"
printf 'oauth_token: gho_CANARYhosts\n' > "$c/user/.config/gh/hosts.yml"
run "$c"
check "a readable gh login stops the run" has "$(summary "$c")" "hosts.yml is readable"
check "the login's contents are not written" lacks "$(summary "$c")" "CANARY"

# Runs that cannot get far.
c=$(new_case)
run "$c" BOX_NIGHTLY_MIN_FREE_GB=999999999
check "too little disk exits 1" is "$status" 1
check "too little disk is reported" is "$(q "$c" '.checks[0] | .name + ": " + .result')" "disk: fail"
check "an unfetched run has no commit" is "$(q "$c" .commit)" null
check "its directory says so" matches "$(basename "$(dirname "$(summary "$c")")")" '-unfetched$'
check "too little disk builds nothing" [ ! -e "$c/cargo.log" ]

c=$(new_case)
run "$c" BOX_NIGHTLY_REPO="$t/no-such-repository"
check "a failed fetch is reported" is "$(q "$c" '.checks[0] | .name + ": " + .result')" "fetch main: fail"

c=$(new_case)
run "$c" BOX_NIGHTLY_REPO="file://$origin"
check "main can be fetched from a file:// mirror" is "$(q "$c" .commit)" "$head_sha"

c=$(new_case)
run "$c" BOX_NIGHTLY_REPO="$t/origin-without-nightly"
check "a workflow without the versions is reported" has "$(summary "$c")" "cannot read one NIGHTLY toolchain"
check "a workflow without the versions builds nothing" [ ! -e "$c/cargo.log" ]

c=$(new_case)
run "$c" FAKE_FUZZ_VERSION=0.12.0
check "another cargo-fuzz version is replaced" has "$c/cargo.log" "+nightly-2026-10-31 install --locked cargo-fuzz@0.13.2"

c=$(new_case)
run "$c" FAKE_NEXTEST_VERSION=0.9.100
check "another cargo-nextest version is replaced, with ci.yml's version" has "$c/cargo.log" "install --locked cargo-nextest@0.9.149"

c=$(new_case)
run "$c" FAKE_BUILD_STATUS=101
check "a failed fuzz build is reported" is "$(q "$c" '.checks[3] | .name + ": " + .result')" "fuzz build: fail"
check "a failed fuzz build still reports the red team" is "$(q "$c" '.checks[0].result')" ok
check "a failed fuzz build runs no target" [ ! -e "$c/fuzz-run.log" ]

c=$(new_case)
run "$c" FAKE_TARGETS=
check "no fuzz targets is a failure" is "$(q "$c" '.checks[3].details')" "cargo fuzz list found no targets"

c=$(new_case)
run "$c" FAKE_BENCH=fail
check "a benchmark over budget fails the night" is "$status" 1
check "the benchmark check says which" \
    is "$(q "$c" '.checks[1] | .result + ": " + .details')" \
    "fail: exit 1; gate_overhead: p50 9.700 ms (budget < 1 ms), p99 14.000 ms (budget < 5 ms); gate_overhead_fsync: p50 10.100 ms, p99 20.000 ms (reported, no budget); tier0_latency: p50 1.200 ms (budget < 50 ms)"
check "the fuzz targets still run after it" is "$(q "$c" '.checks[3].result')" ok
check "the failing phase1.json goes with the run" has "$(dirname "$(summary "$c")")/phase1.json" '"pass": false'

c=$(new_case)
run "$c" BOX_NIGHTLY_JOBS=1
check "one job at a time still fuzzes every target" [ "$(wc -l < "$c/fuzz-run.log")" = 3 ]

# Housekeeping.
c=$(new_case)
mkdir -p "$c/out/old" "$c/out/recent"
touch -d '40 days ago' "$c/out/old"
run "$c"
check "runs older than 30 days are removed" [ ! -e "$c/out/old" ]
check "recent runs are kept" [ -d "$c/out/recent" ]

c=$(new_case)
mkdir -p "$c/home"
exec 8> "$c/home/lock"
flock 8
run "$c"
exec 8>&-
check "a run while another holds the lock exits 1" is "$status" 1
check "it says why" has "$c/out.log" "another run holds"
check "it builds nothing" [ ! -e "$c/cargo.log" ]

# Settings.
for setting in BOX_NIGHTLY_FUZZ_SECONDS=abc BOX_NIGHTLY_JOBS=0 BOX_NIGHTLY_MIN_FREE_GB=-1 \
    BOX_NIGHTLY_HOME=relative BOX_NIGHTLY_OUT=relative; do
    c=$(new_case)
    run "$c" "$setting"
    check "$setting is refused with exit 2" is "$status" 2
done

# The installer's arguments (#540, F1 of the architect's read at a9156d86):
# the reports' repository, the tracking issue, then the source repository.
# Only the argument check is run here: past it, the installer needs root and
# the box's users, so it is run only as a user that is not root.
installer=$scripts/box-nightly-install.sh
if [ "$(id -u)" = 0 ]; then
    echo "skip the installer's argument check: these tests do not run the installer as root"
else
    for args in "" "7" "o/r" "7 o/r" "o 7" "o/r/x 7" "o/r 7x" "o/r 0" "o/r 7 8" "o/r 7" \
        "o/r 7 s" "o/r 7 s/r/x" "o/r 0 s/r" "o/r 7x s/r" "o 7 s/r" "7 o/r s/r" "o/r 7 s/r x"; do
        read -ra given <<< "$args"
        status=0
        bash "$installer" "${given[@]}" > "$t/install.log" 2>&1 || status=$?
        check "the installer refuses the arguments '$args' with exit 2" is "$status" 2
        check "and says what it takes ('$args')" has "$t/install.log" \
            "<reports owner>/<name> <tracking issue number> <source owner>/<name>"
    done
    status=0
    bash "$installer" o/r 7 s/r > "$t/install.log" 2>&1 || status=$?
    check "the installer takes the reports' repository, an issue and the source, then asks for root" is "$status" 1
    check "and says so" has "$t/install.log" "run it as root"
fi

if [ "$failures" -gt 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
