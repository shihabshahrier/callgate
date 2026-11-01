#!/usr/bin/env bash
# Tests for box-nightly.sh: whole runs against a fixture repository, with fake
# cargo, rustup and gh commands that record what they are asked to do.
# Usage: box-nightly.test.sh
set -euo pipefail

nightly=$(cd "$(dirname "$0")" && pwd)/box-nightly.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

fixture_repo() { # fixture_repo <dir> <nightly.yml text>
    git init -q -b main "$1"
    git -C "$1" config user.name "Ada Author"
    git -C "$1" config user.email "ada@example.com"
    git -C "$1" config commit.gpgsign false
    mkdir -p "$1/.github/workflows"
    printf '%s\n' "$2" > "$1/.github/workflows/nightly.yml"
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
      - run: cargo +"$NIGHTLY" install --locked cargo-fuzz@0.13.2'
fixture_repo "$t/origin-without-nightly" 'jobs: {}'

mkdir -p "$t/creds" "$t/bin"
printf 'fixture-token\n' > "$t/creds/github-token"

cat > "$t/bin/cargo" << 'EOF'
#!/usr/bin/env bash
# Fake cargo: records its arguments, and any token it can see.
set -euo pipefail
echo "$*" >> "$FAKE/cargo.log"
env | grep -E '^(GH_TOKEN|GITHUB_TOKEN|CREDENTIALS_DIRECTORY|BOX_NIGHTLY_TOKEN_FILE)=' >> "$FAKE/leak.log" || true
case $1 in +*) shift ;; esac
case "$1 ${2:-}" in
    "fuzz --version") echo "cargo-fuzz ${FAKE_FUZZ_VERSION:-0.13.2}" ;;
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
            echo "thread '<unnamed>' panicked at $PWD/crates/callgate-proto/src/sandbox.rs:42:9:"
            echo "frame length 7 is over the limit 4"
            echo "==1== ERROR: libFuzzer: deadly signal"
            exit 77
        fi
        touch "$corpus/input-$target"
        echo "Done 1234 runs in 5 second(s)"
        ;;
    "nextest run")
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
EOF

cat > "$t/bin/gh" << 'EOF'
#!/usr/bin/env bash
# Fake gh: records each call and the token it got, and answers from files in $FAKE.
set -euo pipefail
echo "$*" >> "$FAKE/gh.log"
echo "${GH_TOKEN-<none>}" >> "$FAKE/gh-token.log"
value() { # value <flag> <arguments...>
    local flag=$1
    shift
    while [ $# -gt 1 ]; do
        if [ "$1" = "$flag" ]; then
            echo "$2"
            return
        fi
        shift
    done
}
case "$1 $2" in
    "issue comment")
        if [ "${FAKE_GH_FAIL:-}" = comment ]; then
            echo "HTTP 502: Bad Gateway" >&2
            exit 1
        fi
        n=$(find "$FAKE/posted" -name 'comment-*' | wc -l)
        cp "$(value --body-file "$@")" "$FAKE/posted/comment-$((n + 1)).md"
        echo "https://github.com/o/r/issues/$3#issuecomment-1"
        ;;
    "issue create")
        n=$(cat "$FAKE/next-issue")
        echo $((n + 1)) > "$FAKE/next-issue"
        cp "$(value --body-file "$@")" "$FAKE/posted/issue-$n.md"
        value --title "$@" > "$FAKE/posted/issue-$n.title"
        echo "https://github.com/o/r/issues/$n"
        ;;
    "issue list") cat "$FAKE/search" 2> /dev/null || true ;;
    "issue view") cat "$FAKE/state-$3" 2> /dev/null || echo OPEN ;;
    *)
        echo "fake gh: unexpected arguments: $*" >&2
        exit 3
        ;;
esac
EOF
chmod +x "$t/bin/"*

new_case() { # prints a new case directory: the fakes' records, and the run's home
    local dir
    dir=$(mktemp -d "$t/case.XXXXXX")
    mkdir -p "$dir/posted"
    echo 91 > "$dir/next-issue"
    echo "$dir"
}

status=0
run() { # run <case> [NAME=value...]: one box-nightly.sh run; sets $status
    local dir=$1
    shift
    status=0
    env FAKE="$dir" BOX_NIGHTLY_HOME="$dir/home" BOX_NIGHTLY_REPO="$origin" BOX_NIGHTLY_ISSUE=7 \
        BOX_NIGHTLY_GH_REPO=o/r BOX_NIGHTLY_FUZZ_SECONDS=5 BOX_NIGHTLY_MIN_FREE_GB=1 \
        BOX_NIGHTLY_CARGO="$t/bin/cargo" BOX_NIGHTLY_RUSTUP="$t/bin/rustup" BOX_NIGHTLY_GH="$t/bin/gh" \
        CREDENTIALS_DIRECTORY="$t/creds" "$@" "$nightly" > "$dir/out.log" 2>&1 || status=$?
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
has() { grep -qF -- "$2" "$1" 2> /dev/null; }
lacks() { ! grep -qF -- "$2" "$1" 2> /dev/null; }
lines() { # lines <file> <fixed text>: how many lines of the file contain the text
    grep -cF -- "$2" "$1" 2> /dev/null || true
}

# A clean night.
c=$(new_case)
run "$c"
summary=$c/posted/comment-1.md
check "a clean run exits 0" [ "$status" = 0 ]
check "it posts one summary on the tracking issue" [ "$(lines "$c/gh.log" "issue comment 7 --repo o/r")" = 1 ]
check "the summary names the commit and the verdict" \
    has "$summary" "on \`main\` at $(git -C "$origin" rev-parse HEAD): all 4 checks passed."
check "the summary has the red-team result" has "$summary" "| red team | ok | 3 tests run: 3 passed, 0 skipped |"
check "the summary has each target's runs and corpus" has "$summary" "| fuzz gamma | ok | 1234 runs in 5 s; corpus of 1 inputs |"
check "every target is fuzzed, with CI's flags" [ "$(lines "$c/fuzz-run.log" " -- -max_total_time=5 -rss_limit_mb=2048")" = 3 ]
check "the corpus lives outside the clone" has "$c/fuzz-run.log" "fuzz run beta $c/home/corpus/beta --"
check "the corpus persists" [ -f "$c/home/corpus/beta/input-beta" ]
check "fuzzing uses the workflow's nightly" has "$c/cargo.log" "+nightly-2026-10-31 fuzz run alpha"
check "the nightly toolchain is installed" has "$c/rustup.log" "toolchain install nightly-2026-10-31 --profile minimal"
check "cargo-fuzz is not reinstalled at the right version" lacks "$c/cargo.log" "install"
check "the red-team suite runs with its profile" has "$c/cargo.log" "nextest run --profile redteam"
check "gh gets the token" [ "$(sort -u "$c/gh-token.log")" = fixture-token ]
check "cargo never sees the token" [ ! -s "$c/leak.log" ]
check "no issue is opened" lacks "$c/gh.log" "issue create"

# A crash, the same crash the next night, and again after its issue is closed.
c=$(new_case)
run "$c" FAKE_CRASH=beta
summary=$c/posted/comment-1.md
check "a crash exits 1" [ "$status" = 1 ]
check "a new crash opens one issue" [ "$(lines "$c/gh.log" "issue create")" = 1 ]
check "the issue has the labels" has "$c/gh.log" "--label bug --label area/tru"
check "the issue title names the target, kind and place" \
    has "$c/posted/issue-91.title" "fuzz: beta crash at crates/callgate-proto/src/sandbox.rs:42:9"
check "the issue has the panic message" has "$c/posted/issue-91.md" "| Message | \`frame length 7 is over the limit 4\` |"
check "the issue has the input in base64" has "$c/posted/issue-91.md" "$(printf boom | base64)"
check "the issue says how to reproduce it" has "$c/posted/issue-91.md" "cargo +nightly-2026-10-31 fuzz run beta crash.bin"
check "the issue's log has no clone paths" lacks "$c/posted/issue-91.md" "$c/home/callgate/"
check "the crash input is saved in the run" [ -n "$(find "$c/home/runs" -path '*/crashes/beta/crash-0123abcd')" ]
check "the summary links the new issue" \
    has "$summary" "| fuzz beta | FAIL | crash at \`crates/callgate-proto/src/sandbox.rs:42:9\`: #91 (new) |"
check "the other targets still pass" has "$summary" "| fuzz alpha | ok |"
check "the summary counts the failure" has "$summary" "1 of 4 checks failed."

git -C "$origin" commit -q --allow-empty -m "next night"
run "$c" FAKE_CRASH=beta
check "the same crash the next night opens no issue" [ "$(lines "$c/gh.log" "issue create")" = 1 ]
check "it links the known issue" has "$c/posted/comment-2.md" ": #91 (known) |"
check "the next run checks out the new main" has "$c/posted/comment-2.md" "at $(git -C "$origin" rev-parse HEAD):"
check "the known crash is recorded once" [ "$(wc -l < "$c/home/known-crashes.tsv")" = 1 ]

echo CLOSED > "$c/state-91"
run "$c" FAKE_CRASH=beta
check "a crash whose issue is closed opens a new one" [ "$(lines "$c/gh.log" "issue create")" = 2 ]
check "the new issue points at the closed one" has "$c/posted/issue-92.md" "reported in #91, which is closed"
check "the summary links the new issue" has "$c/posted/comment-3.md" ": #92 (new) |"

# A crash that an open issue found by search already reports.
c=$(new_case)
echo 55 > "$c/search"
run "$c" FAKE_CRASH=alpha
check "a crash found by search opens no issue" lacks "$c/gh.log" "issue create"
check "it links the found issue" has "$c/posted/comment-1.md" "| fuzz alpha | FAIL | crash at \`crates/callgate-proto/src/sandbox.rs:42:9\`: #55 (known) |"
check "the search looks for the signature" \
    grep -qE '^issue list --repo o/r --state all --search "box-nightly-crash-[0-9a-f]{16}" in:body' "$c/gh.log"
check "the found issue is remembered" grep -qE $'^box-nightly-crash-[0-9a-f]{16}\t55$' "$c/home/known-crashes.tsv"

# A failing red-team test.
c=$(new_case)
run "$c" FAKE_REDTEAM=fail
check "a red-team failure exits 1" [ "$status" = 1 ]
check "the summary names the failing test" has "$c/posted/comment-1.md" \
    "| red team | FAIL | exit 100; 3 tests run: 2 passed, 1 failed, 0 skipped; failed: callgate-exec::it redteam::escape_by_symlink |"
check "the fuzz targets still run" [ "$(wc -l < "$c/fuzz-run.log")" = 3 ]

# Runs that cannot get far.
c=$(new_case)
run "$c" BOX_NIGHTLY_MIN_FREE_GB=999999999
check "too little disk exits 1" [ "$status" = 1 ]
check "too little disk is reported" has "$c/posted/comment-1.md" "| disk | FAIL | only "
check "too little disk builds nothing" [ ! -e "$c/cargo.log" ]

c=$(new_case)
run "$c" BOX_NIGHTLY_REPO="$t/no-such-repository"
check "a failed fetch exits 1" [ "$status" = 1 ]
check "a failed fetch is reported" has "$c/posted/comment-1.md" "on \`main\` (not fetched): 1 of 1 checks failed."

c=$(new_case)
run "$c" BOX_NIGHTLY_REPO="$t/origin-without-nightly"
check "a workflow without the versions is reported" \
    has "$c/posted/comment-1.md" "| toolchain | FAIL | cannot read one NIGHTLY toolchain"
check "a workflow without the versions builds nothing" [ ! -e "$c/cargo.log" ]

c=$(new_case)
run "$c" FAKE_FUZZ_VERSION=0.12.0
check "another cargo-fuzz version is replaced" has "$c/cargo.log" "+nightly-2026-10-31 install --locked cargo-fuzz@0.13.2"

c=$(new_case)
run "$c" FAKE_BUILD_STATUS=101
check "a failed fuzz build is reported" has "$c/posted/comment-1.md" "| fuzz build | FAIL |"
check "a failed fuzz build still reports the red team" has "$c/posted/comment-1.md" "| red team | ok |"
check "a failed fuzz build runs no target" [ ! -e "$c/fuzz-run.log" ]

c=$(new_case)
run "$c" FAKE_TARGETS=
check "no fuzz targets is a failure" has "$c/posted/comment-1.md" "| fuzz targets | FAIL | cargo fuzz list found no targets |"

c=$(new_case)
run "$c" BOX_NIGHTLY_JOBS=1
check "one job at a time still fuzzes every target" [ "$(wc -l < "$c/fuzz-run.log")" = 3 ]

# Posting.
c=$(new_case)
run "$c" FAKE_GH_FAIL=comment
check "a summary that cannot be posted exits 1" [ "$status" = 1 ]
check "the summary is kept in the run" [ -n "$(find "$c/home/runs" -name summary.md)" ]

c=$(new_case)
run "$c" BOX_NIGHTLY_DRY_RUN=1 BOX_NIGHTLY_ISSUE= FAKE_CRASH=gamma
check "a dry run calls no gh" [ ! -e "$c/gh.log" ]
check "a dry run prints the summary" has "$c/out.log" "| fuzz gamma | FAIL | crash at"
check "a dry run writes the issue body" [ -n "$(find "$c/home/runs" -name 'crash-0123abcd.issue.md')" ]
check "a dry run exits by the checks" [ "$status" = 1 ]

# Housekeeping.
c=$(new_case)
mkdir -p "$c/home/runs/old" "$c/home/runs/recent"
touch -d '40 days ago' "$c/home/runs/old"
run "$c"
check "runs older than 30 days are removed" [ ! -e "$c/home/runs/old" ]
check "recent runs are kept" [ -d "$c/home/runs/recent" ]

c=$(new_case)
mkdir -p "$c/home"
exec 8> "$c/home/lock"
flock 8
run "$c"
exec 8>&-
check "a run while another holds the lock exits 1" [ "$status" = 1 ]
check "it says why" has "$c/out.log" "another run holds"
check "it builds nothing" [ ! -e "$c/cargo.log" ]

# Settings.
for setting in BOX_NIGHTLY_FUZZ_SECONDS=abc BOX_NIGHTLY_JOBS=0 BOX_NIGHTLY_ISSUE=7x \
    BOX_NIGHTLY_ISSUE= BOX_NIGHTLY_DRY_RUN=yes BOX_NIGHTLY_GH_REPO=o BOX_NIGHTLY_HOME=relative; do
    c=$(new_case)
    run "$c" "$setting"
    check "$setting is refused with exit 2" [ "$status" = 2 ]
done

if [ "$failures" -gt 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "all passed"
