#!/usr/bin/env bash
# The dev box's nightly checks (#83): the red-team suite and every cargo-fuzz
# target, on the latest main. It posts a summary on the tracking issue and
# opens an issue for each new crash. The units in scripts/systemd/ run it as
# ghrunner every night; docs/engineering/testing.md ("Box nightly") says how
# to install it and how to run it by hand.
#
# Usage: box-nightly.sh
#
# Settings, from the environment (the service reads /etc/callgate-nightly/env):
#   BOX_NIGHTLY_ISSUE         the tracking issue's number (needed unless a dry run)
#   BOX_NIGHTLY_HOME          state directory: the clone, the fuzz corpus, the runs
#                             (logs and crash inputs, kept 30 days) and the known
#                             crashes (default: ~/nightly)
#   BOX_NIGHTLY_REPO          the repository to fetch main from
#                             (default: https://github.com/shihabshahrier/callgate.git)
#   BOX_NIGHTLY_GH_REPO       the repository to comment and open issues on
#                             (default: shihabshahrier/callgate)
#   BOX_NIGHTLY_FUZZ_SECONDS  how long each fuzz target runs (default: 1800)
#   BOX_NIGHTLY_JOBS          fuzz targets run at once (default: 4)
#   BOX_NIGHTLY_MIN_FREE_GB   free disk a run needs to start (default: 8)
#   BOX_NIGHTLY_DRY_RUN       1: print the summary and the issues, post nothing
#   BOX_NIGHTLY_CARGO, BOX_NIGHTLY_RUSTUP, BOX_NIGHTLY_GH
#                             the commands to run (default: cargo, rustup, gh);
#                             box-nightly.test.sh replaces them with fakes
# The GitHub token is the file $CREDENTIALS_DIRECTORY/github-token (systemd's
# LoadCredential). Only git and gh get it, as they run; the build, the tests and
# the fuzz targets do not. Without it, git and gh use their own login.
#
# The nightly toolchain and the cargo-fuzz version are read from the checked-out
# .github/workflows/nightly.yml, so the box fuzzes with what CI would use.
#
# Exit status:
#   0  every check passed and the summary was posted
#   1  a check failed, or the summary or an issue could not be posted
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

issue=${BOX_NIGHTLY_ISSUE:-}
home=${BOX_NIGHTLY_HOME:-$HOME/nightly}
repo=${BOX_NIGHTLY_REPO:-https://github.com/shihabshahrier/callgate.git}
gh_repo=${BOX_NIGHTLY_GH_REPO:-shihabshahrier/callgate}
fuzz_seconds=${BOX_NIGHTLY_FUZZ_SECONDS:-1800}
jobs=${BOX_NIGHTLY_JOBS:-4}
min_free_gb=${BOX_NIGHTLY_MIN_FREE_GB:-8}
dry_run=${BOX_NIGHTLY_DRY_RUN:-0}
cargo=${BOX_NIGHTLY_CARGO:-cargo}
rustup=${BOX_NIGHTLY_RUSTUP:-rustup}
gh=${BOX_NIGHTLY_GH:-gh}

[ -z "$issue" ] || whole_number BOX_NIGHTLY_ISSUE "$issue"
whole_number BOX_NIGHTLY_FUZZ_SECONDS "$fuzz_seconds"
whole_number BOX_NIGHTLY_JOBS "$jobs"
whole_number BOX_NIGHTLY_MIN_FREE_GB "$min_free_gb"
case $dry_run in
    0 | 1) ;;
    *) usage_error "BOX_NIGHTLY_DRY_RUN must be 0 or 1, not '$dry_run'" ;;
esac
[[ $gh_repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] ||
    usage_error "BOX_NIGHTLY_GH_REPO must be <owner>/<name>, not '$gh_repo'"
[ "$dry_run" = 1 ] || [ -n "$issue" ] ||
    usage_error "BOX_NIGHTLY_ISSUE is not set (set it, or BOX_NIGHTLY_DRY_RUN=1)"
case $home in
    /*) ;;
    *) usage_error "BOX_NIGHTLY_HOME must be an absolute path, not '$home'" ;;
esac

# The token's path; nothing below puts the token in an exported variable.
token_file=
if [ -n "${CREDENTIALS_DIRECTORY:-}" ] && [ -s "$CREDENTIALS_DIRECTORY/github-token" ]; then
    token_file=$CREDENTIALS_DIRECTORY/github-token
fi
unset CREDENTIALS_DIRECTORY GH_TOKEN GITHUB_TOKEN

gh_() {
    if [ -n "$token_file" ]; then
        GH_TOKEN=$(cat "$token_file") "$gh" "$@"
    else
        "$gh" "$@"
    fi
}

# git with the token as its credential. The helper reads the file, so the token
# is never on a command line or in the remote URL.
git_() {
    if [ -n "$token_file" ]; then
        # shellcheck disable=SC2016 # expanded by the helper's shell, not here
        BOX_NIGHTLY_TOKEN_FILE=$token_file git -c credential.helper= \
            -c 'credential.helper=!f() { [ "$1" = get ] || exit 0; echo username=x-access-token; echo "password=$(cat "$BOX_NIGHTLY_TOKEN_FILE")"; }; f' \
            "$@"
    else
        git "$@"
    fi
}

mkdir -p "$home"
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
run=$home/runs/$run_id
logs=$run/logs
clone=$home/callgate
known=$home/known-crashes.tsv
mkdir -p "$logs" "$home/corpus"
find "$home/runs" -mindepth 1 -maxdepth 1 -type d -mtime +30 -exec rm -rf {} +

# The checks, in order: name, `ok` or `FAIL`, details.
names=()
results=()
details=()
record() { # record <name> <ok|FAIL> <details>
    names+=("$1")
    results+=("$2")
    details+=("$3")
}

# A markdown table cell: one line, `|` escaped.
cell() {
    local text=${1//$'\n'/ }
    printf '%s' "${text//|/\\|}"
}

sha=
# Writes the summary, posts it on the tracking issue and exits.
finish() {
    local i failed=0 total=${#names[@]} summary=$run/summary.md status=0 commit verdict
    for i in "${!results[@]}"; do
        [ "${results[$i]}" = ok ] || failed=$((failed + 1))
    done
    if [ -n "$sha" ]; then commit="\`main\` at $sha"; else commit="\`main\` (not fetched)"; fi
    if [ "$failed" = 0 ]; then
        verdict="all $total checks passed"
    else
        verdict="$failed of $total checks failed"
        status=1
    fi
    {
        echo "[box-nightly] Run $run_id on $commit: $verdict."
        echo
        echo "| Check | Result | Details |"
        echo "|---|---|---|"
        for i in "${!names[@]}"; do
            printf '| %s | %s | %s |\n' "${names[$i]}" "${results[$i]}" "$(cell "${details[$i]}")"
        done
        echo
        echo "Took $((($(date -u +%s) - started) / 60)) min. Logs and crash inputs are on the box in \`$run/\` (kept 30 days)."
        if [ -e "$run/post-failed" ]; then
            echo
            echo "An issue for a crash could not be opened; see \`$logs/post.log\`."
        fi
    } > "$summary"
    cat "$summary"
    [ ! -e "$run/post-failed" ] || status=1
    if [ "$dry_run" = 1 ]; then
        echo "box-nightly: dry run, nothing posted"
    elif ! gh_ issue comment "$issue" --repo "$gh_repo" --body-file "$summary" >> "$logs/post.log" 2>&1; then
        echo "box-nightly: error: cannot post the summary on #$issue; see $logs/post.log" >&2
        status=1
    fi
    exit "$status"
}

# The last lines of a log, for a details cell.
last_lines() { # last_lines <count> <file>
    tail -n "$1" "$2" 2> /dev/null | sed "s#$clone/##g" || true
}

free_kb=$(df -Pk "$home" | awk 'NR == 2 { print $4 }')
free_gb=$((free_kb / 1024 / 1024))
if [ "$free_gb" -lt "$min_free_gb" ]; then
    record "disk" FAIL "only $free_gb GB free in $home; a run needs $min_free_gb GB"
    finish
fi

# The clone keeps ignored files (target/) between runs, so builds are incremental.
if ! {
    { [ -d "$clone/.git" ] || git_ clone -q --no-checkout "$repo" "$clone"; } &&
        git -C "$clone" remote set-url origin "$repo" &&
        git_ -C "$clone" fetch -q --prune origin '+refs/heads/main:refs/remotes/origin/main' &&
        git -C "$clone" checkout -q --detach --force origin/main &&
        git -C "$clone" clean -q -ffd
} > "$logs/fetch.log" 2>&1; then
    record "fetch main" FAIL "$(last_lines 3 "$logs/fetch.log")"
    finish
fi
sha=$(git -C "$clone" rev-parse HEAD)

workflow=$clone/.github/workflows/nightly.yml
nightly=$(sed -n 's/^ *NIGHTLY: *\(nightly-[0-9-]*\) *$/\1/p' "$workflow" 2> /dev/null || true)
fuzz_version=$(sed -n '/cargo-fuzz@/{s/.*cargo-fuzz@\([0-9][0-9.]*\).*/\1/p;q;}' "$workflow" 2> /dev/null || true)
if ! [[ $nightly =~ ^nightly-[0-9]{4}-[0-9]{2}-[0-9]{2}$ && $fuzz_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    record "toolchain" FAIL "cannot read one NIGHTLY toolchain and the cargo-fuzz version from .github/workflows/nightly.yml"
    finish
fi
if ! {
    "$rustup" toolchain install "$nightly" --profile minimal &&
        { [ "$("$cargo" +"$nightly" fuzz --version 2> /dev/null)" = "cargo-fuzz $fuzz_version" ] ||
            "$cargo" +"$nightly" install --locked "cargo-fuzz@$fuzz_version"; }
} > "$logs/toolchain.log" 2>&1; then
    record "toolchain" FAIL "cannot install $nightly and cargo-fuzz $fuzz_version: $(last_lines 2 "$logs/toolchain.log")"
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
    record "red team" FAIL "exit $redteam_status; ${redteam_summary:-$(last_lines 2 "$logs/redteam.log")}${redteam_failed:+; failed: $redteam_failed}"
fi

if ! target_list=$(cd "$clone" && "$cargo" +"$nightly" fuzz list 2> "$logs/fuzz-list.log"); then
    record "fuzz targets" FAIL "cargo fuzz list failed: $(last_lines 2 "$logs/fuzz-list.log")"
    finish
fi
if [ -z "$target_list" ]; then
    record "fuzz targets" FAIL "cargo fuzz list found no targets"
    finish
fi
mapfile -t targets <<< "$target_list"
for target in "${targets[@]}"; do
    if ! [[ $target =~ ^[A-Za-z0-9_-]+$ ]]; then
        record "fuzz targets" FAIL "cargo fuzz list printed '$target', which is not a target name"
        finish
    fi
done
if ! (cd "$clone" && "$cargo" +"$nightly" fuzz build) > "$logs/fuzz-build.log" 2>&1; then
    record "fuzz build" FAIL "$(last_lines 3 "$logs/fuzz-build.log")"
    finish
fi

# One target, in the background: its corpus persists in $home/corpus/<target>,
# and its exit status goes to logs/fuzz-<target>.status.
fuzz_one() { # fuzz_one <target>
    local target=$1 status=0
    mkdir -p "$home/corpus/$target"
    rm -rf "$clone/fuzz/artifacts/$target"
    (cd "$clone" && timeout --kill-after=60 $((fuzz_seconds + 900)) \
        "$cargo" +"$nightly" fuzz run "$target" "$home/corpus/$target" -- \
        -max_total_time="$fuzz_seconds" -rss_limit_mb=2048) > "$logs/fuzz-$target.log" 2>&1 || status=$?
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

# Matches a saved crash input to its issue, opening one for a new crash, and
# prints the details-cell text for it.
crash_issue() { # crash_issue <target> <saved input> <log>
    local target=$1 input=$2 log=$3 kind location message frame signature number='' searched='' state='' body title url closed=''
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
    signature=box-nightly-crash-$(printf '%s\n%s\n%s\n' "$target" "$kind" "$location" | sha256sum | cut -c 1-16)

    number=$(awk -F '\t' -v s="$signature" '$1 == s { n = $2 } END { print n }' "$known" 2> /dev/null || true)
    if [ -z "$number" ] && [ "$dry_run" != 1 ]; then
        number=$(gh_ issue list --repo "$gh_repo" --state all --search "\"$signature\" in:body" \
            --json number --jq '.[].number' 2>> "$logs/post.log" | head -n 1 || true)
        searched=$number
    fi
    if [ -n "$number" ]; then
        if [ "$dry_run" = 1 ]; then
            state=OPEN
        else
            # A failed lookup counts as open: a duplicate issue is worse than a missed reopen.
            state=$(gh_ issue view "$number" --repo "$gh_repo" --json state --jq .state 2>> "$logs/post.log" || echo OPEN)
        fi
        if [ "$state" != CLOSED ]; then
            [ -z "$searched" ] || printf '%s\t%s\n' "$signature" "$number" >> "$known"
            echo "$kind at \`$location\`: #$number (known)"
            return
        fi
        closed=$number
    fi

    body=$input.issue.md
    {
        echo "[box-nightly] The nightly fuzz run on the dev box found a new crash in \`$target\`."
        echo
        echo "| | |"
        echo "|---|---|"
        echo "| Target | \`$target\` |"
        echo "| Kind | $kind |"
        echo "| Where | \`$(cell "$location")\` |"
        [ -z "$message" ] || echo "| Message | \`$(cell "${message:0:300}")\` |"
        echo "| Commit | $sha |"
        echo "| Input | $(wc -c < "$input") bytes, sha256 \`$(sha256sum "$input" | cut -c 1-64)\`, on the box at \`$input\` (kept 30 days) |"
        echo "| Signature | \`$signature\` |"
        if [ -n "$closed" ]; then
            echo
            echo "The same signature was reported in #$closed, which is closed, so this may be a regression."
        fi
        echo
        echo "Reproduce it with the input saved as \`crash.bin\`:"
        echo
        echo '```sh'
        echo "cargo +$nightly fuzz run $target crash.bin"
        echo '```'
        echo
        if [ "$(wc -c < "$input")" -le 4096 ]; then
            echo "The input, in base64 (\`base64 -d > crash.bin\`):"
            echo
            echo '~~~'
            base64 < "$input"
            echo '~~~'
        else
            echo "The input is larger than 4 KiB; copy it from the box."
        fi
        echo
        echo "The log, from the panic or error:"
        echo
        echo '~~~'
        awk '/panicked at|ERROR: / { p = 1 } p && n++ < 60' "$log" |
            sed 's/\x1b\[[0-9;]*m//g' | sed "s#$clone/##g; s/~~~/~ ~ ~/g"
        echo '~~~'
        echo
        echo "Later nightly runs match crashes to this issue by the signature. Close it when the fix is merged; if the crash comes back after that, the nightly run opens a new issue."
    } > "$body"

    title="fuzz: $target $kind at $location"
    if [ "$dry_run" = 1 ]; then
        echo "$kind at \`$location\`: new issue (dry run, not opened; body in \`$body\`)"
        return
    fi
    if url=$(gh_ issue create --repo "$gh_repo" --title "${title:0:200}" --label bug --label area/tru \
        --body-file "$body" 2>> "$logs/post.log") && [[ ${url##*/} =~ ^[0-9]+$ ]]; then
        printf '%s\t%s\n' "$signature" "${url##*/}" >> "$known"
        echo "$kind at \`$location\`: #${url##*/} (new)"
    else
        touch "$run/post-failed"
        echo "$kind at \`$location\`: new, but the issue could not be opened"
    fi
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
            found+=("$(crash_issue "$target" "$run/crashes/$target/$(basename "$artifact")" "$log")")
        done
        record "fuzz $target" FAIL "$(printf '%s; ' "${found[@]}" | sed 's/; $//')"
    elif [ "$status" = 0 ]; then
        runs=$(sed -n 's/^Done \([0-9]*\) runs in \([0-9]*\) second.*/\1 runs in \2 s/p' "$log" | tail -n 1)
        corpus=$(find "$home/corpus/$target" -type f | wc -l)
        record "fuzz $target" ok "${runs:-finished}; corpus of $corpus inputs"
    else
        record "fuzz $target" FAIL "exit $status without a crash input: $(last_lines 2 "$log")"
    fi
done
finish
