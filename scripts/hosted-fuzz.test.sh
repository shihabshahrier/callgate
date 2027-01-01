#!/usr/bin/env bash
# Tests for hosted-fuzz.sh (#621): the hosted nightly's run of one fuzz
# target prints one line from an allow list, and nothing the fuzzer printed
# or wrote. A fake cargo stands in for `cargo fuzz run`: its "fuzzer"
# prints a marker on stdout and stderr, in hex and base64 too, as libFuzzer
# prints a crashing input, and writes the marker into the crash file it
# leaves, as libFuzzer does. A case fails if the marker, in any of those
# forms, is anywhere in what the script printed.
# Usage: hosted-fuzz.test.sh
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
fuzz=$scripts/hosted-fuzz.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
marker='crash-input-MARKER-a9f3-5ec2'
marker_b64=$(printf '%s' "$marker" | base64)
marker_hex=$(printf '%s' "$marker" | od -An -tx1 | tr -d ' \n')
failures=0
fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

# The fake cargo, for `cargo +<nightly> fuzz run <target> <dirs> -- <flags>`.
# FAKE_END says how its "fuzzer" ends: ok; crash, oom, timeout or leak (a
# file of that kind under fuzz/artifacts/<target>/, then exit 1; FAKE_FILE
# names it otherwise); plain (exit 1, no file). FAKE_SEED and FAKE_RUNS are
# what it says of its seed and its runs. With FAKE_DICT set, its last lines
# are the dictionary block libFuzzer prints after a run that found new
# inputs (#753). With FAKE_INPUT_LINE set, a crash also prints that line
# after its last status line, as libFuzzer prints a crashing input: bytes 32
# to 126 as they are, every other byte escaped, so never a tab.
mkdir -p "$t/bin"
cat > "$t/bin/cargo" << 'FAKE'
#!/usr/bin/env bash
target=$4
echo "$*" > "$FAKE_ARGS"
echo "INFO: Seed: ${FAKE_SEED:-4242}"
echo "$FAKE_MARKER on stdout"
echo "$FAKE_MARKER on stderr" >&2
printf '#2\tINITED cov: 1 ft: 1 corp: 1/1b exec/s: 0 rss: 1Mb\n'
printf '#%s\tDONE   cov: 1 ft: 1 corp: 1/1b exec/s: 1 rss: 1Mb\n' "${FAKE_RUNS:-1234}"
if [ -n "${FAKE_DICT:-}" ]; then
    echo "###### Recommended dictionary. ######"
    echo '"\x00\x01" # Uses: 12'
    echo '"jsonrpc" # Uses: 7'
    echo "###### End of recommended dictionary. ######"
    echo "Done ${FAKE_RUNS:-1234} runs in 5 second(s)"
fi
case $FAKE_END in
    ok) exit 0 ;;
    plain)
        echo "==1== ERROR: libFuzzer: $FAKE_MARKER" >&2
        exit 1
        ;;
    plain-file)
        mkdir -p "fuzz/artifacts/$target"
        printf '%s' "$FAKE_MARKER" > "fuzz/artifacts/$target/$FAKE_FILE"
        echo "Test unit written to ./fuzz/artifacts/$target/$FAKE_FILE" >&2
        exit 1
        ;;
    *)
        file=${FAKE_FILE:-$FAKE_END-0123abcd}
        mkdir -p "fuzz/artifacts/$target"
        printf '%s' "$FAKE_MARKER" > "fuzz/artifacts/$target/$file"
        if [ -n "${FAKE_INPUT_LINE:-}" ]; then
            printf '%s\n' "$FAKE_INPUT_LINE" >&2
        fi
        echo "artifact_prefix='./'; Test unit written to ./fuzz/artifacts/$target/$file" >&2
        printf '0x%s,\n' "$(printf '%s' "$FAKE_MARKER" | od -An -tx1 | tr -d ' \n')" >&2
        echo "Base64: $(printf '%s' "$FAKE_MARKER" | base64)" >&2
        exit 1
        ;;
esac
FAKE
chmod +x "$t/bin/cargo"

# run <name> <end> [VAR=value ...] [-- <target>]: the script in a checkout
# of its own, as a step runs it. Sets `out` (what it printed) and `status`.
run() {
    local name=$1 end=$2 target=http_body
    shift 2
    local vars=()
    while [ $# -gt 0 ]; do
        if [ "$1" = -- ]; then
            target=$2
            break
        fi
        vars+=("$1")
        shift
    done
    checkout=$t/$name/checkout
    runner=$t/$name/runner
    mkdir -p "$checkout/fuzz/seeds/http_body" "$runner"
    status=0
    # `${vars[@]+...}`: an empty array is unset to bash 3.2's `set -u` (macOS).
    out=$(cd "$checkout" && env PATH="$t/bin:$PATH" RUNNER_TEMP="$runner" \
        NIGHTLY=nightly-2026-10-31 FUZZ_SECONDS=5 FAKE_MARKER="$marker" FAKE_END="$end" \
        FAKE_ARGS="$t/$name/args" ${vars[@]+"${vars[@]}"} "$fuzz" "$target" 2>&1) || status=$?
}

# Nothing of the marker, in any form, in what the script printed.
quiet() { # quiet <case>
    for form in "$marker" "$marker_b64" "$marker_hex"; do
        if [[ $out == *"$form"* ]]; then
            fail "$1: the script printed the fuzzer's output: $out"
            return
        fi
    done
}

# 1. A run that finds nothing: the one line, and exit 0.
run ok ok
quiet ok
[ "$status" -eq 0 ] || fail "ok: exit $status"
[ "$out" = "fuzz http_body: ok, 1234 runs, seed 4242" ] || fail "ok: printed '$out'"
# The fuzzer's output is kept on the runner, outside the checkout.
grep -q "$marker" "$t/ok/runner/fuzz-http_body.out" || fail "ok: the output was not kept under RUNNER_TEMP"
# The flags: its seeds as a second corpus, and the time it was given.
grep -q -- "+nightly-2026-10-31 fuzz run http_body fuzz/corpus/http_body fuzz/seeds/http_body -- -max_total_time=5 -rss_limit_mb=2048" "$t/ok/args" ||
    fail "ok: cargo was run as '$(cat "$t/ok/args")'"

# 1b. A run that found new inputs ends with libFuzzer's dictionary block,
# whose lines start with `#` too: the count is still the last status line's
# (#753).
run dict ok FAKE_DICT=1
quiet dict
[ "$status" -eq 0 ] || fail "dict: exit $status"
[ "$out" = "fuzz http_body: ok, 1234 runs, seed 4242" ] || fail "dict: printed '$out'"

# 2. Each kind of crash file: its kind, the job fails, and nothing of the
# input or the output is printed. The input stays where libFuzzer left it.
for kind in crash oom timeout leak; do
    run "$kind" "$kind"
    quiet "$kind"
    [ "$status" -ne 0 ] || fail "$kind: exit 0"
    [ "$out" = "fuzz http_body: $kind, 1234 runs, seed 4242" ] || fail "$kind: printed '$out'"
    [ -f "$t/$kind/checkout/fuzz/artifacts/http_body/$kind-0123abcd" ] || fail "$kind: the crash file is gone"
done

# 2b. A crashing input that starts like a status line, `#777` and a space,
# printed after the last status line: its digits are the input's, not a
# count, so the count is still the last status line's (8214942350 on #764).
run input crash "FAKE_INPUT_LINE=#777 x"
quiet input
[ "$status" -ne 0 ] || fail "input: exit 0"
[ "$out" = "fuzz http_body: crash, 1234 runs, seed 4242" ] || fail "input: printed '$out'"

# 3. An exit with no crash file: `failed`.
run plain plain
quiet plain
[ "$status" -ne 0 ] || fail "plain: exit 0"
[ "$out" = "fuzz http_body: failed, 1234 runs, seed 4242" ] || fail "plain: printed '$out'"

# 3b. A crash file of another kind (libFuzzer's `slow-unit-…` with
# -report_slow_units, `minimized-from-…`): `failed`, and nothing of the
# file's name, here the marker in hex (the tester's finding 1 on #622).
run slow plain-file "FAKE_FILE=slow-unit-$marker_hex"
quiet slow
[ "$status" -ne 0 ] || fail "slow: exit 0"
[ "$out" = "fuzz http_body: failed, 1234 runs, seed 4242" ] || fail "slow: printed '$out'"

# 3c. A target's own flags (fuzz/flags/<target>) come last, so they win
# (the tester's finding 2 on #622).
mkdir -p "$t/flags/checkout/fuzz/flags"
echo "-timeout=5 -dict=fuzz/dicts/http_body" > "$t/flags/checkout/fuzz/flags/http_body"
run flags ok
[ "$status" -eq 0 ] || fail "flags: exit $status"
[[ "$(cat "$t/flags/args")" == *" -max_total_time=5 -rss_limit_mb=2048 -timeout=5 -dict=fuzz/dicts/http_body" ]] ||
    fail "flags: cargo was run as '$(cat "$t/flags/args")'"

# 4. A seed or a count of runs that is not all digits is left out, not
# escaped; the marker in it is not printed. A line `#<count>` whose count is
# not all digits is not a status line, so the count is the last one that is
# (#753): here the fuzzer's `INITED` line, 2.
run seed crash "FAKE_SEED=42$marker"
quiet seed
[ "$out" = "fuzz http_body: crash, 1234 runs" ] || fail "seed: printed '$out'"
run runs crash "FAKE_RUNS=12$marker"
quiet runs
[ "$out" = "fuzz http_body: crash, 2 runs, seed 4242" ] || fail "runs: printed '$out'"

# 5. A target's name that is not [a-z0-9_]+ is refused before anything
# runs, and not printed.
run name ok -- "http_body;$marker"
quiet name
[ "$status" -eq 2 ] || fail "name: exit $status"
[ ! -e "$t/name/args" ] || fail "name: the fuzzer ran"

# 6. The workflow runs the fuzzer only through this script, and nothing
# else in it reads or ships what the fuzzer leaves (the tester's finding 3
# on #622; #621, criteria 1 and 2).
workflow=$scripts/../.github/workflows/nightly.yml
if grep -n 'upload-artifact' "$workflow"; then
    fail "nightly.yml uploads an artifact"
fi
step=$(awk '/- name: Fuzz for 30 minutes/ { getline; sub(/^ +/, ""); print; exit }' "$workflow")
# shellcheck disable=SC2016 # $TARGET is workflow text, not shell
[ "$step" = 'run: scripts/hosted-fuzz.sh "$TARGET"' ] || fail "nightly.yml's fuzz step runs '$step'"
if grep -nE 'fuzz/artifacts|fuzz/corpus|RUNNER_TEMP' "$workflow"; then
    fail "nightly.yml names what the fuzzer leaves"
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures failed"
    exit 1
fi
echo "hosted-fuzz.test.sh: all passed"
