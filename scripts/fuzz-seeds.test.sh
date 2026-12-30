#!/usr/bin/env bash
# Tests for fuzz-seeds.sh (8182336143, 8183094342 and 8183122865 on #744):
# every target runs once over its seeds with its own flags and `-runs=0`
# last, the log gets one line per target and nothing the fuzzer printed, a
# target that fails on a seed fails the step after all have run, and so do a
# target whose seeds directory is missing or holds no file (before cargo is
# asked) and a `cargo fuzz list` that fails or lists nothing. A fake cargo stands in for `cargo fuzz list` and `cargo fuzz run`;
# its "fuzzer" prints a marker, which must not be printed.
# Usage: fuzz-seeds.test.sh
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
seeds=$scripts/fuzz-seeds.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
marker='seed-output-MARKER-41c7'
failures=0
fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

# The fake cargo: `+<nightly> fuzz list` prints FAKE_TARGETS, one a line, or
# exits 1 when FAKE_LIST_FAILS is set;
# `+<nightly> fuzz run <target> ...` appends its arguments to FAKE_ARGS,
# prints the marker on stdout and stderr, and exits 1 for FAKE_FAIL.
mkdir -p "$t/bin"
cat > "$t/bin/cargo" << 'FAKE'
#!/usr/bin/env bash
if [ "$3" = list ]; then
    [ -z "${FAKE_LIST_FAILS:-}" ] || exit 1
    printf '%s\n' $FAKE_TARGETS
    exit 0
fi
echo "$*" >> "$FAKE_ARGS"
echo "$FAKE_MARKER on stdout"
echo "$FAKE_MARKER on stderr" >&2
[ "$4" != "${FAKE_FAIL:-}" ]
FAKE
chmod +x "$t/bin/cargo"

# run <name> <targets> [VAR=value ...]: the script in a checkout of its own,
# where each target has a seeds directory with one seed (but the one named by
# NO_SEEDS has none, and the one named by EMPTY_SEEDS an empty one) and
# target `b_c` has flags. Sets `out` and `status`.
run() {
    local name=$1 targets=$2 target
    shift 2
    checkout=$t/$name/checkout
    runner=$t/$name/runner
    mkdir -p "$checkout/fuzz/flags" "$runner"
    for target in $targets; do
        [ "$target" != "${NO_SEEDS:-}" ] || continue
        mkdir -p "$checkout/fuzz/seeds/$target"
        [ "$target" = "${EMPTY_SEEDS:-}" ] || echo seed > "$checkout/fuzz/seeds/$target/one"
    done
    echo "-timeout=5 -rss_limit_mb=1024" > "$checkout/fuzz/flags/b_c"
    : > "$t/$name/args"
    status=0
    out=$(cd "$checkout" && env PATH="$t/bin:$PATH" RUNNER_TEMP="$runner" \
        FAKE_MARKER="$marker" FAKE_TARGETS="$targets" FAKE_ARGS="$t/$name/args" "$@" \
        "$seeds" nightly-2026-10-31 2>&1) || status=$?
}
quiet() { # quiet <case>
    if [[ $out == *"$marker"* ]]; then
        fail "$1: the script printed the fuzzer's output: $out"
    fi
}

# 1. Every target over its seeds, with its flags and `-runs=0` last.
run ok "a b_c"
quiet ok
[ "$status" -eq 0 ] || fail "ok: exit $status"
[ "$out" = $'seeds a: ok\nseeds b_c: ok' ] || fail "ok: printed '$out'"
expected=$'+nightly-2026-10-31 fuzz run a fuzz/seeds/a -- -runs=0
+nightly-2026-10-31 fuzz run b_c fuzz/seeds/b_c -- -timeout=5 -rss_limit_mb=1024 -runs=0'
[ "$(cat "$t/ok/args")" = "$expected" ] || fail "ok: cargo was run as '$(cat "$t/ok/args")'"
grep -q "$marker" "$t/ok/runner/seeds-a.out" || fail "ok: the output was not kept under RUNNER_TEMP"

# 2. A target fails on a seed: its line says so, the others still run,
# exit 1.
run one-fails "a b_c" FAKE_FAIL=a
quiet one-fails
[ "$status" -eq 1 ] || fail "one-fails: exit $status"
[ "$out" = $'seeds a: failed\nseeds b_c: ok' ] || fail "one-fails: printed '$out'"
[ "$(wc -l < "$t/one-fails/args")" -eq 2 ] || fail "one-fails: not every target ran"

# 3. A target whose seeds directory is missing, or holds no file, fails by
# the script's own check, and cargo is not asked to run it; the others still
# run.
NO_SEEDS=a run no-seeds "a b_c"
quiet no-seeds
[ "$status" -eq 1 ] || fail "no-seeds: exit $status"
[ "$out" = $'seeds a: no seeds directory\nseeds b_c: ok' ] || fail "no-seeds: printed '$out'"
[ "$(cat "$t/no-seeds/args")" = "+nightly-2026-10-31 fuzz run b_c fuzz/seeds/b_c -- -timeout=5 -rss_limit_mb=1024 -runs=0" ] ||
    fail "no-seeds: cargo was run as '$(cat "$t/no-seeds/args")'"

EMPTY_SEEDS=a run empty-seeds "a b_c"
quiet empty-seeds
[ "$status" -eq 1 ] || fail "empty-seeds: exit $status"
[ "$out" = $'seeds a: no seed in its directory\nseeds b_c: ok' ] || fail "empty-seeds: printed '$out'"
[ "$(cat "$t/empty-seeds/args")" = "+nightly-2026-10-31 fuzz run b_c fuzz/seeds/b_c -- -timeout=5 -rss_limit_mb=1024 -runs=0" ] ||
    fail "empty-seeds: cargo was run as '$(cat "$t/empty-seeds/args")'"

# 4. `cargo fuzz list` fails, or lists no target: exit 1, nothing run.
run list-fails "a b_c" FAKE_LIST_FAILS=1
[ "$status" -eq 1 ] || fail "list-fails: exit $status"
[ "$out" = 'seeds: cargo fuzz list failed' ] || fail "list-fails: printed '$out'"
[ ! -s "$t/list-fails/args" ] || fail "list-fails: a target ran"
run list-empty ""
[ "$status" -eq 1 ] || fail "list-empty: exit $status"
[ "$out" = 'seeds: cargo fuzz list lists no target' ] || fail "list-empty: printed '$out'"
[ ! -s "$t/list-empty/args" ] || fail "list-empty: a target ran"

# 5. A target's name that is not [a-z0-9_]+: exit 2, nothing run.
run bad-name 'a ../x'
[ "$status" -eq 2 ] || fail "bad-name: exit $status"
[ ! -s "$t/bad-name/args" ] || fail "bad-name: a target ran"

# 6. A toolchain that is not nightly-YYYY-MM-DD: exit 2.
status=0
out=$(env PATH="$t/bin:$PATH" "$seeds" 'stable; x' 2>&1) || status=$?
[ "$status" -eq 2 ] || fail "toolchain: exit $status"

# 7. No RUNNER_TEMP: the output goes to a temporary directory, not the
# checkout, and is removed.
checkout=$t/local/checkout
mkdir -p "$checkout/fuzz/seeds/a"
echo seed > "$checkout/fuzz/seeds/a/one"
status=0
out=$(cd "$checkout" && env -u RUNNER_TEMP PATH="$t/bin:$PATH" TMPDIR="$t/local" \
    FAKE_MARKER="$marker" FAKE_TARGETS=a FAKE_ARGS="$t/local/args" \
    "$seeds" nightly-2026-10-31 2>&1) || status=$?
[ "$status" -eq 0 ] || fail "local: exit $status"
[ "$out" = "seeds a: ok" ] || fail "local: printed '$out'"
[ -z "$(find "$t/local" -name 'seeds-a.out')" ] || fail "local: the output was left behind"

if [ "$failures" -gt 0 ]; then
    echo "$failures failure(s)"
    exit 1
fi
echo "fuzz-seeds.sh: all cases pass"
