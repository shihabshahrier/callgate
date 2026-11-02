#!/usr/bin/env bash
# Tests for phase1-gate.sh: whole runs in a fixture repository with a fake
# cargo that records what it is asked to do, builds stand-in binaries, and
# fails the step named in FAKE_CARGO_FAIL.
# Usage: phase1-gate.test.sh
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
gate=$scripts/phase1-gate.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

fail() {
    echo "phase1-gate.test: FAIL: $*" >&2
    exit 1
}

# A fake cargo: appends its arguments to $FAKE_CARGO_LOG, writes the two
# release binaries on `build`, and exits 1 when its arguments contain
# $FAKE_CARGO_FAIL.
cat >"$t/cargo" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_CARGO_LOG"
if [[ $1 == build ]]; then
    mkdir -p target/release
    printf 'callgate %s\n' "$RANDOM" >target/release/callgate
    printf 'worker %s\n' "$RANDOM" >target/release/callgate-worker
fi
if [[ -n ${FAKE_CARGO_FAIL-} && "$*" == *"$FAKE_CARGO_FAIL"* ]]; then
    echo "fake cargo: failing on purpose" >&2
    exit 1
fi
exit 0
EOF
chmod +x "$t/cargo"

repo() { # repo <dir>: a fixture repository with one commit
    git init -q -b main "$1"
    git -C "$1" config user.name "Ada Author"
    git -C "$1" config user.email "ada@example.com"
    git -C "$1" config commit.gpgsign false
    printf 'target/\n' >"$1/.gitignore"
    printf 'fixture\n' >"$1/README.md"
    git -C "$1" add -A
    git -C "$1" commit -q -m base
}

# gate <dir> [args...]: runs the gate in <dir>; sets $status, $commit, $out.
gate() {
    local dir=$1
    shift
    commit=$(git -C "$dir" rev-parse HEAD)
    out=$dir/target/phase1-gate/$commit
    : >"$dir.cargo.log"
    status=0
    (cd "$dir" && PHASE1_GATE_CARGO=$t/cargo FAKE_CARGO_LOG=$dir.cargo.log \
        "$gate" "$@") >"$dir.gate.out" 2>&1 || status=$?
}

# item <id>: the result of item <id> in the last run's summary.json.
item() {
    python3 -I -c '
import json, sys
summary = json.load(open(sys.argv[1]))
print(next(i["result"] for i in summary["items"] if i["id"] == sys.argv[2]))
' "$out/summary.json" "$1"
}

# 1. Everything here passes: exit 0, every item reported, the hashes of
#    the binaries this run built, and the four suites run as planned.
d=$t/pass
repo "$d"
gate "$d"
[[ $status == 0 ]] || fail "a passing run exits $status: $(cat "$d.gate.out")"
for id in build S1 G5 G6-linux G8 install; do
    [[ $(item "$id") == pass ]] || fail "$id is $(item "$id"), not pass"
done
for id in G1 G2 G3 G4 G6-macos G7 D2; do
    [[ $(item "$id") == "not run" ]] || fail "$id is $(item "$id"), not 'not run'"
done
python3 -I -c '
import hashlib, json, sys
summary = json.load(open(sys.argv[1]))
assert summary["schema"] == 1 and summary["commit"] == sys.argv[2], summary
for name in ("callgate", "callgate-worker"):
    expected = hashlib.sha256(open(sys.argv[3] + "/target/release/" + name, "rb").read()).hexdigest()
    assert summary["binaries"][name] == expected, (name, summary["binaries"])
' "$out/summary.json" "$commit" "$d" || fail "summary.json"
grep -q "Commit: \`$commit\`" "$out/report.md" || fail "the report does not name the commit"
grep -q '| G8 | pass |' "$out/report.md" || fail "the report has no G8 row"
grep -q '0 failed, 7 not run here.' "$out/report.md" || fail "the report's count: $(tail -1 "$out/report.md")"
expected_calls="build --release --locked -p callgate-cli -p callgate-worker
nextest run --workspace --profile ci
nextest run -p callgate-cli -E test(/(^|::)gat_001_/)
nextest run --profile redteam
xtask mcp-conformance
xtask install-check"
[[ $(cat "$d.cargo.log") == "$expected_calls" ]] || fail "cargo calls: $(cat "$d.cargo.log")"

# 2. --require-all: the items not run here fail the gate.
gate "$d" --require-all
[[ $status == 1 ]] || fail "--require-all with items not run exits $status"
grep -q -- '--require-all: 7 items were not run' "$d.gate.out" || fail "no --require-all message"

# 3. A failing suite fails the run, and the others still run.
d=$t/redteam
repo "$d"
FAKE_CARGO_FAIL="--profile redteam" gate "$d"
[[ $status == 1 ]] || fail "a failing red-team suite exits $status"
[[ $(item G6-linux) == fail ]] || fail "G6-linux is $(item G6-linux)"
[[ $(item G8) == pass ]] || fail "G8 did not run after the failure"
[[ -s $out/g6-linux.log ]] || fail "no log for the failing step"

# 4. A failing build: no hashes, and the run fails.
d=$t/build
repo "$d"
FAKE_CARGO_FAIL="build --release" gate "$d"
[[ $status == 1 ]] || fail "a failing build exits $status"
[[ $(item build) == fail ]] || fail "build is $(item build)"
python3 -I -c 'import json, sys; assert json.load(open(sys.argv[1]))["binaries"] == {}' \
    "$out/summary.json" || fail "a failed build still records hashes"

# 5. A dirty tree: refused before anything runs.
d=$t/dirty
repo "$d"
printf 'changed\n' >>"$d/README.md"
gate "$d"
[[ $status == 2 ]] || fail "a dirty tree exits $status"
[[ ! -s $d.cargo.log ]] || fail "cargo ran on a dirty tree: $(cat "$d.cargo.log")"

# 6. An unknown argument is a usage error.
d=$t/usage
repo "$d"
gate "$d" --everything
[[ $status == 2 ]] || fail "an unknown argument exits $status"

echo "phase1-gate.test: ok"
