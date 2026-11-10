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

# evidence <id>: the evidence of item <id> in the last run's summary.json.
evidence() {
    python3 -I -c '
import json, sys
summary = json.load(open(sys.argv[1]))
print(next(i["evidence"] for i in summary["items"] if i["id"] == sys.argv[2]))
' "$out/summary.json" "$1"
}

# bench_report <dir> <commit> <dirty> within|over: a phase1.json as
# `cargo xtask bench-check` writes it (xtask/src/bench.rs, schema 1), at
# the gate's default path. `over` puts gate_overhead's p50 over budget.
bench_report() {
    mkdir -p "$1/target/bench"
    python3 -I -c '
import json, sys
path, commit, dirty, verdict = sys.argv[1:]
over = verdict == "over"
# The verdicts telemetry and telemetry-over add a budgeted entry of a later phase,
# within budget or over it.
traced = verdict.startswith("telemetry")
traced_over = verdict == "telemetry-over"
report = {
    "schema": 1, "commit": commit, "dirty": dirty == "true", "at": "2026-11-02T02:41:00Z",
    "machine": {"host": "box", "os": "linux", "arch": "x86_64", "cpus": 8, "cpu": None},
    "benches": [
        {"name": "gate_overhead", "p50_ms": 1.7 if over else 0.6, "p99_ms": 2.0,
         "budget": {"p50_ms": 1.0, "p99_ms": 5.0}, "pass": not over, "measured": {}},
        {"name": "gate_overhead_fsync", "p50_ms": 10.1, "p99_ms": 20.0,
         "budget": None, "pass": None, "measured": {}},
        {"name": "tier0_latency", "p50_ms": 1.2, "p99_ms": None,
         "budget": {"p50_ms": 50.0, "p99_ms": None}, "pass": True, "measured": {}},
        {"name": "gate_check", "p50_ms": 0.012, "p99_ms": 0.03,
         "budget": {"p50_ms": 0.1, "p99_ms": 0.1}, "pass": True, "measured": {}},
        {"name": "label_resolution", "p50_ms": 0.008, "p99_ms": 0.011,
         "budget": {"p50_ms": 0.05, "p99_ms": 0.05}, "pass": True, "measured": {}},
    ],
    "pass": not over and not traced_over,
}
if traced:
    report["benches"].append(
        {"name": "gate_overhead_telemetry", "p50_ms": 0.7, "p99_ms": 6.5 if traced_over else 2.5,
         "budget": {"p50_ms": 1.0, "p99_ms": 5.0}, "pass": not traced_over, "measured": {}})
json.dump(report, open(path, "w"), indent=2)
' "$1/target/bench/phase1.json" "$2" "$3" "$4"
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
expected_calls="build --release --locked -p callgate-cli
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

# 7. G7 comes from `cargo xtask bench-check`'s target/bench/phase1.json
#    (xtask/src/bench.rs, schema 1) when it is of this commit and a clean
#    tree: pass when within budget, with the numbers as evidence, and the
#    fsync entry reported only.
d=$t/bench
repo "$d"
bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false within
gate "$d"
[[ $status == 0 ]] || fail "a run with G7 within budget exits $status: $(cat "$d.gate.out")"
[[ $(item G7) == pass ]] || fail "G7 is $(item G7): $(evidence G7)"
for part in gate_overhead 0.600 gate_overhead_fsync 10.100 "reported, no budget" tier0_latency 1.200 gate_check 0.012 0.030 label_resolution 0.008 0.011 "$commit"; do
    [[ $(evidence G7) == *"$part"* ]] || fail "G7's evidence lacks '$part': $(evidence G7)"
done
grep -q '0 failed, 6 not run here.' "$out/report.md" || fail "the report's count: $(tail -1 "$out/report.md")"

# 8. Over budget: G7 fails the gate.
d=$t/bench-over
repo "$d"
bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false over
gate "$d"
[[ $status == 1 ]] || fail "a run with G7 over budget exits $status"
[[ $(item G7) == fail ]] || fail "G7 over budget is $(item G7)"
[[ $(evidence G7) == *1.700* ]] || fail "G7's evidence lacks the number over budget: $(evidence G7)"

# 9. A report of another commit or of a dirty tree, or none, is not
#    evidence: G7 is not run, and the run still passes.
d=$t/bench-stale
repo "$d"
for case in "another commit" "a dirty tree" "no report"; do
    rm -f "$d/target/bench/phase1.json"
    case $case in
    "another commit") bench_report "$d" 0000000000000000000000000000000000000000 false within ;;
    "a dirty tree") bench_report "$d" "$(git -C "$d" rev-parse HEAD)" true within ;;
    esac
    gate "$d"
    [[ $status == 0 ]] || fail "($case) a run without G7 evidence exits $status: $(cat "$d.gate.out")"
    [[ $(item G7) == "not run" ]] || fail "($case) G7 is $(item G7): $(evidence G7)"
done

# 10. A report that is not a whole bench-check report never passes G7 and
#     never stops the gate: the run still writes its report, with every
#     other item.
d=$t/bench-broken
repo "$d"
head=$(git -C "$d" rev-parse HEAD)
for broken in \
    '{"schema": 1, "commit": "'"$head"'", "dirty": false, "pass": true, "benches": [{"name": "gate_overhead"}]}' \
    '{"schema": 1, "commit": "'"$head"'", "dirty": false, "pass": true, "benches": [{"name": "gate_overhead", "p50_ms": null, "budget": null}]}' \
    '{"schema": 1, "commit": "'"$head"'", "dirty": false, "pass": true, "benches": []}' \
    '{"schema": 1, "commit": "'"$head"'", "dirty": false, "pass": true}' \
    '{"schema": 1, "commit": "'"$head"'"'; do
    mkdir -p "$d/target/bench"
    printf '%s\n' "$broken" >"$d/target/bench/phase1.json"
    rm -rf "$d/target/phase1-gate"
    gate "$d"
    [[ -s $out/summary.json && -s $out/report.md ]] ||
        fail "($broken) the gate stopped without its report (exit $status): $(tail -3 "$d.gate.out")"
    [[ $(item G7) != pass ]] || fail "($broken) G7 passes: $(evidence G7)"
    [[ $(item G8) == pass ]] || fail "($broken) G8 is $(item G8)"
done

# 11. A later phase's budgeted entry (JRN-006's gate_overhead_telemetry) is
#     judged like G7's own: within budget it is in the evidence, and over
#     budget it fails G7, as the report's pass says.
d=$t/bench-telemetry
repo "$d"
bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false telemetry
gate "$d"
[[ $status == 0 ]] || fail "a run with the telemetry entry within budget exits $status: $(cat "$d.gate.out")"
[[ $(item G7) == pass ]] || fail "G7 with the telemetry entry is $(item G7): $(evidence G7)"
[[ $(evidence G7) == *"gate_overhead_telemetry p50 0.700 ms (budget < 1 ms), p99 2.500 ms"* ]] ||
    fail "G7's evidence lacks the telemetry entry: $(evidence G7)"
d=$t/bench-telemetry-over
repo "$d"
bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false telemetry-over
gate "$d"
[[ $status == 1 ]] || fail "a run with the telemetry entry over budget exits $status"
[[ $(item G7) == fail ]] || fail "G7 with the telemetry entry over budget is $(item G7): $(evidence G7)"
[[ $(evidence G7) == *6.500* ]] || fail "G7's evidence lacks the number over budget: $(evidence G7)"

echo "phase1-gate.test: ok"
