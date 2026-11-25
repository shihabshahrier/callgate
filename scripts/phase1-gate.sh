#!/usr/bin/env bash
# The Phase 1 gate run, the part that runs in this repository
# (docs/plan/phase-1-gate.md, "The gate run"). On one clean commit it builds
# the release binaries and records their hashes, runs the suites that live
# here (and a `cargo install`ed build, #112), and writes the gate report: one row per gate item with its result
# and evidence. Items that need a run elsewhere (BikroyBuddy's scenarios, the
# Mac, real clients, a real model) are reported as "not run here", with what
# they need. G7 comes from the benchmark report the box's
# `cargo xtask bench-check` writes, when it is of the same commit.
#
# Usage: phase1-gate.sh [--require-all]
#
#   --require-all   fail when any gate item was not run here, for the gate
#                   run itself, where every item must be green on one commit
#
# Settings, from the environment:
#   PHASE1_GATE_OUT     where the report directory goes (default:
#                       target/phase1-gate); the run writes <out>/<commit>/
#   PHASE1_GATE_CARGO   the cargo command (default: cargo);
#                       phase1-gate.test.sh replaces it with a fake
#   PHASE1_GATE_BENCH   bench-check's report, for G7 (default:
#                       target/bench/phase1.json)
#
# The report directory holds report.md (for the Phase 1 tracking issue),
# summary.json and one log per step:
#   {"schema": 1, "commit": "<40 hex>", "binaries": {"<name>": "<sha256>"},
#    "items": [{"id": "G5", "result": "pass" | "fail" | "not run",
#               "evidence": "..."}]}
#
# Exit status:
#   0  every item that ran passed (with --require-all: every item ran and passed)
#   1  an item failed, or (with --require-all) an item was not run
#   2  usage error, or the working tree is not clean
set -euo pipefail
export LC_ALL=C CARGO_TERM_COLOR=never

require_all=false
case "${1-}" in
"") ;;
--require-all) require_all=true ;;
*)
    echo "phase1-gate: error: unknown argument '$1'; usage: phase1-gate.sh [--require-all]" >&2
    exit 2
    ;;
esac

root=$(git rev-parse --show-toplevel)
cd "$root"
if [[ -n $(git status --porcelain) ]]; then
    echo "phase1-gate: error: the working tree is not clean; the gate runs on one commit" >&2
    exit 2
fi
commit=$(git rev-parse HEAD)
cargo=${PHASE1_GATE_CARGO:-cargo}
out=${PHASE1_GATE_OUT:-$root/target/phase1-gate}/$commit
mkdir -p "$out"

ids=()
declare -A result evidence

# record <id> <result> <evidence>
record() {
    ids+=("$1")
    result[$1]=$2
    evidence[$1]=$3
}

# run_step <id> <log name> <what> <command...>: runs the command, logs it,
# and records pass or fail with the log as evidence.
run_step() {
    local id=$1 log=$2 what=$3
    shift 3
    echo "phase1-gate: $id: $what"
    if "$@" >"$out/$log" 2>&1; then
        record "$id" pass "$what; log: $log"
    else
        record "$id" fail "$what failed (exit $?); log: $log"
    fi
}

# The binaries the gate run uses, and their hashes.
echo "phase1-gate: building the release binaries at $commit"
declare -A hashes
if "$cargo" build --release --locked -p callgate-cli >"$out/build.log" 2>&1; then
    for binary in callgate callgate-worker; do
        hashes[$binary]=$(sha256sum "target/release/$binary" | cut -d' ' -f1)
    done
    record build pass "release build; log: build.log"
else
    record build fail "release build failed; log: build.log"
fi

run_step S1 s1.log "callgate's own suite, nextest profile ci" \
    "$cargo" nextest run --workspace --profile ci
run_step G5 g5.log "GAT-001 every-path tests" \
    "$cargo" nextest run -p callgate-cli -E 'test(/(^|::)gat_001_/)'
run_step G6-linux g6-linux.log "red-team suite on Linux, nextest profile redteam" \
    "$cargo" nextest run --profile redteam
run_step G8 g8.log "official MCP conformance on both revisions" \
    "$cargo" xtask mcp-conformance
run_step install install.log "cargo install of callgate-cli ships the worker and runs a script" \
    "$cargo" xtask install-check

needs_bikroybuddy="needs BikroyBuddy's scenario runner with CALLGATE_BIN set to this build (S2, S3)"
record G1 "not run" "callgate init against BikroyBuddy's examples/clients; $needs_bikroybuddy; the real clients are the owner's (S3)"
record G2 "not run" "10 scripted BikroyBuddy tasks in both modes; $needs_bikroybuddy"
record G3 "not run" "5 tasks with a real model; the owner's model key (AGT-03)"
record G4 "not run" "BikroyBuddy's phase1 workload with the I1 reconciliation; $needs_bikroybuddy"
record G6-macos "not run" "cargo nextest run --profile redteam on the owner's or architect's Mac at $commit (S4)"
# G7 (S5): the box's `cargo xtask bench-check` writes target/bench/phase1.json
# (schema 1, xtask/src/bench.rs). It counts only when it is of this commit,
# from a clean tree, and a whole report: both of G7's budgeted entries with
# their numbers. Another entry with a budget (a later phase's, such as
# gate_overhead_telemetry) is judged the same way when present, since the
# report's pass covers it. Anything else leaves G7 not run, and never stops
# the gate.
bench=${PHASE1_GATE_BENCH:-$root/target/bench/phase1.json}
g7=$(python3 -I -c '
import json, math, sys

def number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)

def ms(value):
    return "%g ms" % value

def invalid(why):
    print("invalid\t" + why)
    sys.exit()

# The budgeted entries G7 needs, and whether each has a p99 budget. Any
# other budgeted entry in the report is judged the same way.
BUDGETED = {"gate_overhead": True, "tier0_latency": False, "gate_check": True, "label_resolution": True}
try:
    try:
        text = open(sys.argv[1], encoding="utf-8").read()
    except OSError:
        print("missing")
        sys.exit()
    try:
        report = json.loads(text)
    except ValueError:
        invalid("it is not JSON")
    if not isinstance(report, dict) or report.get("schema") != 1:
        invalid("it is not schema 1")
    if report.get("commit") != sys.argv[2] or report.get("dirty") is not False:
        print("stale")
        sys.exit()
    benches = report.get("benches")
    if not isinstance(benches, list) or not all(isinstance(b, dict) for b in benches):
        invalid("it has no list of benches")
    by_name = {b.get("name"): b for b in benches}
    within_all = True
    parts = []
    judged = dict(BUDGETED)
    for bench in benches:
        name = bench.get("name")
        if name in BUDGETED or not isinstance(name, str):
            continue
        budget = bench.get("budget")
        if isinstance(budget, dict):
            judged[name] = budget.get("p99_ms") is not None
        elif number(bench.get("p50_ms")):
            parts.append("%s p50 %.3f ms (reported, no budget)" % (name, bench["p50_ms"]))
    for name, has_p99 in judged.items():
        bench = by_name.get(name)
        budget = bench.get("budget") if bench else None
        if not isinstance(budget, dict) or not number(bench.get("p50_ms")) or not number(budget.get("p50_ms")):
            invalid("it has no whole %s entry" % name)
        if has_p99 and (not number(bench.get("p99_ms")) or not number(budget.get("p99_ms"))):
            invalid("its %s entry has no p99" % name)
        within = bench["p50_ms"] < budget["p50_ms"] and (not has_p99 or bench["p99_ms"] < budget["p99_ms"])
        if bench.get("pass") is not within:
            invalid("its %s entry says pass %s against its own numbers" % (name, json.dumps(bench.get("pass"))))
        within_all = within_all and within
        text = "%s p50 %.3f ms (budget < %s)" % (name, bench["p50_ms"], ms(budget["p50_ms"]))
        if has_p99:
            text += ", p99 %.3f ms (budget < %s)" % (bench["p99_ms"], ms(budget["p99_ms"]))
        parts.insert(len(parts) if name == "tier0_latency" else 0, text)
    if report.get("pass") is not within_all:
        invalid("its pass disagrees with its entries")
    machine = report.get("machine") if isinstance(report.get("machine"), dict) else {}
    host = machine.get("host") if isinstance(machine.get("host"), str) else "an unnamed host"
    load = machine.get("load")
    if isinstance(load, dict) and all(number(load.get(k)) for k in ("start", "end")):
        host += ", load %.1f to %.1f" % (load["start"], load["end"])
    print(("pass" if within_all else "fail") + "\t" + host + "\t" + "; ".join(parts))
except SystemExit:
    raise
except Exception as error:
    invalid("it does not read as a report (%s)" % type(error).__name__)
' "$bench" "$commit" 2>/dev/null || echo "invalid	its reader failed")
IFS=$'\t' read -r g7_result g7_where g7_text <<<"$g7"
case $g7_result in
pass | fail)
    record G7 "$g7_result" "cargo xtask bench-check at $commit on $g7_where: $g7_text"
    ;;
stale)
    record G7 "not run" "$bench is of another commit or a dirty tree; run cargo xtask bench-check at $commit on the dev box (S5)"
    ;;
missing)
    record G7 "not run" "$bench is missing; run cargo xtask bench-check at $commit on the dev box (S5)"
    ;;
*)
    record G7 "not run" "$bench is not a whole bench-check report: $g7_where; run cargo xtask bench-check at $commit on the dev box (S5)"
    ;;
esac
record D2 "not run" "Tier 0 adequacy over the benchmark script corpus (S7)"

failed=0
not_run=0
for id in "${ids[@]}"; do
    case ${result[$id]} in
    fail) failed=$((failed + 1)) ;;
    "not run") not_run=$((not_run + 1)) ;;
    esac
done

{
    echo "# Phase 1 gate run"
    echo
    echo "Commit: \`$commit\`"
    echo
    for binary in callgate callgate-worker; do
        if [[ -n ${hashes[$binary]-} ]]; then
            echo "- \`$binary\` sha256 \`${hashes[$binary]}\`"
        fi
    done
    echo
    echo "| Item | Result | Evidence |"
    echo "|---|---|---|"
    for id in "${ids[@]}"; do
        echo "| $id | ${result[$id]} | ${evidence[$id]} |"
    done
    echo
    echo "$failed failed, $not_run not run here."
} >"$out/report.md"

for id in "${ids[@]}"; do
    printf '%s\t%s\t%s\n' "$id" "${result[$id]}" "${evidence[$id]}"
done >"$out/items.tsv"
for binary in callgate callgate-worker; do
    if [[ -n ${hashes[$binary]-} ]]; then
        printf '%s\t%s\n' "$binary" "${hashes[$binary]}"
    fi
done >"$out/binaries.tsv"
python3 -I -c '
import json, sys
items_tsv, binaries_tsv, commit, summary = sys.argv[1:]
rows = lambda path: [line.rstrip("\n").split("\t") for line in open(path) if line.strip()]
items = [dict(zip(("id", "result", "evidence"), row)) for row in rows(items_tsv)]
binaries = dict(rows(binaries_tsv))
with open(summary, "w") as out:
    json.dump({"schema": 1, "commit": commit, "binaries": binaries, "items": items}, out, indent=2)
' "$out/items.tsv" "$out/binaries.tsv" "$commit" "$out/summary.json"
rm -f "$out/items.tsv" "$out/binaries.tsv"

echo "phase1-gate: report in $out/report.md ($failed failed, $not_run not run here)"
if ((failed > 0)); then
    exit 1
fi
if $require_all && ((not_run > 0)); then
    echo "phase1-gate: --require-all: $not_run items were not run" >&2
    exit 1
fi
exit 0
