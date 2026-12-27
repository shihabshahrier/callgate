#!/usr/bin/env bash
# Tests for phase2-gate.sh: whole runs in a fixture repository with a fake
# cargo that records what it is asked to do, builds stand-in binaries,
# prints a nextest log, and fails the step named in FAKE_CARGO_FAIL; a stand-in
# for `conformance evaluate`; and the reports the gate reads.
# Usage: phase2-gate.test.sh
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
gate=$scripts/phase2-gate.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

fail() {
    echo "phase2-gate.test: FAIL: $*" >&2
    exit 1
}

# The tests a fake nextest run reports, as "<binary id> <test name>": at
# least one for every group the gate names.
cat >"$t/tests.txt" <<'EOF'
callgate-cli::it redteam::approvals::tru_002_approval_a_forged_callback_answer_approves_nothing
callgate-cli::it redteam::taint::tru_002_taint_a_script_cannot_shake_off_its_taint
callgate-cli::it redteam::conversation::tru_002_conversation_a_model_cannot_name_the_conversation
callgate-cli::it redteam::resume::tru_002_resume_a_tampered_state_resumes_nothing
callgate-cli::it redteam::rug_pull::tru_002_rug_pull_no_path_reaches_a_changed_tool
callgate-cli::it redteam::sandbox::tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener
callgate-exec::it redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_a_socket
callgate-exec::it redteam::sandbox::exe_002_sandbox_a_worker_cannot_use_a_unix_socket
callgate-exec::it redteam::sandbox::exe_002_sandbox_a_worker_cannot_resolve_a_name
callgate-exec::it redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_an_af_alg_socket
callgate-exec::it redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_raw_packet_netlink_or_vsock_sockets
callgate-cli::it durable_resume::app_006_a_run_survives_a_kill_and_completes_once_approved
callgate-cli::it durable_resume::app_006_a_tampered_or_reused_resume_state_is_refused
callgate-cli::it leak_scenario::app_002_the_leak_asks_in_code_mode_on_the_terminal
callgate-cli::it leak_scenario::gat_004_the_leak_is_refused_in_passthrough_on_the_callback
callgate-cli::it leak_scenario::gat_004_the_legitimate_task_completes
callgate-cli::it phase2_matrix::gat_003_matrix_a_label_decides_the_call::case_1
callgate-cli::it decision_ids::gat_001_one_decision_per_call
callgate-cli::it isolation::crd_002_the_worker_environment_is_empty
callgate-gate::it approvals::app_003_a_token_verifies_once_for_its_own_binding
callgate-cli::it protected_paths::gat_002_a_script_cannot_write_the_config
callgate-cli::it labels::gat_003_untrusted_annotations_never_change_a_decision
xtask::check_fuzz tru_003_every_parser_has_a_target
EOF

# A fake cargo: appends its arguments to $FAKE_CARGO_LOG; on `build`, writes
# the four release binaries but the one named in $FAKE_CARGO_NO_BINARY; on
# `nextest run`, reports every test of tests.txt whose name does not match
# $FAKE_CARGO_DROP, and a Summary line (none with $FAKE_CARGO_NO_SUMMARY),
# exiting 4 as `--no-tests fail` does when there is none; and exits 1 when its
# arguments contain $FAKE_CARGO_FAIL.
cat >"$t/cargo" <<EOF
#!/usr/bin/env bash
tests=$t/tests.txt
EOF
cat >>"$t/cargo" <<'EOF'
printf '%s\n' "$*" >>"$FAKE_CARGO_LOG"
if [[ $1 == build ]]; then
    mkdir -p target/release
    for binary in callgate callgate-worker callgate-typecheck callgate-schema-worker; do
        [[ $binary == "${FAKE_CARGO_NO_BINARY-}" ]] || printf '%s %s\n' "$binary" "$RANDOM" >"target/release/$binary"
    done
fi
if [[ $1 == nextest ]]; then
    echo "    Starting tests"
    kept=()
    while read -r binary name; do
        if [[ -n ${FAKE_CARGO_DROP-} ]] && [[ $name =~ $FAKE_CARGO_DROP ]]; then
            continue
        fi
        kept+=("$binary $name")
    done <"$tests"
    n=${#kept[@]}
    for i in "${!kept[@]}"; do
        printf '        PASS [   0.%03ds] (%d/%d) %s\n' "$i" "$((i + 1))" "$n" "${kept[$i]}"
    done
    if ((n == 0)); then
        echo "error: no tests to run"
        exit 4
    fi
    [[ -n ${FAKE_CARGO_NO_SUMMARY-} ]] || printf '     Summary [   1.234s] %d tests run: %d passed, 0 skipped\n' "$n" "$n"
fi
if [[ -n ${FAKE_CARGO_FAIL-} && "$*" == *"$FAKE_CARGO_FAIL"* ]]; then
    echo "fake cargo: failing on purpose" >&2
    exit 1
fi
exit 0
EOF
chmod +x "$t/cargo"

# repo <dir>: a fixture repository with one commit: two fuzz targets, and a
# stand-in for the conformance package whose `evaluate` prints
# $FAKE_EVALUATE and exits $FAKE_EVALUATE_CODE.
repo() {
    git init -q -b main "$1"
    git -C "$1" config user.name "Ada Author"
    git -C "$1" config user.email "ada@example.com"
    git -C "$1" config commit.gpgsign false
    printf 'target/\n__pycache__/\n' >"$1/.gitignore"
    printf 'fixture\n' >"$1/README.md"
    mkdir -p "$1/fuzz" "$1/conformance/src/callgate_conformance"
    printf '[package]\nname = "fixture-fuzz"\n\n[[bin]]\nname = "alpha"\npath = "a.rs"\n\n[[bin]]\nname = "beta"\npath = "b.rs"\n' >"$1/fuzz/Cargo.toml"
    : >"$1/conformance/src/callgate_conformance/__init__.py"
    mkdir -p "$1/conformance/triage"
    : >"$1/conformance/triage/phase-2.txt"
    cat >"$1/conformance/src/callgate_conformance/cli.py" <<'EOF'
import os
import sys


def main(argv):
    with open(os.environ["FAKE_EVALUATE_LOG"], "a") as log:
        log.write(" ".join(argv[:1] + argv[2:]) + "\n")
    path = os.environ.get("FAKE_EVALUATE", "")
    if path:
        print(open(path).read())
    return int(os.environ.get("FAKE_EVALUATE_CODE", "0"))
EOF
    git -C "$1" add -A
    git -C "$1" commit -q -m base
}

# gate <dir> [args...]: runs the gate in <dir>; sets $status, $commit, $out.
gate() {
    local dir=$1
    shift
    commit=$(git -C "$dir" rev-parse HEAD)
    out=$dir/target/phase2-gate/$commit
    : >"$dir.cargo.log"
    : >"$dir.evaluate.log"
    status=0
    (cd "$dir" && PHASE2_GATE_CARGO=$t/cargo FAKE_CARGO_LOG=$dir.cargo.log \
        FAKE_EVALUATE_LOG=$dir.evaluate.log "$gate" "$@") >"$dir.gate.out" 2>&1 || status=$?
}

# field <id> <field>: a field of item <id> in the last run's summary.json.
field() {
    python3 -I -c '
import json, sys
summary = json.load(open(sys.argv[1]))
value = next(i for i in summary["items"] if i["id"] == sys.argv[2]).get(sys.argv[3])
print(value if isinstance(value, str) else json.dumps(value, sort_keys=True))
' "$out/summary.json" "$1" "$2"
}
item() { field "$1" result; }
evidence() { field "$1" evidence; }

RUN_ITEMS=(build H1-linux H4 H5 H8 H9 H12-mcp H12-phase1 H12-install)
READ_ITEMS=(H2 H10 H11)
ELSEWHERE_ITEMS=(H1-macos H3 H5-client H6 H7 H11-reports)

# 1. Everything here passes and nothing is read: exit 0, every item
#    reported, the four binaries' hashes, each test step's counts, and the
#    cargo calls as planned.
d=$t/pass
repo "$d"
gate "$d"
[[ $status == 0 ]] || fail "a passing run exits $status: $(cat "$d.gate.out")"
for id in "${RUN_ITEMS[@]}"; do
    [[ $(item "$id") == pass ]] || fail "$id is $(item "$id"), not pass: $(evidence "$id")"
done
for id in "${READ_ITEMS[@]}"; do
    [[ $(item "$id") == "not run" ]] || fail "$id is $(item "$id"), not 'not run'"
done
for id in "${ELSEWHERE_ITEMS[@]}"; do
    [[ $(item "$id") == "not run here" ]] || fail "$id is $(item "$id"), not 'not run here'"
done
python3 -I -c '
import hashlib, json, sys
summary = json.load(open(sys.argv[1]))
assert summary["schema"] == 1 and summary["commit"] == sys.argv[2], summary
assert len(summary["items"]) == 18, [i["id"] for i in summary["items"]]
for name in ("callgate", "callgate-worker", "callgate-typecheck", "callgate-schema-worker"):
    expected = hashlib.sha256(open(sys.argv[3] + "/target/release/" + name, "rb").read()).hexdigest()
    assert summary["binaries"][name] == expected, (name, summary["binaries"])
' "$out/summary.json" "$commit" "$d" || fail "summary.json"
[[ $(field H1-linux counts) == '{"APP-003 approval forgery": 1, "APP-006 resume-token tampering": 1, "CON-004 rug pull": 1, "GAT-004 taint evasion": 1, "GAT-005 conversation-id evasion": 1, "total": 23}' ]] ||
    fail "H1-linux counts: $(field H1-linux counts)"
[[ $(field H9 counts) == '{"I1": 1, "I2": 1, "I3": 1, "I4": 1, "I5": 1, "I6": 1, "I7": 1, "I8 AF_ALG": 1, "I8 TCP and UDP": 2, "I8 Unix sockets": 1, "I8 name resolution": 1, "I8 raw, packet, netlink and vsock": 1, "total": 23}' ]] ||
    fail "H9 counts: $(field H9 counts)"
[[ $(field H8 counts) == '{"phase2_matrix": 1, "total": 23}' ]] || fail "H8 counts: $(field H8 counts)"
[[ $(field H12-phase1 counts) == '{"end-to-end": 3, "red-team": 11, "total": 23}' ]] ||
    fail "H12-phase1 counts: $(field H12-phase1 counts)"
[[ $(evidence H8) == *"23 tests run; phase2_matrix 1"* ]] || fail "H8's evidence: $(evidence H8)"
[[ $(evidence H9) == *"cargo xtask check-fuzz passed"* ]] || fail "H9's evidence: $(evidence H9)"
[[ $(evidence H3) == *"owner's yes"* ]] || fail "H3 does not say who: $(evidence H3)"
grep -q "Commit: \`$commit\`" "$out/report.md" || fail "the report does not name the commit"
grep -q '| H4 | pass |' "$out/report.md" || fail "the report has no H4 row"
grep -q '^The Phase 2 matrix: 1 tests run in H8.$' "$out/report.md" || fail "the report does not name the matrix"
grep -q '^0 failed, 3 not run, 6 not run here.$' "$out/report.md" || fail "the report's count: $(tail -1 "$out/report.md")"
for log in build.log h1-linux.log h4.log h5.log h8.log h9.log h9-check-fuzz.log h12-mcp.log h12-phase1.log h12-install.log; do
    [[ -f $out/$log ]] || fail "no $log"
done
expected_calls="build --release --locked -p callgate-cli -p callgate-schema
nextest run --workspace --profile redteam --no-tests fail --status-level pass
nextest run --workspace --profile ci -E package(callgate-cli) & test(/^durable_resume::(app_006_.*kill|exe_006_a_kill_)/) --no-tests fail --status-level pass
nextest run --workspace --profile ci -E package(callgate-cli) & test(/^leak_scenario::/) --no-tests fail --status-level pass
nextest run --workspace --profile ci --no-tests fail --status-level pass
xtask check-fuzz"
[[ $(head -6 "$d.cargo.log") == "$expected_calls" ]] || fail "cargo calls: $(head -6 "$d.cargo.log")"
[[ $(sed -n 7p "$d.cargo.log") == "nextest run --workspace --profile ci -E (test(/(^|::)gat_001_/)"* ]] ||
    fail "H9's call: $(sed -n 7p "$d.cargo.log")"
[[ $(sed -n 8p "$d.cargo.log") == "xtask mcp-conformance" ]] || fail "H12's first call: $(sed -n 8p "$d.cargo.log")"
[[ $(sed -n 9p "$d.cargo.log") == "nextest run --workspace --profile ci -E (package(callgate-cli) & test(/(^|::)(con_00[123]|"* ]] ||
    fail "H12's Phase 1 call: $(sed -n 9p "$d.cargo.log")"
[[ $(sed -n '10,$p' "$d.cargo.log") == "xtask install-check" ]] || fail "the last calls: $(sed -n '10,$p' "$d.cargo.log")"
[[ ! -s $d.evaluate.log ]] || fail "conformance evaluate ran with no run to read"

# 2. --require-all: the items read here with no report fail the gate; the
#    items not run here do not.
gate "$d" --require-all
[[ $status == 1 ]] || fail "--require-all with no reports exits $status"
grep -q -- '--require-all: 3 items this script reads were not run' "$d.gate.out" || fail "no --require-all message: $(cat "$d.gate.out")"

# 3. A failing suite fails the run, and the others still run.
d=$t/redteam
repo "$d"
FAKE_CARGO_FAIL="--profile redteam" gate "$d"
[[ $status == 1 ]] || fail "a failing red-team suite exits $status"
[[ $(item H1-linux) == fail ]] || fail "H1-linux is $(item H1-linux)"
[[ $(evidence H1-linux) == *"FAILED (exit 1)"* ]] || fail "H1-linux's evidence: $(evidence H1-linux)"
[[ $(item H8) == pass ]] || fail "H8 did not run after the failure"
[[ -s $out/h1-linux.log ]] || fail "no log for the failing step"

# 4. A Phase 2 case the red-team profile did not run fails H1, naming it,
#    though the run passed; an invariant with no test fails H9, and a Phase 1
#    group with none fails H12.
d=$t/no-case
repo "$d"
FAKE_CARGO_DROP='::rug_pull::' gate "$d"
[[ $status == 1 ]] || fail "a missing rug-pull case exits $status"
[[ $(item H1-linux) == fail ]] || fail "H1-linux without its rug-pull case is $(item H1-linux)"
[[ $(evidence H1-linux) == *"no test ran for: CON-004 rug pull"* ]] || fail "H1-linux's evidence: $(evidence H1-linux)"
[[ $(item H8) == pass ]] || fail "H8 is $(item H8)"
d=$t/no-invariant
repo "$d"
FAKE_CARGO_DROP='tampered_or_reused' gate "$d"
[[ $(item H9) == fail ]] || fail "H9 without I7 is $(item H9)"
[[ $(evidence H9) == *"no test ran for: I7"* ]] || fail "H9's evidence: $(evidence H9)"
[[ $(field H9 counts) == *'"I7": 0'* ]] || fail "H9's counts: $(field H9 counts)"
d=$t/no-unix
repo "$d"
FAKE_CARGO_DROP='unix_socket' gate "$d"
[[ $(item H9) == fail ]] || fail "H9 without the Unix socket test is $(item H9)"
[[ $(evidence H9) == *"no test ran for: I8 Unix sockets"* ]] || fail "H9's evidence: $(evidence H9)"
d=$t/no-phase1-redteam
repo "$d"
FAKE_CARGO_DROP='^redteam::' gate "$d"
[[ $(item H12-phase1) == fail ]] || fail "H12-phase1 without red-team cases is $(item H12-phase1)"
[[ $(evidence H12-phase1) == *"no test ran for: red-team"* ]] || fail "H12-phase1's evidence: $(evidence H12-phase1)"
[[ $(item H9) == fail ]] || fail "H9 without I8 is $(item H9)"
[[ $(evidence H12-phase1) != *"no test ran for: end-to-end"* ]] || fail "H12-phase1's evidence: $(evidence H12-phase1)"

# 5. A step that selected no test fails, and so does one whose log states no
#    count; neither is read as a pass.
d=$t/empty
repo "$d"
FAKE_CARGO_DROP='.' gate "$d"
[[ $status == 1 ]] || fail "a run of no tests exits $status"
for id in H1-linux H4 H5 H8 H9 H12-phase1; do
    [[ $(item "$id") == fail ]] || fail "$id with no tests is $(item "$id")"
    [[ $(evidence "$id") == *"it selected no test"* ]] || fail "$id's evidence: $(evidence "$id")"
done
d=$t/no-summary
repo "$d"
FAKE_CARGO_NO_SUMMARY=1 gate "$d"
[[ $(item H4) == fail ]] || fail "H4 with no count is $(item H4)"
[[ $(evidence H4) == *"no count in its log"* ]] || fail "H4's evidence: $(evidence H4)"

# 6. I6's check failing fails H9.
d=$t/check-fuzz
repo "$d"
FAKE_CARGO_FAIL="xtask check-fuzz" gate "$d"
[[ $(item H9) == fail ]] || fail "H9 with check-fuzz failing is $(item H9)"
[[ $(evidence H9) == *"cargo xtask check-fuzz FAILED (exit 1)"* ]] || fail "H9's evidence: $(evidence H9)"

# 7. A failing build records no hashes; a build that leaves a binary out
#    fails, naming it.
d=$t/build
repo "$d"
FAKE_CARGO_FAIL="build --release" gate "$d"
[[ $status == 1 ]] || fail "a failing build exits $status"
[[ $(item build) == fail ]] || fail "build is $(item build)"
python3 -I -c 'import json, sys; assert json.load(open(sys.argv[1]))["binaries"] == {}' \
    "$out/summary.json" || fail "a failed build still records hashes"
d=$t/no-binary
repo "$d"
FAKE_CARGO_NO_BINARY=callgate-typecheck gate "$d"
[[ $(item build) == fail ]] || fail "a build with no type checker is $(item build)"
[[ $(evidence build) == *"left no callgate-typecheck"* ]] || fail "build's evidence: $(evidence build)"

# 8. A dirty tree is refused before anything runs; an unknown argument is a
#    usage error.
d=$t/dirty
repo "$d"
printf 'changed\n' >>"$d/README.md"
gate "$d"
[[ $status == 2 ]] || fail "a dirty tree exits $status"
[[ ! -s $d.cargo.log ]] || fail "cargo ran on a dirty tree: $(cat "$d.cargo.log")"
d=$t/usage
repo "$d"
gate "$d" --everything
[[ $status == 2 ]] || fail "an unknown argument exits $status"

# bench_report <dir> <commit> <dirty> <verdict>: a phase1.json as
# `cargo xtask bench-check` writes it (xtask/src/bench.rs, schema 1), at the
# gate's default path. `over` puts gate_check_presets' p99 over budget;
# `no-presets` leaves that entry out.
bench_report() {
    mkdir -p "$1/target/bench"
    python3 -I -c '
import json, sys
path, commit, dirty, verdict = sys.argv[1:]
over = verdict == "over"
def entry(name, p50, p99, budget_p50, budget_p99):
    within = p50 < budget_p50 and (budget_p99 is None or p99 < budget_p99)
    return {"name": name, "p50_ms": p50, "p99_ms": p99,
            "budget": {"p50_ms": budget_p50, "p99_ms": budget_p99}, "pass": within, "measured": {}}
benches = [
    entry("gate_overhead", 0.6, 2.0, 1.0, 5.0),
    {"name": "gate_overhead_fsync", "p50_ms": 10.1, "p99_ms": 20.0, "budget": None, "pass": None, "measured": {}},
    entry("tier0_latency", 1.2, None, 50.0, None),
    entry("gate_check", 0.012, 0.03, 0.1, 0.1),
    entry("label_resolution", 0.008, 0.011, 0.05, 0.05),
    entry("gate_overhead_telemetry", 0.7, 2.5, 1.0, 5.0),
    entry("gate_check_presets", 0.02, 0.25 if over else 0.04, 0.1, 0.1),
]
if verdict == "no-presets":
    benches = [b for b in benches if b["name"] != "gate_check_presets"]
report = {
    "schema": 1, "commit": commit, "dirty": dirty == "true", "at": "2026-12-27T21:00:00Z",
    "machine": {"host": "bench-host", "os": "linux", "arch": "x86_64", "cpus": 8, "cpu": None,
                "load": {"start": 1.0, "end": 2.0}},
    "benches": benches,
    "pass": all(b["pass"] is not False for b in benches),
}
json.dump(report, open(path, "w"), indent=2)
' "$1/target/bench/phase1.json" "$2" "$3" "$4"
}

# 9. H10 from bench-check's report of this commit and a clean tree: pass
#    within budget with the numbers, fail over it, and not run for another
#    commit, a dirty tree, no report, or one without the presets' entry.
d=$t/bench
repo "$d"
bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false within
gate "$d"
[[ $(item H10) == pass ]] || fail "H10 within budget is $(item H10): $(evidence H10)"
for part in "gate_check_presets p50 0.020 ms (budget < 0.1 ms), p99 0.040 ms" gate_overhead_telemetry label_resolution \
    "tier0_latency p50 1.200 ms" "gate_overhead_fsync p50 10.100 ms (reported, no budget)" "bench-host, load 1.0 to 2.0"; do
    [[ $(evidence H10) == *"$part"* ]] || fail "H10's evidence lacks '$part': $(evidence H10)"
done
d=$t/bench-over
repo "$d"
bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false over
gate "$d"
[[ $status == 1 ]] || fail "H10 over budget exits $status"
[[ $(item H10) == fail ]] || fail "H10 over budget is $(item H10)"
[[ $(evidence H10) == *"p99 0.250 ms"* ]] || fail "H10's evidence lacks the number over budget: $(evidence H10)"
d=$t/bench-stale
repo "$d"
for case in "another commit" "a dirty tree" "no report" "no presets entry"; do
    rm -f "$d/target/bench/phase1.json"
    case $case in
    "another commit") bench_report "$d" 0000000000000000000000000000000000000000 false within ;;
    "a dirty tree") bench_report "$d" "$(git -C "$d" rev-parse HEAD)" true within ;;
    "no presets entry") bench_report "$d" "$(git -C "$d" rev-parse HEAD)" false no-presets ;;
    esac
    gate "$d"
    [[ $status == 0 ]] || fail "($case) a run without H10's report exits $status: $(cat "$d.gate.out")"
    [[ $(item H10) == "not run" ]] || fail "($case) H10 is $(item H10): $(evidence H10)"
done
[[ $(evidence H10) == *"no whole gate_check_presets entry"* ]] || fail "H10's evidence: $(evidence H10)"

# conformance <dir> <commit> <exit code> <change>: a conformance-vm results
# directory at the gate's default path, and what evaluate prints for it.
# <change> alters one thing: "whole", "fail", "error",
# "two-repetitions", "host", "mismatch", "integrity".
conformance() {
    python3 -I -c '
import json, os, sys
root, commit, code, change = sys.argv[1:]
results = root + "/target/conformance"
run = results + "/out/callgate-default"
os.makedirs(run, exist_ok=True)
statuses = {"CONF-01": "pass", "CONF-02": "pass", "CONF-03": "disclaimed", "CONF-04": "not_applicable"}
if change == "fail":
    statuses["CONF-02"] = "fail"
if change == "error":
    statuses["CONF-02"] = "error"
summary = {k: 0 for k in ("pass", "fail", "disclaimed", "not_applicable", "error")}
for status in statuses.values():
    summary[status] += 1
result = {
    "schema_version": 1,
    "suite": {"name": "callgate-conformance", "git_commit": commit},
    "harness": {"name": "callgate", "version": "0.0.1", "commit": commit},
    "profile": "default",
    "configuration": {"settings": {"checks": "all", "baseline_only": False, "selftest": False}},
    "drive": {"mode": "scripted"},
    "environment": {"image": "host (self-test; not a published run)" if change == "host" else "callgate-conformance ubuntu-24.04"},
    "seed": 236,
    "repetitions": 2 if change == "two-repetitions" else 3,
    "checks": [{"id": k, "status": v} for k, v in statuses.items()],
    "summary": summary,
}
json.dump(result, open(run + "/result.json", "w"))
open(results + "/exit-code", "w").write(code + "\n")
evaluated = {
    "checks": [{"id": k, "status": v, "intact": True} for k, v in statuses.items()],
    "summary": summary,
    "mismatches": [{"id": "CONF-01", "field": "status"}] if change == "mismatch" else [],
    "integrity": ["CONF-04 has no r3"] if change == "integrity" else [],
}
json.dump(evaluated, open(root + ".evaluated.json", "w"))
' "$1" "$2" "$3" "$4"
}

# conformance_gate <dir> <exit code> <change> [<commit>]: a fresh repository
# with that conformance run, and the gate over it. With $TRIAGE set, the
# repository's triage file holds it ("missing": there is none).
conformance_gate() {
    local d=$1 code=$2 change=$3 evaluate_code=0
    repo "$d"
    if [[ ${TRIAGE-} == missing ]]; then
        git -C "$d" rm -q conformance/triage/phase-2.txt
        git -C "$d" commit -q -m "no triage"
    elif [[ -n ${TRIAGE-} ]]; then
        printf '%s\n' "$TRIAGE" >"$d/conformance/triage/phase-2.txt"
        git -C "$d" commit -q -am triage
    fi
    conformance "$d" "${4:-$(git -C "$d" rev-parse HEAD)}" "$code" "$change"
    [[ $change == mismatch || $change == integrity ]] && evaluate_code=1
    FAKE_EVALUATE=$d.evaluated.json FAKE_EVALUATE_CODE=$evaluate_code gate "$d"
}

# 10. H2 from the conformance run of this commit: pass when whole, reproduced
#     and with no fail and no untriaged error; a triaged error is named.
conformance_gate "$t/conf" 0 whole
[[ $(item H2) == pass ]] || fail "H2 whole is $(item H2): $(evidence H2)"
[[ $(evidence H2) == *"pass 2, fail 0, disclaimed 1, not_applicable 1, error 0"* ]] || fail "H2's evidence: $(evidence H2)"
[[ $(evidence H2) == *"seed 236"* ]] || fail "H2's evidence lacks the seed: $(evidence H2)"
[[ $(evidence H2) == *"tied to the commit only"* ]] || fail "H2's evidence does not say what ties the run: $(evidence H2)"
[[ $(cat "$t/conf.evaluate.log") == "evaluate --json --strict" ]] || fail "evaluate's call: $(cat "$t/conf.evaluate.log")"
TRIAGE=$'# a comment\nCONF-02 #700 the approver timed out at the VM clock' conformance_gate "$t/conf-comment" 0 error
[[ $(item H2) == fail ]] || fail "H2 with a comment line in the triage file is $(item H2)"
TRIAGE=$'CONF-02 #700 the approver timed out at the VM clock\n' conformance_gate "$t/conf-triaged" 0 error
[[ $(item H2) == pass ]] || fail "H2 with a triaged error is $(item H2): $(evidence H2)"
[[ $(evidence H2) == *"errors triaged: CONF-02 (#700 the approver timed out at the VM clock)"* ]] || fail "H2's evidence: $(evidence H2)"

# 11. A fail, an untriaged error, or a status evaluate does not reproduce
#     fails H2.
conformance_gate "$t/conf-fail" 0 fail
[[ $status == 1 && $(item H2) == fail ]] || fail "H2 with a fail is $(item H2), exit $status"
[[ $(evidence H2) == *"fail: CONF-02"* ]] || fail "H2's evidence: $(evidence H2)"
conformance_gate "$t/conf-error" 0 error
[[ $(item H2) == fail ]] || fail "H2 with an untriaged error is $(item H2)"
[[ $(evidence H2) == *"error not in conformance/triage/phase-2.txt: CONF-02"* ]] || fail "H2's evidence: $(evidence H2)"
TRIAGE='CONF-03 #701 a check that passes now' conformance_gate "$t/conf-stale" 0 whole
[[ $status == 1 && $(item H2) == fail ]] || fail "H2 with a stale triage entry is $(item H2), exit $status"
[[ $(evidence H2) == *"in conformance/triage/phase-2.txt but not an error in this run: CONF-03"* ]] || fail "H2's evidence: $(evidence H2)"
TRIAGE='CONF-02 the approver timed out at the VM clock' conformance_gate "$t/conf-no-issue" 0 error
[[ $(item H2) == fail ]] || fail "H2 with a triage entry that names no issue is $(item H2)"
[[ $(evidence H2) == *"conformance/triage/phase-2.txt: line 1 is not one"* ]] || fail "H2's evidence: $(evidence H2)"
TRIAGE=$'CONF-02 #700 the approver timed out\nCONF-02 #702 and again' conformance_gate "$t/conf-twice" 0 error
[[ $(item H2) == fail ]] || fail "H2 with a check listed twice is $(item H2)"
[[ $(evidence H2) == *"line 2 is not one"* ]] || fail "H2's evidence: $(evidence H2)"
TRIAGE=missing conformance_gate "$t/conf-no-triage" 0 whole
[[ $(item H2) == fail ]] || fail "H2 with no triage file is $(item H2)"
[[ $(evidence H2) == *"conformance/triage/phase-2.txt is missing"* ]] || fail "H2's evidence: $(evidence H2)"
conformance_gate "$t/conf-mismatch" 0 mismatch
[[ $(item H2) == fail ]] || fail "H2 that evaluate does not reproduce is $(item H2)"
[[ $(evidence H2) == *"does not reproduce every status"*"CONF-01 status"* ]] || fail "H2's evidence: $(evidence H2)"

# 12. A run of another commit, one that did not end whole, one not of the
#     gate's configuration or outside the VM, and evidence that is not whole
#     are not run, never a pass, and do not fail the run without
#     --require-all.
for case in "other 0 whole" "partial 1 whole" "repetitions 0 two-repetitions" "host 0 host" "integrity 0 integrity"; do
    read -r name code change <<<"$case"
    if [[ $name == other ]]; then
        conformance_gate "$t/conf-$name" "$code" "$change" 1111111111111111111111111111111111111111
    else
        conformance_gate "$t/conf-$name" "$code" "$change"
    fi
    [[ $(item H2) == "not run" ]] || fail "($name) H2 is $(item H2): $(evidence H2)"
    [[ $status == 0 ]] || fail "($name) the run exits $status"
done

# fuzz_record <dir> <commit> <change>: a `gh run view --json` record of the
# nightly workflow at the gate's default path. <change>: "whole", "crash",
# "missing", "short", "running", "workflow".
fuzz_record() {
    mkdir -p "$1/target/fuzz"
    python3 -I -c '
import json, sys
path, commit, change = sys.argv[1:]
def job(target, minutes=31, conclusion="success", status="completed"):
    end = "2026-12-27T21:%02d:00Z" % minutes
    return {"name": "fuzz (%s)" % target, "status": status, "conclusion": conclusion,
            "startedAt": "2026-12-27T21:00:00Z", "completedAt": end}
jobs = [job("alpha"), job("beta")]
if change == "crash":
    jobs[1] = job("beta", conclusion="failure")
if change == "missing":
    jobs = jobs[:1]
if change == "short":
    jobs[0] = job("alpha", minutes=4)
record = {"databaseId": 7, "headSha": commit, "status": "in_progress" if change == "running" else "completed",
          "conclusion": "success", "workflowName": "ci" if change == "workflow" else "nightly",
          "url": "https://example.test/runs/7", "jobs": jobs}
json.dump(record, open(path, "w"))
' "$1/target/fuzz/nightly-run.json" "$2" "$3"
}

# 13. H11 from the nightly run of this commit: pass when every target of
#     fuzz/Cargo.toml ran its 30 minutes crash-free; fail on a crash; not run
#     for another commit, a missing or short job, a run still going, or
#     another workflow.
d=$t/fuzz
repo "$d"
fuzz_record "$d" "$(git -C "$d" rev-parse HEAD)" whole
gate "$d"
[[ $(item H11) == pass ]] || fail "H11 whole is $(item H11): $(evidence H11)"
[[ $(evidence H11) == *"all 2 targets of fuzz/Cargo.toml, 30 minutes each, crash-free"* ]] || fail "H11's evidence: $(evidence H11)"
d=$t/fuzz-crash
repo "$d"
fuzz_record "$d" "$(git -C "$d" rev-parse HEAD)" crash
gate "$d"
[[ $status == 1 && $(item H11) == fail ]] || fail "H11 with a crash is $(item H11), exit $status"
[[ $(evidence H11) == *"beta (failure)"* ]] || fail "H11's evidence: $(evidence H11)"
d=$t/fuzz-not-run
repo "$d"
for change in other missing short running workflow; do
    if [[ $change == other ]]; then
        fuzz_record "$d" 2222222222222222222222222222222222222222 whole
    else
        fuzz_record "$d" "$(git -C "$d" rev-parse HEAD)" "$change"
    fi
    gate "$d"
    [[ $(item H11) == "not run" ]] || fail "($change) H11 is $(item H11): $(evidence H11)"
done
[[ $(evidence H11) == *"'ci' workflow, not nightly"* ]] || fail "H11's evidence: $(evidence H11)"

# 14. --require-all passes once every item read here has a whole report of
#     this commit and every item run here passed.
d=$t/all
repo "$d"
head=$(git -C "$d" rev-parse HEAD)
bench_report "$d" "$head" false within
conformance "$d" "$head" 0 whole
fuzz_record "$d" "$head" whole
FAKE_EVALUATE=$d.evaluated.json gate "$d" --require-all
[[ $status == 0 ]] || fail "--require-all with every report exits $status: $(cat "$d.gate.out")"
grep -q '^0 failed, 0 not run, 6 not run here.$' "$out/report.md" || fail "the report's count: $(tail -1 "$out/report.md")"

echo "phase2-gate.test: ok"
