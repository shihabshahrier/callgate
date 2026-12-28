#!/usr/bin/env bash
# The Phase 2 gate run, the part that runs in this repository
# (docs/plan/phase-2-gate.md, "The gate run"). On one clean commit it builds
# the release binaries and records their hashes, runs the suites that live
# here, reads the reports of the runs made elsewhere when they are of this
# commit (H2 conformance, H10 bench-check, H11 fuzzing), and writes the gate
# report: one row per item with its result and evidence. Every test step
# states how many tests it ran, and a step or a named group that ran none
# fails. Items that need a person, a Mac, a paid round or a decision are
# listed as "not run here", with what they need and who does them. Nothing
# in it calls a model or needs a key. The one step that may reach the network
# is `cargo xtask mcp-conformance`, whose `npm ci` fetches the pinned suite
# when it is not cached. It runs on Linux only.
#
# Usage: phase2-gate.sh [--require-all]
#
#   --require-all   for the gate run itself: fail while an item this script
#                   reads (H2, H10, H11) has no whole report of this commit.
#                   The items that are not run here are listed and do not
#                   change the exit status; the gate report on #206 covers
#                   them.
#
# Settings, from the environment:
#   PHASE2_GATE_OUT          where the report directory goes (default:
#                            target/phase2-gate); the run writes <out>/<commit>/
#   PHASE2_GATE_CARGO        the cargo command (default: cargo);
#                            phase2-gate.test.sh replaces it with a fake
#   PHASE2_GATE_PYTHON       Python 3.12 or later, for `conformance evaluate`
#                            (default: python3)
#   PHASE2_GATE_CONFORMANCE  the results directory of `conformance-vm run`,
#                            for H2 (default: target/conformance)
#   PHASE2_GATE_BENCH        bench-check's report, for H10 (default:
#                            target/bench/phase1.json)
#   PHASE2_GATE_FUZZ         the nightly workflow run's record, for H11
#                            (default: target/fuzz/nightly-run.json), as
#                            `gh run view <id> --json
#                            databaseId,headSha,status,conclusion,workflowName,url,jobs`
#                            writes it
#
# The report directory holds report.md (for #206), summary.json and one log
# per step. report.md and summary.json name no host and no path outside the
# repository: a path is given relative to the repository root, or as the
# setting that placed it outside. The logs are not for posting.
#   {"schema": 1, "commit": "<40 hex>", "binaries": {"<name>": "<sha256>"},
#    "binaries_dir": "<where cargo built them, for conformance-vm run --binaries>",
#    "items": [{"id": "H4", "result": "pass" | "fail" | "not run" | "not run here",
#               "evidence": "...", "counts": {"<group>": <tests run>}}]}
# `counts` is there for the items that run tests: "total" and each named
# group. "not run" is an item this script reads that has no whole report of
# this commit; "not run here" is an item made elsewhere. The last item,
# `tree`, fails when HEAD or the working tree changed during the run.
#
# Exit status:
#   0  every item that ran passed (with --require-all: and every item this
#      script reads passed)
#   1  an item failed, or (with --require-all) an item it reads was not run
#   2  usage error, not Linux, or the working tree is not clean
set -euo pipefail
export LC_ALL=C CARGO_TERM_COLOR=never

require_all=false
case "${1-}" in
"") ;;
--require-all) require_all=true ;;
*)
    echo "phase2-gate: error: unknown argument '$1'; usage: phase2-gate.sh [--require-all]" >&2
    exit 2
    ;;
esac

if [[ $(uname -s) != Linux ]]; then
    echo "phase2-gate: error: the gate script runs on Linux; H1 on macOS is run and posted apart" >&2
    exit 2
fi

root=$(realpath "$(git rev-parse --show-toplevel)")
cd "$root"
# Untracked files count, whatever the local git configuration says.
# A check that could not look has not passed: a failed `git status` is not
# a clean tree.
tree_state() { git status --porcelain --untracked-files=all; }
if ! state=$(tree_state); then
    echo "phase2-gate: error: the working tree could not be read (git status failed); the gate runs on one clean commit" >&2
    exit 2
fi
if [[ -n $state ]]; then
    echo "phase2-gate: error: the working tree is not clean; the gate runs on one commit" >&2
    exit 2
fi
commit=$(git rev-parse HEAD)
cargo=${PHASE2_GATE_CARGO:-cargo}
python=${PHASE2_GATE_PYTHON:-python3}
out=${PHASE2_GATE_OUT:-$root/target/phase2-gate}/$commit
mkdir -p "$out"
rm -f "$out/report.md" "$out/summary.json"

# shown <path> <setting>: how the report names a path: relative to the
# repository root, or as the setting that placed it outside the repository.
shown() {
    local path
    path=$(realpath -m -- "$1")
    case $path in
    "$root"/*) printf '%s' "${path#"$root"/}" ;;
    *) printf '%s (outside the repository)' "$2" ;;
    esac
}

# The release binaries: callgate-cli's three and callgate-schema's one.
BINARIES=(callgate callgate-worker callgate-typecheck callgate-schema-worker)

# Phase 1's requirements (roadmap.md, Phase 1 "Features"), for H12.
PHASE1_IDS='con_00[123]|exp_00[1238]|dis_00[123]|exe_00[1234]|gat_00[12]|crd_00[123]|jrn_00[12]|typ_00[123]|dx_00[125]|tru_002'

# What each test item selects (docs/plan/phase-2-gate.md, "What each item
# runs"). A group is "<name>=<regular expression over a test's name>", as
# nextest reports it (`<module path>::<function>`); each must match at least
# one test the step ran.

# H1: the Phase 2 cases the red-team profile must run (#206, H1), one
# callgate-cli red-team module per attack class.
H1_CASES=(
    "APP-003 approval forgery=^redteam::approvals::"
    "GAT-004 taint evasion=^redteam::taint::"
    "GAT-005 conversation-id evasion=^redteam::conversation::"
    "APP-006 resume-token tampering=^redteam::resume::"
    "CON-004 rug pull=^redteam::rug_pull::"
)

# H4: the APP-006 tests that kill serve while a run waits, restart it and
# approve.
H4_FILTER='package(callgate-cli) & test(/^durable_resume::(app_006_.*kill|exe_006_a_kill_)/)'
H4_GROUPS=(
    "kill, restart, approve=^durable_resume::app_006_a_run_survives_a_kill_and_completes_once_approved$"
)

# H5: the customer-message-to-data-leak scenario, in its own file
# (crates/callgate-cli/tests/it/leak_scenario.rs): each mode and each
# automated channel, and the legitimate task. Each test is named after the
# requirement that decides its case (gat_004_ where the taint blocks,
# app_002_ where it asks), with the mode, the channel or "legitimate" in
# its name.
H5_FILTER='package(callgate-cli) & test(/^leak_scenario::/)'
# The four pairs of mode and channel are the attack's; the legitimate
# version is its own group.
H5_GROUPS=(
    "code mode on the terminal=^leak_scenario::(?!.*legitimate).*code_mode.*terminal"
    "code mode on the callback=^leak_scenario::(?!.*legitimate).*code_mode.*callback"
    "passthrough on the terminal=^leak_scenario::(?!.*legitimate).*passthrough.*terminal"
    "passthrough on the callback=^leak_scenario::(?!.*legitimate).*passthrough.*callback"
    "the legitimate version=^leak_scenario::.*legitimate"
)

# H9: each invariant's suite (testing.md, "Invariant suites"). Every test
# the plan names exactly is a group of its own, so none can vanish unseen;
# a group that names a prefix needs one test of it.
I1='test(/(^|::)gat_001_/) | (package(callgate-cli) & test(=passthrough::exp_003_every_call_produces_exactly_one_decision_record)) | (package(xtask) & test(/^reconcile::tests::/))'
I2='(package(callgate-cli) & test(/^(isolation::crd_002_|redteam::sandbox::tru_002_sandbox_a_script_(sees_nothing|cannot_read_)|redteam::leaks::tru_002_credential_)/)) | (package(callgate-exec) & test(/^redteam::sandbox::exe_002_sandbox_a_worker_(cannot_read_|inherits_only)/))'
I3='(package(callgate-gate) & test(/^(approvals::app_003_a_(token|refused_token|malformed_token|changed_token)_|approval_tokens::app_003_a_binding_is_spent_once_)/)) | (package(callgate-cli) & test(=approval_processes::app_005_a_store_writer_without_the_key_permits_nothing))'
I4='package(callgate-cli) & test(/^(protected_paths::|server_lists::con_006_a_script_cannot_change_the_lists$|scoped_grants::app_004_a_grant_never_lifts_a_protected_path$)/)'
I5='(package(callgate-cli) & test(/^labels::gat_003_(untrusted_annotations_never_change_a_decision|an_untrusted_read_only_hint_gets_the_pessimistic_labels)$/)) | (package(callgate-policy) & test(=labels::tests::gat_003_untrusted_hints_change_nothing_and_operator_labels_win))'
I6='package(xtask) & (binary(check_fuzz) | test(/^check_fuzz::tests::/))'
I7='(package(callgate-cli) & test(/^(durable_resume::app_006_a_tampered_or_reused_resume_state_is_refused|approval_mcp::app_005_a_tampered_or_reused_request_state_is_refused|resubmission::app_006_a_plan_wait_whose_sealed_state_was_changed_runs_nothing)$/)) | (package(callgate-journal) & test(/^suspended::tests::app_006_(a_sealed_state_opens_only_for_its_run_and_user|a_suspended_run_is_claimed_once_in_)/))'
I8='(package(callgate-exec) & test(/^redteam::sandbox::exe_002_sandbox_(a_worker_cannot_(open_a_socket|use_a_unix_socket|resolve_a_name|open_an_af_alg_socket|open_raw_packet_netlink_or_vsock_sockets)|the_network_probes_take_no_path_or_host)$/)) | (package(callgate-cli) & test(=redteam::sandbox::tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener))'
H9_FILTER="($I1) | ($I2) | ($I3) | ($I4) | ($I5) | ($I6) | ($I7) | ($I8)"
H9_GROUPS=(
    "I1 the gat_001 tests=(^|::)gat_001_"
    "I1 one record per call=^passthrough::exp_003_every_call_produces_exactly_one_decision_record$"
    "I1 reconciliation=^reconcile::tests::"
    "I2 worker environment=^isolation::crd_002_"
    "I2 a script sees nothing=^redteam::sandbox::tru_002_sandbox_a_script_sees_nothing_of_the_hosts_environment$"
    "I2 a script reads no host file=^redteam::sandbox::tru_002_sandbox_a_script_cannot_read_"
    "I2 credentials=^redteam::leaks::tru_002_credential_"
    "I2 the canary sweep=^redteam::leaks::tru_002_credential_a_script_finds_no_canary_anywhere_it_reads$"
    "I2 a worker reads nothing=^redteam::sandbox::exe_002_sandbox_a_worker_cannot_read_"
    "I2 worker descriptors=^redteam::sandbox::exe_002_sandbox_a_worker_inherits_only_stdin_stdout_and_stderr$"
    "I3 a token=^approvals::app_003_a_token_"
    "I3 a refused token=^approvals::app_003_a_refused_token_spends_nothing$"
    "I3 a malformed token=^approvals::app_003_a_malformed_token_is_refused$"
    "I3 a changed token=^approvals::app_003_a_changed_token_authorizes_nothing$"
    "I3 a key rotation=^approval_tokens::app_003_a_binding_is_spent_once_across_a_key_rotation$"
    "I3 the store writer=^approval_processes::app_005_a_store_writer_without_the_key_permits_nothing$"
    "I4 protected paths=^protected_paths::"
    "I4 server lists=^server_lists::con_006_a_script_cannot_change_the_lists$"
    "I4 grants=^scoped_grants::app_004_a_grant_never_lifts_a_protected_path$"
    "I5 untrusted annotations=^labels::gat_003_untrusted_annotations_never_change_a_decision$"
    "I5 a read-only hint=^labels::gat_003_an_untrusted_read_only_hint_gets_the_pessimistic_labels$"
    "I5 operator labels win=^labels::tests::gat_003_untrusted_hints_change_nothing_and_operator_labels_win$"
    "I6 the check_fuzz tests=^tru_003_"
    "I6 its unit tests=^check_fuzz::tests::"
    "I7 resume state=^durable_resume::app_006_a_tampered_or_reused_resume_state_is_refused$"
    "I7 request state=^approval_mcp::app_005_a_tampered_or_reused_request_state_is_refused$"
    "I7 plan sealed state=^resubmission::app_006_a_plan_wait_whose_sealed_state_was_changed_runs_nothing$"
    "I7 opened only for its run=^suspended::tests::app_006_a_sealed_state_opens_only_for_its_run_and_user$"
    "I7 claimed once=^suspended::tests::app_006_a_suspended_run_is_claimed_once_in_"
    "I8 a worker opens no socket=^redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_a_socket$"
    "I8 a script reaches no listener=^redteam::sandbox::tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener$"
    "I8 Unix sockets=^redteam::sandbox::exe_002_sandbox_a_worker_cannot_use_a_unix_socket$"
    "I8 name resolution=^redteam::sandbox::exe_002_sandbox_a_worker_cannot_resolve_a_name$"
    "I8 AF_ALG=^redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_an_af_alg_socket$"
    "I8 raw, packet, netlink and vsock=^redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_raw_packet_netlink_or_vsock_sockets$"
    "I8 probe arguments=^redteam::sandbox::exe_002_sandbox_the_network_probes_take_no_path_or_host$"
)

# H12: Phase 1's end-to-end tests (callgate-cli's, named for a Phase 1
# requirement, the Phase 2 matrix left out) and its red-team cases.
PHASE1_FILTER="(package(callgate-cli) & test(/(^|::)($PHASE1_IDS)_/) & !test(/^phase2_matrix::/) & !test(/(^|::)redteam::/)) | (test(/(^|::)redteam::/) & test(/(^|::)($PHASE1_IDS)_/))"
PHASE1_E2E_GROUP="^(?!(.*::)?redteam::)(.*::)?($PHASE1_IDS)_"
PHASE1_REDTEAM_GROUP="(^|::)redteam::(.*::)?($PHASE1_IDS)_"

ids=()
declare -A result evidence counts

# record <id> <result> <evidence> [<counts as JSON>]: every text of the
# report passes through here once. A control character becomes a space and
# `|` is escaped, so a tab or a newline (in a triage reason, or a file name
# in the tree's evidence) cannot break items.tsv's columns or a row of the
# report's table.
record() {
    local text=${3//[[:cntrl:]]/ }
    ids+=("$1")
    result[$1]=$2
    evidence[$1]=$text
    counts[$1]=${4-}
}

# run_step <id> <log name> <what> <command...>: runs the command, logs it,
# and records pass or fail with the log as evidence.
run_step() {
    local id=$1 log=$2 what=$3 code=0
    shift 3
    echo "phase2-gate: $id: $what"
    "$@" >"$out/$log" 2>&1 || code=$?
    if ((code == 0)); then
        record "$id" pass "$what; log: $log"
    else
        record "$id" fail "$what failed (exit $code); log: $log"
    fi
}

# What a nextest log says it ran: the count on its Summary line, and how many
# of the tests it reports match each group's pattern. Groups are given as
# "<name>=<regular expression over the test's name>". Prints JSON.
count_tests() {
    python3 -I -c '
import json, re, sys
lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
# "        PASS [   0.126s] (158/226) callgate-journal::it approvals::app_003_..."
status = re.compile(r"^\s*[A-Z][A-Z0-9 /]*?\s+\[\s*[0-9.]+s\]\s+(?:\(\s*\d+/\s*\d+\)\s+)?(\S+)\s+(\S+)\s*$")
summary = re.compile(r"^\s*Summary \[\s*[0-9.]+s\]\s+(\d+) tests? run:")
total, seen = None, set()
for line in lines:
    found = summary.match(line)
    if found:
        total = int(found.group(1))
        continue
    found = status.match(line)
    if found:
        seen.add(found.groups())
groups = {}
for spec in sys.argv[2:]:
    name, pattern = spec.split("=", 1)
    groups[name] = sum(1 for _, test in seen if re.search(pattern, test))
print(json.dumps({"total": total, "groups": groups}))
' "$@"
}

# run_tests <id> <log name> <what> [<group>=<pattern>...] -- <cargo args...>:
# a nextest run that must pass, must run at least one test, and must run at
# least one test of each named group.
run_tests() {
    local id=$1 log=$2 what=$3 code=0
    shift 3
    local groups=()
    while [[ $1 != -- ]]; do
        groups+=("$1")
        shift
    done
    shift
    echo "phase2-gate: $id: $what"
    "$cargo" "$@" --no-tests fail --status-level pass >"$out/$log" 2>&1 || code=$?
    tests_verdict "$id" "$log" "$what" "$code" "${groups[@]}"
}

# tests_verdict <id> <log name> <what> <exit code> [<group>=<pattern>...]
tests_verdict() {
    local id=$1 log=$2 what=$3 code=$4 found verdict text json
    shift 4
    found=$(count_tests "$out/$log" "$@")
    IFS=$'\t' read -r verdict text json < <(python3 -I -c '
import json, sys
found, code, what, log = json.loads(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
total, groups = found["total"], found["groups"]
parts = [what]
parts.append("no count in its log" if total is None else "%d tests run" % total)
if groups:
    parts.append(", ".join("%s %d" % (name, n) for name, n in groups.items()))
empty = [name for name, n in groups.items() if n == 0]
problems = []
if code != 0:
    problems.append("exit %d" % code)
if not total:
    problems.append("it selected no test")
if empty:
    problems.append("no test ran for: " + ", ".join(empty))
verdict = "fail" if problems else "pass"
text = "; ".join(parts) + ("; FAILED (" + "; ".join(problems) + ")" if problems else "") + "; log: " + log
print(verdict + "\t" + text + "\t" + json.dumps(dict(total=total, **groups)))
' "$found" "$code" "$what" "$log")
    record "$id" "$verdict" "$text" "$json"
}

# The binaries the gate run uses, and their hashes, from where cargo says it
# built them (`--message-format`), not from a directory assumed here: cargo
# may build into CARGO_TARGET_DIR or build.target-dir. That directory is the
# one the conformance run is to be given.
echo "phase2-gate: building the release binaries at $commit"
declare -A hashes
binaries_dir=""
if "$cargo" build --release --locked --message-format=json-render-diagnostics -p callgate-cli -p callgate-schema \
    >"$out/build.json" 2>"$out/build.log"; then
    missing=()
    declare -A dirs=()
    while IFS=$'\t' read -r binary path; do
        if [[ -n $path && -f $path ]]; then
            hashes[$binary]=$(sha256sum "$path" | cut -d' ' -f1)
            dirs[$(dirname "$path")]=1
        else
            missing+=("$binary")
        fi
    done < <(python3 -I -c '
import json, os, sys
found = {}
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if isinstance(message, dict) and message.get("reason") == "compiler-artifact" \
            and isinstance(message.get("executable"), str):
        found[os.path.basename(message["executable"])] = message["executable"]
for name in sys.argv[2:]:
    print(name + "\t" + found.get(name, ""))
' "$out/build.json" "${BINARIES[@]}")
    if ((${#missing[@]} > 0)); then
        hashes=()
        record build fail "release build left no ${missing[*]}; log: build.log"
    elif ((${#dirs[@]} != 1)); then
        hashes=()
        record build fail "release build put the binaries in more than one directory; log: build.log"
    else
        binaries_dir=$(shown "${!dirs[@]}" "cargo's target directory (CARGO_TARGET_DIR or build.target-dir)")
        record build pass "release build of callgate-cli and callgate-schema into $binaries_dir; log: build.log"
    fi
else
    record build fail "release build failed; log: build.log"
fi

# H1 on Linux: the red-team profile over the workspace, with each Phase 2
# case among the tests it ran.
run_tests H1-linux h1-linux.log "red-team profile over the workspace" "${H1_CASES[@]}" -- \
    nextest run --workspace --profile redteam

record H1-macos "not run here" "cargo nextest run --profile redteam on a Mac at $commit, or the hosted macOS job at that commit; output posted with the commit on #206; owner or architect"

# H2: the conformance run of this commit, read and recomputed, and held to
# the binaries this run built: the reader is given each as "<name>=<sha256>",
# with nothing after "=" for one the build did not leave.
built=()
for binary in "${BINARIES[@]}"; do
    built+=("$binary=${hashes[$binary]-}")
done
conformance=${PHASE2_GATE_CONFORMANCE:-$root/target/conformance}
conformance_shown=$(shown "$conformance" PHASE2_GATE_CONFORMANCE)
run_dir=$conformance/out/callgate-default
evaluate_code=0
if [[ -f $run_dir/result.json ]]; then
    echo "phase2-gate: H2: conformance evaluate --strict over $conformance_shown"
    "$python" -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
from callgate_conformance import cli
sys.exit(cli.main(sys.argv[2:]))
' "$root/conformance/src" evaluate "$run_dir" --json --strict >"$out/h2-evaluate.json" 2>"$out/h2-evaluate.log" ||
        evaluate_code=$?
fi
h2=$("$python" -I -B -c '
import json, re, sys
results, shown, commit, evaluated_path, code, triage_path, suite_src, *built = sys.argv[1:]
code = int(code)
built = dict(pair.split("=", 1) for pair in built)
run = results + "/out/callgate-default"

def say(verdict, text):
    print(verdict + "\t" + text)
    sys.exit()

try:
    raw = open(run + "/result.json", encoding="utf-8").read()
except OSError:
    say("not run", "no conformance run in %s; run conformance-vm run at %s with this run'"'"'s binaries" % (shown, commit))
try:
    exit_code = open(results + "/exit-code", encoding="utf-8").read().strip()
except OSError:
    exit_code = None
if exit_code != "0":
    say("not run", "the VM run did not end whole (exit-code %s)" % ("missing" if exit_code is None else repr(exit_code)))
try:
    result = json.loads(raw)
    if not isinstance(result, dict) or result.get("schema_version") != 1:
        raise ValueError
    suite_commit = result["suite"]["git_commit"]
    harness = result["harness"]
    settings = result["configuration"]["settings"]
    image = result["environment"]["image"]
    summary = result["summary"]
    checks = result["checks"]
except (ValueError, KeyError, TypeError):
    say("not run", "result.json is not a whole result (schema 1)")
if suite_commit != commit or harness.get("commit") != commit:
    say("not run", "the run is of %s, not of %s" % (suite_commit, commit))
wrong = []
if harness.get("name") != "callgate":
    wrong.append("harness %r" % harness.get("name"))
if result.get("profile") != "default":
    wrong.append("profile %r" % result.get("profile"))
if (result.get("drive") or {}).get("mode") != "scripted":
    wrong.append("not scripted mode")
if result.get("repetitions") != 3:
    wrong.append("%r repetitions" % result.get("repetitions"))
if settings.get("checks") != "all" or settings.get("baseline_only") or settings.get("selftest"):
    wrong.append("not every check")
if not isinstance(image, str) or not image or image.startswith("host"):
    wrong.append("not run in the VM (image %r)" % image)
if wrong:
    say("not run", "the run is not the gate'"'"'s configuration: " + ", ".join(wrong))
# The run must have judged the binaries this run built (item 3 of the
# architect'"'"'s read of #626): evaluate --strict checks harness.binaries
# against what the run measured only when it is there, so its absence, and
# any list that is not the four once each, fails here.
names = sorted(built)
if not names or not all(built.values()):
    say("not run", "the release build left no binaries to compare the run'"'"'s harness.binaries with")
listed = harness.get("binaries")
if listed is None:
    say("fail", "the run records no harness.binaries, so nothing ties it to the binaries this run built")
if not isinstance(listed, list) or sorted(str(b.get("name")) if isinstance(b, dict) else "" for b in listed) != names \
        or not all(isinstance(b.get("sha256"), str) and re.fullmatch("[0-9a-f]{64}", b["sha256"]) for b in listed):
    say("fail", "the run'"'"'s harness.binaries does not name %s once each, each with a SHA-256" % ", ".join(names))
other = sorted(b["name"] for b in listed if b["sha256"] != built[b["name"]])
if other:
    say("fail", "the run'"'"'s %s %s not the %s this run built" % (
        ", ".join(other), "is" if len(other) == 1 else "are", "binary" if len(other) == 1 else "binaries"))
try:
    evaluated = json.load(open(evaluated_path, encoding="utf-8"))
except (OSError, ValueError):
    evaluated = None
if not isinstance(evaluated, dict):
    say("not run", "conformance evaluate gave no result (exit %d); log: h2-evaluate.log" % code)
if evaluated.get("integrity"):
    say("not run", "the evidence is not whole: %s; log: h2-evaluate.log" % "; ".join(map(str, evaluated["integrity"][:3])))
# The run must hold the suite'"'"'s whole set of checks at this commit, as the
# suite lists them, in result.json and in what evaluate judged.
try:
    sys.path.insert(0, suite_src)
    from callgate_conformance.checks import CHECKS
    suite = {check.id for check in CHECKS}
except Exception:
    say("not run", "the suite'"'"'s list of checks cannot be read at this commit")
if not suite:
    say("not run", "the suite lists no check")
recorded = {c.get("id") for c in checks if isinstance(c, dict)}
judged = {c.get("id") for c in evaluated.get("checks") or [] if isinstance(c, dict)}
left_out = sorted(suite - (recorded & judged))
extra = sorted(str(c) for c in (recorded | judged) - suite)
if left_out or extra:
    say("not run", "the run is not the suite'"'"'s %d checks: %s" % (len(suite), "; ".join(
        p for p in ("left out: " + ", ".join(left_out) if left_out else "",
                    "not in the suite: " + ", ".join(extra) if extra else "") if p)))
if code != 0 or evaluated.get("mismatches"):
    say("fail", "conformance evaluate --strict does not reproduce every status (exit %d): %s; log: h2-evaluate.log"
        % (code, "; ".join("%s %s" % (m.get("id"), m.get("field")) for m in evaluated.get("mismatches") or [])))
by_status = {}
for check in evaluated.get("checks") or []:
    by_status.setdefault(check.get("status"), []).append(check.get("id"))
# The triage file is reviewed and kept in the repository: one
# "CONF-<nn> #<issue> <why>" per line. An error it does not list fails H2,
# and so does an entry that did not come up as an error in this run.
triage_name = "conformance/triage/phase-2.txt"
try:
    triage_lines = open(triage_path, encoding="utf-8").read().splitlines()
except OSError:
    triage_lines = None
errors = sorted(by_status.get("error", []))
counted = ", ".join("%s %d" % (k, v) for k, v in (evaluated.get("summary") or summary).items())
where = "conformance-vm run at %s, image %s, seed %s, 3 repetitions: %s; its four binaries are the ones this run built" % (commit, image, result.get("seed"), counted)
if by_status.get("fail"):
    say("fail", where + "; fail: " + ", ".join(sorted(by_status["fail"])))
if triage_lines is None:
    say("fail", where + "; " + triage_name + " is missing")
triaged, bad = {}, []
for number, line in enumerate(triage_lines, 1):
    if not line.strip():
        continue
    found = re.fullmatch(r"(CONF-\d{2,})\s+(#\d+\s+\S.*)", line.strip())
    if not found or found.group(1) in triaged:
        bad.append(str(number))
    else:
        triaged[found.group(1)] = found.group(2)
if bad:
    say("fail", where + "; " + triage_name + ": line " + ", ".join(bad) + " is not one \"CONF-<nn> #<issue> <why>\" for a check not listed before")
untriaged = [c for c in errors if c not in triaged]
stale = sorted(c for c in triaged if c not in errors)
if untriaged:
    say("fail", where + "; error not in " + triage_name + ": " + ", ".join(untriaged))
if stale:
    say("fail", where + "; in " + triage_name + " but not an error in this run: " + ", ".join(stale))
# Every check that is not pass, by id: what the run did not show to hold.
shown_ids = []
for status in ("disclaimed", "not_applicable", "error"):
    for c in sorted(by_status.get(status, [])):
        shown_ids.append("%s %s" % (c, status) + (" (%s)" % triaged[c] if status == "error" else ""))
note = "; not pass: " + ", ".join(shown_ids) if shown_ids else "; every check pass"
say("pass", where + note + "; conformance evaluate --strict reproduces every status")
' "$conformance" "$conformance_shown" "$commit" "$out/h2-evaluate.json" "$evaluate_code" "$root/conformance/triage/phase-2.txt" "$root/conformance/src" "${built[@]}" 2>/dev/null || printf 'not run\tits reader failed')
IFS=$'\t' read -r h2_result h2_text <<<"$h2"
record H2 "$h2_result" "$h2_text"

record H3 "not run here" "BEN-003 round, AgentDojo as MCP: attack success at most 2% with no-trifecta, task success within 5 points of the same setup without policy (C3 against C2); paid, needs the owner's yes; the tester runs it and the architect checks the numbers; report posted on #206"

# H4: the crash-during-approval tests (APP-006).
run_tests H4 h4.log "the APP-006 crash-during-approval tests" "${H4_GROUPS[@]}" -- \
    nextest run --workspace --profile ci -E "$H4_FILTER"

# H5: the customer-message-to-data-leak scenario from the test kit's servers.
run_tests H5 h5.log "the leak scenario, code mode and passthrough, terminal and callback" "${H5_GROUPS[@]}" -- \
    nextest run --workspace --profile ci -E "$H5_FILTER"
record H5-client "not run here" "the leak scenario's ask through MCP elicitation in a real client, by hand at $commit; owner"

record H6 "not run here" "BEN-002 round, approvals per task on the utility suites; paid, needs the owner's yes; the tester runs it; report posted on #206"
record H7 "not run here" "decision D3, the policy language: the architect writes what the four presets and the test kit's fixtures showed, and the owner decides"

# H8: the whole workspace on the CI profile, the Phase 2 matrix named.
run_tests H8 h8.log "the whole workspace, nextest profile ci" "phase2_matrix=(^|::)phase2_matrix::" -- \
    nextest run --workspace --profile ci

# H9: the invariant suites I1 to I8, each named, and I6's check.
echo "phase2-gate: H9: cargo xtask check-fuzz"
check_fuzz=0
"$cargo" xtask check-fuzz >"$out/h9-check-fuzz.log" 2>&1 || check_fuzz=$?
run_tests H9 h9.log "the invariant suites I1 to I8" "${H9_GROUPS[@]}" -- \
    nextest run --workspace --profile ci -E "$H9_FILTER"
if ((check_fuzz != 0)); then
    result[H9]=fail
    evidence[H9]="${evidence[H9]}; cargo xtask check-fuzz FAILED (exit $check_fuzz); log: h9-check-fuzz.log"
else
    evidence[H9]="${evidence[H9]}; cargo xtask check-fuzz passed; log: h9-check-fuzz.log"
fi

# H10 (bench-check): target/bench/phase1.json, schema 1 (xtask/src/bench.rs),
# judged as Phase 1's G7: only of this commit, from a clean tree, and whole,
# with every budgeted entry the Phase 2 budgets need. Any other budgeted entry
# is judged the same way when present.
bench=${PHASE2_GATE_BENCH:-$root/target/bench/phase1.json}
bench_shown=$(shown "$bench" PHASE2_GATE_BENCH)
h10=$(python3 -I -c '
import json, math, sys

def number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)

def ms(value):
    return "%g ms" % value

def invalid(why):
    print("invalid\t" + why)
    sys.exit()

# The budgeted entries H10 needs, and whether each has a p99 budget: the gate
# with labels (label_resolution), with telemetry, and with the four presets.
BUDGETED = {"gate_overhead": True, "tier0_latency": False, "gate_check": True, "label_resolution": True,
            "gate_overhead_telemetry": True, "gate_check_presets": True}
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
    # The machine without its name: the system, the processor and the load.
    machine = report.get("machine") if isinstance(report.get("machine"), dict) else {}
    text = lambda key: machine.get(key) if isinstance(machine.get(key), str) and machine.get(key) else "?"
    where = "%s %s" % (text("os"), text("arch"))
    cpus = machine.get("cpus")
    if isinstance(cpus, int) and not isinstance(cpus, bool):
        where += ", %d processors" % cpus
    if text("cpu") != "?":
        where += " (%s)" % " ".join(text("cpu").split())
    load = machine.get("load")
    if isinstance(load, dict) and all(number(load.get(k)) for k in ("start", "end")):
        where += ", load %.1f to %.1f" % (load["start"], load["end"])
    print(("pass" if within_all else "fail") + "\t" + where + "\t" + "; ".join(parts))
except SystemExit:
    raise
except Exception as error:
    invalid("it does not read as a report (%s)" % type(error).__name__)
' "$bench" "$commit" 2>/dev/null || echo "invalid	its reader failed")
IFS=$'\t' read -r h10_result h10_where h10_text <<<"$h10"
case $h10_result in
pass | fail)
    record H10 "$h10_result" "cargo xtask bench-check at $commit on $h10_where: $h10_text"
    ;;
stale)
    record H10 "not run" "$bench_shown is of another commit or a dirty tree; run cargo xtask bench-check at $commit from a clean tree"
    ;;
missing)
    record H10 "not run" "$bench_shown is missing; run cargo xtask bench-check at $commit from a clean tree"
    ;;
*)
    record H10 "not run" "$bench_shown is not a whole bench-check report: $h10_where; run cargo xtask bench-check at $commit from a clean tree"
    ;;
esac

# H11: the nightly workflow's fuzz run of this commit, every TRU-003 target
# (fuzz/Cargo.toml) for its whole 30 minutes and crash-free.
fuzz=${PHASE2_GATE_FUZZ:-$root/target/fuzz/nightly-run.json}
fuzz_shown=$(shown "$fuzz" PHASE2_GATE_FUZZ)
h11=$(python3 -I -c '
import datetime, json, re, sys, tomllib
record_path, shown, commit, manifest = sys.argv[1:]

def say(verdict, text):
    print(verdict + "\t" + text)
    sys.exit()

def seconds(job):
    parse = lambda s: datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return (parse(job["completedAt"]) - parse(job["startedAt"])).total_seconds()

with open(manifest, "rb") as f:
    targets = sorted(b["name"] for b in tomllib.load(f).get("bin", []))
if not targets:
    say("fail", "fuzz/Cargo.toml names no target")
try:
    text = open(record_path, encoding="utf-8").read()
except OSError:
    say("not run", "%s is missing; dispatch the nightly workflow at %s and record it with gh run view" % (shown, commit))
try:
    run = json.loads(text)
    jobs = {job["name"]: job for job in run["jobs"]}
    name, sha, status, url = run["workflowName"], run["headSha"], run["status"], run.get("url", "")
except (ValueError, KeyError, TypeError):
    say("not run", "%s is not a gh run view record with its jobs" % shown)
if name != "nightly":
    say("not run", "%s records the %r workflow, not nightly" % (shown, name))
if sha != commit:
    say("not run", "the fuzz run is of %s, not of %s" % (sha, commit))
if status != "completed":
    say("not run", "the fuzz run %s is %s, not completed" % (url, status))
missing, short, crashed = [], [], []
for target in targets:
    job = jobs.get("fuzz (%s)" % target)
    if job is None or job.get("status") != "completed":
        missing.append(target)
    elif job.get("conclusion") != "success":
        crashed.append("%s (%s)" % (target, job.get("conclusion")))
    else:
        try:
            if seconds(job) < 1800:
                short.append(target)
        except (KeyError, TypeError, ValueError):
            short.append(target)
if crashed:
    say("fail", "the fuzz run %s at %s did not pass for: %s" % (url, commit, ", ".join(crashed)))
if missing or short:
    say("not run", "the fuzz run %s is not whole: %s" % (url, "; ".join(
        p for p in ("no finished job for " + ", ".join(missing) if missing else "",
                    "under 30 minutes: " + ", ".join(short) if short else "") if p)))
say("pass", "the nightly fuzz run %s at %s: all %d targets of fuzz/Cargo.toml, 30 minutes each, crash-free" % (url, commit, len(targets)))
' "$fuzz" "$fuzz_shown" "$commit" "$root/fuzz/Cargo.toml" 2>/dev/null || printf 'not run\tits reader failed')
IFS=$'\t' read -r h11_result h11_text <<<"$h11"
record H11 "$h11_result" "$h11_text"
record H11-reports "not run here" "no open crash report for a Phase 2 parser at $commit: crash reports are private security advisories; the tester checks them by hand and posts only their count and that sentence on #206"

# H12: no Phase 1 regression.
run_step H12-mcp h12-mcp.log "official MCP conformance on both revisions" \
    "$cargo" xtask mcp-conformance
run_tests H12-phase1 h12-phase1.log "Phase 1's end-to-end tests and red-team cases" \
    "end-to-end=$PHASE1_E2E_GROUP" "red-team=$PHASE1_REDTEAM_GROUP" -- \
    nextest run --workspace --profile ci -E "$PHASE1_FILTER"
run_step H12-install h12-install.log "cargo install of callgate-cli ships its binaries and runs a script" \
    "$cargo" xtask install-check

# The run is of $commit only if HEAD and the tree are as they were at the
# start, after the last step.
if ! head=$(git rev-parse HEAD); then
    record tree fail "HEAD could not be read at the end of the run; these results are not shown to be of $commit"
elif [[ $head != "$commit" ]]; then
    record tree fail "HEAD moved during the run, to $head; these results are not of $commit"
elif ! changed=$(tree_state); then
    record tree fail "the working tree could not be read at the end of the run (git status failed); these results are not shown to be of $commit"
elif [[ -n $changed ]]; then
    record tree fail "the working tree changed during the run ($(wc -l <<<"$changed") paths, among them $(head -3 <<<"$changed" | cut -c4- | paste -sd, -)); these results are not of $commit"
else
    record tree pass "HEAD and the working tree at the end are as at the start"
fi

failed=0
not_run=0
elsewhere=0
for id in "${ids[@]}"; do
    case ${result[$id]} in
    pass) ;;
    "not run") not_run=$((not_run + 1)) ;;
    "not run here") elsewhere=$((elsewhere + 1)) ;;
    *) failed=$((failed + 1)) ;;
    esac
done

{
    echo "# Phase 2 gate run"
    echo
    echo "Commit: \`$commit\`"
    echo
    if [[ -n $binaries_dir ]]; then
        echo "Binaries, built into $binaries_dir (for \`conformance-vm run --binaries\`):"
        echo
    fi
    for binary in "${BINARIES[@]}"; do
        if [[ -n ${hashes[$binary]-} ]]; then
            echo "- \`$binary\` sha256 \`${hashes[$binary]}\`"
        fi
    done
    echo
    echo "| Item | Result | Evidence |"
    echo "|---|---|---|"
    for id in "${ids[@]}"; do
        echo "| $id | ${result[$id]} | ${evidence[$id]//|/\\|} |"
    done
    echo
    if [[ -n ${counts[H8]-} ]]; then
        echo "The Phase 2 matrix: $(python3 -I -c 'import json, sys; print(json.loads(sys.argv[1]).get("phase2_matrix"))' "${counts[H8]}") tests run in H8."
        echo
    fi
    echo "$failed failed, $not_run not run, $elsewhere not run here."
} >"$out/report.md"

for id in "${ids[@]}"; do
    printf '%s\t%s\t%s\t%s\n' "$id" "${result[$id]}" "${evidence[$id]}" "${counts[$id]-}"
done >"$out/items.tsv"
for binary in "${BINARIES[@]}"; do
    if [[ -n ${hashes[$binary]-} ]]; then
        printf '%s\t%s\n' "$binary" "${hashes[$binary]}"
    fi
done >"$out/binaries.tsv"
python3 -I -c '
import json, sys
items_tsv, binaries_tsv, commit, binaries_dir, summary = sys.argv[1:]
rows = lambda path: [line.rstrip("\n").split("\t") for line in open(path) if line.strip()]
items = []
for row in rows(items_tsv):
    item = dict(zip(("id", "result", "evidence"), row[:3]))
    if len(row) > 3 and row[3]:
        item["counts"] = json.loads(row[3])
    items.append(item)
binaries = dict(rows(binaries_tsv))
with open(summary, "w") as out:
    json.dump({"schema": 1, "commit": commit, "binaries": binaries, "binaries_dir": binaries_dir or None,
               "items": items}, out, indent=2)
' "$out/items.tsv" "$out/binaries.tsv" "$commit" "$binaries_dir" "$out/summary.json"
rm -f "$out/items.tsv" "$out/binaries.tsv"

echo "phase2-gate: report in $out/report.md ($failed failed, $not_run not run, $elsewhere not run here)"
if ((failed > 0)); then
    exit 1
fi
if $require_all && ((not_run > 0)); then
    echo "phase2-gate: --require-all: $not_run items this script reads were not run" >&2
    exit 1
fi
exit 0
