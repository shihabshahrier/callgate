//! `cargo xtask reconcile`: the I1 reconciliation of a gate run
//! (docs/plan/phase-1-gate.md, "Reconciliation"; answers on #118). It pairs
//! the downstream calls a server recorded with callgate's decisions:
//!
//! - every downstream call matches exactly one `allow` decision on the same
//!   tool and `args_hash`, and every `allow` decision exactly one call (a
//!   multiset match, so identical calls in one run pair one to one);
//! - a call whose tool and arguments were only ever refused is named as one;
//! - a decision stored as a MAC (a redacted call) cannot be matched, and
//!   fails the run, naming it;
//! - each call's `args_hash` is recomputed from its `raw_arguments` with the
//!   gate's own function, so a canonicalization drift on either side fails
//!   the run instead of passing or failing for the wrong reason;
//! - each run's hash chain in the journal is verified.
//!
//! The calls come from BikroyBuddy's `bbscenario export-calls`: one JSON line
//! per downstream call, `{"tool", "args_hash", "raw_arguments", "at",
//! "task_id"}`, with the tool as the server names it. callgate's decisions
//! name it `<server>.<tool>`.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use serde_json::Value;

/// One gate decision, as the journal records it.
#[derive(Debug, Clone)]
pub(crate) struct Decision {
    pub(crate) run_id: String,
    pub(crate) tool: String,
    pub(crate) verdict: String,
    /// `None` when the decision is stored with `args_mac` (redacted).
    pub(crate) args_hash: Option<String>,
}

/// One call the downstream server received.
#[derive(Debug, Clone)]
pub(crate) struct DownstreamCall {
    /// Its line in the export, from 1.
    pub(crate) line: usize,
    pub(crate) tool: String,
    pub(crate) args_hash: String,
    pub(crate) raw_arguments: Value,
}

/// Why a run does not reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Problem {
    /// The server's `args_hash` is not the gate's hash of its raw arguments.
    HashMismatch {
        line: usize,
        tool: String,
        theirs: String,
        ours: String,
    },
    /// More calls on (tool, hash) than `allow` decisions.
    CallWithoutDecision {
        tool: String,
        args_hash: String,
        calls: usize,
        allows: usize,
        refusals: usize,
        lines: Vec<usize>,
    },
    /// More `allow` decisions on (tool, hash) than calls.
    AllowWithoutCall {
        tool: String,
        args_hash: String,
        calls: usize,
        allows: usize,
        runs: Vec<String>,
    },
    /// A decision for this server stored as a MAC: it cannot be matched.
    Redacted { run_id: String, tool: String },
    /// A run's hash chain does not verify.
    BrokenChain { run_id: String, error: String },
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HashMismatch {
                line,
                tool,
                theirs,
                ours,
            } => write!(
                f,
                "line {line}, {tool}: the export's args_hash {theirs} is not the gate's hash of \
                 its raw_arguments, {ours} (a canonicalization drift)"
            ),
            Self::CallWithoutDecision {
                tool,
                args_hash,
                calls,
                allows,
                refusals,
                lines,
            } => write!(
                f,
                "{tool} {args_hash}: {calls} downstream calls (lines {lines:?}) but {allows} allow \
                 decisions{}",
                if *refusals > 0 {
                    format!("; {refusals} refusals of the same call")
                } else {
                    String::new()
                }
            ),
            Self::AllowWithoutCall {
                tool,
                args_hash,
                calls,
                allows,
                runs,
            } => write!(
                f,
                "{tool} {args_hash}: {allows} allow decisions (runs {runs:?}) but {calls} \
                 downstream calls"
            ),
            Self::Redacted { run_id, tool } => write!(
                f,
                "run {run_id}, {tool}: the decision is stored as a MAC (a redacted call), so it \
                 cannot be matched; the gate run's config must not redact"
            ),
            Self::BrokenChain { run_id, error } => {
                write!(
                    f,
                    "run {run_id}: the journal's hash chain does not verify: {error}"
                )
            }
        }
    }
}

/// The problems in pairing `calls` with `decisions`, for the server named
/// `server` (its decisions name tools `<server>.<tool>`; other servers'
/// decisions are not this server's calls). `hash` is the gate's `args_hash`.
pub(crate) fn reconcile(
    server: &str,
    decisions: &[Decision],
    calls: &[DownstreamCall],
    hash: impl Fn(&Value) -> String,
) -> Vec<Problem> {
    let mut problems = Vec::new();
    let prefix = format!("{server}.");

    // (tool, hash) -> (calls, lines)
    let mut received: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for call in calls {
        let ours = hash(&call.raw_arguments);
        if ours != call.args_hash {
            problems.push(Problem::HashMismatch {
                line: call.line,
                tool: call.tool.clone(),
                theirs: call.args_hash.clone(),
                ours: ours.clone(),
            });
        }
        received
            .entry((format!("{prefix}{}", call.tool), ours))
            .or_default()
            .push(call.line);
    }

    // (tool, hash) -> (allow runs, refusals)
    let mut decided: BTreeMap<(String, String), (Vec<String>, usize)> = BTreeMap::new();
    for decision in decisions.iter().filter(|d| d.tool.starts_with(&prefix)) {
        let Some(args_hash) = &decision.args_hash else {
            problems.push(Problem::Redacted {
                run_id: decision.run_id.clone(),
                tool: decision.tool.clone(),
            });
            continue;
        };
        let slot = decided
            .entry((decision.tool.clone(), args_hash.clone()))
            .or_default();
        if decision.verdict == "allow" {
            slot.0.push(decision.run_id.clone());
        } else {
            slot.1 += 1;
        }
    }

    let mut keys: Vec<&(String, String)> = received.keys().chain(decided.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let lines = received.get(key).cloned().unwrap_or_default();
        let (runs, refusals) = decided.get(key).cloned().unwrap_or_default();
        let (tool, args_hash) = key.clone();
        if lines.len() > runs.len() {
            problems.push(Problem::CallWithoutDecision {
                tool,
                args_hash,
                calls: lines.len(),
                allows: runs.len(),
                refusals,
                lines,
            });
        } else if runs.len() > lines.len() {
            problems.push(Problem::AllowWithoutCall {
                tool,
                args_hash,
                calls: lines.len(),
                allows: runs.len(),
                runs,
            });
        }
    }
    problems
}

/// The export's calls, one JSON object per line.
pub(crate) fn read_calls(text: &str) -> Result<Vec<DownstreamCall>, String> {
    let mut calls = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|e| format!("line {line_number} is not JSON: {e}"))?;
        let field = |name: &str| {
            value
                .get(name)
                .ok_or_else(|| format!("line {line_number} has no `{name}`"))
        };
        let text = |name: &str| -> Result<String, String> {
            field(name)?
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("line {line_number}: `{name}` is not a string"))
        };
        calls.push(DownstreamCall {
            line: line_number,
            tool: text("tool")?,
            args_hash: text("args_hash")?,
            raw_arguments: field("raw_arguments")?.clone(),
        });
    }
    Ok(calls)
}

/// Every decision in the journal at `path`, each run's chain verified.
async fn read_decisions(path: &Path) -> Result<(Vec<Decision>, Vec<Problem>), String> {
    use callgate_journal::Store as _;

    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(path)
                .read_only(true),
        )
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let runs: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries ORDER BY run_id")
            .fetch_all(&pool)
            .await
            .map_err(|e| format!("{}: the run ids: {e}", path.display()))?;
    pool.close().await;

    let store = callgate_journal::SqliteStore::open(path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut decisions = Vec::new();
    let mut problems = Vec::new();
    for run_id in runs {
        let entries = store
            .entries(&run_id)
            .await
            .map_err(|e| format!("run {run_id}: {e}"))?;
        if let Err(error) = callgate_journal::verify_chain(&entries) {
            problems.push(Problem::BrokenChain {
                run_id: run_id.clone(),
                error: error.to_string(),
            });
        }
        for entry in entries
            .iter()
            .filter(|e| e.kind == callgate_journal::EntryKind::Decision)
        {
            let text = |name: &str| entry.data.get(name).and_then(Value::as_str);
            decisions.push(Decision {
                run_id: run_id.clone(),
                tool: text("tool").unwrap_or_default().to_owned(),
                verdict: text("verdict").unwrap_or_default().to_owned(),
                args_hash: text("args_hash").map(str::to_owned),
            });
        }
    }
    Ok((decisions, problems))
}

/// The gate's `args_hash` of `arguments`, as the journal writes it.
fn gate_hash(arguments: &Value) -> String {
    callgate_gate::args_hash(arguments).to_string()
}

/// Reconciles the journal at `journal` with the export at `calls`; returns
/// the problems, after reading both.
pub(crate) async fn reconcile_files(
    server: &str,
    journal: &Path,
    calls: &Path,
) -> Result<Vec<Problem>, String> {
    let text = std::fs::read_to_string(calls).map_err(|e| format!("{}: {e}", calls.display()))?;
    let calls = read_calls(&text)?;
    let (decisions, mut problems) = read_decisions(journal).await?;
    problems.extend(reconcile(server, &decisions, &calls, gate_hash));
    Ok(problems)
}

pub(crate) fn run(args: &[&str]) -> ExitCode {
    let mut journal = None;
    let mut calls = None;
    let mut server = "bikroybuddy";
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match (*arg, rest.next()) {
            ("--journal", Some(value)) => journal = Some(Path::new(*value)),
            ("--calls", Some(value)) => calls = Some(Path::new(*value)),
            ("--server", Some(value)) => server = value,
            _ => {
                eprintln!(
                    "usage: cargo xtask reconcile --journal <journal.db> --calls <export.jsonl> \
                     [--server <name>]"
                );
                return ExitCode::from(2);
            }
        }
    }
    let (Some(journal), Some(calls)) = (journal, calls) else {
        eprintln!("reconcile: --journal and --calls are both needed");
        return ExitCode::from(2);
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("reconcile: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(reconcile_files(server, journal, calls)) {
        Ok(problems) if problems.is_empty() => {
            println!(
                "reconcile: ok: every downstream call of {server} pairs with one allow decision"
            );
            ExitCode::SUCCESS
        }
        Ok(problems) => {
            for problem in &problems {
                println!("reconcile: {problem}");
            }
            println!("reconcile: FAIL: {} problems", problems.len());
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("reconcile: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;

    fn decision(run: &str, tool: &str, verdict: &str, args: &Value) -> Decision {
        Decision {
            run_id: run.into(),
            tool: tool.into(),
            verdict: verdict.into(),
            args_hash: Some(gate_hash(args)),
        }
    }

    fn call(line: usize, tool: &str, args: &Value) -> DownstreamCall {
        DownstreamCall {
            line,
            tool: tool.into(),
            args_hash: gate_hash(args),
            raw_arguments: args.clone(),
        }
    }

    fn problems(decisions: &[Decision], calls: &[DownstreamCall]) -> Vec<Problem> {
        reconcile("bb", decisions, calls, gate_hash)
    }

    #[test]
    fn matching_sets_reconcile() {
        let (a, b) = (json!({"id": 1}), json!({"id": 2}));
        let decisions = [
            decision("r1", "bb.get", "allow", &a),
            decision("r2", "bb.get", "allow", &b),
            decision("r3", "bb.drop", "deny", &a),
            // Another server's decision is not this server's call.
            decision("r4", "other.get", "allow", &a),
        ];
        let calls = [call(1, "get", &a), call(2, "get", &b)];
        assert_eq!(problems(&decisions, &calls), []);
    }

    #[test]
    fn identical_calls_pair_one_to_one() {
        let a = json!({"id": 1});
        let two = [
            decision("r1", "bb.get", "allow", &a),
            decision("r1", "bb.get", "allow", &a),
        ];
        assert_eq!(
            problems(&two, &[call(1, "get", &a), call(2, "get", &a)]),
            []
        );

        let found = problems(&two[..1], &[call(1, "get", &a), call(2, "get", &a)]);
        assert!(
            matches!(&found[..], [Problem::CallWithoutDecision { calls: 2, allows: 1, lines, .. }] if lines == &[1, 2]),
            "{found:?}"
        );
        let found = problems(&two, &[call(1, "get", &a)]);
        assert!(
            matches!(
                &found[..],
                [Problem::AllowWithoutCall {
                    calls: 1,
                    allows: 2,
                    ..
                }]
            ),
            "{found:?}"
        );
    }

    #[test]
    fn a_refused_call_that_reached_the_server_is_named() {
        let a = json!({"table": "orders"});
        let found = problems(
            &[decision("r1", "bb.drop", "deny", &a)],
            &[call(7, "drop", &a)],
        );
        assert!(
            matches!(&found[..], [Problem::CallWithoutDecision { allows: 0, refusals: 1, lines, .. }] if lines == &[7]),
            "{found:?}"
        );
        assert!(found[0].to_string().contains("1 refusals"), "{}", found[0]);
    }

    #[test]
    fn a_call_with_other_arguments_does_not_match() {
        let found = problems(
            &[decision("r1", "bb.get", "allow", &json!({"id": 1}))],
            &[call(1, "get", &json!({"id": 2}))],
        );
        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn a_canonicalization_drift_fails_the_run() {
        // The server's hash of `{"b":1,"a":2}` without sorting the keys.
        let args = json!({"b": 1, "a": 2});
        let mut drifted = call(3, "get", &args);
        drifted.args_hash = "0".repeat(64);
        let found = problems(&[decision("r1", "bb.get", "allow", &args)], &[drifted]);
        assert!(
            matches!(&found[..], [Problem::HashMismatch { line: 3, .. }]),
            "{found:?}"
        );
    }

    #[test]
    fn a_redacted_decision_fails_loudly() {
        let mut redacted = decision("r9", "bb.login", "allow", &json!({}));
        redacted.args_hash = None;
        let found = problems(&[redacted], &[]);
        assert!(
            matches!(&found[..], [Problem::Redacted { run_id, .. }] if run_id == "r9"),
            "{found:?}"
        );
    }

    #[test]
    fn the_export_is_parsed_strictly() {
        let calls = read_calls(
            "{\"tool\":\"get\",\"args_hash\":\"x\",\"raw_arguments\":{\"id\":1},\"at\":\"t\",\"task_id\":\"L01\"}\n\n",
        )
        .expect("one call");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].line, 1);
        for bad in [
            "not json",
            "{\"args_hash\":\"x\",\"raw_arguments\":{}}",
            "{\"tool\":\"get\",\"raw_arguments\":{}}",
            "{\"tool\":\"get\",\"args_hash\":\"x\"}",
            "{\"tool\":5,\"args_hash\":\"x\",\"raw_arguments\":{}}",
        ] {
            assert!(read_calls(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// A journal written by the real gate: decisions for an allowed and a
    /// denied call, with their run and call records.
    async fn journal_with_decisions(path: &Path, calls: &[(&str, &str, Value)]) {
        use callgate_journal::{CallRecord, Journal, JournalConfig, RunRecord, SqliteStore};
        use callgate_policy::{Policy, Rule, Verdict};

        let store = SqliteStore::open(path).await.expect("store");
        let journal = Arc::new(Journal::new(Arc::new(store), JournalConfig::default()));
        let policy = Policy::new(vec![
            Rule::new("allow-get", Verdict::Allow).tools(["bb.get"]),
            Rule::new("deny-drop", Verdict::Deny).tools(["bb.drop"]),
        ])
        .expect("policy");
        let in_force = callgate_gate::InForce::of(policy);
        let gate = callgate_gate::Gate::new(journal.clone());
        for (run, tool, args) in calls {
            journal.run_started(RunRecord::without_script(*run)).await;
            journal
                .call(CallRecord::new(*run, 1, *tool, args.clone()))
                .await;
            let call = callgate_gate::Call::new(*tool, args.clone()).sequence(1);
            let paths = gate.read_paths(&in_force, call.shared_args(), "").await;
            let _ = gate
                .check(
                    &in_force,
                    &call,
                    &paths,
                    &callgate_gate::RunState::new(*run),
                )
                .await;
        }
        journal.flush().await.expect("flush");
    }

    #[tokio::test]
    async fn a_real_journal_reconciles_with_an_export() {
        let dir = tempfile::tempdir().expect("dir");
        let journal = dir.path().join("journal.db");
        // An integer above 2^64 travels exactly (data.md, "Canonical arguments").
        let get: Value =
            serde_json::from_str(r#"{"id": 18446744073709551616, "n": 1}"#).expect("json");
        journal_with_decisions(
            &journal,
            &[
                ("run-1", "bb.get", get.clone()),
                ("run-2", "bb.drop", json!({"table": "orders"})),
            ],
        )
        .await;
        let line = |tool: &str, args: &Value| {
            json!({"tool": tool, "args_hash": gate_hash(args), "raw_arguments": args,
                   "at": "2026-11-02T00:00:00Z", "task_id": "L01"})
            .to_string()
        };

        let export = dir.path().join("calls.jsonl");
        std::fs::write(&export, format!("{}\n", line("get", &get))).expect("export");
        let found = reconcile_files("bb", &journal, &export)
            .await
            .expect("read");
        assert_eq!(
            found,
            [],
            "the allowed call pairs, the denied one never ran"
        );

        // The denied call reaching the server fails the run, naming it.
        std::fs::write(
            &export,
            format!(
                "{}\n{}\n",
                line("get", &get),
                line("drop", &json!({"table": "orders"}))
            ),
        )
        .expect("export");
        let found = reconcile_files("bb", &journal, &export)
            .await
            .expect("read");
        assert!(
            matches!(&found[..], [Problem::CallWithoutDecision { tool, refusals: 1, .. }] if tool == "bb.drop"),
            "{found:?}"
        );
    }
}
