//! JRN-001: what is recorded (data.md, "What is recorded"): runs, calls with
//! the arguments' hash and idempotency key, decisions, results with their hash
//! and size, labels and timings; redacted arguments.

use callgate_gate::args_hash;
use callgate_journal::{CallRecord, CallStatus, EntryKind, JournalConfig, ResultRecord, RunRecord};
use serde_json::{Value, json};

use crate::support::{entries, is_hex64, kinds, memory_journal, of_kind, sample_run};

#[tokio::test]
async fn jrn_001_a_run_records_start_call_decision_result_and_finish_in_order() {
    let journal = memory_journal(JournalConfig::default());

    sample_run(&journal, "run_1").await;

    let entries = entries(&journal, "run_1").await;
    assert_eq!(
        kinds(&entries),
        [
            EntryKind::RunStarted,
            EntryKind::Call,
            EntryKind::Decision,
            EntryKind::Result,
            EntryKind::RunFinished,
        ]
    );
    let decision = of_kind(&entries, EntryKind::Decision)[0];
    assert_eq!(decision["verdict"], "allow");
    assert_eq!(decision["rules"], json!(["allow-all"]));
    let call = of_kind(&entries, EntryKind::Call)[0];
    assert_eq!(
        decision["args_hash"], call["args_hash"],
        "the decision binds the recorded call"
    );
    let result = of_kind(&entries, EntryKind::Result)[0];
    assert_eq!(result["labels_added"], json!(["untrusted"]));
    assert_eq!(result["duration_ms"], 12);
    let finished = of_kind(&entries, EntryKind::RunFinished)[0];
    assert_eq!(finished["state"], "done");
    assert_eq!(finished["output_size"], 40);
    let started = of_kind(&entries, EntryKind::RunStarted)[0];
    assert_eq!(started["user"], "u_1");
    assert_eq!(started["language"], "python");
}

#[tokio::test]
async fn jrn_001_call_has_args_hash_and_idempotency_key_from_the_worked_example() {
    // data.md, "Canonical arguments": the worked example, as a test vector.
    let journal = memory_journal(JournalConfig::default());
    let args: Value = serde_json::from_str(
        r#"{"reason": "duplicate charge", "order_id": 1234567890123456789, "notify": true, "amount": 450.5}"#,
    )
    .expect("json");

    journal.call(CallRecord::new(
        "run_01JBX7Q2W9",
        3,
        "shop.refunds_issue",
        args,
    ));
    journal.flush().await.expect("flush");

    let entries = entries(&journal, "run_01JBX7Q2W9").await;
    let call = of_kind(&entries, EntryKind::Call)[0];
    assert_eq!(call["sequence"], 3);
    assert_eq!(call["tool"], "shop.refunds_issue");
    assert_eq!(
        call["args_hash"],
        "2dd724a2555df653770700ac266b1e90c447ff0d2287b2f563bacae964438122"
    );
    assert_eq!(
        call["idempotency_key"],
        "02879dae10fdda5eb3cbdffd7391edee9c52f60bcf1c03d4628aed4f9448abd0"
    );
}

#[tokio::test]
async fn jrn_001_result_has_hash_and_size_of_the_canonical_result() {
    let journal = memory_journal(JournalConfig::default());
    let a = json!({"title": "x", "number": 7});
    let a_reordered: Value = serde_json::from_str(r#"{"number": 7, "title": "x"}"#).expect("json");
    let b = json!({"title": "y", "number": 7});

    for (seq, result) in [(1, a), (2, a_reordered), (3, b)] {
        journal.result(ResultRecord::new("run_1", seq, CallStatus::Ok, result));
    }
    journal.flush().await.expect("flush");

    let entries = entries(&journal, "run_1").await;
    let results = of_kind(&entries, EntryKind::Result);
    let hash = |i: usize| results[i]["result_hash"].as_str().expect("hash").to_owned();
    assert!(is_hex64(&hash(0)), "{}", hash(0));
    assert_eq!(
        hash(0),
        hash(1),
        "key order does not change the result hash"
    );
    assert_ne!(hash(0), hash(2));
    // Canonical JSON of {"number":7,"title":"x"} is 23 bytes.
    assert_eq!(results[0]["size"], r#"{"number":7,"title":"x"}"#.len());
    assert_eq!(results[0]["status"], "ok");
}

#[tokio::test]
async fn jrn_001_tool_errors_and_failures_are_results_too() {
    let journal = memory_journal(JournalConfig::default());

    journal.result(ResultRecord::new(
        "run_1",
        1,
        CallStatus::ToolError,
        json!("rate limited"),
    ));
    journal.result(ResultRecord::new(
        "run_1",
        2,
        CallStatus::Failed,
        json!("timeout"),
    ));
    journal.flush().await.expect("flush");

    let entries = entries(&journal, "run_1").await;
    let statuses: Vec<&Value> = of_kind(&entries, EntryKind::Result)
        .iter()
        .map(|r| &r["status"])
        .collect();
    assert_eq!(statuses, [&json!("tool_error"), &json!("failed")]);
}

#[tokio::test]
async fn jrn_001_redacted_arguments_never_reach_the_store_but_the_hash_binds_the_real_ones() {
    let config = JournalConfig::default().redact(["args.password", "args.auth.token"]);
    let journal = memory_journal(config);
    let args = json!({"user": "a", "password": "hunter2-CANARY", "auth": {"token": "t0k-CANARY", "scope": "r"}});

    journal.run_started(RunRecord::new("run_1", "python"));
    journal.call(CallRecord::new("run_1", 1, "admin.login", args.clone()));
    journal.flush().await.expect("flush");

    let entries = entries(&journal, "run_1").await;
    let call = of_kind(&entries, EntryKind::Call)[0];
    assert_eq!(
        call["arguments"],
        json!({"user": "a", "password": "[redacted]", "auth": {"token": "[redacted]", "scope": "r"}})
    );
    assert_eq!(call["args_hash"], args_hash(&args).to_string());
    let everything = format!("{entries:?}") + &callgate_journal::render(&entries);
    assert!(
        !everything.contains("CANARY"),
        "a redacted value was stored"
    );
}

#[tokio::test]
async fn jrn_001_runs_are_kept_apart() {
    let journal = memory_journal(JournalConfig::default());

    for seq in 1..=3 {
        for run in ["run_a", "run_b"] {
            journal.call(CallRecord::new(run, seq, "a.b", json!({"seq": seq})));
        }
    }
    journal.flush().await.expect("flush");

    for run in ["run_a", "run_b"] {
        let entries = entries(&journal, run).await;
        assert_eq!(entries.len(), 3);
        let indexes: Vec<u64> = entries.iter().map(|e| e.index).collect();
        assert_eq!(
            indexes,
            [0, 1, 2],
            "each run has its own sequence of entries"
        );
        assert!(entries.iter().all(|e| e.run_id == run));
    }
}
