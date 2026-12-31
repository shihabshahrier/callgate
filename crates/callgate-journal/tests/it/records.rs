//! JRN-001: what is recorded (data.md, "What is recorded"): runs, calls with
//! the arguments' hash and idempotency key, decisions, results with their hash
//! and size, labels and timings; redacted arguments.

use callgate_journal::{
    CallRecord, CallStatus, EntryKind, JournalConfig, PauseReason, ResultRecord, TypeCheckPause,
};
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

    journal
        .call(CallRecord::new(
            "run_01JBX7Q2W9",
            3,
            "shop.refunds_issue",
            args,
        ))
        .await;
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
        journal
            .result(ResultRecord::new("run_1", seq, CallStatus::Ok, result))
            .await;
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

    journal
        .result(ResultRecord::new(
            "run_1",
            1,
            CallStatus::ToolError,
            json!("rate limited"),
        ))
        .await;
    journal
        .result(ResultRecord::new(
            "run_1",
            2,
            CallStatus::Failed,
            json!("timeout"),
        ))
        .await;
    journal.flush().await.expect("flush");

    let entries = entries(&journal, "run_1").await;
    let statuses: Vec<&Value> = of_kind(&entries, EntryKind::Result)
        .iter()
        .map(|r| &r["status"])
        .collect();
    assert_eq!(statuses, [&json!("tool_error"), &json!("failed")]);
}

#[tokio::test]
async fn jrn_001_runs_are_kept_apart() {
    let journal = memory_journal(JournalConfig::default());

    for seq in 1..=3 {
        for run in ["run_a", "run_b"] {
            journal
                .call(CallRecord::new(run, seq, "a.b", json!({"seq": seq})))
                .await;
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

/// EXE-005 (A-7 of the delta read of #251, the architect's ruling
/// 8043458653): the `type_check` record of a script refused while checks
/// are paused carries the pause as it was then: `failures`, `reason` from
/// a closed list, and `until_ms`, the record's own `at_ms` plus what the
/// pause had left, by the same clock. A record for another cause has none
/// of them.
#[tokio::test]
async fn exe_005_a_paused_scripts_record_carries_the_pause() {
    let journal = memory_journal(JournalConfig::default());
    journal
        .type_check_paused(
            "run_p",
            TypeCheckPause {
                failures: 4,
                reason: PauseReason::Budget,
                left_ms: 7_500,
            },
        )
        .await;
    journal.type_check_skipped("run_t", "timeout").await;
    journal.flush().await.expect("flush");

    let paused = entries(&journal, "run_p").await;
    let records = of_kind(&paused, EntryKind::TypeCheck);
    assert_eq!(records.len(), 1);
    let record = records[0];
    assert_eq!(record["state"], "unchecked");
    assert_eq!(record["cause"], "unavailable");
    assert_eq!(record["failures"], 4, "{record}");
    assert_eq!(record["reason"], "budget", "{record}");
    let at = record["at_ms"].as_u64().expect("at_ms");
    assert_eq!(record["until_ms"].as_u64(), Some(at + 7_500), "{record}");

    let other = entries(&journal, "run_t").await;
    let record = of_kind(&other, EntryKind::TypeCheck)[0];
    for field in ["failures", "reason", "until_ms"] {
        assert!(record.get(field).is_none(), "{field}: {record}");
    }
    assert_eq!(PauseReason::StartFailed.as_str(), "start_failed");
}

/// EXE-005 (D-3 of the delta read of #251 at `23a1ae57`): a script the
/// checker checked but for the sections it left out gets a `type_check`
/// record with a cause of its own naming those servers, bounded: at most
/// 16 names, and how many there were.
#[tokio::test]
async fn exe_005_a_partly_checked_scripts_record_names_the_servers_left_out() {
    let journal = memory_journal(JournalConfig::default());
    journal
        .type_check_left_out("run_l", &["alpha".to_owned(), "json".to_owned()])
        .await;
    let many: Vec<String> = (0..20).map(|n| format!("server_{n:02}")).collect();
    journal.type_check_left_out("run_m", &many).await;
    journal.flush().await.expect("flush");

    let partly = entries(&journal, "run_l").await;
    let records = of_kind(&partly, EntryKind::TypeCheck);
    assert_eq!(records.len(), 1);
    let record = records[0];
    assert_eq!(record["state"], "partial", "{record}");
    assert_eq!(record["cause"], "left_out", "{record}");
    assert_eq!(record["servers"], json!(["alpha", "json"]), "{record}");
    assert_eq!(record["servers_total"], 2, "{record}");
    assert!(record["at_ms"].as_u64().is_some(), "{record}");

    let bounded = entries(&journal, "run_m").await;
    let record = of_kind(&bounded, EntryKind::TypeCheck)[0];
    assert_eq!(record["servers"], json!(many[..16]), "{record}");
    assert_eq!(record["servers_total"], 20, "{record}");
}
