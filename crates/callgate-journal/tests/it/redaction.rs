//! JRN-001, answer 3 on #35: redaction must not be undone by hashes. A call
//! with a redacted field stores HMACs keyed with the journal MAC key, never
//! the plain `args_hash` or idempotency key, from which a low-entropy value
//! (a password, an OTP) could be confirmed by brute force.

use std::sync::Arc;

use callgate_gate::args_hash;
use callgate_journal::{
    CallRecord, Entry, EntryKind, Journal, JournalConfig, RunRecord, SqliteStore, idempotency_key,
    render,
};
use serde_json::{Value, json};

use crate::support::{FixedState as _, entries, is_hex64, memory_journal, of_kind};

const KEY_A: [u8; 32] = [7; 32];
const KEY_B: [u8; 32] = [9; 32];

fn redacting(key: [u8; 32]) -> JournalConfig {
    JournalConfig::default()
        .redact(["args.password", "args.auth.token"])
        .mac_key(key)
}

fn login_args() -> Value {
    json!({"user": "a", "password": "1234", "auth": {"token": "t0k-CANARY", "scope": "r"}})
}

/// Everything about the entries that could end up on disk or in a report.
fn stored_text(entries: &[Entry]) -> String {
    format!("{entries:?}\n{}", render(entries))
}

async fn record_login(journal: &Journal, run_id: &str) {
    journal.run_started(RunRecord::new(run_id, "python")).await;
    journal
        .call(CallRecord::new(run_id, 1, "admin.login", login_args()))
        .await;
    journal.flush().await.expect("flush");
}

#[tokio::test]
async fn jrn_001_redacted_call_stores_macs_not_plain_hashes() {
    let journal = memory_journal(redacting(KEY_A));

    record_login(&journal, "run_1").await;

    let entries = entries(&journal, "run_1").await;
    let call = of_kind(&entries, EntryKind::Call)[0];
    assert_eq!(
        call["arguments"],
        json!({"user": "a", "password": "[redacted]", "auth": {"token": "[redacted]", "scope": "r"}})
    );
    assert_eq!(call["redacted"], true);
    assert!(
        is_hex64(call["args_mac"].as_str().expect("args_mac")),
        "{call}"
    );
    assert!(
        is_hex64(
            call["idempotency_key_mac"]
                .as_str()
                .expect("idempotency_key_mac")
        ),
        "{call}"
    );
    assert!(
        call.get("args_hash").is_none(),
        "a redacted call stores no plain args_hash"
    );
    assert!(
        call.get("idempotency_key").is_none(),
        "a redacted call stores no plain key"
    );

    let plain_hash = args_hash(&login_args()).to_string();
    let plain_key = idempotency_key("run_1", 1, "admin.login", &args_hash(&login_args()));
    let text = stored_text(&entries);
    assert!(
        !text.contains(&plain_hash),
        "the plain args_hash of the real arguments is stored"
    );
    assert!(
        !text.contains(&plain_key),
        "the plain idempotency key is stored"
    );
    assert!(!text.contains("t0k-CANARY"), "a redacted value is stored");
}

#[tokio::test]
async fn jrn_001_different_mac_keys_give_different_macs() {
    let a = memory_journal(redacting(KEY_A));
    let b = memory_journal(redacting(KEY_B));

    record_login(&a, "run_1").await;
    record_login(&b, "run_1").await;

    let call_a = of_kind(&entries(&a, "run_1").await, EntryKind::Call)[0].clone();
    let call_b = of_kind(&entries(&b, "run_1").await, EntryKind::Call)[0].clone();
    assert_ne!(call_a["args_mac"], call_b["args_mac"]);
    assert_ne!(call_a["idempotency_key_mac"], call_b["idempotency_key_mac"]);
}

#[tokio::test]
async fn jrn_001_same_key_same_call_gives_the_same_macs() {
    // Stable under one key, so replay and resume can still match a call.
    let journal = memory_journal(redacting(KEY_A));

    record_login(&journal, "run_1").await;
    journal
        .call(CallRecord::new("run_1", 1, "admin.login", login_args()))
        .await;
    journal.flush().await.expect("flush");

    let entries = entries(&journal, "run_1").await;
    let calls = of_kind(&entries, EntryKind::Call);
    assert_eq!(calls[0]["args_mac"], calls[1]["args_mac"]);
    assert_eq!(
        calls[0]["idempotency_key_mac"],
        calls[1]["idempotency_key_mac"]
    );
}

#[tokio::test]
async fn jrn_001_calls_without_redacted_fields_keep_plain_hashes() {
    // Redaction is configured, but this call has no redacted field.
    let journal = memory_journal(redacting(KEY_A));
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
    assert_eq!(
        call["args_hash"],
        "2dd724a2555df653770700ac266b1e90c447ff0d2287b2f563bacae964438122"
    );
    assert_eq!(
        call["idempotency_key"],
        "02879dae10fdda5eb3cbdffd7391edee9c52f60bcf1c03d4628aed4f9448abd0"
    );
    assert!(call.get("redacted").is_none_or(|r| r == false));
    assert!(call.get("args_mac").is_none());
}

#[test]
fn jrn_001_idempotency_key_matches_the_worked_example() {
    let args: Value = serde_json::from_str(
        r#"{"reason": "duplicate charge", "order_id": 1234567890123456789, "notify": true, "amount": 450.5}"#,
    )
    .expect("json");

    assert_eq!(
        idempotency_key("run_01JBX7Q2W9", 3, "shop.refunds_issue", &args_hash(&args)),
        "02879dae10fdda5eb3cbdffd7391edee9c52f60bcf1c03d4628aed4f9448abd0"
    );
}

#[tokio::test]
async fn jrn_001_sqlite_file_holds_no_plain_hash_or_redacted_value() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    {
        let store = Arc::new(SqliteStore::open(&path).await.expect("open"));
        let journal = Journal::new(store, redacting(KEY_A));
        record_login(&journal, "run_1").await;
    }

    let mut bytes = std::fs::read(&path).expect("read the database");
    for suffix in ["-wal", "-journal"] {
        if let Ok(more) = std::fs::read(dir.path().join(format!("journal.db{suffix}"))) {
            bytes.extend(more);
        }
    }
    let text = String::from_utf8_lossy(&bytes);
    let plain_hash = args_hash(&login_args()).to_string();
    let plain_key = idempotency_key("run_1", 1, "admin.login", &args_hash(&login_args()));
    assert!(
        !text.contains(&plain_hash),
        "plain args_hash in the database file"
    );
    assert!(
        !text.contains(&plain_key),
        "plain idempotency key in the database file"
    );
    assert!(
        !text.contains("t0k-CANARY"),
        "redacted value in the database file"
    );
    assert!(
        !text.contains(&hex(&KEY_A)),
        "the MAC key is in the database file"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hashes must not undo redaction, even when the run manager gets the order
/// wrong: the gate decides (and its decision, which carries the plain
/// `args_hash`, reaches the journal) before the call record. The journal
/// refuses such a decision (#58), and refusing it must not store the plain
/// hash either.
#[tokio::test]
async fn jrn_001_no_plain_hash_of_a_redacted_call_even_when_the_decision_comes_first() {
    let journal = memory_journal(redacting(KEY_A));
    let (gate, in_force) = crate::support::allow_all_gate(&journal);

    journal.run_started(RunRecord::new("run_1", "python")).await;
    let outcome = gate
        .check_fixed(
            &in_force,
            &callgate_gate::Call::new("admin.login", login_args()).sequence(1),
            &callgate_gate::RunState::new("run_1"),
        )
        .await;
    journal
        .call(CallRecord::new("run_1", 1, "admin.login", login_args()))
        .await;
    let _ = journal.flush().await;

    assert!(
        !matches!(outcome, callgate_gate::Outcome::Allowed(_)),
        "a decision before its call record was accepted"
    );
    let entries = entries(&journal, "run_1").await;
    let plain_hash = args_hash(&login_args()).to_string();
    assert!(
        !stored_text(&entries).contains(&plain_hash),
        "the plain args_hash of a redacted call is stored"
    );
}
