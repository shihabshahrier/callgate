//! APP-005 (#217), criterion 8: the first valid answer decides. Every
//! channel stores its answer by compare-and-set (`decide_approval`), which
//! takes an answer only while the request is pending and unexpired. The
//! engine reads the request before it answers, so answers made one after
//! another never reach the store's check; answers that race do, and the
//! store alone must let exactly one through.

use std::collections::BTreeMap;
use std::sync::Arc;

use callgate_journal::{
    ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore, MemoryStore, SqliteStore,
};
use serde_json::json;

fn pending(id: &str, expires_at_ms: u64) -> ApprovalRow {
    ApprovalRow {
        approval_id: id.to_owned(),
        run_id: "run_1".to_owned(),
        user: "local".to_owned(),
        kind: "call".to_owned(),
        text: "Approval needed".to_owned(),
        created_ms: 0,
        expires_at_ms,
        items: vec![ApprovalItem {
            item: 1,
            tool: "svc.refund".to_owned(),
            args: String::new(),
            seal: String::new(),
            detail: json!({}),
        }],
        state: ApprovalState::Pending,
        tokens: BTreeMap::new(),
        approver: None,
        channel: None,
        decided_ms: None,
    }
}

fn decided(row: &ApprovalRow, state: ApprovalState, channel: &str) -> ApprovalRow {
    let mut decided = row.clone();
    decided.state = state;
    decided.approver = Some("local".to_owned());
    decided.channel = Some(channel.to_owned());
    decided.decided_ms = Some(1_000);
    decided
}

async fn first_answer_decides(store: Arc<dyn ApprovalStore>, name: &str) {
    // One answer after another: the second is refused, and the first stays.
    let row = pending("apr_1", 10_000);
    store.insert_approval(&row).await.expect("insert");
    let approve = decided(&row, ApprovalState::Approved, "terminal");
    let deny = decided(&row, ApprovalState::Denied, "callback");
    assert!(
        store
            .decide_approval(&approve, 1_000)
            .await
            .expect("decide"),
        "{name}: the first answer"
    );
    assert!(
        !store.decide_approval(&deny, 1_000).await.expect("decide"),
        "{name}: a second answer was taken"
    );
    let stored = store.approval("apr_1").await.expect("read").expect("row");
    assert_eq!(stored.state, ApprovalState::Approved, "{name}");
    assert_eq!(stored.channel.as_deref(), Some("terminal"), "{name}");

    // An expired request takes no answer, and stays pending until expired.
    let row = pending("apr_2", 5_000);
    store.insert_approval(&row).await.expect("insert");
    let late = decided(&row, ApprovalState::Approved, "mcp");
    assert!(
        !store.decide_approval(&late, 5_000).await.expect("decide"),
        "{name}: an answer at the expiry was taken"
    );
    let stored = store.approval("apr_2").await.expect("read").expect("row");
    assert_eq!(stored.state, ApprovalState::Pending, "{name}");

    // Answers that race: exactly one is taken.
    let row = pending("apr_3", 10_000);
    store.insert_approval(&row).await.expect("insert");
    let mut racing = Vec::new();
    for n in 0..16 {
        let store = store.clone();
        let state = if n % 2 == 0 {
            ApprovalState::Approved
        } else {
            ApprovalState::Denied
        };
        let answer = decided(&row, state, &format!("channel-{n}"));
        racing.push(tokio::spawn(async move {
            (
                store.decide_approval(&answer, 1_000).await.expect("decide"),
                answer.channel,
            )
        }));
    }
    let mut taken = Vec::new();
    for task in racing {
        let (took, channel) = task.await.expect("task");
        if took {
            taken.push(channel);
        }
    }
    assert_eq!(taken.len(), 1, "{name}: answers taken: {taken:?}");
    let stored = store.approval("apr_3").await.expect("read").expect("row");
    assert_eq!(stored.channel, taken[0], "{name}: the stored answer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_store_takes_only_the_first_answer() {
    first_answer_decides(Arc::new(MemoryStore::new()), "memory").await;
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    let sqlite = SqliteStore::open(&path).await.expect("open");
    first_answer_decides(Arc::new(sqlite), "sqlite").await;
}
