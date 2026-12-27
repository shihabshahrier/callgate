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
            grant_expiry: None,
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

/// #350 (`883ff70b`): many requests expiring at once all expire. Each
/// expiry reads its row, then writes it. A transaction that took its write
/// lock only at the write was refused (`SQLITE_BUSY`, which the busy
/// timeout does not wait out) when another connection had written since
/// its read, so some requests stayed pending. 64 expiries race over the
/// pool's four connections, with as many failure counts written beside
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn app_003_requests_expiring_at_once_all_expire() {
    const REQUESTS: usize = 64;
    let dir = tempfile::tempdir().expect("temporary directory");
    let store = Arc::new(
        SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("open"),
    );
    let ids: Vec<String> = (0..REQUESTS).map(|n| format!("apr_{n}")).collect();
    for id in &ids {
        store
            .insert_approval(&pending(id, 1_000))
            .await
            .expect("insert");
    }
    let mut racing = tokio::task::JoinSet::new();
    for id in &ids {
        let (expiring, id_) = (store.clone(), id.clone());
        racing.spawn(async move {
            let expired = expiring.expire_approval(&id_, 2_000).await;
            ("expire", id_, expired.map(|row| row.is_some()))
        });
        let (counting, id_) = (store.clone(), id.clone());
        racing.spawn(async move {
            let counted = counting.note_delivery_failure(&id_, "mcp", 16).await;
            ("count", id_, counted.map(|_| true))
        });
    }
    let mut refused = Vec::new();
    let mut expired = 0;
    while let Some(joined) = racing.join_next().await {
        let (what, id, result) = joined.expect("task");
        match (what, result) {
            ("expire", Ok(true)) => expired += 1,
            ("expire", Ok(false)) => refused.push(format!("{id}: not expired")),
            (_, Err(error)) => refused.push(format!("{what} {id}: {error}")),
            _ => {}
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
    assert_eq!(expired, REQUESTS);
    for id in &ids {
        let row = store.approval(id).await.expect("read").expect("row");
        assert_eq!(row.state, ApprovalState::Expired, "{id}");
    }
}

/// A request that expired stays expired in the store, and nothing more is
/// taken from it: a second expiry and a close take nothing, no answer is
/// taken and no delivery failure counted, it is not listed as pending, and
/// it reads expired at the time it expired. The later calls come at a time
/// before its expiry too, so only its stored state can refuse them. (#600:
/// an expiry that returned the expired row but left the request pending in
/// the store passed every test.)
async fn an_expired_request_takes_nothing_more(store: Arc<dyn ApprovalStore>, name: &str) {
    let row = pending("apr_1", 5_000);
    store.insert_approval(&row).await.expect("insert");
    let expired = store
        .expire_approval("apr_1", 6_000)
        .await
        .expect("expire")
        .unwrap_or_else(|| panic!("{name}: the request was not expired at its expiry"));
    assert_eq!(expired.state, ApprovalState::Expired, "{name}");
    assert_eq!(expired.decided_ms, Some(6_000), "{name}");

    for now in [1_000, 7_000] {
        let again = store.expire_approval("apr_1", now).await.expect("expire");
        assert!(again.is_none(), "{name}: expired again at {now}: {again:?}");
        let closed = store.close_approval("apr_1", now).await.expect("close");
        assert!(closed.is_none(), "{name}: closed at {now}: {closed:?}");
    }
    let late = decided(&row, ApprovalState::Approved, "terminal");
    assert!(
        !store.decide_approval(&late, 1_000).await.expect("decide"),
        "{name}: an expired request took an answer"
    );
    let counted = store
        .note_delivery_failure("apr_1", "mcp", 16)
        .await
        .expect("count");
    assert_eq!(counted, None, "{name}: a failure was counted");
    let listed = store.pending_approvals(1_000).await.expect("list");
    assert!(listed.is_empty(), "{name}: listed as pending: {listed:?}");

    let stored = store.approval("apr_1").await.expect("read").expect("row");
    assert_eq!(stored.state, ApprovalState::Expired, "{name}");
    assert_eq!(stored.decided_ms, Some(6_000), "{name}");
    assert_eq!(stored.approver, None, "{name}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_003_an_expired_request_takes_nothing_more() {
    an_expired_request_takes_nothing_more(Arc::new(MemoryStore::new()), "memory").await;
    let dir = tempfile::tempdir().expect("temporary directory");
    let sqlite = SqliteStore::open(dir.path().join("journal.db"))
        .await
        .expect("open");
    an_expired_request_takes_nothing_more(Arc::new(sqlite), "sqlite").await;
}
