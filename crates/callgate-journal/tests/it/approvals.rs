//! APP-005 (#217), criterion 8: the first valid answer decides. Every
//! channel stores its answer by compare-and-set (`decide_approval`), which
//! takes an answer only while the request is pending and unexpired. The
//! engine reads the request before it answers, so answers made one after
//! another never reach the store's check; answers that race do, and the
//! store alone must let exactly one through.

use std::collections::BTreeMap;
use std::sync::Arc;

use callgate_journal::{
    ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore, GrantExpiry, MemoryStore, SqliteStore,
    SuspendedRow, SuspendedScript, SuspendedStore,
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

// --- #588: a row that no read takes back ------------------------------------------------------

/// `levels` lists, one in the other.
fn nested(levels: usize) -> serde_json::Value {
    (0..levels).fold(json!(0), |inner, _| json!([inner]))
}

/// `pending`, its item's `detail` nesting `levels` deep under one key.
fn deep(id: &str, levels: usize) -> ApprovalRow {
    let mut row = pending(id, 10_000);
    row.items[0].detail = json!({"arguments": nested(levels)});
    row
}

/// #588, criterion 1 and amendment 1: a request is stored exactly when the
/// store reads it back as the same row, in both stores. The deepest that is
/// stored goes through every later write of a row, and reads back after
/// each: none of them adds a level. Returns how deep that is.
async fn stores_only_what_it_reads_back(store: Arc<dyn ApprovalStore>, name: &str) -> usize {
    let (mut deepest, mut stored_levels) = (0, Vec::new());
    for levels in 100..140 {
        let id = format!("apr_deep_{levels}");
        let row = deep(&id, levels);
        let stored = store.insert_approval(&row).await;
        let read = store.approval(&id).await;
        if stored.is_ok() {
            assert_eq!(read.expect(name), Some(row), "{name}: {levels} levels");
            deepest = levels;
            stored_levels.push(levels);
        } else {
            assert_eq!(read.expect(name), None, "{name}: refused, and stored");
        }
    }
    assert!(
        (110..130).contains(&deepest),
        "{name}: {deepest} is the most"
    );
    let every: Vec<usize> = (100..=deepest).collect();
    assert_eq!(stored_levels, every, "{name}: a gap in what is stored");

    let whole = |id: String| {
        let store = store.clone();
        async move { store.approval(&id).await.expect("read").expect("stored") }
    };
    let (sealed, expired, closed) = ("apr_sealed", "apr_expired", "apr_closed");
    for id in [sealed, expired, closed] {
        let inserted = store.insert_approval(&deep(id, deepest)).await;
        inserted.expect("the deepest is stored");
    }
    let approve = decided(&deep(sealed, deepest), ApprovalState::Approved, "terminal");
    assert!(
        store
            .decide_approval(&approve, 1_000)
            .await
            .expect("decide")
    );
    assert_eq!(whole(sealed.to_owned()).await, approve, "{name}: decided");
    let expiry = GrantExpiry {
        expires_at_ms: 5_000,
        mac: "00".repeat(32),
    };
    let made = store.seal_grant_expiry(sealed, 1, &expiry).await;
    assert_eq!(made.expect("seal"), Some(expiry.clone()), "{name}");
    let row = whole(sealed.to_owned()).await;
    assert_eq!(row.items[0].grant_expiry, Some(expiry), "{name}: sealed");
    store
        .expire_approval(expired, 10_000)
        .await
        .expect("expire");
    let row = whole(expired.to_owned()).await;
    assert_eq!(row.state, ApprovalState::Expired, "{name}");
    store.close_approval(closed, 1_000).await.expect("close");
    let row = whole(closed.to_owned()).await;
    assert_eq!(row.state, ApprovalState::Closed, "{name}");
    deepest
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_005_a_request_is_stored_only_when_it_reads_back() {
    let memory = stores_only_what_it_reads_back(Arc::new(MemoryStore::new()), "memory").await;
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(dir.path().join("journal.db")).await;
    let sqlite = stores_only_what_it_reads_back(Arc::new(store.expect("store")), "sqlite").await;
    assert_eq!(memory, sqlite, "one store takes what the other refuses");
}

/// Amendment 1: the check binds at the insert a stored run's transaction
/// makes too. With one request that would not read back, neither the run,
/// its script nor any of its requests is stored.
async fn a_run_is_stored_with_all_its_requests_or_not(
    store: &(impl ApprovalStore + SuspendedStore),
    name: &str,
) {
    let run = SuspendedRow {
        run_id: "run_1".to_owned(),
        user: "local".to_owned(),
        approval_id: "apr_good".to_owned(),
        sequence: 1,
        taken: false,
        wall_ms: 30_000,
        claimer: None,
        lease_until_ms: 0,
        live_until_ms: 0,
        holder: None,
        sealed: b"sealed".to_vec(),
        answer: None,
        also: Vec::new(),
    };
    let script = SuspendedScript {
        run_id: "run_1".to_owned(),
        user: "local".to_owned(),
        conversation: "c1".to_owned(),
        script_mac: "00".repeat(32),
    };
    let requests = [pending("apr_good", 10_000), deep("apr_bad", 200)];
    let stored = store.store_waiting(&run, Some(&script), &requests).await;
    assert!(stored.is_err(), "{name}: {stored:?}");
    for id in ["apr_good", "apr_bad"] {
        let read = store.approval(id).await.expect(name);
        assert_eq!(read, None, "{name}: {id} is stored");
    }
    let read = store.suspended("run_1").await.expect(name);
    assert_eq!(read, None, "{name}: the run is stored");
    // The script is found through its run, so the run is stored now.
    assert!(store.put_suspended(&run).await.expect(name), "{name}");
    let scripts = store.waiting_scripts("local", "c1", &script.script_mac);
    assert!(
        scripts.await.expect(name).is_empty(),
        "{name}: its script is stored"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_run_whose_request_would_not_read_back_is_not_stored() {
    a_run_is_stored_with_all_its_requests_or_not(&MemoryStore::new(), "memory").await;
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(dir.path().join("journal.db")).await;
    a_run_is_stored_with_all_its_requests_or_not(&store.expect("store"), "sqlite").await;
}

/// The correction's point 4: the check binds at every write of a row's
/// text. An answer whose row would not read back is an error, and the
/// request stays as it was, for the next answer.
async fn a_later_write_is_checked_too(store: Arc<dyn ApprovalStore>, name: &str) {
    let row = pending("apr_1", 10_000);
    store.insert_approval(&row).await.expect("insert");
    let mut approve = decided(&row, ApprovalState::Approved, "terminal");
    approve.items[0].detail = json!({"granted": {"constraints": {
        "$serde_json::private::Number": "x"
    }}});
    let refused = store.decide_approval(&approve, 1_000).await;
    let refused = refused.expect_err("a row no read takes back was stored");
    assert!(
        !refused.to_string().contains("private"),
        "{name}: {refused}"
    );
    let kept = store.approval("apr_1").await.expect("it still reads");
    assert_eq!(kept, Some(row.clone()), "{name}");
    let deny = decided(&row, ApprovalState::Denied, "terminal");
    assert!(
        store.decide_approval(&deny, 1_000).await.expect("decide"),
        "{name}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_005_an_answer_that_would_not_read_back_changes_nothing() {
    a_later_write_is_checked_too(Arc::new(MemoryStore::new()), "memory").await;
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(dir.path().join("journal.db")).await;
    a_later_write_is_checked_too(Arc::new(store.expect("store")), "sqlite").await;
}

/// A store whose request `apr_1` was changed by `sql`, and a pool to read
/// its columns with.
async fn changed(sql: &'static str) -> (tempfile::TempDir, SqliteStore, sqlx::SqlitePool) {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let store = SqliteStore::open(&path).await.expect("store");
    let row = pending("apr_1", 10_000);
    store.insert_approval(&row).await.expect("insert");
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&path);
    let pool = sqlx::sqlite::SqlitePoolOptions::new().max_connections(1);
    let pool = pool.connect_with(options).await.expect("open");
    let done = sqlx::query(sql).execute(&pool).await.expect(sql);
    assert_eq!(done.rows_affected(), 1, "{sql}");
    (dir, store, pool)
}

async fn state_of(pool: &sqlx::SqlitePool) -> String {
    sqlx::query_scalar("SELECT state FROM approvals WHERE approval_id = 'apr_1'")
        .fetch_one(pool)
        .await
        .expect("the state")
}

/// Amendment 4 and its correction: a row that cannot be read is ended by
/// its columns, by its expiry or by the end of its own run, and by nothing
/// else: no read and no list ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_005_an_unreadable_request_ends_by_its_columns() {
    for damage in [
        "UPDATE approvals SET data = '{'",
        "UPDATE approvals SET data = X'01'",
        // Reads, but not once it is written again: serde_json takes this key
        // for a number when it comes first, and a write sorts the keys (the
        // reviewer's finding 1 on #605).
        r#"UPDATE approvals SET data = json_set(data, '$.items[0].detail',
           json('{"a":1,"$serde_json::private::Number":"x"}'))"#,
    ] {
        let (_dir, store, pool) = changed(damage).await;
        // Reads and lists on a task of their own: one that panics on the
        // column's type fails this test by its row's state, not by itself.
        let store = Arc::new(store);
        let reader = store.clone();
        let read = tokio::spawn(async move {
            let _ = reader.pending_approvals(1_000).await;
            let _ = reader.expire_approval("apr_1", 9_999).await;
            reader.approval("apr_1").await.is_err()
        });
        assert!(read.await.expect("no read panics"), "{damage}: it was read");
        assert_eq!(state_of(&pool).await, "pending", "{damage}: ended early");
        let due = store.expire_approval("apr_1", 10_000).await;
        assert!(due.is_ok(), "{damage}: {due:?}");
        assert_eq!(state_of(&pool).await, "expired", "{damage}");

        let (_dir, store, pool) = changed(damage).await;
        let closed = store.close_approval("apr_1", 1_000).await;
        assert!(closed.is_ok(), "{damage}: {closed:?}");
        assert_eq!(state_of(&pool).await, "closed", "{damage}");
    }
}

/// The correction's point 1: at every read, the state and the expiry are the
/// columns'. A text that disagrees never decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_005_a_requests_columns_decide_not_its_text() {
    let (_dir, store, _pool) = changed("UPDATE approvals SET state = 'expired'").await;
    let read = store.approval("apr_1").await.expect("it reads");
    assert_eq!(read.expect("stored").state, ApprovalState::Expired);

    let (_dir, store, _pool) = changed("UPDATE approvals SET expires_at_ms = 20000").await;
    let read = store.approval("apr_1").await.expect("it reads");
    assert_eq!(read.expect("stored").expires_at_ms, 20_000);

    let (_dir, store, pool) = changed("UPDATE approvals SET expires_at_ms = 'soon'").await;
    let pending = store.pending_approvals(1).await.expect("listed");
    assert!(pending.is_empty(), "a row that is due is listed");
    let ended = store.expire_approval("apr_1", 1).await.expect("due");
    assert!(ended.is_some(), "no time is no expiry ahead");
    assert_eq!(state_of(&pool).await, "expired");
    let read = store.approval("apr_1").await.expect("it reads");
    assert_eq!(read.expect("stored").state, ApprovalState::Expired);
}
