//! #638 (APP-006): a command that writes the store while another process
//! holds its write lock, or one that reads it while the whole file is held,
//! is answered `store_busy`, exit status 1: the store was busy, nothing in
//! it was changed, and the same command can be run again. It is not
//! `io_error`, which reads like a broken disk.
//!
//! The other process is a connection of the test's that began a write and
//! does not end it, as a `serve` suspended in the middle of one. Each command
//! waits the store's 5 s for it, when SQLite lets it wait.

use std::path::Path;

use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection as _, Row as _};

use crate::approval_flows::{Setup, call_in_background, id_of, stop, text};
use crate::support::{Run, journal_entries};

/// A connection that holds the write lock of the store in `dir`.
async fn holding(dir: &Path) -> SqliteConnection {
    let options = SqliteConnectOptions::new().filename(dir.join("journal.db"));
    let mut other = SqliteConnection::connect_with(&options)
        .await
        .expect("another connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut other)
        .await
        .expect("the write lock");
    other
}

async fn let_go(mut other: SqliteConnection) {
    sqlx::query("ROLLBACK")
        .execute(&mut other)
        .await
        .expect("released");
    other.close().await.expect("closed");
}

/// A new store in `dir`, then changed by `pragma`.
async fn made(dir: &Path, pragma: &'static str) {
    let path = dir.join("journal.db");
    let store = callgate_journal::SqliteStore::open(&path)
        .await
        .expect("make the store");
    callgate_journal::Store::close(&store).await;
    drop(store);
    let options = SqliteConnectOptions::new().filename(&path);
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .expect("connect");
    sqlx::query(pragma)
        .execute(&mut conn)
        .await
        .expect("the pragma");
    conn.close().await.expect("closed");
}

/// Request `id`'s state and its row's text.
async fn row(dir: &Path, id: &str) -> (String, String) {
    let options = SqliteConnectOptions::new()
        .filename(dir.join("journal.db"))
        .read_only(true);
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .expect("read the store");
    let row = sqlx::query("SELECT state, data FROM approvals WHERE approval_id = ?1")
        .bind(id)
        .fetch_one(&mut conn)
        .await
        .expect("the request");
    (row.get("state"), row.get("data"))
}

/// What is wrong with `run`, a command that met a busy store: with `json`
/// its one document is read, else its stderr.
fn not_busy(run: &Run, json: bool) -> Option<String> {
    let said = if json {
        let document: Value = serde_json::from_str(&run.stdout).unwrap_or(Value::Null);
        if document["error"]["code"] != "store_busy" {
            return Some(format!("the code: {}{}", run.stdout, run.stderr));
        }
        document["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    } else {
        run.stderr.clone()
    };
    let says = [
        "the store was busy",
        "Nothing in it was changed",
        "run the same command again",
    ]
    .iter()
    .all(|part| said.contains(part))
        && (json || said.contains("store_busy"))
        // SQLite does not always wait before it says so, so no time is named.
        && !said.contains("longer than")
        && !run.stderr.contains("io_error");
    (run.code != Some(1) || !says).then(|| format!("exit {:?}: {said}", run.code))
}

fn setup() -> Setup {
    Setup::new("channels = [\"terminal\"]\ntimeout = \"300s\"", "")
}

/// Criterion 3: `approvals approve` on a store that stays locked. Its code,
/// its text, its exit status; the request is still pending, its row is as it
/// was and no record was written. Once the lock is free the same command
/// approves, and the call that waits is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_approve_on_a_busy_store_says_so_and_changes_nothing() {
    let setup = setup();
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let before = row(setup.path(), &id).await;
    assert_eq!(before.0, "pending");
    let records = journal_entries(setup.path()).await;

    let other = holding(setup.path()).await;
    let shown = setup.callgate(&["approvals", "approve", &id]);
    let json = setup.callgate(&["approvals", "approve", &id, "--json"]);
    let after = row(setup.path(), &id).await;
    let_go(other).await;

    assert_eq!(not_busy(&shown, false), None);
    assert_eq!(not_busy(&json, true), None);
    assert_eq!(after, before, "the request's row changed");
    assert_eq!(
        journal_entries(setup.path()).await,
        records,
        "a record was written"
    );

    let again = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    let answer = call.await.expect("the call");
    assert_eq!(text(&answer), "refunded");
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;
}

/// Criterion 2: the other commands whose write is their work. `approvals
/// deny`, `approvals watch`'s answers and `grants revoke` (a grant of any id:
/// it takes the lock before it looks) are answered the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_each_command_that_writes_the_store_says_it_was_busy() {
    let setup = setup();
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let before = row(setup.path(), &id).await;

    let other = holding(setup.path()).await;
    let denied = setup.callgate(&["approvals", "deny", &id, "--json"]);
    let revoked = setup.callgate(&["grants", "revoke", "grt_0000000001", "--json"]);
    let watched = crate::support::callgate_with_stdin(
        setup.path(),
        setup.path(),
        &Setup::env(),
        &["approvals", "watch", "--json"],
        &format!("{{\"id\": \"{id}\", \"answer\": \"approve\"}}\n"),
    );
    let after = row(setup.path(), &id).await;
    let_go(other).await;

    assert_eq!(not_busy(&denied, true), None, "deny");
    assert_eq!(not_busy(&revoked, true), None, "revoke");
    // `watch` goes on after a refused answer, which it names on stderr, and
    // ends with its input.
    let refused = watched
        .stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["code"] == "store_busy");
    assert!(
        refused.is_some_and(|line| line["message"]
            .as_str()
            .is_some_and(|text| text.contains("Nothing in it was changed"))),
        "watch: {}{}",
        watched.stdout,
        watched.stderr
    );
    assert_eq!(after, before, "the request's row changed");

    let again = setup.callgate(&["approvals", "deny", &id]);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
    call.await.expect("the call");
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

/// Criterion 2, at the open: a store from before stores said their format is
/// made ready by the first command that opens it to write, which takes the
/// lock too. Every such command says the same, whatever it was to do.
#[rstest::rstest]
#[case::approve(&["approvals", "approve", "apr_0000000001"])]
#[case::deny(&["approvals", "deny", "apr_0000000001"])]
#[case::approvals_list(&["approvals", "list"])]
#[case::watch(&["approvals", "watch"])]
#[case::revoke(&["grants", "revoke", "grt_0000000001"])]
#[case::grants_list(&["grants", "list"])]
#[case::accept(&["tools", "accept", "svc.ping"])]
#[case::diff(&["tools", "diff"])]
#[case::tools_list(&["tools", "list"])]
#[case::search(&["tools", "search", "ping"])]
#[case::show(&["tools", "show", "svc.ping"])]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_command_that_cannot_make_the_store_ready_says_it_was_busy(
    #[case] command: &[&str],
) {
    let setup = setup();
    made(setup.path(), "PRAGMA user_version = 0").await;

    let other = holding(setup.path()).await;
    let mut args = command.to_vec();
    args.push("--json");
    let run = setup.callgate(&args);
    let_go(other).await;
    assert_eq!(not_busy(&run, true), None, "{command:?}");
    assert_eq!(setup.received("ping"), 0);
}

/// Criterion 2, at the open, for a store that is not in the WAL's mode yet,
/// as while another process makes it: the `tools` commands turn it to that
/// mode, which takes the lock, and SQLite refuses them at once. The store's
/// file is as it was.
#[rstest::rstest]
#[case::accept(&["tools", "accept", "svc.ping"])]
#[case::diff(&["tools", "diff"])]
#[case::list(&["tools", "list"])]
#[case::search(&["tools", "search", "ping"])]
#[case::show(&["tools", "show", "svc.ping"])]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_tools_command_that_cannot_turn_the_store_to_the_wal_says_it_was_busy(
    #[case] command: &[&str],
) {
    let setup = setup();
    made(setup.path(), "PRAGMA journal_mode = DELETE").await;
    let file = setup.path().join("journal.db");
    let before = std::fs::read(&file).expect("the store");

    let other = holding(setup.path()).await;
    let mut args = command.to_vec();
    args.push("--json");
    let run = setup.callgate(&args);
    let_go(other).await;
    assert_eq!(not_busy(&run, true), None, "{command:?}");
    assert_eq!(setup.received("ping"), 0);
    let after = std::fs::read(&file).expect("the store");
    assert!(after == before, "{command:?} changed the store");
}

/// A command that only reads waits for no writer, but for one that holds the
/// whole file, as SQLite does in the modes other than the WAL's. It is
/// answered the same, by its own list of codes.
#[rstest::rstest]
#[case::runs_list(&["runs", "list"])]
#[case::replay(&["replay", "run_0000000001"])]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_command_that_cannot_read_the_store_says_it_was_busy(#[case] command: &[&str]) {
    let setup = setup();
    made(setup.path(), "PRAGMA journal_mode = DELETE").await;
    let other = holding_the_file(setup.path()).await;
    let mut args = command.to_vec();
    args.push("--json");
    let run = setup.callgate(&args);
    let_go(other).await;
    assert_eq!(not_busy(&run, true), None, "{command:?}");
}

/// The whole file of the store in `dir`, held, as SQLite's writers hold it
/// in the modes other than the WAL's.
async fn holding_the_file(dir: &Path) -> SqliteConnection {
    let options = SqliteConnectOptions::new().filename(dir.join("journal.db"));
    let mut other = SqliteConnection::connect_with(&options)
        .await
        .expect("another connection");
    sqlx::query("BEGIN EXCLUSIVE")
        .execute(&mut other)
        .await
        .expect("the whole file");
    other
}

/// `args` run until it is at the test stage `stage`, where `meanwhile` gives
/// a connection that holds the store; the command goes on and ends, and the
/// store is let go.
async fn held_at<F: Future<Output = SqliteConnection>>(
    setup: &Setup,
    stage: &str,
    args: &[&str],
    meanwhile: impl FnOnce() -> F,
) -> Run {
    let holds = setup.path().join("holds");
    std::fs::create_dir_all(&holds).expect("a directory");
    let dir = setup.path().to_path_buf();
    let hold = format!("hold:{stage}:{}", holds.display());
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let command = tokio::task::spawn_blocking(move || {
        let mut env: Vec<(&str, &str)> = Setup::env();
        env.push(("CALLGATE_TEST_STORE", hold.as_str()));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        crate::support::callgate_with_env(&dir, &dir, &env, &args)
    });
    let held = holds.join(format!("{stage}-held"));
    while !held.exists() {
        assert!(!command.is_finished(), "it ended before {stage}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let other = meanwhile().await;
    std::fs::write(holds.join(format!("{stage}-release")), b"").expect("release");
    let run = command.await.expect("the command");
    let_go(other).await;
    run
}

/// The same after the open: the store is taken while the command, which has
/// opened it, has read nothing yet. One cause has one answer.
#[rstest::rstest]
#[case::runs_list(&["runs", "list"])]
#[case::runs_stats(&["runs", "stats"])]
#[case::runs_show(&["runs", "show", "run_0000000001"])]
#[case::replay(&["replay", "run_0000000001"])]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_read_after_the_open_that_meets_a_busy_store_says_so(#[case] command: &[&str]) {
    let setup = setup();
    made(setup.path(), "PRAGMA journal_mode = DELETE").await;
    let mut args = command.to_vec();
    args.push("--json");
    let run = held_at(&setup, "journal_reading", &args, || {
        holding_the_file(setup.path())
    })
    .await;
    assert_eq!(not_busy(&run, true), None, "{command:?}");
}

/// A replay's own reads, past the run's lookup, say the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_replay_that_cannot_read_its_run_says_the_store_was_busy() {
    let setup = setup();
    made(setup.path(), "PRAGMA journal_mode = DELETE").await;
    let reader = callgate::runs::open(&setup.path().join("journal.db"), None)
        .await
        .expect("the journal");
    let key = callgate_journal::ResultKey::new([7; 32]);

    let other = holding_the_file(setup.path()).await;
    let refused =
        callgate::replay::replay(&reader, "run_0000000001", &key, Path::new("no-worker")).await;
    let_go(other).await;
    let refused = refused.expect_err("the store is held");
    assert_eq!(refused.code, "store_busy", "{}", refused.message);
}

/// `grants revoke` writes twice: the grant, then its record. When the store
/// is busy at the second, the grant is revoked, so the command does not say
/// that nothing was changed, nor to run it again: a second run would find no
/// live grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_revocation_that_cannot_be_journaled_says_the_grant_is_revoked() {
    use callgate_gate::approvals::{KeyLine, KeyRing, sign_for};
    use callgate_journal::GrantStore as _;

    let setup = setup();
    let path = setup.path().join("journal.db");
    let store = callgate_journal::SqliteStore::open(&path)
        .await
        .expect("make the store");
    let mut grant = callgate_journal::GrantRow {
        grant_id: "grt_0000000001".into(),
        approval_id: "apr_0000000001".into(),
        item: 1,
        run_id: "run_0000000001".into(),
        tool: "svc.refund".into(),
        constraints: serde_json::Map::new(),
        rules: Vec::new(),
        labels: Vec::new(),
        scope: "conversation".into(),
        keys: vec!["c1".into()],
        expires_at_ms: None,
        approver: "local".into(),
        channel: "terminal".into(),
        created_ms: 0,
        revoked_ms: None,
        revoker: None,
        policy_hash: String::new(),
        tool_hash: String::new(),
        mac: String::new(),
    };
    // Sealed as `serve` seals one, under the setup's approval key: a grant
    // that fails its seal can be revoked again.
    let ring = KeyRing::new(vec![KeyLine {
        secret: *b"approval-key-app-005-test-key-32",
        expires_at_ms: None,
    }])
    .expect("the key ring");
    grant.mac = sign_for(&ring, "grant", &grant.sealed_bytes());
    assert!(store.insert_grant(&grant).await.expect("the grant"));
    callgate_journal::Store::close(&store).await;
    drop(store);

    let args = ["grants", "revoke", "grt_0000000001", "--json"];
    let run = held_at(&setup, "grant_revoking", &args, || holding(setup.path())).await;
    assert_eq!(run.code, Some(1), "{}{}", run.stdout, run.stderr);
    let document: Value = serde_json::from_str(&run.stdout).expect("one document");
    assert_eq!(document["error"]["code"], "io_error", "{document}");
    let said = document["error"]["message"].as_str().unwrap_or_default();
    assert!(
        said.contains("the grant is revoked, and its revocation could not be journaled"),
        "{said}"
    );
    assert!(!said.contains("run the same command again"), "{said}");
    assert!(!said.contains("Nothing in it was changed"), "{said}");

    let again = setup.callgate(&args);
    assert!(
        again.stdout.contains("unknown_grant"),
        "{}{}",
        again.stdout,
        again.stderr
    );
}

/// `tools accept` writes the lock file, which is what accepts a tool. The
/// store's note that the tool waits is only cleared after it, so a busy store
/// does not refuse it: the tool is accepted, and shown by `tools diff` no
/// more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_004_accept_on_a_busy_store_accepts_the_tool() {
    let setup = setup();
    // Listed with no pin of it, so it waits to be accepted.
    let _ = std::fs::remove_file(setup.path().join("callgate.lock"));
    let listed = setup.callgate(&["tools", "list"]);
    let waiting = setup.callgate(&["tools", "diff", "--json"]);
    assert!(
        waiting.stdout.contains("svc.ping"),
        "{}{}\n{}",
        waiting.stdout,
        waiting.stderr,
        listed.stderr
    );

    let other = holding(setup.path()).await;
    let accepted = setup.callgate(&["tools", "accept", "svc.ping"]);
    let_go(other).await;
    assert_eq!(accepted.code, Some(0), "{}", accepted.stderr);
    let lock = std::fs::read_to_string(setup.path().join("callgate.lock")).expect("the lock");
    assert!(lock.contains("svc.ping"), "{lock}");
    let left = setup.callgate(&["tools", "diff", "--json"]);
    assert!(!left.stdout.contains("svc.ping"), "{}", left.stdout);
}
