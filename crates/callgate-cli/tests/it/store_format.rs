//! #531: every command that opens the store refuses one newer than the
//! formats this build reads. The answer is the shared CLI code
//! `store_newer`, exit status 1, with a message that names the store's path,
//! its format and the highest format the build reads. Nothing is written:
//! the store's file keeps its bytes. `serve` refuses at its store step,
//! before it answers `initialize` (the architect's rulings on #531, points 1
//! to 3).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::{STORE_FORMAT, SqliteStore, Store};
use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::support::{Run, callgate_with_env};

/// The commands that open the store today, with made-up ids that pass
/// argument parsing (letters, digits and `_`; a run id of at least 6
/// characters): each must refuse at the open, before it looks anything up. Writers first, then
/// readers (ruling 3). `serve` has a test of its own below.
const COMMANDS: &[&[&str]] = &[
    &["approvals", "approve", "apr_0000000001"],
    &["approvals", "deny", "apr_0000000001"],
    &["approvals", "watch"],
    &["grants", "revoke", "grt_0000000001"],
    &["runs", "list"],
    &["runs", "show", "run_0000000001"],
    &["replay", "run_0000000001"],
    &["approvals", "list"],
    &["grants", "list"],
];

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    /// A config with one server and the terminal channel, and a real store
    /// at `journal.db` whose format is one past this build's.
    async fn newer_store() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc",
                        "tools": [{"name": "read", "description": "Reads.",
                                   "inputSchema": {"type": "object"}}],
                        "responses": {"read": {"text": "read"}}})
                .to_string(),
            )
            .expect("scenario"),
        );
        let store = dir.path().join("journal.db");
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = [\"terminal\"]\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", store.display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        let made = SqliteStore::open(&store).await.expect("make the store");
        made.close().await;
        drop(made);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&store))
            .await
            .expect("connect");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA user_version = {}",
            i64::from(STORE_FORMAT) + 1
        )))
        .execute(&pool)
        .await
        .expect("set user_version");
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&pool)
            .await
            .expect("checkpoint");
        pool.close().await;
        Setup { dir, _svc: svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn store(&self) -> PathBuf {
        self.path().join("journal.db")
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.store()).expect("the store's bytes")
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(
            self.path(),
            self.path(),
            &crate::approval_flows::Setup::env(),
            args,
        )
    }
}

/// Whether `text` holds `n` as a number of its own.
fn names_number(text: &str, n: i64) -> bool {
    text.split(|c: char| !c.is_ascii_digit())
        .any(|token| token == n.to_string())
}

/// What a refusal must say (ruling 2): the store's path, its format and
/// the highest format the build reads.
fn names_both_formats(text: &str, store: &Path) -> Result<(), String> {
    let newer = i64::from(STORE_FORMAT) + 1;
    if !text.contains(&store.display().to_string()) {
        return Err(format!("the store's path is not named: {text}"));
    }
    if !names_number(text, newer) {
        return Err(format!("the store's format, {newer}, is not named: {text}"));
    }
    if !names_number(text, i64::from(STORE_FORMAT)) {
        return Err(format!(
            "the build's format, {STORE_FORMAT}, is not named: {text}"
        ));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_every_command_that_opens_the_store_refuses_a_newer_one_and_writes_nothing() {
    let setup = Setup::newer_store().await;
    let before = setup.bytes();
    let mut wrong = Vec::new();
    for command in COMMANDS {
        let name = command.join(" ");
        let human = setup.callgate(command);
        if human.code != Some(1) {
            wrong.push(format!("{name}: exit {:?}: {}", human.code, human.stderr));
        } else if let Err(why) = names_both_formats(&human.stderr, &setup.store()) {
            wrong.push(format!("{name}: {why}"));
        }
        let mut with_json = command.to_vec();
        with_json.push("--json");
        let json = setup.callgate(&with_json);
        let code = serde_json::from_str::<Value>(&json.stdout)
            .map(|document| document["error"]["code"].clone())
            .unwrap_or(Value::Null);
        if json.code != Some(1) || code != "store_newer" {
            wrong.push(format!(
                "{name} --json: exit {:?}, code {code}: {}{}",
                json.code, json.stdout, json.stderr
            ));
        }
        if setup.bytes() != before {
            wrong.push(format!("{name}: the store's file changed"));
            break;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_serve_refuses_a_newer_store_before_it_answers_initialize() {
    // `serve --stdio` gets `initialize` at once. It must refuse at its store
    // step: no answer on stdout, the message on stderr, exit status 1, and
    // the store's file as it was (nothing claimed, swept or journaled).
    let setup = Setup::newer_store().await;
    let before = setup.bytes();
    let mut serve = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(setup.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", setup.path())
        .env("TMPDIR", setup.path())
        .env("XDG_CONFIG_HOME", setup.path().join(".config"))
        .env("XDG_DATA_HOME", setup.path().join(".local/share"))
        .envs(crate::approval_flows::Setup::env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let initialize = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "store-format", "version": "1"}},
    });
    let mut stdin = serve.stdin.take().expect("stdin");
    // `serve` may have exited before it reads: a closed pipe is its refusal.
    let _ = stdin.write_all(format!("{initialize}\n").as_bytes()).await;
    let mut stdout = serve.stdout.take().expect("stdout");
    let mut stderr = serve.stderr.take().expect("stderr");
    let (mut out, mut err) = (String::new(), String::new());
    let ended = tokio::time::timeout(Duration::from_secs(30), async {
        let _ = tokio::join!(
            stdout.read_to_string(&mut out),
            stderr.read_to_string(&mut err)
        );
        serve.wait().await
    })
    .await;
    drop(stdin);
    let status = match ended {
        Ok(status) => status.expect("wait"),
        Err(_) => {
            let _ = serve.start_kill();
            panic!("serve did not end within 30 s; it answered: {out}")
        }
    };
    assert!(
        !out.contains("\"result\""),
        "serve answered initialize: {out}"
    );
    assert_eq!(status.code(), Some(1), "{err}");
    names_both_formats(&err, &setup.store()).unwrap_or_else(|why| panic!("{why}"));
    assert!(setup.bytes() == before, "the store's file changed");
}
