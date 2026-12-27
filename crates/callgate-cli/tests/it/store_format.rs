//! #531: every command that opens the store refuses one newer than the
//! formats this build reads. The answer is the shared CLI code
//! `store_newer`, exit status 1, with a message that names the store's path,
//! its format and the highest format the build reads. Nothing is written:
//! the store's file keeps its bytes. `serve` refuses at its store step,
//! before it answers `initialize` (the architect's rulings on #531, points 1
//! to 3).
//!
//! The store is in WAL mode, so "nothing is written" is asserted on its
//! WAL first (absent or empty) and then on the main file's bytes (the
//! architect's read 8117023122, point 1). `callgate tools` opens the store
//! through the pending tools, a third way in (point 3), and `doctor` fails
//! its `config` check on a newer store (point 4).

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
    &["tools", "accept", "svc.read"],
    &["tools", "list"],
    &["tools", "search", "read"],
    &["tools", "show", "svc.read"],
    &["tools", "diff"],
    &["runs", "list"],
    &["runs", "show", "run_0000000001"],
    &["replay", "run_0000000001"],
    &["approvals", "list"],
    &["grants", "list"],
];

/// The store's path in a [`Run`], which shows the test's directory as
/// `[DIR]`.
const SHOWN: &str = "[DIR]/journal.db";

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    /// A config with one server and the terminal channel, and a real store
    /// at `journal.db` whose format is one past this build's.
    async fn newer_store() -> Setup {
        Setup::store_of(i64::from(STORE_FORMAT) + 1).await
    }

    /// The same, its store saying format `found`.
    async fn store_of(found: i64) -> Setup {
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
            "PRAGMA user_version = {found}"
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

    /// Whether the store's WAL is absent or empty.
    fn wal_is_empty(&self) -> bool {
        let wal = PathBuf::from(format!("{}-wal", self.store().display()));
        match std::fs::metadata(&wal) {
            Ok(meta) => meta.len() == 0,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(error) => panic!("the WAL cannot be read: {error}"),
        }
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
    // The numbers are looked for with the store's directory taken out, the
    // config's path in it too: a temporary directory's name can hold a lone
    // digit (point 5).
    let dir = store.parent().expect("the store's directory");
    let text = &text.replace(&dir.display().to_string(), "");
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
        } else if let Err(why) = names_both_formats(&human.stderr, Path::new(SHOWN)) {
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
        if !setup.wal_is_empty() {
            wrong.push(format!("{name}: the store's WAL was written"));
            break;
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
    assert!(setup.wal_is_empty(), "the store's WAL was written");
    assert!(setup.bytes() == before, "the store's file changed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_doctor_fails_its_config_check_on_a_newer_store_and_writes_nothing() {
    // Point 4 of 8117023122: `doctor` on a newer store. Its `config` check
    // is `fail`, as for a `callgate.lock` that does not parse, since
    // `serve` would not start. The message names the store's path and both
    // formats, the fix says to use the callgate that wrote the store or a
    // newer one, and the command exits 1 with `checks_failed`. The store is
    // as it was.
    let setup = Setup::newer_store().await;
    let before = setup.bytes();
    let run = setup.callgate(&["doctor", "--json", "--timeout", "10s"]);
    assert!(setup.wal_is_empty(), "the store's WAL was written");
    assert!(setup.bytes() == before, "the store's file changed");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    assert_eq!(document["error"]["code"], "checks_failed", "{document}");
    let config = document["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == "config"))
        .cloned()
        .unwrap_or_else(|| panic!("no config check: {document}"));
    assert_eq!(config["status"], "fail", "{config}");
    let message = config["message"].as_str().unwrap_or_default();
    // It says so once, and notes nothing else on a store it did not read
    // (8128668759).
    assert_eq!(message.matches("has format").count(), 1, "{config}");
    assert!(!message.contains("WAL"), "{config}");
    names_both_formats(message, Path::new(SHOWN)).unwrap_or_else(|why| panic!("{why}"));
    let fix = config["fix"].as_str().unwrap_or_default();
    assert!(
        fix.contains("newer"),
        "the fix does not say to use the callgate that wrote the store or a newer one: {config}"
    );
}

/// Ruling 3 of 8128668759: a store that says a negative format is refused
/// with the same exit status and not as `store_newer`, whose advice is to
/// find a newer callgate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_a_negative_format_is_refused_and_not_as_store_newer() {
    let setup = Setup::store_of(-1).await;
    let before = setup.bytes();
    // A writer, the pending tools and a reader.
    for command in [
        &["grants", "revoke", "grt_0000000001", "--json"][..],
        &["tools", "list", "--json"],
        &["runs", "list", "--json"],
    ] {
        let run = setup.callgate(command);
        let document: Value = serde_json::from_str(&run.stdout)
            .unwrap_or_else(|e| panic!("{command:?}: not JSON ({e}): {run:?}"));
        assert_eq!(run.code, Some(1), "{command:?}: {document}");
        let code = &document["error"]["code"];
        assert!(code.is_string(), "{command:?}: {document}");
        assert_ne!(code, "store_newer", "{command:?}");
        let message = document["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("-1"), "{command:?}: {message}");
        assert!(!message.contains("newer"), "{command:?}: {message}");
    }
    assert!(setup.wal_is_empty(), "the store's WAL was written");
    assert!(setup.bytes() == before, "the store's file changed");
}
