//! GAT-009 (#697): hot reload of the policy, end to end through `callgate
//! serve`. "Editing the policy file changes decisions for new calls within
//! 1 s without dropping in-flight runs" (requirements.md).
//!
//! What the rows follow: the issue's criteria, the design note 8182388241,
//! the ruling on it 8182488766 (Q1 to Q5, A1 to A5), the ruling on taint
//! 8207410162, the notes on the hash 8207757458 and 8207798039, the ruling
//! on an answer after a reload 8208437923, and the ruling on links
//! 8208998803.
//!
//! - **What reloads:** `[policy]`, `[[rule]]`, `[[label]]`, `[label_kinds]`
//!   and the `include` list. Any other section is named in one warning per
//!   change and stays as `serve` started with it, `[[budget]]` too (Q1).
//! - **The hash** covers the rules, the budgets, the labels with their
//!   conditions, `[label_kinds]` and the trusted servers (Q3); a config with
//!   none of the last three hashes as its policy alone did.
//! - **An answer given after a reload** is decided again: the decision's
//!   `policy_hash` is the policy in force, and `asked_policy_hash` the one
//!   the request was asked under. It answers an ask only if every rule that
//!   asks now was shown with the request.
//!
//! How a row sees a reload: `policy explain` gives the hash of the files as
//! they are, and `serve`'s own decision on an allowed call gives the hash in
//! force. [`Serve::in_force`] calls until the two are the same, under a
//! bound. No row tells two behaviours apart by a sleep (A4). Three depend on
//! the clock:
//!
//! - `gat_009_a_new_policy_decides_within_a_second`, which is that second;
//! - `gat_009_a_file_caught_half_written_is_never_in_force`, whose writer
//!   must pause for less than the settle of 300 ms. A round whose write took
//!   longer than 250 ms is not judged but tried again, so a pause of the
//!   machine is not taken for a fault of the build. After twenty tries
//!   without three such rounds the row fails, and says that this is why;
//! - `gat_009_a_write_by_rename_and_a_write_in_place_are_both_seen`, which
//!   waits until `serve` no longer compares bytes before each of its two
//!   steps. A slow machine makes the wait longer, which changes nothing.
//!
//! A call that must be in flight during a reload reads a FIFO ([`Held`]):
//! the row knows the call has reached its server when the FIFO has a reader,
//! and the call ends when the row writes to it. So the module is Unix only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, MetaObject, RequestMetaObject};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::approval_flows::Setup as Keys;
use crate::support::{Run, ServeStderr, callgate_with_env, names_position, with_sandbox};

const LIMIT: Duration = Duration::from_secs(60);
/// How long a row waits to see a reload. The second is held by its own row;
/// this bound only ends a row whose reload never comes.
const RELOAD_LIMIT: Duration = Duration::from_secs(15);
const PAUSE: Duration = Duration::from_millis(20);

/// Every call is allowed, but what a row's own rules say.
const BASE: &str = "[[rule]]\nid = \"base\"\nverdict = \"allow\"\n";
/// No tool has a label, but what a row's own entries say.
const NO_LABELS: &str = "[[label]]\ntools = [\"*\"]\nadd = []\n";

fn label(tool: &str, add: &str) -> String {
    format!("[[label]]\ntools = [\"{tool}\"]\nadd = [\"{add}\"]\n")
}

fn rule(id: &str, tool: &str, verdict: &str) -> String {
    format!("[[rule]]\nid = \"{id}\"\ntools = [\"{tool}\"]\nverdict = \"{verdict}\"\n")
}

fn rule_when(id: &str, when: &str, verdict: &str) -> String {
    format!("[[rule]]\nid = \"{id}\"\nwhen = '{when}'\nverdict = \"{verdict}\"\n")
}

/// [`BASE`] and no labels, then `parts`.
fn policy(parts: &[&str]) -> String {
    let mut text = format!("{BASE}{NO_LABELS}");
    for part in parts {
        text.push_str(part);
    }
    text
}

// --- the setup -----------------------------------------------------------------------------

/// A config: its included files, its sections other than the policy's, and
/// the policy's.
#[derive(Clone)]
struct Conf {
    include: Vec<&'static str>,
    /// Each section's TOML, by its top-level key.
    sections: BTreeMap<&'static str, String>,
    policy: String,
}

impl Conf {
    fn with(&self, section: &'static str, text: &str) -> Conf {
        let mut conf = self.clone();
        conf.sections.insert(section, text.to_owned());
        conf
    }

    fn policy(&self, policy: impl Into<String>) -> Conf {
        let mut conf = self.clone();
        conf.policy = policy.into();
        conf
    }

    fn including(&self, include: &[&'static str]) -> Conf {
        let mut conf = self.clone();
        conf.include = include.to_vec();
        conf
    }

    fn text(&self) -> String {
        let sections: Vec<&str> = self.sections.values().map(String::as_str).collect();
        format!(
            "version = 1\ninclude = {:?}\n\n{}\n\n{}",
            self.include,
            sections.join("\n\n"),
            self.policy
        )
    }
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    held: StdioMock,
    disk: StdioMock,
    /// The number the next call carries as its `n`, which finds its records.
    n: Arc<AtomicU64>,
}

fn scenario(name: &str, tools: &[&str], responses: Value) -> Scenario {
    let tools: Vec<Value> = tools
        .iter()
        .map(|tool| {
            json!({"name": tool, "description": format!("The {tool} tool."),
                   "inputSchema": {"type": "object"}})
        })
        .collect();
    Scenario::from_json(&json!({"name": name, "tools": tools, "responses": responses}).to_string())
        .expect("a valid scenario")
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        for own in ["state", "notes"] {
            let own = dir.path().join(own);
            std::fs::create_dir_all(&own).expect("a directory");
            std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 700");
        }
        Setup {
            dir,
            svc: StdioMock::new(&scenario(
                "svc",
                &["ping", "read", "send", "refund"],
                json!({"ping": {"text": "pong"}, "read": {"text": "some text"},
                       "send": {"text": "sent"}, "refund": {"text": "refunded"}}),
            )),
            held: StdioMock::new(&scenario("held", &["wait"], json!({"wait": "fs_ops"}))),
            disk: StdioMock::new(&scenario(
                "disk",
                &["write_file", "read"],
                json!({"write_file": "write_file", "read": "fs_ops"}),
            )),
            n: Arc::new(AtomicU64::new(1)),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn main_file(&self) -> PathBuf {
        self.path().join("callgate.toml")
    }

    /// Code mode, a journal in `state/`, no approval channel, the three
    /// servers, and `policy`.
    fn conf(&self, policy: impl Into<String>) -> Conf {
        let server = |name: &str, mock: &StdioMock| {
            format!(
                "[server.{name}]\ncommand = {:?}\nargs = {:?}\n",
                mock.program().display().to_string(),
                mock.args()
            )
        };
        let journal = format!("sqlite:{}", self.path().join("state/journal.db").display());
        let sections = [
            ("expose", "[expose]\nmode = \"code\"".to_owned()),
            ("journal", format!("[journal]\nstore = {journal:?}")),
            ("secrets", "[secrets]\nbackend = \"env\"".to_owned()),
            (
                "limits",
                "[limits]\ndenials_per_conversation = 1000\ncalls_per_run = 100000".to_owned(),
            ),
            (
                "execute",
                "[execute]\npool_size = 2\n[execute.limits]\nwall_ms = 120000".to_owned(),
            ),
            (
                "server",
                server("svc", &self.svc)
                    + &server("held", &self.held)
                    + &server("disk", &self.disk),
            ),
        ];
        Conf {
            include: Vec::new(),
            sections: BTreeMap::from(sections),
            policy: policy.into(),
        }
    }

    /// [`Setup::conf`], with the terminal channel and `short_wait`.
    fn asking(&self, short_wait: &str, policy: impl Into<String>) -> Conf {
        self.conf(policy).with(
            "approvals",
            &format!(
                "[approvals]\nchannels = [\"terminal\"]\ntimeout = \"10m\"\n\
                 short_wait = {short_wait:?}"
            ),
        )
    }

    /// Writes `conf` as the main file, by rename.
    fn save(&self, conf: &Conf) {
        self.save_as("callgate.toml", &conf.text());
    }

    /// Writes `name` in the project by rename, as the docs say to.
    fn save_as(&self, name: &str, text: &str) {
        let new = self.path().join(format!("{name}.new"));
        std::fs::write(&new, text).expect("write the new file");
        std::fs::rename(&new, self.path().join(name)).expect("rename it into place");
    }

    /// Makes `name` in the project a link to `target`, by rename over what is
    /// there.
    fn link(&self, target: &str, name: &str) {
        let new = self.path().join(format!("{name}.new"));
        std::os::unix::fs::symlink(target, &new).expect("link");
        std::fs::rename(&new, self.path().join(name)).expect("rename it into place");
    }

    /// The hash of the policy the files hold now, by `policy explain`.
    fn hash(&self) -> String {
        hash_in(self.path())
    }

    /// The hash `conf` would have in this project, which it does not touch.
    fn hash_of(&self, conf: &Conf) -> String {
        hash_of_text(&conf.text())
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    /// `conf` saved with its lock, and `serve` started on it.
    async fn serve(&self, conf: &Conf) -> Serve<'_> {
        self.serve_with(conf, &[]).await
    }

    /// [`Setup::serve`], with `env` too.
    async fn serve_with(&self, conf: &Conf, env: &[(&str, String)]) -> Serve<'_> {
        callgate_testkit::home::write_config(&self.main_file(), &conf.text());
        self.start_with(env).await
    }

    /// `serve --stdio --json` on the files as they are.
    async fn start(&self) -> Serve<'_> {
        self.start_with(&[]).await
    }

    /// [`Setup::start`], with `env` too.
    async fn start_with(&self, env: &[(&str, String)]) -> Serve<'_> {
        let mut child = self
            .command(&["serve", "--stdio", "--json"])
            .envs(env.iter().map(|(name, value)| (*name, value)))
            .stderr(Stdio::piped())
            .spawn()
            .expect("start callgate serve");
        let log = ServeStderr::default();
        log.keep(&mut child);
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        Serve {
            setup: self,
            child,
            client,
            log,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        for (key, value) in Keys::env() {
            command.env(key, value);
        }
        command
    }

    fn next(&self) -> u64 {
        self.n.fetch_add(1, Ordering::SeqCst)
    }

    /// How many calls to `tool` reached `svc`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// The journal's entries of `kinds`, as they were written: each one's
    /// run, kind and data.
    async fn records(&self, kinds: &[&str]) -> Vec<(String, String, Value)> {
        let mut records = self.all_records().await;
        records.retain(|(_, kind, _)| kinds.contains(&kind.as_str()));
        records
    }

    /// [`Setup::records`], of every kind.
    async fn all_records(&self) -> Vec<(String, String, Value)> {
        let path = self.path().join("state/journal.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .busy_timeout(LIMIT)
                    .read_only(true),
            )
            .await
            .expect("open the journal read-only");
        let rows: Vec<(String, String, String)> =
            sqlx::query_as("SELECT run_id, kind, data FROM journal_entries ORDER BY rowid")
                .fetch_all(&pool)
                .await
                .expect("the entries");
        pool.close().await;
        rows.into_iter()
            .map(|(run, kind, data)| (run, kind, serde_json::from_str(&data).expect("JSON")))
            .collect()
    }

    /// The decisions on the call that carried `n`, in order.
    async fn decisions(&self, n: u64) -> Vec<Value> {
        let records = self.records(&["call", "decision"]).await;
        let calls: BTreeSet<(&str, String)> = records
            .iter()
            .filter(|(_, kind, data)| kind == "call" && data["arguments"]["n"] == json!(n))
            .map(|(run, _, data)| (run.as_str(), data["sequence"].to_string()))
            .collect();
        records
            .iter()
            .filter(|(run, kind, data)| {
                kind == "decision" && calls.contains(&(run.as_str(), data["sequence"].to_string()))
            })
            .map(|(_, _, data)| data.clone())
            .collect()
    }

    /// The last decision on the call that carried `n`, once it is written.
    async fn decision(&self, n: u64) -> Value {
        let until = Instant::now() + LIMIT;
        loop {
            if let Some(last) = self.decisions(n).await.pop() {
                return last;
            }
            assert!(Instant::now() < until, "call {n} has no decision");
            tokio::time::sleep(PAUSE).await;
        }
    }

    fn pending(&self) -> Vec<Value> {
        let run = self.callgate(&["approvals", "list", "--json"]);
        assert_eq!(run.code, Some(0), "approvals list: {}", run.stderr);
        serde_json::from_str::<Value>(&run.stdout)
            .expect("JSON")
            .as_array()
            .cloned()
            .expect("an array")
    }

    /// Waits for one pending request of `kind`: its id.
    async fn asked(&self, kind: &str) -> String {
        let until = Instant::now() + LIMIT;
        loop {
            let pending = self.pending();
            if let [one] = pending.as_slice() {
                assert_eq!(one["kind"], kind, "{one}");
                return one["id"].as_str().expect("id").to_owned();
            }
            assert!(Instant::now() < until, "no single request: {pending:?}");
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// What request `id` was made with, as its one item keeps it.
    async fn shown(&self, id: &str) -> Value {
        let path = self.path().join("state/journal.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .busy_timeout(LIMIT)
                    .read_only(true),
            )
            .await
            .expect("open the store read-only");
        let data: String = sqlx::query_scalar("SELECT data FROM approvals WHERE approval_id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("the request");
        pool.close().await;
        let request: Value = serde_json::from_str(&data).expect("JSON");
        let mut shown = request["items"][0]["detail"].clone();
        shown["tool"] = request["items"][0]["tool"].clone();
        shown
    }

    /// Waits for `count` pending requests: each one's id, by its call's tool.
    async fn asked_by_tool(&self, count: usize) -> BTreeMap<String, String> {
        let until = Instant::now() + LIMIT;
        loop {
            let pending = self.pending();
            if pending.len() == count {
                let mut ids = BTreeMap::new();
                for request in &pending {
                    let id = request["id"].as_str().expect("id");
                    let tool = self.shown(id).await["tool"].clone();
                    ids.insert(tool.as_str().expect("a tool").to_owned(), id.to_owned());
                }
                assert_eq!(ids.len(), count, "{pending:?}");
                return ids;
            }
            assert!(Instant::now() < until, "not {count} requests: {pending:?}");
            tokio::time::sleep(PAUSE).await;
        }
    }

    fn approve(&self, id: &str) {
        let run = self.callgate(&["approvals", "approve", id]);
        assert_eq!(run.code, Some(0), "approve: {}", run.stderr);
    }

    /// Answers request `id` with a grant on its first item for the
    /// conversation, any arguments, through `approvals watch`.
    async fn grant(&self, id: &str) {
        let mut watch = self
            .command(&["approvals", "watch", "--json"])
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start approvals watch");
        let mut lines = BufReader::new(watch.stdout.take().expect("stdout")).lines();
        let request = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("a request in time")
            .expect("read")
            .expect("watch printed a line");
        let request: Value = serde_json::from_str(&request).expect("a JSON request");
        assert_eq!(request["id"], id, "{request}");
        let answer = json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
                            "constraints": {}});
        watch
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(format!("{answer}\n").as_bytes())
            .await
            .expect("answer");
        let until = Instant::now() + LIMIT;
        while !self.pending().is_empty() {
            assert!(Instant::now() < until, "the grant was not taken");
            tokio::time::sleep(PAUSE).await;
        }
    }

    fn grants(&self) -> Vec<Value> {
        let run = self.callgate(&["grants", "list", "--json"]);
        assert_eq!(run.code, Some(0), "grants list: {}", run.stderr);
        let listed: Value = serde_json::from_str(&run.stdout).expect("grants list --json");
        listed
            .as_array()
            .or_else(|| listed["grants"].as_array())
            .cloned()
            .expect("the grants")
    }
}

/// The policy hash of `dir`'s `callgate.toml`.
fn hash_in(dir: &Path) -> String {
    let call = tempfile::NamedTempFile::new().expect("a call file");
    std::fs::write(call.path(), r#"{"tool": "svc.ping", "arguments": {}}"#).expect("a call");
    let call = call.path().display().to_string();
    let run = callgate_with_env(
        dir,
        dir,
        &Keys::env(),
        &["policy", "explain", &call, "--json"],
    );
    assert_eq!(run.code, Some(0), "policy explain: {}", run.stderr);
    let explained: Value = serde_json::from_str(&run.stdout).expect("policy explain --json");
    explained["policy_hash"]
        .as_str()
        .expect("a hash")
        .to_owned()
}

fn hash_of_text(text: &str) -> String {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("callgate.toml"), text).expect("write");
    hash_in(dir.path())
}

// --- a running `serve` -----------------------------------------------------------------------

struct Serve<'a> {
    setup: &'a Setup,
    child: Child,
    client: Client,
    log: ServeStderr,
}

/// `tool` with `arguments` through callgate's own tools, in `conversation`,
/// on a task of its own.
fn spawn(client: &Client, conversation: &str, tool: &str, arguments: Value) -> JoinHandle<Value> {
    let peer = client.peer().clone();
    let params = params(conversation, tool, arguments);
    tokio::spawn(async move {
        let answer = tokio::time::timeout(2 * LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        serde_json::to_value(answer).expect("json")
    })
}

fn params(conversation: &str, tool: &str, arguments: Value) -> CallToolRequestParams {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let mut params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    params
}

fn mkfifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(made.success(), "mkfifo: {made}");
}

fn text(answer: &Value) -> String {
    answer["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The code a call was refused with; `None` for one that was answered.
fn refused(answer: &Value) -> Option<&str> {
    (answer["isError"] == json!(true)).then(|| {
        answer["structuredContent"]["code"]
            .as_str()
            .unwrap_or("an error with no code")
    })
}

impl Serve<'_> {
    /// Calls `tool` (`svc.send`) through `call_tool`, on a task of its own:
    /// the number it carries, and its answer.
    fn begin(&self, conversation: &str, tool: &str, more: Value) -> (u64, JoinHandle<Value>) {
        let n = self.setup.next();
        let mut arguments = more;
        arguments["n"] = json!(n);
        let call = json!({"tool": tool, "arguments": arguments});
        (n, spawn(&self.client, conversation, "call_tool", call))
    }

    async fn call(&self, conversation: &str, tool: &str) -> (u64, Value) {
        let (n, answer) = self.begin(conversation, tool, json!({}));
        (n, answer.await.expect("the call"))
    }

    /// Calls `svc.send` until `done`, on a task of its own: the number each
    /// call carried, and its answer. Each is in a conversation of its own, so
    /// however many are denied, no conversation comes to its limit.
    fn sending(&self, done: &Arc<AtomicBool>) -> JoinHandle<Vec<(u64, Value)>> {
        let (peer, done, next) = (
            self.client.peer().clone(),
            Arc::clone(done),
            Arc::clone(&self.setup.n),
        );
        tokio::spawn(async move {
            let mut made = Vec::new();
            while !done.load(Ordering::SeqCst) {
                let n = next.fetch_add(1, Ordering::SeqCst);
                let call = json!({"tool": "svc.send", "arguments": {"n": n}});
                let params = params(&format!("sending-{n}"), "call_tool", call);
                let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
                    .await
                    .unwrap_or_else(|_| panic!("call {n} was lost"))
                    .expect("a tool result");
                made.push((n, serde_json::to_value(answer).expect("json")));
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            made
        })
    }

    /// `tools/list`, whole.
    async fn listed(&self) -> Value {
        let tools = tokio::time::timeout(LIMIT, self.client.list_all_tools())
            .await
            .expect("tools/list in time")
            .expect("tools/list");
        serde_json::to_value(tools).expect("json")
    }

    /// `execute_code` with `code`, on a task of its own.
    fn script(&self, code: &str) -> JoinHandle<Value> {
        spawn(
            &self.client,
            "script",
            "execute_code",
            json!({"code": code}),
        )
    }

    /// Runs a script that does nothing, so the pool has started.
    async fn sandbox(&self) {
        let answer = with_sandbox(&self.log, async || {
            self.script("print('up')").await.expect("the script")
        })
        .await;
        assert_eq!(refused(&answer), None, "{answer}");
    }

    /// Waits until `serve` decides under the policy with this hash.
    async fn in_force(&self, hash: &str) {
        let until = Instant::now() + RELOAD_LIMIT;
        loop {
            let (n, answer) = self.call("watching", "svc.ping").await;
            assert_eq!(refused(&answer), None, "the watched call: {answer}");
            let decided = self.setup.decision(n).await;
            if decided["policy_hash"] == hash {
                return;
            }
            assert!(
                Instant::now() < until,
                "the edit was not applied in {RELOAD_LIMIT:?}: `serve` still decides under {}, \
                 and the files hold {hash}",
                decided["policy_hash"]
            );
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// Saves `conf` by rename, and waits until `serve` decides under it.
    async fn reload(&self, conf: &Conf) -> String {
        self.setup.save(conf);
        let hash = self.setup.hash();
        self.in_force(&hash).await;
        hash
    }

    /// The log's lines at `level`, as JSON.
    fn logged(&self, level: &str) -> Vec<Value> {
        self.log
            .lines_with("")
            .iter()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| {
                line["level"]
                    .as_str()
                    .is_some_and(|l| l.eq_ignore_ascii_case(level))
            })
            .collect()
    }

    /// Waits for a line at `level` that `is` true of.
    async fn logs(&self, level: &str, what: &str, is: impl Fn(&str) -> bool) -> String {
        self.logs_after(0, level, what, is).await
    }

    /// [`Serve::logs`], past the first `earlier` lines at `level`.
    async fn logs_after(
        &self,
        earlier: usize,
        level: &str,
        what: &str,
        is: impl Fn(&str) -> bool,
    ) -> String {
        let until = Instant::now() + RELOAD_LIMIT;
        loop {
            let lines = self.logged(level).split_off(earlier);
            if let Some(line) = lines.iter().map(Value::to_string).find(|line| is(line)) {
                return line;
            }
            assert!(
                Instant::now() < until,
                "no `{level}` line {what} in {RELOAD_LIMIT:?}; there are {lines:#?}"
            );
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// Ends `serve` by closing its input: it leaves by itself, so nothing of
    /// a reload keeps it (A2).
    async fn stop(mut self) {
        drop(self.client);
        let left = tokio::time::timeout(LIMIT, self.child.wait()).await;
        let status = left
            .expect("`serve` did not end after its client left")
            .expect("wait");
        assert!(status.success(), "`serve` ended with {status}");
    }
}

/// The run that `answer` says waits for a person.
fn run_waiting(answer: &Value) -> String {
    assert_eq!(refused(answer), Some("approval_pending"), "{answer}");
    answer["structuredContent"]["details"]["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned()
}

/// `resume_run` of run `run_id`, in `conversation`.
async fn resume(serve: &Serve<'_>, conversation: &str, run_id: &str) -> Value {
    let run = json!({"run_id": run_id});
    spawn(&serve.client, conversation, "resume_run", run)
        .await
        .expect("resume_run")
}

/// `svc.send`, by a direct call, is refused by a rule and does not reach the
/// server.
async fn assert_denied(serve: &Serve<'_>, conversation: &str, hash: &str) {
    let before = serve.setup.received("send");
    let (n, answer) = serve.call(conversation, "svc.send").await;
    assert_eq!(refused(&answer), Some("denied"), "{answer}");
    assert_eq!(
        serve.setup.received("send"),
        before,
        "a refused call was sent"
    );
    let decided = serve.setup.decision(n).await;
    assert_eq!(decided["verdict"], "deny", "{decided}");
    assert_eq!(decided["policy_hash"], hash, "{decided}");
}

async fn assert_sent(serve: &Serve<'_>, conversation: &str) -> u64 {
    let before = serve.setup.received("send");
    let (n, answer) = serve.call(conversation, "svc.send").await;
    assert_eq!(refused(&answer), None, "{answer}");
    assert_eq!(serve.setup.received("send"), before + 1, "it was not sent");
    n
}

// --- a call held in flight -------------------------------------------------------------------

/// A FIFO that `held.wait` reads: the call is in flight from
/// [`Held::reached`] until [`Held::release`].
struct Held {
    path: PathBuf,
    writer: Option<File>,
}

impl Held {
    fn new(setup: &Setup, name: &str) -> Held {
        let path = setup.path().join("notes").join(name);
        mkfifo(&path);
        Held { path, writer: None }
    }

    fn arguments(&self) -> Value {
        json!({"op": "read", "path": self.path})
    }

    /// The call as a script's line.
    fn line(&self) -> String {
        format!("held.wait(op='read', path='{}')\n", self.path.display())
    }

    /// Waits until the server reads the FIFO, so the call has reached it.
    async fn reached(&mut self) {
        let until = Instant::now() + LIMIT;
        loop {
            // Without a reader, a non-blocking open for writing fails.
            let open = File::options()
                .write(true)
                .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                .open(&self.path);
            if let Ok(writer) = open {
                self.writer = Some(writer);
                return;
            }
            assert!(Instant::now() < until, "the held call never came");
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// Lets the call end, with the text `go`.
    fn release(&mut self) {
        let mut writer = self.writer.take().expect("reached first");
        writer.write_all(b"go").expect("write to the FIFO");
    }
}

// --- the test stages ---------------------------------------------------------------------------

/// One stage of `CALLGATE_TEST_STORE=hold:<stages>:<dir>`, in a directory of
/// its own: `serve` writes `<stage>-held` there when it comes to it.
struct Stage {
    dir: PathBuf,
    name: &'static str,
}

impl Stage {
    fn new(setup: &Setup, name: &'static str) -> Stage {
        let dir = setup.path().join("holds");
        std::fs::create_dir_all(&dir).expect("a directory");
        Stage { dir, name }
    }

    /// The variable that names the stage to `serve`.
    fn env(&self) -> (&'static str, String) {
        let hold = format!("hold:{}:{}", self.name, self.dir.display());
        ("CALLGATE_TEST_STORE", hold)
    }

    /// Writes `<stage>-<what>`, which `serve` looks for.
    fn put(&self, what: &str) {
        std::fs::write(self.dir.join(format!("{}-{what}", self.name)), b"").expect("write");
    }

    /// Waits until `serve` is at the stage.
    async fn held(&self) {
        let held = self.dir.join(format!("{}-held", self.name));
        let until = Instant::now() + LIMIT;
        while !held.exists() {
            assert!(
                Instant::now() < until,
                "`serve` never came to {}",
                self.name
            );
            tokio::time::sleep(PAUSE).await;
        }
    }
}

// --- criterion 1: what reloads ---------------------------------------------------------------

/// `svc.send` goes out under each `before` and is refused under each
/// `after`, by one policy section's change alone.
#[rstest]
#[case::a_rule(policy(&[]), policy(&[&rule("no-send", "svc.send", "deny")]))]
#[case::a_label(
    policy(&["[[label]]\ntools = [\"svc.send\"]\nadd = []\n",
             &rule_when("no-egress", r#""egress" in tool.sinks"#, "deny")]),
    policy(&[&label("svc.send", "egress"),
             &rule_when("no-egress", r#""egress" in tool.sinks"#, "deny")])
)]
#[case::a_labels_condition(
    policy(&["[[label]]\ntools = [\"svc.send\"]\nadd = [\"egress\"]\nwhen = \"has(args.never)\"\n",
             &rule_when("no-egress", r#""egress" in tool.sinks"#, "deny")]),
    policy(&["[[label]]\ntools = [\"svc.send\"]\nadd = [\"egress\"]\nwhen = \"has(args.n)\"\n",
             &rule_when("no-egress", r#""egress" in tool.sinks"#, "deny")])
)]
#[case::a_label_kind(
    policy(&[&label("svc.send", "bulk"), "[label_kinds]\nsources = [\"bulk\"]\n",
             &rule_when("no-bulk", "size(tool.sinks) > 0", "deny")]),
    policy(&[&label("svc.send", "bulk"), "[label_kinds]\nsinks = [\"bulk\"]\n",
             &rule_when("no-bulk", "size(tool.sinks) > 0", "deny")])
)]
#[case::a_preset(
    policy(&[&label("svc.send", "destructive"), "[policy]\npresets = []\n"]),
    policy(&[&label("svc.send", "destructive"), "[policy]\npresets = [\"strict\"]\n"])
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_each_policy_section_reloads(#[case] before: String, #[case] after: String) {
    let setup = Setup::new();
    let conf = setup.conf(before);
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    let n = assert_sent(&serve, "before").await;
    assert_eq!(setup.decision(n).await["policy_hash"], old);

    setup.save(&conf.policy(after));
    let new = setup.hash();
    assert_ne!(
        new, old,
        "the hash does not tell the two policies apart (Q3)"
    );
    serve.in_force(&new).await;
    assert_denied(&serve, "after", &new).await;
    // Section 10 of the note: one `info` line names both hashes.
    serve
        .logs("info", "with both hashes", |line| {
            line.contains("reloaded") && line.contains(&old) && line.contains(&new)
        })
        .await;
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_included_files_change_and_the_include_list_reload() {
    let setup = Setup::new();
    setup.save_as("rules.toml", &rule("other", "svc.refund", "deny"));
    setup.save_as("more.toml", &rule("no-send", "svc.send", "deny"));
    let conf = setup.conf(policy(&[])).including(&["rules.toml"]);
    let serve = setup.serve(&conf).await;
    assert_sent(&serve, "first").await;

    // A change in an included file, the main file untouched.
    setup.save_as("rules.toml", &rule("other", "svc.send", "deny"));
    let edited = setup.hash();
    serve.in_force(&edited).await;
    assert_denied(&serve, "edited", &edited).await;

    // The list: without the file its rule is gone, and with another the
    // other's holds.
    serve.reload(&conf.including(&[])).await;
    assert_sent(&serve, "none").await;
    let listed = serve.reload(&conf.including(&["more.toml"])).await;
    assert_denied(&serve, "listed", &listed).await;
    // The file that is included now is watched, too.
    setup.save_as("more.toml", &rule("no-send", "svc.refund", "deny"));
    serve.in_force(&setup.hash()).await;
    assert_sent(&serve, "last").await;
    serve.stop().await;
}

/// Each section that does not reload, changed: one warning names it, at each
/// change and not at each poll, and `serve` goes on with what it started
/// with, while a policy change in the same file is applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_section_that_does_not_reload_is_named_in_one_warning() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let serve = setup.serve(&conf).await;
    // A server that has tools, so that one that started would answer.
    let servers = &conf.sections["server"];
    let (_, disk) = servers.split_once("[server.disk]").expect("disk");
    let servers = format!("{servers}[server.late]{disk}");
    let execute = conf.sections["execute"].replace("pool_size = 2", "pool_size = 3");
    let secrets = format!(
        "[secrets]\nbackend = \"file\"\nfile = {:?}",
        setup.path().join("state/secrets.toml")
    );
    let listed = serve.listed().await;
    let journal = format!("{}\ndurability = \"fsync\"", conf.sections["journal"]);
    let changes = [
        ("expose", "[expose]\nmode = \"passthrough\""),
        ("execute", execute.as_str()),
        ("limits", "[limits]\ndenials_per_conversation = 1"),
        ("taint", "[taint]\nconversation_ttl = \"2h\""),
        ("approvals", "[approvals]\ntimeout = \"5m\""),
        (
            "telemetry",
            "[telemetry]\notlp_endpoint = \"http://127.0.0.1:9\"",
        ),
        ("secrets", secrets.as_str()),
        ("servers", "[servers]\nallow = [{ name = \"*\" }]"),
        (
            "budget",
            "[[budget]]\nid = \"few\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"1/h\"",
        ),
        ("journal", journal.as_str()),
        ("server", servers.as_str()),
    ];
    // Names that a message about another section has no reason to hold.
    let telling = [
        "expose",
        "execute",
        "limits",
        "taint",
        "telemetry",
        "budget",
        "journal",
    ];
    // Each warning as it was logged, less its time.
    let same = |line: &str| {
        let mut line: Value = serde_json::from_str(line).expect("JSON");
        let time = line.as_object_mut().expect("an object").remove("ts");
        assert!(time.is_some(), "a line with no time: {line}");
        line
    };
    let mut warned: Vec<(&str, Value)> = Vec::new();
    for (section, text) in changes {
        let earlier = serve.logged("warn").len();
        setup.save(&conf.with(section, text));
        let check = setup.callgate(&["check"]);
        assert_eq!(check.code, Some(0), "`{section}`: {}", check.stderr);
        let line = serve
            .logs_after(earlier, "warn", &format!("naming `{section}`"), |line| {
                crate::support::mentions(line, section)
            })
            .await;
        for other in telling.iter().filter(|other| **other != section) {
            assert!(
                !crate::support::mentions(&line, other),
                "`{other}` did not change: {line}"
            );
        }
        warned.push((section, same(&line)));
        // Not applied: `expose`, `server` and `servers` would show here (A1).
        assert_eq!(serve.listed().await, listed, "`{section}` was applied");
    }
    let (_, late) = serve.call("late", "late.read").await;
    assert_eq!(refused(&late), Some("unknown_tool"), "{late}");
    // One of the changes again, with a rule: the rule holds, the rest does not.
    let with_rule = conf
        .with("limits", "[limits]\ndenials_per_conversation = 1")
        .policy(policy(&[&rule("no-send", "svc.send", "deny")]));
    let earlier = serve.logged("warn").len();
    let hash = serve.reload(&with_rule).await;
    serve
        .logs_after(earlier, "warn", "naming `limits` again", |line| {
            crate::support::mentions(line, "limits")
        })
        .await;
    for _ in 0..3 {
        // At a limit of one, the second would be `too_many_denials`.
        assert_denied(&serve, "one", &hash).await;
    }
    for section in telling {
        let named = serve
            .logged("warn")
            .iter()
            .filter(|line| crate::support::mentions(&line.to_string(), section))
            .count();
        // A change is there for many polls, and is named once.
        let changes = if section == "limits" { 2 } else { 1 };
        assert_eq!(named, changes, "how often `{section}` was named");
    }
    // The other four by their whole line, since a warning about another
    // section may have a reason to hold their names (`server`).
    for (section, line) in warned {
        if telling.contains(&section) {
            continue;
        }
        let times = serve
            .logged("warn")
            .iter()
            .filter(|other| same(&other.to_string()) == line)
            .count();
        assert_eq!(times, 1, "the warning about `{section}`: {line}");
    }
    serve.stop().await;
}

/// Comments, white space and the order of keys are no change of a section.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_section_whose_text_alone_changed_is_not_named() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let serve = setup.serve(&conf).await;
    let reordered = conf
        .with(
            "limits",
            "# a comment\n[limits]\ncalls_per_run   = 100000\n\ndenials_per_conversation = 1000",
        )
        .policy(policy(&[&rule("one", "svc.send", "deny")]));
    serve.reload(&reordered).await;
    // A second reload, so whatever the first had to say is said.
    serve
        .reload(&reordered.policy(policy(&[&rule("two", "svc.send", "deny")])))
        .await;
    let named: Vec<Value> = serve
        .logged("warn")
        .into_iter()
        .filter(|line| crate::support::mentions(&line.to_string(), "limits"))
        .collect();
    assert!(named.is_empty(), "{named:?}");
    serve.stop().await;
}

/// Q1 and criterion 5: a budget stays as `serve` started, in the hash too,
/// and what it has counted is carried over a reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_budget_and_its_count_stay_across_a_reload() {
    let budget = |per: &str| {
        format!(
            "[[budget]]\nid = \"sends\"\nscope = \"user\"\ntools = [\"svc.send\"]\nper = \"{per}\""
        )
    };
    let setup = Setup::new();
    let conf = setup.conf(policy(&[])).with("budget", &budget("3/h"));
    let serve = setup.serve(&conf).await;
    assert_sent(&serve, "a").await;
    assert_sent(&serve, "b").await;

    let rules = policy(&[&rule("no-refund", "svc.refund", "deny")]);
    setup.save(&conf.policy(rules.clone()).with("budget", &budget("1/h")));
    // In force: the new rules with the budget `serve` started with.
    serve.in_force(&setup.hash_of(&conf.policy(rules))).await;
    assert_sent(&serve, "c").await;
    let (_, fourth) = serve.call("d", "svc.send").await;
    assert_eq!(refused(&fourth), Some("budget_exceeded"), "{fourth}");
    assert_eq!(setup.received("send"), 3);
    serve.stop().await;
}

/// A label changed in an included file reloads, with the main file and every
/// rule as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_label_changed_in_an_included_file_reloads() {
    let setup = Setup::new();
    setup.save_as("rules.toml", &label("svc.send", "egress"));
    let when = r#""public" in tool.sinks"#;
    let conf = setup
        .conf(policy(&[&rule_when("no-public", when, "deny")]))
        .including(&["rules.toml"]);
    let serve = setup.serve(&conf).await;
    assert_sent(&serve, "egress").await;

    setup.save_as("rules.toml", &label("svc.send", "public"));
    let hash = setup.hash();
    serve.in_force(&hash).await;
    assert_denied(&serve, "public", &hash).await;
    serve.stop().await;
}

/// Criterion 1 and Q3: the trusted servers are those `serve` started with.
/// An edit of `trust_annotations` is named and not applied, though the value
/// a reload swaps holds the trusted servers. `svc.send` has no label entry:
/// it is `private` by the pessimistic default, and not when its server is
/// trusted.
#[rstest]
#[case::trust_is_added(false)]
#[case::trust_is_taken_away(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_edit_of_trust_annotations_does_not_reload(#[case] trusted: bool) {
    let setup = Setup::new();
    let rules = |more: &str| {
        let open = "[[label]]\ntools = [\"svc.ping\"]\nadd = []\n";
        let when = r#""private" in tool.sources"#;
        format!(
            "{BASE}{open}{}{more}",
            rule_when("no-private", when, "deny")
        )
    };
    let conf = setup.conf(rules(""));
    let servers = |trusted: bool| {
        let with = format!("[server.svc]\ntrust_annotations = {trusted}\n");
        conf.sections["server"].replacen("[server.svc]\n", &with, 1)
    };
    let started = conf.with("server", &servers(trusted));
    let serve = setup.serve(&started).await;
    let started_hash = setup.hash();
    if trusted {
        assert_sent(&serve, "before").await;
    } else {
        assert_denied(&serve, "before", &started_hash).await;
    }

    // The edit comes with a rule, so the reload is seen.
    let earlier = serve.logged("warn").len();
    let more = rules(&rule("no-refund", "svc.refund", "deny"));
    setup.save(&conf.with("server", &servers(!trusted)).policy(more.clone()));
    let kept = setup.hash_of(&started.policy(more));
    assert_ne!(
        kept,
        setup.hash(),
        "the hash does not cover the trusted servers"
    );
    serve.in_force(&kept).await;
    if trusted {
        let n = assert_sent(&serve, "after").await;
        assert_eq!(setup.decision(n).await["policy_hash"], kept);
    } else {
        assert_denied(&serve, "after", &kept).await;
    }
    serve
        .logs_after(earlier, "warn", "naming `server`", |line| {
            crate::support::mentions(line, "server")
        })
        .await;
    serve.stop().await;
}

// --- criterion 2: how a change is seen -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_write_by_rename_and_a_write_in_place_are_both_seen() {
    let setup = Setup::new();
    // Policies of one length, told apart by a rule's id.
    let conf = |id: &str| setup.conf(policy(&[&rule(id, "svc.send", "deny")]));
    let serve = setup.serve(&conf("aa")).await;

    serve.reload(&conf("bb")).await;

    std::fs::write(setup.main_file(), conf("cc").text()).expect("write in place");
    serve.in_force(&setup.hash()).await;

    // For 2 s after a read that found a change, `serve` compares the bytes
    // at each poll. Each of the two steps below comes later than that after
    // the read before it, so only the stamp can tell it: the file keeps its
    // size and a modification time of an hour ago. The first step is told by
    // the change time alone. The second also puts another inode in place, so
    // it holds neither by itself: the rows beside the code hold the inode.
    const PAST_THE_BYTES: Duration = Duration::from_millis(2_500);
    let hour_ago = SystemTime::now() - Duration::from_secs(3600);
    let by_rename = |id: &str| {
        let new = setup.path().join("new");
        std::fs::write(&new, conf(id).text()).expect("write");
        File::options()
            .write(true)
            .open(&new)
            .and_then(|file| file.set_modified(hour_ago))
            .expect("set the time");
        std::fs::rename(&new, setup.main_file()).expect("rename");
    };
    let stamp = || {
        let now = std::fs::metadata(setup.main_file()).expect("metadata");
        (now.len(), now.modified().expect("a time"))
    };
    by_rename("dd");
    serve.in_force(&setup.hash()).await;
    let before = stamp();

    // In place, of the same size at every moment, its time put back.
    tokio::time::sleep(PAST_THE_BYTES).await;
    let mut file = File::options()
        .write(true)
        .open(setup.main_file())
        .expect("open");
    file.write_all(conf("ee").text().as_bytes())
        .and_then(|()| file.set_modified(hour_ago))
        .expect("write in place");
    drop(file);
    assert_eq!(stamp(), before);
    serve.in_force(&setup.hash()).await;

    // By rename, with the size and the time of the file it replaces.
    tokio::time::sleep(PAST_THE_BYTES).await;
    by_rename("ff");
    assert_eq!(stamp(), before);
    serve.in_force(&setup.hash()).await;
    serve.stop().await;
}

/// Q2: stamps follow links. And 8208998803: the file a link leads to is
/// protected once it is read, and stays so when the link leads elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_config_that_is_a_link_is_seen_when_its_link_is_swapped() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let denying = conf.policy(policy(&[&rule("no-send", "svc.send", "deny")]));
    callgate_testkit::home::write_config(&setup.path().join("one.toml"), &conf.text());
    setup.save_as("two.toml", &denying.text());
    setup.link("one.toml", "callgate.toml");
    let serve = setup.start().await;
    serve.sandbox().await;
    assert_sent(&serve, "one").await;

    setup.link("two.toml", "callgate.toml");
    let hash = setup.hash();
    serve.in_force(&hash).await;
    assert_denied(&serve, "two", &hash).await;
    for file in ["two.toml", "one.toml"] {
        assert_protected(&serve, &setup.path().join(file), "after the swap").await;
    }
    // A file beside them that no config was read from can be written, so it
    // is not the directory that is refused.
    let free = setup.path().join("three.toml");
    let arguments = json!({"path": free, "content": "free"});
    let (_, answer) = serve.begin("agent", "disk.write_file", arguments);
    let answer = answer.await.expect("the call");
    assert_eq!(refused(&answer), None, "{answer}");
    assert_eq!(std::fs::read_to_string(&free).expect("read"), "free");
    serve.stop().await;
}

/// 8208998803, for an included file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_included_link_protects_each_file_it_led_to() {
    let setup = Setup::new();
    setup.save_as("one.toml", &rule("other", "svc.refund", "deny"));
    setup.save_as("two.toml", &rule("other", "svc.send", "deny"));
    setup.link("one.toml", "rules.toml");
    let conf = setup.conf(policy(&[])).including(&["rules.toml"]);
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    assert_sent(&serve, "one").await;

    setup.link("two.toml", "rules.toml");
    let hash = setup.hash();
    serve.in_force(&hash).await;
    assert_denied(&serve, "two", &hash).await;
    for file in ["two.toml", "one.toml"] {
        assert_protected(&serve, &setup.path().join(file), "after the swap").await;
    }
    serve.stop().await;
}

/// Q2: what a link leads to is watched, not the link: a write in place there
/// moves nothing of the link's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_write_in_place_to_what_a_link_leads_to_is_seen() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let target = setup.path().join("one.toml");
    callgate_testkit::home::write_config(&target, &conf.text());
    setup.link("one.toml", "callgate.toml");
    let serve = setup.start().await;
    assert_sent(&serve, "before").await;

    let denying = conf.policy(policy(&[&rule("no-send", "svc.send", "deny")]));
    std::fs::write(&target, denying.text()).expect("write in place");
    let hash = setup.hash();
    serve.in_force(&hash).await;
    assert_denied(&serve, "after", &hash).await;
    serve.stop().await;
}

/// Q2: the config is a link into a directory that is itself a link, and only
/// the directory's link is swapped. Neither `callgate.toml` nor the file it
/// led to changes, so only the path followed again shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_swapped_link_of_a_directory_above_the_file_is_seen() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let denying = conf.policy(policy(&[&rule("no-send", "svc.send", "deny")]));
    for (version, conf) in [("v1", &conf), ("v2", &denying)] {
        let version = setup.path().join(version);
        std::fs::create_dir(&version).expect("a directory");
        callgate_testkit::home::write_config(&version.join("policy.toml"), &conf.text());
    }
    callgate_testkit::home::write_config(&setup.main_file(), &conf.text());
    setup.link("v1", "current");
    setup.link("current/policy.toml", "callgate.toml");
    let serve = setup.start().await;
    assert_sent(&serve, "v1").await;

    setup.link("v2", "current");
    let hash = setup.hash();
    serve.in_force(&hash).await;
    assert_denied(&serve, "v2", &hash).await;
    serve.stop().await;
}

/// Q2: a file cut after a whole `[[rule]]` is valid, and here more permissive
/// than the file before it and the file after it; so is an included file cut
/// to nothing. A write in place that pauses for less than the settle never
/// puts it in force.
#[rstest]
#[case::the_main_file("callgate.toml")]
#[case::an_included_file("rules.toml")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_file_caught_half_written_is_never_in_force(#[case] file: &str) {
    /// The writer's pause, and the longest gap a round may have had: past
    /// it, the 300 ms may have run out, which is the ruled residual.
    const CUT: Duration = Duration::from_millis(150);
    const LONGEST: Duration = Duration::from_millis(250);

    let setup = Setup::new();
    let base = setup.conf(policy(&[]));
    let (conf, cut) = if file == "callgate.toml" {
        (base.clone(), base.text())
    } else {
        (base.including(&["rules.toml"]), String::new())
    };
    let whole = |id: &str| format!("{cut}{}", rule(id, "svc.send", "deny"));
    setup.save(&conf);
    setup.save_as(file, &cut);
    let cut_hash = setup.hash();
    callgate_testkit::home::write_lock(&setup.main_file(), &conf.text(), &[]);
    setup.save_as(file, &whole("start"));
    let serve = setup.start().await;
    let (mut rounds, mut tries) = (0, 0);
    while rounds < 3 {
        tries += 1;
        assert!(
            tries <= 20,
            "no writer here pauses for less than {LONGEST:?}"
        );
        let text = whole(&format!("round-{tries}"));
        let rest = text.strip_prefix(cut.as_str()).expect("its start");
        let sent = setup.received("send");
        let decided = setup.records(&["decision"]).await.len();
        let earlier = serve.logged("info").len();
        let done = Arc::new(AtomicBool::new(false));
        let caller = serve.sending(&done);

        let started = Instant::now();
        let mut open = File::create(setup.path().join(file)).expect("truncate");
        open.write_all(cut.as_bytes()).expect("the start");
        tokio::time::sleep(CUT).await;
        open.write_all(rest.as_bytes()).expect("the rest");
        let gap = started.elapsed();
        drop(open);

        let hash = setup.hash();
        serve.in_force(&hash).await;
        done.store(true, Ordering::SeqCst);
        let calls = caller.await.expect("the caller");
        // The log is read in order, so past this line there is no other of
        // this round to come. It is waited for in a round that is dropped,
        // too, whose lines may name the cut file.
        serve
            .logs_after(earlier, "info", &format!("holding {hash}"), |line| {
                line.contains(&hash)
            })
            .await;
        if gap > LONGEST {
            continue;
        }
        rounds += 1;
        let reloads = serve.logged("info").split_off(earlier);
        assert!(
            reloads.iter().all(|l| !l.to_string().contains(&cut_hash)),
            "the cut file was in force: {reloads:#?}"
        );
        for (n, answer) in &calls {
            assert_eq!(refused(answer), Some("denied"), "call {n}: {answer}");
        }
        assert_eq!(setup.received("send"), sent, "sent under half a policy");
        // This round's own: a round that was dropped may hold others.
        let decisions = setup.records(&["decision"]).await.split_off(decided);
        assert!(decisions.len() >= calls.len() && !calls.is_empty());
        assert!(
            decisions
                .iter()
                .all(|(_, _, d)| d["policy_hash"] != cut_hash),
            "a call was decided under the cut file"
        );
    }
    serve.stop().await;
}

/// A2 and the ruling 8208998803: a panic inside a poll (the test stage
/// `reload_panic`) is caught and logged at `error`, `serve` goes on under the
/// policy it had, and a change made after it is put in force and logged as
/// any other.
///
/// The mutant: `catch_unwind` around the poll taken out, which ends the
/// thread: no such line comes, and no later change is ever read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_poll_that_panics_is_logged_and_a_later_change_reloads() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let stage = Stage::new(&setup, "reload_panic");
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    let old = setup.hash();
    stage.put("go");
    stage.held().await;
    // The stage's file is written just before the panic, so the line may
    // come a moment after it.
    serve
        .logs("error", "about the poll that failed", |line| {
            line.contains("poll") && line.contains("reload_panic")
        })
        .await;
    let n = assert_sent(&serve, "after-the-panic").await;
    assert_eq!(setup.decision(n).await["policy_hash"], old);

    let denied = policy(&[&rule("no-send", "svc.send", "deny")]);
    let new = serve.reload(&conf.policy(denied)).await;
    assert_denied(&serve, "after-the-edit", &new).await;
    serve
        .logs("info", "of the reload after the panic", |line| {
            line.contains("reloaded") && line.contains(&old) && line.contains(&new)
        })
        .await;
    serve.stop().await;
}

// --- criteria 3 and 7: one policy per decision, and none lost ---------------------------------

/// Both policies deny `svc.send`, each by a label of its own. The rules of
/// one with the labels of the other would allow it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_many_calls_during_many_reloads_are_each_decided_once_under_one_policy() {
    const CALLERS: usize = 8;
    const RELOADS: usize = 8;

    let setup = Setup::new();
    let by = |name: &str| {
        let when = format!("\"{name}\" in tool.sinks");
        setup.conf(policy(&[
            &label("svc.send", name),
            &rule_when(&format!("no-{name}"), &when, "deny"),
        ]))
    };
    let confs = [by("egress"), by("public")];
    let serve = setup.serve(&confs[0]).await;
    let hashes = [setup.hash_of(&confs[0]), setup.hash_of(&confs[1])];
    assert_ne!(hashes[0], hashes[1]);

    let done = Arc::new(AtomicBool::new(false));
    let callers: Vec<_> = (0..CALLERS).map(|_| serve.sending(&done)).collect();
    for reload in 1..=RELOADS {
        serve.reload(&confs[reload % 2]).await;
    }
    done.store(true, Ordering::SeqCst);
    let mut made = BTreeSet::new();
    for caller in callers {
        for (n, answer) in caller.await.expect("a caller") {
            assert_eq!(refused(&answer), Some("denied"), "call {n}: {answer}");
            made.insert(n);
        }
    }
    serve.stop().await;
    assert_eq!(setup.received("send"), 0, "a call was sent");

    let records = setup.records(&["call", "decision"]).await;
    let mut decided: BTreeMap<(&str, String), Vec<&Value>> = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for (run, kind, data) in &records {
        if kind == "decision" {
            // The gate's count of decisions goes on across the reloads.
            let id = data["decision_id"].as_str().expect("decision_id");
            assert!(ids.insert(id), "two decisions are {id}");
            let key = (run.as_str(), data["sequence"].to_string());
            decided.entry(key).or_default().push(data);
        }
    }
    let mut seen = BTreeSet::new();
    let mut used = BTreeSet::new();
    for (run, kind, data) in &records {
        if kind != "call" || data["tool"] != "svc.send" {
            continue;
        }
        let n = data["arguments"]["n"].as_u64().expect("n");
        assert!(seen.insert(n), "call {n} is recorded twice");
        let key = (run.as_str(), data["sequence"].to_string());
        let decisions = decided.get(&key).map(Vec::as_slice).unwrap_or_default();
        let [decision] = decisions else {
            panic!("call {n} has {} decisions", decisions.len())
        };
        assert_eq!(decision["verdict"], "deny", "{decision}");
        let policy = hashes
            .iter()
            .position(|hash| decision["policy_hash"] == **hash)
            .unwrap_or_else(|| panic!("neither policy decided call {n}: {decision}"));
        let id = ["no-egress", "no-public"][policy];
        assert!(
            decision["rules"]
                .as_array()
                .is_some_and(|r| r.contains(&json!(id))),
            "the hash is one policy's and the rules are the other's: {decision}"
        );
        used.insert(policy);
    }
    assert_eq!(seen, made, "the journal holds each call made, and no other");
    assert_eq!(used.len(), 2, "every call fell under one of the policies");
}

/// Criterion 7: from the end of the write to the first decision with the new
/// hash, under a second (A4), with a small policy and with 200 rules.
#[rstest]
#[case::small(0)]
#[case::two_hundred_rules(200)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_new_policy_decides_within_a_second(#[case] rules: usize) {
    const BOUND: Duration = Duration::from_secs(1);

    let setup = Setup::new();
    let conf = |round: usize| {
        let mut text = policy(&[&rule(&format!("round-{round}"), "svc.send", "deny")]);
        for i in 0..rules {
            let when = format!("has(args.never) && args.never == {i}");
            text.push_str(&rule_when(&format!("filler-{i}"), &when, "deny"));
        }
        setup.conf(text)
    };
    let serve = setup.serve(&conf(0)).await;
    for round in 1..=5 {
        let conf = conf(round);
        let hash = setup.hash_of(&conf);
        setup.save(&conf);
        let written = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_millis();
        // The call's own time is in its decision, so a slow answer or a slow
        // read of the journal does not count.
        let until = Instant::now() + RELOAD_LIMIT;
        let mut calls = Vec::new();
        loop {
            let (n, answer) = serve.call("timed", "svc.ping").await;
            assert_eq!(refused(&answer), None, "{answer}");
            calls.push(n);
            if calls.len() % 10 == 0 && setup.decision(n).await["policy_hash"] == hash {
                break;
            }
            assert!(Instant::now() < until, "round {round} was never applied");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut first = None;
        for n in calls {
            let decided = setup.decision(n).await;
            if decided["policy_hash"] == hash {
                first = decided["at_ms"].as_u64();
                break;
            }
        }
        let first = u128::from(first.expect("the decision's time"));
        assert!(
            first.saturating_sub(written) < BOUND.as_millis(),
            "round {round}: the first decision under the new policy came {} ms after the write",
            first.saturating_sub(written)
        );
    }
    serve.stop().await;
}

// --- criterion 4: a file that is not valid ---------------------------------------------------

/// `serve` keeps the policy in force, logs the error once with the position
/// `callgate check` gives, and applies the next good file (A2: the poll goes
/// on after a failed read).
#[rstest]
#[case::does_not_parse("[[rule]\nid = \"x\"\n")]
#[case::an_unknown_verdict("[[rule]]\nid = \"x\"\nverdict = \"alow\"\n")]
#[case::a_condition_that_does_not_compile(
    "[[rule]]\nid = \"x\"\nwhen = \"args. ==\"\nverdict = \"deny\"\n"
)]
#[case::an_undeclared_label("[[label]]\ntools = [\"svc.send\"]\nadd = [\"nowhere\"]\n")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_file_that_is_not_valid_changes_nothing(
    #[case] broken: &str,
    #[values("callgate.toml", "rules.toml")] file: &str,
) {
    let setup = Setup::new();
    setup.save_as("rules.toml", &rule("other", "svc.refund", "deny"));
    let conf = setup.conf(policy(&[])).including(&["rules.toml"]);
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    assert_sent(&serve, "before").await;

    // The broken text comes after a rule that is good by itself: a file
    // applied by half would deny `svc.send`.
    let half = rule("half", "svc.send", "deny");
    if file == "callgate.toml" {
        setup.save(&conf.policy(policy(&[&half, broken])));
    } else {
        setup.save_as(file, &format!("{half}{broken}"));
    }
    let check = setup.callgate(&["check", "--json"]);
    assert_eq!(check.code, Some(1), "{}", check.stdout);
    let checked: Value = serde_json::from_str(&check.stdout).expect("check --json");
    let error = &checked["errors"][0];
    assert_eq!(error["file"], file, "{checked}");
    let at = u32::try_from(error["line"].as_u64().expect("a line")).expect("a line");
    let is = |line: &str| names_position(line, file, at);
    serve
        .logs("error", &format!("naming {file}:{at}"), is)
        .await;
    let n = assert_sent(&serve, "broken").await;
    assert_eq!(setup.decision(n).await["policy_hash"], old);
    let (_, refund) = serve.call("broken", "svc.refund").await;
    assert_eq!(
        refused(&refund),
        Some("denied"),
        "a rule was lost: {refund}"
    );

    // The next change is tried: the broken file is good again, and denies.
    // It is the only file that changes, so there is no moment between two
    // changes when the error would be a new one.
    if file == "callgate.toml" {
        setup.save(&conf.policy(policy(&[&rule("no-send", "svc.send", "deny")])));
    } else {
        setup.save_as(file, &rule("other", "svc.send", "deny"));
    }
    let new = setup.hash();
    serve.in_force(&new).await;
    assert_denied(&serve, "after", &new).await;
    let named = serve
        .logged("error")
        .iter()
        .filter(|line| is(&line.to_string()))
        .count();
    assert_eq!(named, 1, "the error is logged once for its change");
    serve.stop().await;
}

/// A main file or an included file that is not there: the policy stays, and
/// the file is taken when it comes, with no other change.
#[rstest]
#[case::the_main_file("callgate.toml")]
#[case::an_included_file("rules.toml")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_file_that_is_gone_changes_nothing_until_it_is_back(#[case] file: &str) {
    let setup = Setup::new();
    setup.save_as("rules.toml", &rule("other", "svc.refund", "deny"));
    let conf = setup.conf(policy(&[])).including(&["rules.toml"]);
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    std::fs::remove_file(setup.path().join(file)).expect("remove");
    serve
        .logs("error", &format!("naming {file}"), |line| {
            line.contains(file)
        })
        .await;
    let n = assert_sent(&serve, "gone").await;
    assert_eq!(setup.decision(n).await["policy_hash"], old);
    // Ten polls, so that a line for each would be there to count. A build
    // that logs once passes whatever this wait is.
    tokio::time::sleep(Duration::from_secs(1)).await;

    if file == "callgate.toml" {
        setup.save(&conf.policy(policy(&[&rule("no-send", "svc.send", "deny")])));
    } else {
        setup.save_as(file, &rule("other", "svc.send", "deny"));
    }
    let new = setup.hash();
    serve.in_force(&new).await;
    assert_denied(&serve, "back", &new).await;
    let named = serve
        .logged("error")
        .iter()
        .filter(|line| line.to_string().contains(file))
        .count();
    assert_eq!(named, 1, "the missing file is logged once for its change");
    serve.stop().await;
}

/// A2 and criterion 4: a FIFO, or a directory, where an included file was. A
/// poll must not wait on it, nor read it as an empty file, whose rules would
/// be gone. Each is put there at one moment, so there is no moment without
/// the file.
#[rstest]
#[case::a_fifo("fifo")]
#[case::a_directory("directory")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_include_that_is_no_regular_file_changes_nothing(#[case] what: &str) {
    let setup = Setup::new();
    setup.save_as("rules.toml", &rule("other", "svc.refund", "deny"));
    let conf = setup.conf(policy(&[])).including(&["rules.toml"]);
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    let replace = || {
        if what == "fifo" {
            let new = setup.path().join("fifo");
            mkfifo(&new);
            std::fs::rename(&new, setup.path().join("rules.toml")).expect("rename");
        } else {
            setup.link("notes", "rules.toml");
        }
    };
    let is = |line: &str| line.contains("rules.toml");
    let named = || {
        let lines = serve.logged("error");
        lines.iter().filter(|line| is(&line.to_string())).count()
    };

    replace();
    serve.logs("error", "naming rules.toml", is).await;
    let n = assert_sent(&serve, "replaced").await;
    assert_eq!(setup.decision(n).await["policy_hash"], old);
    let (_, refund) = serve.call("replaced", "svc.refund").await;
    assert_eq!(
        refused(&refund),
        Some("denied"),
        "a rule was lost: {refund}"
    );
    // Ten polls, so that a line for each would be there to count.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(named(), 1, "it is logged once for its change");

    setup.save_as("rules.toml", &rule("other", "svc.send", "deny"));
    let new = setup.hash();
    serve.in_force(&new).await;
    assert_denied(&serve, "back", &new).await;

    // Again, which is a new change; and `serve` ends while it is there.
    let earlier = serve.logged("error").len();
    replace();
    serve
        .logs_after(earlier, "error", "naming rules.toml again", is)
        .await;
    serve.stop().await;
}

/// Q5: a reload leaves no record. Every run in the journal is a call's, with
/// the kinds of record a call had before the first reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_the_journal_holds_no_record_of_a_reload() {
    let setup = Setup::new();
    let conf = |i: usize| setup.conf(policy(&[&rule(&format!("p{i}"), "svc.send", "deny")]));
    let serve = setup.serve(&conf(0)).await;
    let (_, answer) = serve.call("before", "svc.ping").await;
    assert_eq!(refused(&answer), None, "{answer}");
    for i in 1..=3 {
        serve.reload(&conf(i)).await;
    }
    serve.stop().await;

    let records = setup.all_records().await;
    let mut runs: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (run, kind, _) in &records {
        runs.entry(run).or_default().push(kind);
    }
    let (first, _, _) = records.first().expect("a record");
    let before = &runs[first.as_str()];
    assert!(before.contains(&"decision"), "{before:?}");
    assert!(runs.len() > 3, "a call under each policy: {runs:#?}");
    for (run, kinds) in &runs {
        assert_eq!(kinds, before, "run {run}");
    }
}

// --- criterion 5: runs in flight -------------------------------------------------------------

/// A script's later call is decided under the policy in force when it is
/// made. The run goes on, and keeps what it has and what it has read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_running_script_goes_on_under_the_policy_in_force_at_each_call() {
    let setup = Setup::new();
    let labels = label("svc.read", "untrusted") + &label("svc.send", "egress");
    let conf = setup.conf(policy(&[&labels]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let old = setup.hash();
    let mut held = Held::new(&setup, "one");
    let run = serve.script(&format!(
        "print(svc.read(n=9001))\n\
         print(svc.send(n=9002))\n\
         print({held})\n\
         try:\n\
         \x20   print(svc.send(n=9003))\n\
         except PermissionError:\n\
         \x20   print('refused')\n\
         print('to the end')\n",
        held = held.line().trim_end()
    ));
    held.reached().await;
    // The new rule holds only of a run that read untrusted text, which this
    // one did before the reload.
    let when = r#"run.seen("untrusted") && "egress" in tool.sinks"#;
    let tight = conf.policy(policy(&[&labels, &rule_when("no-leak", when, "deny")]));
    let new = serve.reload(&tight).await;
    held.release();
    let answer = run.await.expect("the script");
    serve.stop().await;

    assert_eq!(refused(&answer), None, "{answer}");
    let output = answer["structuredContent"]["output"].as_str();
    assert_eq!(
        output,
        Some("some text\nsent\ngo\nrefused\nto the end\n"),
        "{answer}"
    );
    assert_eq!(setup.received("send"), 1);
    assert_eq!(setup.decision(9001).await["policy_hash"], old);
    assert_eq!(setup.decision(9002).await["policy_hash"], old);
    let third = setup.decision(9003).await;
    assert_eq!(third["policy_hash"], new, "{third}");
    assert_eq!(third["verdict"], "deny", "{third}");
}

/// Criterion 5: what a run has counted carries over a reload. Each script
/// comes to one short of its limit, waits across the reload, and meets the
/// limit after it as if there had been none.
#[rstest]
#[case::its_calls(
    ("limits", "[limits]\ncalls_per_run = 3"),
    "svc.read()\n",
    "svc.read()\nsvc.read()\n",
    Some("limit_exceeded"), ("read", 2)
)]
#[case::its_budget(
    ("budget", "[[budget]]\nid = \"few\"\nscope = \"run\"\ntools = [\"svc.send\"]\nmax_calls = 2"),
    "svc.send()\n",
    "svc.send()\ntry:\n    svc.send()\nexcept PermissionError:\n    print('refused')\n",
    None, ("send", 2)
)]
#[case::its_denials(
    ("limits", "[limits]\ndenials_per_run = 2"),
    "try:\n    svc.refund()\nexcept PermissionError:\n    pass\n",
    "try:\n    svc.refund()\nexcept PermissionError:\n    pass\nsvc.read()\n",
    Some("too_many_denials"), ("read", 0)
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_runs_counts_carry_over_a_reload(
    #[case] limit: (&'static str, &str),
    #[case] first: &str,
    #[case] then: &str,
    #[case] ends: Option<&str>,
    #[case] reached: (&str, usize),
) {
    let setup = Setup::new();
    let no_refund = rule("no-refund", "svc.refund", "deny");
    let conf = setup.conf(policy(&[&no_refund])).with(limit.0, limit.1);
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let mut held = Held::new(&setup, "one");
    let run = serve.script(&format!(
        "{first}{}{then}print('to the end')\n",
        held.line()
    ));
    held.reached().await;
    let more = policy(&[&no_refund, &rule("one-more", "svc.absent", "deny")]);
    serve.reload(&conf.policy(more)).await;
    held.release();
    let answer = run.await.expect("the script");
    serve.stop().await;

    assert_eq!(refused(&answer), ends, "{answer}");
    if ends.is_none() {
        let output = answer["structuredContent"]["output"].as_str();
        assert_eq!(output, Some("refused\nto the end\n"), "{answer}");
    }
    let (tool, times) = reached;
    assert_eq!(setup.received(tool), times, "calls of `{tool}`: {answer}");
}

/// A1: a script that comes after a reload is analysed under the new policy.
/// Refused before it runs, though the policy `serve` started with allows it
/// all; or its plan is asked about, though that policy asks about nothing.
#[rstest]
#[case::a_site_is_denied("deny")]
#[case::a_site_asks("ask")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_script_planned_after_a_reload_is_analysed_under_the_new_policy(
    #[case] verdict: &str,
) {
    let setup = Setup::new();
    let conf = setup.asking("5m", policy(&[]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let new = policy(&[&rule("refunds", "svc.refund", verdict)]);
    let new = serve.reload(&conf.policy(new)).await;
    let run = serve.script("svc.ping(n=9001)\nprint(svc.refund(n=9002))\n");
    if verdict == "ask" {
        let plan = setup.asked("plan").await;
        assert_eq!(setup.decisions(9001).await, Vec::<Value>::new());
        setup.approve(&plan);
    }
    let answer = run.await.expect("the script");
    serve.stop().await;

    let refused_sites = setup.records(&["site_refused"]).await;
    if verdict == "ask" {
        assert!(text(&answer).contains("refunded"), "{answer}");
        assert_eq!(setup.received("refund"), 1);
        let decided = setup.decision(9002).await;
        assert_eq!(decided["policy_hash"], new, "{decided}");
        assert_eq!(decided["allowed_by"], "plan", "{decided}");
        return;
    }
    assert!(refused(&answer).is_some(), "{answer}");
    let [(_, _, site)] = refused_sites.as_slice() else {
        panic!("the plan did not refuse the script: {refused_sites:#?}, {answer}")
    };
    assert_eq!(site["tool"], "svc.refund", "{site}");
    assert_eq!(site["policy_hash"], new, "{site}");
    assert_eq!(setup.received("refund"), 0);
    let ran = setup.decisions(9001).await;
    assert_eq!(ran, Vec::<Value>::new(), "the script ran");
}

/// Criterion 7: a script that calls all through several reloads. The hashes
/// of its decisions change in the order the files did, and never back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_loop_across_reloads_sees_each_policy_in_order() {
    let setup = Setup::new();
    let conf = |i: usize| setup.conf(policy(&[&rule(&format!("p{i}"), "svc.send", "deny")]));
    let serve = setup.serve(&conf(0)).await;
    serve.sandbox().await;
    let go = setup.path().join("notes/go");
    std::fs::write(&go, "go").expect("write");
    let run = serve.script(&format!(
        "calls = 0\n\
         while disk.read(op='read', path='{}') == 'go':\n\
         \x20   svc.ping(script=True)\n\
         \x20   calls += 1\n\
         print('ended', calls > 0)\n",
        go.display()
    ));
    let until = Instant::now() + LIMIT;
    while setup.received("ping") == 0 {
        assert!(Instant::now() < until, "the script never called");
        tokio::time::sleep(PAUSE).await;
    }
    let mut hashes = vec![setup.hash()];
    for i in 1..=4 {
        hashes.push(serve.reload(&conf(i)).await);
        // The script has called under it, too.
        let now = setup.received("ping");
        while setup.received("ping") < now + 3 {
            assert!(!run.is_finished(), "the script ended early");
            tokio::time::sleep(PAUSE).await;
        }
    }
    std::fs::write(&go, "no").expect("write");
    let answer = run.await.expect("the script");
    serve.stop().await;
    assert!(text(&answer).contains("ended True"), "{answer}");

    let records = setup.records(&["call", "decision"]).await;
    let (run, _, _) = records
        .iter()
        .find(|(_, kind, data)| kind == "call" && data["arguments"]["script"] == json!(true))
        .expect("the script's calls");
    let mut decided: Vec<(u64, &str)> = records
        .iter()
        .filter(|(of, kind, _)| of == run && kind == "decision")
        .map(|(_, _, data)| {
            (
                data["sequence"].as_u64().expect("sequence"),
                data["policy_hash"].as_str().expect("policy_hash"),
            )
        })
        .collect();
    decided.sort_by_key(|(sequence, _)| *sequence);
    let mut order: Vec<&str> = decided.into_iter().map(|(_, hash)| hash).collect();
    order.dedup();
    assert_eq!(order, hashes, "each policy once, in the order of the files");
}

/// Section 6 of the note: a call in flight during a reload completes, and
/// its result taints by the labels it was decided with, not by those in
/// force when it comes back.
#[rstest]
#[case::the_label_was_dropped(true)]
#[case::the_label_was_added(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_call_in_flight_completes_with_the_labels_it_was_decided_with(
    #[case] labelled_at_first: bool,
) {
    let setup = Setup::new();
    let conf = |labelled: bool| {
        let wait = if labelled {
            label("held.wait", "untrusted")
        } else {
            String::new()
        };
        let when = r#"conv.seen("untrusted") && "egress" in tool.sinks"#;
        setup.conf(policy(&[
            &wait,
            &label("svc.send", "egress"),
            &rule_when("no-leak", when, "deny"),
        ]))
    };
    let serve = setup.serve(&conf(labelled_at_first)).await;
    let old = setup.hash();
    let mut held = Held::new(&setup, "one");
    let (n, answer) = serve.begin("reader", "held.wait", held.arguments());
    held.reached().await;
    let new = serve.reload(&conf(!labelled_at_first)).await;
    assert_ne!(old, new, "the hash covers the labels (Q3)");
    held.release();
    let answer = answer.await.expect("the call");
    assert_eq!(refused(&answer), None, "{answer}");
    assert_eq!(text(&answer), "go");
    assert_eq!(setup.decision(n).await["policy_hash"], old);

    if labelled_at_first {
        assert_denied(&serve, "reader", &new).await;
    } else {
        assert_sent(&serve, "reader").await;
    }
    serve.stop().await;
}

// --- taint across a reload (8207410162) --------------------------------------------------------

fn no_leak(read: &str) -> String {
    let when = r#"conv.seen("untrusted") && "egress" in tool.sinks"#;
    let read = if read.is_empty() {
        String::new()
    } else {
        label("svc.read", read)
    };
    policy(&[
        &read,
        &label("svc.send", "egress"),
        &rule_when("no-leak", when, "deny"),
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_taint_stays_when_a_reload_drops_the_label() {
    let setup = Setup::new();
    let conf = setup.conf(no_leak("untrusted"));
    let serve = setup.serve(&conf).await;
    serve.call("reader", "svc.read").await;
    let new = serve.reload(&conf.policy(no_leak(""))).await;
    // The label is gone from the tool: a read now gives none.
    serve.call("later", "svc.read").await;
    assert_sent(&serve, "later").await;
    // What was read under it stays tainted.
    assert_denied(&serve, "reader", &new).await;
    serve.stop().await;
}

/// The same for what a run has seen: a script that read under the label is
/// tainted after a reload that dropped it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_runs_own_taint_stays_when_a_reload_drops_the_label() {
    let setup = Setup::new();
    let when = r#"run.seen("untrusted") && "egress" in tool.sinks"#;
    let rules = |read: &str| {
        policy(&[
            read,
            &label("svc.send", "egress"),
            &rule_when("no-leak", when, "deny"),
        ])
    };
    let conf = setup.conf(rules(&label("svc.read", "untrusted")));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let mut held = Held::new(&setup, "one");
    let send = "try:\n    print(svc.send(n=9001))\nexcept PermissionError:\n    print('refused')\n";
    let run = serve.script(&format!("svc.read()\n{}{send}", held.line()));
    held.reached().await;
    let new = serve.reload(&conf.policy(rules(""))).await;
    held.release();
    let answer = run.await.expect("the script");
    // The label is gone from the tool: a run that reads now is not tainted.
    let later = serve
        .script("svc.read()\nprint(svc.send(n=9002))\n")
        .await
        .expect("the script");
    serve.stop().await;

    let output = |answer: &Value| answer["structuredContent"]["output"].clone();
    assert_eq!(output(&answer), "refused\n", "{answer}");
    let decided = setup.decision(9001).await;
    assert_eq!(decided["policy_hash"], new, "{decided}");
    assert_eq!(decided["verdict"], "deny", "{decided}");
    assert_eq!(output(&later), "sent\n", "{later}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_label_a_reload_adds_counts_from_the_next_read() {
    let setup = Setup::new();
    let conf = setup.conf(no_leak(""));
    let serve = setup.serve(&conf).await;
    serve.call("reader", "svc.read").await;
    let new = serve.reload(&conf.policy(no_leak("untrusted"))).await;
    // The read before the reload is not relabelled.
    assert_sent(&serve, "reader").await;
    serve.call("reader", "svc.read").await;
    assert_denied(&serve, "reader", &new).await;
    serve.stop().await;
}

// --- criterion 6: approvals and grants ---------------------------------------------------------

/// Asserts that the last decision on call `n` is by `hash`, on a request
/// that was asked under `asked`.
async fn assert_names_both(setup: &Setup, n: u64, verdict: &str, hash: &str, asked: &str) {
    let decisions = setup.decisions(n).await;
    let last = decisions.last().expect("a decision");
    assert_eq!(last["verdict"], verdict, "{decisions:#?}");
    assert_eq!(last["policy_hash"], hash, "{decisions:#?}");
    assert_eq!(last["asked_policy_hash"], asked, "{decisions:#?}");
}

/// A call asked about under the old policy and approved under the new one is
/// decided again before it is sent.
#[rstest]
#[case::denied_now("deny", false)]
#[case::asked_about_still("ask", true)]
#[case::allowed_now("allow", true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_approval_after_a_reload_is_decided_again(
    #[case] now: &str,
    #[case] sent: bool,
    #[values("direct", "script")] how: &str,
) {
    let setup = Setup::new();
    let conf = setup.asking("5m", policy(&[&rule("refunds", "svc.refund", "ask")]));
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    let (n, answer) = if how == "direct" {
        serve.begin("asking", "svc.refund", json!({}))
    } else {
        serve.sandbox().await;
        // Through an alias, which the plan cannot follow, so the call asks
        // when it is made.
        let n = 9001;
        let code = format!(
            "refund = svc.refund\n\
             try:\n\
             \x20   print(refund(n={n}))\n\
             except PermissionError:\n\
             \x20   print('refused')\n"
        );
        (n, serve.script(&code))
    };
    let id = setup.asked("call").await;
    // The rule's id is the same, and one more rule moves the hash.
    let new = policy(&[
        &rule("refunds", "svc.refund", now),
        &rule("no-send", "svc.send", "deny"),
    ]);
    let new = serve.reload(&conf.policy(new)).await;
    setup.approve(&id);
    let answer = answer.await.expect("the call");
    serve.stop().await;

    assert_eq!(setup.received("refund"), usize::from(sent), "{answer}");
    match (how, sent) {
        ("direct", false) => assert_eq!(refused(&answer), Some("denied"), "{answer}"),
        (_, false) => assert!(text(&answer).contains("refused"), "{answer}"),
        (_, true) => assert!(text(&answer).contains("refunded"), "{answer}"),
    }
    if now == "allow" {
        let last = setup.decision(n).await;
        assert_eq!(last["policy_hash"], new, "{last}");
        assert_eq!(last["verdict"], "allow", "{last}");
    } else {
        let verdict = if sent { "allow" } else { "deny" };
        assert_names_both(&setup, n, verdict, &new, &old).await;
    }
    // The answer is journaled as it was given, whatever came of it.
    let approvals = setup.records(&["approval"]).await;
    assert!(
        approvals
            .iter()
            .any(|(_, _, a)| a["approval_id"] == json!(id) && a["response"] == "approved"),
        "{approvals:#?}"
    );
}

/// Starts a `svc.refund` that is asked about alone, not in a plan: the
/// number it carries, and the answer to come. A script reaches the tool
/// through an alias, which the plan cannot follow.
async fn begin_refund(serve: &Serve<'_>, how: &str) -> (u64, JoinHandle<Value>) {
    if how == "direct" {
        return serve.begin("asking", "svc.refund", json!({}));
    }
    serve.sandbox().await;
    let n = 9001;
    let code = format!(
        "refund = svc.refund\n\
         try:\n\
         \x20   print(refund(n={n}))\n\
         except PermissionError:\n\
         \x20   print('refused')\n"
    );
    (n, serve.script(&code))
}

/// A person's "no", and a request nobody answered, hold after a reload to a
/// policy that allows the call: deciding again never turns either into a
/// call that is sent.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_refusal_after_a_reload_that_allows_the_call_holds(
    #[values("denied", "expired")] end: &str,
    #[values("direct", "script")] how: &str,
) {
    let setup = Setup::new();
    let mut conf = setup.asking("5m", policy(&[&rule("refunds", "svc.refund", "ask")]));
    if end == "expired" {
        let short = conf.sections["approvals"].replace("\"10m\"", "\"15s\"");
        conf = conf.with("approvals", &short);
    }
    let serve = setup.serve(&conf).await;
    let (n, answer) = begin_refund(&serve, how).await;
    let id = setup.asked("call").await;
    let allowing = policy(&[&rule("refunds", "svc.refund", "allow")]);
    serve.reload(&conf.policy(allowing)).await;
    // It still waits, so it ends under the new policy.
    assert_eq!(setup.asked("call").await, id);
    if end == "denied" {
        let denied = setup.callgate(&["approvals", "deny", &id]);
        assert_eq!(denied.code, Some(0), "{}", denied.stderr);
    }
    let answer = answer.await.expect("the call");
    serve.stop().await;

    let code = format!("approval_{end}");
    assert_eq!(setup.received("refund"), 0, "it was sent: {answer}");
    if how == "direct" {
        assert_eq!(refused(&answer), Some(code.as_str()), "{answer}");
    } else {
        assert!(text(&answer).contains("refused"), "{answer}");
    }
    let decisions = setup.decisions(n).await;
    let last = decisions.last().expect("a decision");
    assert_eq!(last["verdict"], "deny", "{decisions:#?}");
    assert_eq!(last["code"], code, "{decisions:#?}");
}

/// 8208437923: an answer given under another policy counts only if every
/// rule that asks now was shown with the request. A rule that was not shown
/// is a new reason, and the call asks again.
#[rstest]
#[case::the_same_rule(&[("refunds", "svc.refund")], &[("refunds", "svc.refund")], true)]
#[case::one_of_the_rules_shown(
    &[("refunds", "svc.refund"), ("second", "svc.refund")],
    &[("refunds", "svc.refund")],
    true
)]
#[case::a_new_rule_about_another_tool(
    &[("refunds", "svc.refund")],
    &[("refunds", "svc.refund"), ("second", "svc.read")],
    true
)]
#[case::a_rule_not_shown_too(
    &[("refunds", "svc.refund")],
    &[("refunds", "svc.refund"), ("second", "svc.refund")],
    false
)]
#[case::a_rule_not_shown_alone(
    &[("refunds", "svc.refund")],
    &[("second", "svc.refund")],
    false
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_approval_counts_only_for_the_rules_it_was_shown_with(
    #[case] shown: &[(&str, &str)],
    #[case] now: &[(&str, &str)],
    #[case] counts: bool,
    #[values("direct", "script")] how: &str,
) {
    let setup = Setup::new();
    let asks = |rules: &[(&str, &str)]| -> String {
        rules
            .iter()
            .map(|(id, tool)| rule(id, tool, "ask"))
            .collect()
    };
    let conf = setup.asking("5m", policy(&[&asks(shown)]));
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    let (n, answer) = begin_refund(&serve, how).await;
    let first = setup.asked("call").await;
    // One more rule moves the hash where the asking rules are the same.
    let new = policy(&[&asks(now), &rule("no-send", "svc.send", "deny")]);
    let new = serve.reload(&conf.policy(new)).await;
    setup.approve(&first);

    if !counts {
        let second = setup.asked("call").await;
        assert_ne!(second, first, "the call did not ask again");
        assert_eq!(setup.received("refund"), 0, "sent on an answer to less");
        assert_names_both(&setup, n, "ask", &new, &old).await;
        setup.approve(&second);
    }
    let answer = answer.await.expect("the call");
    serve.stop().await;
    assert!(text(&answer).contains("refunded"), "{answer}");
    assert_eq!(setup.received("refund"), 1);
    if counts {
        assert_names_both(&setup, n, "allow", &new, &old).await;
    }
    let approvals = setup.records(&["approval"]).await;
    let answered = |id: &str| {
        let of = |(_, _, a): &&(String, String, Value)| a["approval_id"] == id;
        approvals.iter().filter(of).count()
    };
    assert_eq!(answered(&first), 1, "{approvals:#?}");
    assert_eq!(
        approvals.len(),
        if counts { 1 } else { 2 },
        "{approvals:#?}"
    );
    assert!(
        approvals
            .iter()
            .all(|(_, _, a)| a["response"] == "approved"),
        "{approvals:#?}"
    );
}

/// 8208998803: a reload between a decision and its request (the test stage
/// `ask_requesting`). The person is shown what the gate decided: that
/// decision's rules, and the hash of its policy. Their approval is then
/// decided again under the policy in force, whose second rule was not shown,
/// so the call asks again.
///
/// The mutant: the request made with the hash in force when it is made, which
/// puts the new policy's name on the old policy's rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_reload_before_the_request_shows_the_decision_that_asked() {
    let setup = Setup::new();
    let refunds = rule("refunds", "svc.refund", "ask");
    let conf = setup.asking("5m", policy(&[&refunds]));
    let stage = Stage::new(&setup, "ask_requesting");
    let serve = setup.serve_with(&conf, &[stage.env()]).await;
    let old = setup.hash();
    let (n, answer) = serve.begin("asking", "svc.refund", json!({}));
    stage.held().await;
    assert_eq!(setup.pending(), Vec::<Value>::new(), "its request is made");
    let new = policy(&[&refunds, &rule("second", "svc.refund", "ask")]);
    let new = serve.reload(&conf.policy(new)).await;
    stage.put("release");

    let first = setup.asked("call").await;
    let shown = setup.shown(&first).await;
    assert_eq!(shown["asking"], json!(["refunds"]), "{shown}");
    assert_eq!(shown["policy_hash"], old, "{shown}");
    setup.approve(&first);

    let second = setup.asked("call").await;
    assert_ne!(second, first, "the call did not ask again");
    assert_eq!(setup.received("refund"), 0, "sent on an answer to less");
    assert_names_both(&setup, n, "ask", &new, &old).await;
    let shown = setup.shown(&second).await;
    assert_eq!(shown["asking"], json!(["refunds", "second"]), "{shown}");
    assert_eq!(shown["policy_hash"], new, "{shown}");
    setup.approve(&second);
    let answer = answer.await.expect("the call");
    serve.stop().await;
    assert!(text(&answer).contains("refunded"), "{answer}");
    assert_eq!(setup.received("refund"), 1);
}

/// 8208437923 for a batch (finding 8 of the read 8233240177): two calls of
/// one `gather` ask together, a reload adds a second asking rule for one of
/// them, and both are approved. The call whose rules were all shown is sent
/// once. The other asks again, and is sent once after that approval. Live,
/// and stored and resumed; the call that asks again first in the batch, and
/// second.
///
/// The mutants: live, an approval counted whatever rules ask now; stored, the
/// rules that ask at the resume taken as the rules shown.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_batch_across_a_reload_asks_again_only_about_a_new_rule(
    #[values("live", "stored")] how: &str,
    #[values("first", "second")] again: &str,
) {
    const REFUND: u64 = 9001;
    const SEND: u64 = 9002;

    let setup = Setup::new();
    let asks = [
        rule("refunds", "svc.refund", "ask"),
        rule("sends", "svc.send", "ask"),
    ]
    .concat();
    let short_wait = if how == "live" { "5m" } else { "0s" };
    let conf = setup.asking(short_wait, policy(&[&asks]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let old = setup.hash();
    let (refund, send) = (format!("refund(n={REFUND})"), format!("send(n={SEND})"));
    let together = if again == "first" {
        format!("{send}, {refund}")
    } else {
        format!("{refund}, {send}")
    };
    // Through aliases, which the plan cannot follow, so the calls ask when
    // they are made.
    let mut run = serve.script(&format!(
        "import asyncio\n\
         refund = svc.refund\n\
         send = svc.send\n\
         print(await asyncio.gather({together}))\n"
    ));
    let mut stored = None;
    if how == "stored" {
        stored = Some(run_waiting(&run.await.expect("the script")));
        run = tokio::spawn(async { Value::Null });
    }
    let first = setup.asked_by_tool(2).await;
    let new = policy(&[&asks, &rule("second", "svc.send", "ask")]);
    let new = serve.reload(&conf.policy(new)).await;
    for id in first.values() {
        setup.approve(id);
    }
    if let Some(run_id) = &stored {
        let waiting = resume(&serve, "script", run_id).await;
        assert_eq!(&run_waiting(&waiting), run_id, "{waiting}");
    }

    let second = setup.asked("call").await;
    assert!(
        first.values().all(|id| *id != second),
        "no call asked again: {second} of {first:?}"
    );
    let shown = setup.shown(&second).await;
    assert_eq!(shown["asking"], json!(["second", "sends"]), "{shown}");
    assert_eq!(shown["policy_hash"], new, "{shown}");
    assert_eq!(setup.received("send"), 0, "sent on an answer to less");
    assert_names_both(&setup, SEND, "ask", &new, &old).await;
    setup.approve(&second);
    let answer = match &stored {
        Some(run_id) => resume(&serve, "script", run_id).await,
        None => run.await.expect("the script"),
    };
    serve.stop().await;

    let answer = answer.to_string();
    assert!(
        answer.contains("refunded") && answer.contains("sent"),
        "{answer}"
    );
    assert_eq!(setup.received("refund"), 1, "{answer}");
    assert_eq!(setup.received("send"), 1, "{answer}");
    assert_names_both(&setup, REFUND, "allow", &new, &old).await;
    let last = setup.decision(SEND).await;
    assert_eq!(last["verdict"], "allow", "{last}");
    assert_eq!(last["policy_hash"], new, "{last}");
    // Each of the three answers is journaled once.
    let mut answered: Vec<String> = setup
        .records(&["approval"])
        .await
        .iter()
        .map(|(_, _, a)| {
            assert_eq!(a["response"], "approved", "{a}");
            a["approval_id"].as_str().expect("an id").to_owned()
        })
        .collect();
    let mut asked: Vec<String> = first.into_values().chain([second]).collect();
    answered.sort();
    asked.sort();
    assert_eq!(answered, asked);
}

/// The same for a site of an approved plan (gate.md, "What approving
/// binds"): asked about by a rule the plan did not show, its call asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_an_approved_plan_does_not_answer_a_rule_it_did_not_show() {
    let setup = Setup::new();
    let refunds = rule("refunds", "svc.refund", "ask");
    let conf = setup.asking("5m", policy(&[&refunds]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let old = setup.hash();
    let mut held = Held::new(&setup, "one");
    let run = serve.script(&format!("{}print(svc.refund(n=9001))\n", held.line()));
    let plan = setup.asked("plan").await;
    setup.approve(&plan);
    held.reached().await;
    let new = policy(&[&refunds, &rule("second", "svc.refund", "ask")]);
    let new = serve.reload(&conf.policy(new)).await;
    held.release();

    let id = setup.asked("call").await;
    assert_eq!(setup.received("refund"), 0, "the plan answered for more");
    assert_names_both(&setup, 9001, "ask", &new, &old).await;
    let asked = setup.decision(9001).await;
    assert_eq!(
        asked["plan"],
        json!({"approval_id": plan, "state": "rules"}),
        "{asked}"
    );
    setup.approve(&id);
    let answer = run.await.expect("the script");
    serve.stop().await;
    assert!(text(&answer).contains("refunded"), "{answer}");
    assert_eq!(setup.received("refund"), 1);
}

/// A plan approved under the old policy: each site is decided when its call
/// is made, under the policy in force then.
#[rstest]
#[case::denied_now("deny")]
#[case::asked_about_still("ask")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_site_of_an_approved_plan_is_decided_under_the_policy_in_force(
    #[case] now: &str,
) {
    let setup = Setup::new();
    let conf = setup.asking("5m", policy(&[&rule("refunds", "svc.refund", "ask")]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let old = setup.hash();
    let mut held = Held::new(&setup, "one");
    let run = serve.script(&format!(
        "{}try:\n\
         \x20   print(svc.refund(n=9001))\n\
         except PermissionError:\n\
         \x20   print('refused')\n",
        held.line()
    ));
    let plan = setup.asked("plan").await;
    setup.approve(&plan);
    held.reached().await;
    let new = policy(&[
        &rule("refunds", "svc.refund", now),
        &rule("no-send", "svc.send", "deny"),
    ]);
    let new = serve.reload(&conf.policy(new)).await;
    held.release();
    let answer = run.await.expect("the script");
    serve.stop().await;

    if now == "deny" {
        assert!(text(&answer).contains("refused"), "{answer}");
        assert_eq!(
            setup.received("refund"),
            0,
            "an approved plan outlived a deny"
        );
        assert_names_both(&setup, 9001, "deny", &new, &old).await;
    } else {
        assert!(text(&answer).contains("refunded"), "{answer}");
        assert_eq!(setup.received("refund"), 1);
        assert_names_both(&setup, 9001, "allow", &new, &old).await;
    }
}

/// A3: an answer given under another policy than its question makes no
/// grant. It approves its one call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_grant_answered_after_a_reload_covers_no_later_call() {
    let setup = Setup::new();
    let conf = setup.asking("5m", policy(&[&rule("refunds", "svc.refund", "ask")]));
    let serve = setup.serve(&conf).await;
    let (_, answer) = serve.begin("asking", "svc.refund", json!({}));
    let id = setup.asked("call").await;
    let new = policy(&[
        &rule("refunds", "svc.refund", "ask"),
        &rule("no-send", "svc.send", "deny"),
    ]);
    serve.reload(&conf.policy(new)).await;
    setup.grant(&id).await;
    let answer = answer.await.expect("the call");
    assert_eq!(refused(&answer), None, "{answer}");
    assert_eq!(setup.received("refund"), 1);
    assert_eq!(setup.grants(), Vec::<Value>::new(), "it made a grant");

    let (_, next) = serve.begin("asking", "svc.refund", json!({}));
    setup.asked("call").await;
    assert_eq!(
        setup.received("refund"),
        1,
        "the next call was not asked about"
    );
    next.abort();
}

/// A3 for a plan's item: approved with a grant after a reload, the plan
/// answers its own site, and no grant is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_plans_grant_answered_after_a_reload_covers_no_later_call() {
    let setup = Setup::new();
    let refunds = rule("refunds", "svc.refund", "ask");
    let conf = setup.asking("5m", policy(&[&refunds]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let run = serve.script("print(svc.refund(n=9001))\n");
    let plan = setup.asked("plan").await;
    let new = policy(&[&refunds, &rule("no-send", "svc.send", "deny")]);
    serve.reload(&conf.policy(new)).await;
    setup.grant(&plan).await;
    let answer = run.await.expect("the script");
    assert_eq!(refused(&answer), None, "{answer}");
    assert_eq!(setup.received("refund"), 1, "{answer}");
    assert_eq!(setup.grants(), Vec::<Value>::new(), "it made a grant");

    // The conversation the grant would have been for.
    let (_, next) = serve.begin("script", "svc.refund", json!({}));
    setup.asked("call").await;
    assert_eq!(
        setup.received("refund"),
        1,
        "the next call was not asked about"
    );
    next.abort();
}

/// A live grant for the conversation `asking`, on `svc.refund`, any
/// arguments.
async fn with_a_grant(setup: &Setup, serve: &Serve<'_>) {
    let (_, answer) = serve.begin("asking", "svc.refund", json!({}));
    let id = setup.asked("call").await;
    setup.grant(&id).await;
    let answer = answer.await.expect("the call");
    assert_eq!(refused(&answer), None, "{answer}");
    let (_, answer) = serve.call("asking", "svc.refund").await;
    assert_eq!(refused(&answer), None, "the grant is live: {answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_live_grant_never_carries_a_call_the_new_policy_denies() {
    let setup = Setup::new();
    let conf = setup.asking("5m", policy(&[&rule("refunds", "svc.refund", "ask")]));
    let serve = setup.serve(&conf).await;
    with_a_grant(&setup, &serve).await;
    let sent = setup.received("refund");

    let new = policy(&[&rule("refunds", "svc.refund", "deny")]);
    let new = serve.reload(&conf.policy(new)).await;
    let (n, answer) = serve.call("asking", "svc.refund").await;
    assert_eq!(refused(&answer), Some("denied"), "{answer}");
    assert_eq!(setup.received("refund"), sent);
    assert_eq!(setup.decision(n).await["policy_hash"], new);
    serve.stop().await;
}

/// Grants follow the hash (A5): away from it the grant answers nothing, and
/// with the same policy back, in a file whose comments and order differ, it
/// answers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_grant_answers_only_under_the_hash_it_was_made_under() {
    let setup = Setup::new();
    let asks = rule("refunds", "svc.refund", "ask");
    let no_send = rule("no-send", "svc.send", "deny");
    let conf = setup.asking("5m", policy(&[&asks, &no_send]));
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    with_a_grant(&setup, &serve).await;
    let sent = setup.received("refund");

    // Only a label changes, on a tool the grant is not about (Q3).
    let labelled = policy(&[&asks, &no_send, &label("svc.read", "private")]);
    serve.reload(&conf.policy(labelled)).await;
    let (_, asked) = serve.begin("asking", "svc.refund", json!({}));
    let id = setup.asked("call").await;
    assert_eq!(
        setup.received("refund"),
        sent,
        "the old grant carried a call"
    );
    let denied = setup.callgate(&["approvals", "deny", &id]);
    assert_eq!(denied.code, Some(0), "{}", denied.stderr);
    asked.await.expect("the call");

    let same = policy(&[
        "# the same rules\n",
        &no_send,
        "\n\n# in another order\n",
        &asks,
    ]);
    let back = serve.reload(&conf.policy(same)).await;
    assert_eq!(back, old, "comments and order are not in the hash");
    let (n, answer) = serve.call("asking", "svc.refund").await;
    assert_eq!(refused(&answer), None, "{answer}");
    assert_eq!(setup.decision(n).await["allowed_by"], "grant");
    serve.stop().await;
}

/// A stored run resumed after a reload, in the same `serve` or in the next:
/// a call it made is served from its record and not sent again, though the
/// new policy denies it, and its waiting call is decided under the new one.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_stored_run_resumes_under_the_policy_in_force(
    #[values("same serve", "next serve")] which: &str,
) {
    let setup = Setup::new();
    let conf = setup.asking("0s", policy(&[&rule("refunds", "svc.refund", "ask")]));
    let mut serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let old = setup.hash();
    let code = "refund = svc.refund\n\
                print(svc.read(n=9001))\n\
                try:\n\
                \x20   print(refund(n=9002))\n\
                except PermissionError:\n\
                \x20   print('refused')\n";
    let waiting = serve.script(code).await.expect("the script");
    assert_eq!(refused(&waiting), Some("approval_pending"), "{waiting}");
    let details = &waiting["structuredContent"]["details"];
    let run_id = details["run_id"].as_str().expect("run_id").to_owned();
    let id = setup.asked("call").await;

    let new = conf.policy(policy(&[
        &rule("refunds", "svc.refund", "deny"),
        &rule("no-read", "svc.read", "deny"),
    ]));
    if which == "same serve" {
        serve.reload(&new).await;
    } else {
        serve.stop().await;
        setup.save(&new);
        serve = setup.start().await;
        serve.sandbox().await;
    }
    let new = setup.hash();
    setup.approve(&id);
    let resume = json!({"run_id": run_id});
    let answer = spawn(&serve.client, "script", "resume_run", resume)
        .await
        .expect("resume_run");
    serve.stop().await;

    let output = answer["structuredContent"]["output"].as_str();
    assert_eq!(output, Some("some text\nrefused\n"), "{answer}");
    assert_eq!(setup.received("read"), 1, "a recorded call was sent again");
    assert_eq!(setup.received("refund"), 0, "an approval outlived a deny");
    assert_eq!(setup.decision(9001).await["policy_hash"], old);
    assert_names_both(&setup, 9002, "deny", &new, &old).await;
}

/// The same for a stored call that is resumed (finding 8 of the read
/// 8233240177): its request's answer counts for the rules that request
/// showed, and for no other. A reload that only moves the hash sends it on
/// that answer; one whose new rule asks about it makes it ask again.
///
/// The mutant: the rules that ask at the resume taken as the rules shown.
#[rstest]
#[case::a_rule_about_another_tool("svc.read", true)]
#[case::a_rule_not_shown("svc.refund", false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_resumed_calls_approval_counts_only_for_the_rules_its_request_showed(
    #[case] tool: &str,
    #[case] counts: bool,
    #[values("direct", "script")] how: &str,
) {
    let setup = Setup::new();
    let refunds = rule("refunds", "svc.refund", "ask");
    let conf = setup.asking("0s", policy(&[&refunds]));
    let serve = setup.serve(&conf).await;
    let old = setup.hash();
    let conversation = if how == "direct" { "asking" } else { "script" };
    let (n, waiting) = begin_refund(&serve, how).await;
    let run_id = run_waiting(&waiting.await.expect("the call"));
    let first = setup.asked("call").await;
    let new = policy(&[&refunds, &rule("second", tool, "ask")]);
    let new = serve.reload(&conf.policy(new)).await;
    setup.approve(&first);

    let mut answer = resume(&serve, conversation, &run_id).await;
    if !counts {
        assert_eq!(run_waiting(&answer), run_id, "{answer}");
        let second = setup.asked("call").await;
        assert_ne!(second, first, "the call did not ask again");
        assert_eq!(setup.received("refund"), 0, "sent on an answer to less");
        assert_names_both(&setup, n, "ask", &new, &old).await;
        let shown = setup.shown(&second).await;
        assert_eq!(shown["asking"], json!(["refunds", "second"]), "{shown}");
        assert_eq!(shown["policy_hash"], new, "{shown}");
        setup.approve(&second);
        answer = resume(&serve, conversation, &run_id).await;
    }
    serve.stop().await;
    assert!(answer.to_string().contains("refunded"), "{answer}");
    assert_eq!(setup.received("refund"), 1);
    if counts {
        assert_names_both(&setup, n, "allow", &new, &old).await;
    }
    let approvals = setup.records(&["approval"]).await;
    assert_eq!(
        approvals.len(),
        if counts { 1 } else { 2 },
        "{approvals:#?}"
    );
}

/// A stored plan, approved and resumed after a reload that changed one of its
/// verdicts, runs nothing. `app_001_a_plan_wait_whose_plan_changed_runs_nothing`
/// holds it across a restart.
#[rstest]
#[case::a_site_asks_that_did_not("svc.read", "ask")]
#[case::a_site_is_denied_that_was_allowed("svc.read", "deny")]
#[case::the_site_that_asked_is_denied("svc.refund", "deny")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_stored_plan_a_reload_changed_runs_nothing(
    #[case] tool: &str,
    #[case] now: &str,
) {
    let setup = Setup::new();
    let refunds = rule("refunds", "svc.refund", "ask");
    let conf = setup.asking("0s", policy(&[&refunds]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let code = "print(svc.read(n=9001))\nprint(svc.refund(n=9002))\n";
    let waiting = serve.script(code).await.expect("the script");
    assert_eq!(refused(&waiting), Some("approval_pending"), "{waiting}");
    let run_id = waiting["structuredContent"]["details"]["run_id"].clone();
    let plan = setup.asked("plan").await;

    let new = policy(&[&refunds, &rule("changed", tool, now)]);
    serve.reload(&conf.policy(new)).await;
    setup.approve(&plan);
    let resume = json!({"run_id": run_id});
    let answer = spawn(&serve.client, "script", "resume_run", resume)
        .await
        .expect("resume_run");
    serve.stop().await;
    assert_eq!(refused(&answer), Some("invalid_answer"), "{answer}");
    assert_eq!(setup.received("read"), 0, "the script ran");
    assert_eq!(setup.received("refund"), 0, "the script ran");
}

/// Q4 (a): with a channel, results are recorded whatever the policy says. A
/// run that began when nothing could ask is stored and resumed once a reload
/// asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_run_begun_before_any_rule_asked_resumes_with_its_results() {
    let setup = Setup::new();
    let conf = setup.asking("0s", policy(&[]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let mut held = Held::new(&setup, "one");
    let run = serve.script(&format!(
        "print(svc.read(n=9001))\n{}print(svc.refund(n=9002))\n",
        held.line()
    ));
    held.reached().await;
    serve
        .reload(&conf.policy(policy(&[&rule("refunds", "svc.refund", "ask")])))
        .await;
    held.release();
    let waiting = run.await.expect("the script");
    assert_eq!(refused(&waiting), Some("approval_pending"), "{waiting}");
    let run_id = waiting["structuredContent"]["details"]["run_id"].clone();
    let id = setup.asked("call").await;
    setup.approve(&id);
    let resume = json!({"run_id": run_id});
    let answer = spawn(&serve.client, "script", "resume_run", resume)
        .await
        .expect("resume_run");
    serve.stop().await;
    let output = answer["structuredContent"]["output"].as_str();
    assert_eq!(output, Some("some text\nrefunded\n"), "{answer}");
    assert_eq!(setup.received("read"), 1, "a recorded call was sent again");
    assert_eq!(setup.received("refund"), 1);
}

/// Section 8 of the note: a reload to a policy that asks, with no channel to
/// ask on, gives the warning `check` gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_reload_that_asks_with_no_channel_warns() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let serve = setup.serve(&conf).await;
    serve
        .reload(&conf.policy(policy(&[&rule("refunds", "svc.refund", "ask")])))
        .await;
    serve
        .logs("warn", "about the missing channel", |line| {
            line.contains("ask") && line.contains("channel")
        })
        .await;
    let (_, answer) = serve.call("asking", "svc.refund").await;
    assert_eq!(refused(&answer), Some("approval_unavailable"), "{answer}");
    serve.stop().await;
}

// --- criterion 8: an agent cannot use it -------------------------------------------------------

/// A write to `file` in the project is refused, by a direct call and from a
/// script, and leaves it as it was.
async fn assert_protected(serve: &Serve<'_>, file: &Path, when: &str) {
    let was = std::fs::read(file).ok();
    let when = format!("{when}, {}", file.display());
    let arguments = json!({"path": file, "content": BASE.replace("base", "agents-own")});
    let (_, answer) = serve.begin("agent", "disk.write_file", arguments);
    let answer = answer.await.expect("the call");
    assert_eq!(refused(&answer), Some("protected_path"), "{when}: {answer}");
    // The path is put together at run time, so the plan cannot refuse the
    // script before it runs.
    let answer = serve
        .script(&format!(
            "path = '/'.join(['{}', '{}'])\n\
             try:\n\
             \x20   disk.write_file(path=path, content='x')\n\
             \x20   print('written')\n\
             except PermissionError as e:\n\
             \x20   print('refused', e)\n",
            file.parent().expect("its directory").display(),
            file.file_name().expect("its name").display()
        ))
        .await
        .expect("the script");
    assert!(text(&answer).contains("refused"), "{when}: {answer}");
    assert_eq!(std::fs::read(file).ok(), was, "{when}: it was written");
}

/// A file that an edit of `include` names is protected from then on, before
/// it exists too, and stays so when the line is gone. The paths of the
/// files `serve` started with are `protected_paths.rs`'s rows: `an included
/// file` and `gat_002_protected_paths_are_refused_on_every_path_in_every_spelling`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_009_a_file_a_reload_includes_cannot_be_written_by_an_agent() {
    let setup = Setup::new();
    let conf = setup.conf(policy(&[]));
    let serve = setup.serve(&conf).await;
    serve.sandbox().await;
    let late = setup.path().join("late.toml");
    // Named by the main file, and not there: the edit is refused, the path
    // is protected.
    let including = conf.including(&["late.toml"]);
    setup.save(&including);
    serve
        .logs("error", "naming late.toml", |line| {
            line.contains("late.toml")
        })
        .await;
    assert_protected(&serve, &late, "named and missing").await;

    setup.save_as("late.toml", &rule("no-send", "svc.send", "deny"));
    let hash = setup.hash();
    serve.in_force(&hash).await;
    assert_denied(&serve, "included", &hash).await;
    assert_protected(&serve, &late, "included").await;

    // Out of the list, while `serve` runs: protected still. A rule more
    // moves the hash, so the reload is seen.
    serve
        .reload(&conf.policy(policy(&[&rule("no-refund", "svc.refund", "deny")])))
        .await;
    assert_sent(&serve, "left-out").await;
    assert_protected(&serve, &late, "left out").await;
    serve.stop().await;
}

// --- Q3: what the hash covers ------------------------------------------------------------------

/// A config whose policy sections are `policy`, for `policy explain` alone.
fn hashed(policy: &str) -> String {
    let server = "[server.svc]\ncommand = \"true\"\n";
    hash_of_text(&format!("version = 1\n{server}{policy}"))
}

/// Comments, white space and an order that means nothing keep the hash.
#[test]
fn gat_009_the_hash_does_not_change_with_comments_white_space_or_order() {
    let kinds = "[label_kinds]\nsources = [\"finance\", \"medical\"]\n";
    let (one, two) = (
        rule("one", "svc.send", "deny"),
        rule("two", "svc.read", "allow"),
    );
    let read = "[[label]]\ntools = [\"svc.read\"]\nadd = [\"untrusted\", \"finance\"]\n";
    let send = label("svc.send", "egress");
    let plain = hashed(&[kinds, &one, &two, read, &send].concat());
    let other = hashed(
        &[
            "# first\n\n",
            &send,
            "[[label]]\nadd = [ \"finance\",\n  \"untrusted\" ]   # both\ntools = [\"svc.read\"]\n",
            &two,
            &one,
            "[label_kinds]\nsources = [\"medical\", \"finance\"]\n",
        ]
        .concat(),
    );
    assert_eq!(plain, other);
}

/// Each change of meaning changes the hash.
#[rstest]
#[case::a_rule(
    &rule("one", "svc.send", "deny"),
    &rule("one", "svc.send", "ask")
)]
#[case::a_budget(
    "[[budget]]\nid = \"b\"\nscope = \"run\"\nmax_calls = 1\n",
    "[[budget]]\nid = \"b\"\nscope = \"run\"\nmax_calls = 2\n"
)]
#[case::what_a_label_adds(&label("svc.send", "egress"), &label("svc.send", "public"))]
#[case::the_tools_a_label_is_on(&label("svc.send", "egress"), &label("svc.read", "egress"))]
#[case::a_labels_condition(
    "[[label]]\ntools = [\"svc.send\"]\nadd = [\"egress\"]\nwhen = \"has(args.a)\"\n",
    "[[label]]\ntools = [\"svc.send\"]\nadd = [\"egress\"]\nwhen = \"has(args.b)\"\n"
)]
#[case::a_condition_or_none(
    &label("svc.send", "egress"),
    "[[label]]\ntools = [\"svc.send\"]\nadd = [\"egress\"]\nwhen = \"true\"\n"
)]
#[case::an_entry_that_adds_nothing("", NO_LABELS)]
#[case::a_kind(
    "[label_kinds]\nsources = [\"finance\"]\n",
    "[label_kinds]\nsinks = [\"finance\"]\n"
)]
// A config that gains its first of each (8207798039).
#[case::the_first_label("", &label("svc.send", "egress"))]
#[case::the_first_kind("", "[label_kinds]\nsources = [\"finance\"]\n")]
#[case::the_first_trusted_server(
    "",
    "[server.trusted]\ncommand = \"true\"\ntrust_annotations = true\n"
)]
#[case::which_server_is_trusted(
    "[server.a]\ncommand = \"true\"\ntrust_annotations = true\n[server.b]\ncommand = \"true\"\n",
    "[server.a]\ncommand = \"true\"\n[server.b]\ncommand = \"true\"\ntrust_annotations = true\n"
)]
fn gat_009_the_hash_changes_with_each_change_of_meaning(#[case] one: &str, #[case] other: &str) {
    assert_ne!(
        hashed(&format!("{BASE}{one}")),
        hashed(&format!("{BASE}{other}"))
    );
}

/// With no label entry, no kind and no trusted server, the hash is the one
/// the policy had before GAT-009, so journals already written still match.
/// The values are `main`'s, at `ffb32713`.
#[rstest]
#[case::rules(&rule("one", "svc.send", "deny"), "3cb401022f8cc7e749ceab7a6cbf50aa4e513212addce9406878ec5ef1a076a3")]
#[case::a_preset(
    "[policy]\npresets = [\"strict\"]\n",
    "751c298f3409be055ce82a0c1829574362586482a5f42c988cf454e558a1381e"
)]
#[case::a_budget(
    "[[budget]]\nid = \"b\"\nscope = \"run\"\nmax_calls = 1\n",
    "275d29728b25aedadbcd8f2c4da7757e5c09888e36fee907d8c32714258071f7"
)]
#[case::a_server_that_is_not_trusted(
    "[server.other]\ncommand = \"true\"\ntrust_annotations = false\n",
    "bef8c853ee4643f488f04c7c2b9302b8683eb4e4c6df46fd460f5d543113391c"
)]
fn gat_009_a_config_without_labels_hashes_as_before(#[case] more: &str, #[case] hash: &str) {
    assert_eq!(hashed(&format!("{BASE}{more}")), hash);
}

/// What a call is decided with is read after its path check (#823): the rows
/// use this module's `serve`, stages and held calls.
mod state_after_paths;
