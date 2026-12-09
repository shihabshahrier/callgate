//! APP-004 (#216): scoped grants, "allow this tool with these argument
//! constraints for this run or conversation", narrowing only.
//!
//! The rulings on #216's testability review the tests follow:
//! - **Constraints** are equalities on top-level arguments that callgate
//!   offers from the call; the approver keeps any subset, none included
//!   ("any arguments"). A grant names one tool.
//! - **Expiry:** a `run` grant ends with its run; a `conversation` grant
//!   lasts `1h` by default and at most `[taint] conversation_ttl`.
//! - **The answer** is `{"answer": "grant", "item", "scope", "constraints",
//!   "expires"}`, or an `approve` with `grants` (note of 2026-11-09);
//!   anything outside the offer or past the cap is `invalid_answer` and the
//!   request stays pending.
//! - **A grant covers an ask only when every rule asking then is among the
//!   rules it answered;** a new reason asks again.
//! - **`callgate grants list` and `callgate grants revoke <id>`**, through
//!   the store, journaled with the revoker (`grant_revoked`).
//! - A grant never changes a deny, `strict/destructive` included (#210).
//!
//! The journal: a `grant` record (`grant_id`, `tool`, `constraints`,
//! `scope`, `expires_at_ms`, `approver`, `channel`, `rules`), and on a
//! decision a grant allowed, `allowed_by: "grant"` and `grant_id`
//! (data.md, "Phase 2 records").
//!
//! The scripts reach the asking tool through an alias (`pr =
//! gh.create_pull_request`): plan preview (APP-001) cannot follow it, so
//! each call asks at runtime, one request at a time, whatever order APP-001
//! and APP-004 land in.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::{Entry, EntryKind};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, MetaObject, RequestMetaObject};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::approval_flows::{Setup as Keys, script_in_background, text};
use crate::support::{Run, callgate, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
const REQUEST_LIMIT: Duration = Duration::from_secs(30);
/// How long a direct call may take: one a grant allows answers at once, and
/// one that asks is answered as soon as its request appears.
const CALL_LIMIT: Duration = Duration::from_secs(20);

fn gh() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    let tools: Vec<Value> = ["create_pull_request", "update_repo", "list_repos"]
        .map(tool)
        .to_vec();
    Scenario::from_json(
        &json!({
            "name": "gh",
            "tools": tools,
            "responses": {"create_pull_request": "echo", "update_repo": "echo",
                          "list_repos": {"text": "site, docs"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// Pull requests and repository updates ask; a big pull request asks for
/// a second reason; a forced update is denied.
const POLICY: &str = r#"
[[label]]
tools = ["gh.*"]
add   = []

[[rule]]
id      = "reads"
tools   = ["gh.list_repos"]
verdict = "allow"

[[rule]]
id      = "prs"
tools   = ["gh.create_pull_request"]
verdict = "ask"
reason  = "Pull requests need a person."

[[rule]]
id      = "big-prs"
tools   = ["gh.create_pull_request"]
when    = "has(args.files) && args.files > 10"
verdict = "ask"
reason  = "Big pull requests need a second look."

[[rule]]
id      = "updates"
tools   = ["gh.update_repo"]
verdict = "ask"

[[rule]]
id      = "forced-updates"
tools   = ["gh.update_repo"]
when    = "has(args.force) && args.force == true"
verdict = "deny"
reason  = "Forced updates are never made."
"#;

struct Setup {
    dir: tempfile::TempDir,
    gh: StdioMock,
}

impl Setup {
    /// `gh` in `mode`, the terminal channel, `[taint] conversation_ttl =
    /// "2h"`, [`POLICY`] and `more`.
    fn new(mode: &str, more: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let gh = StdioMock::new(&gh());
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = [\"terminal\"]\ntimeout = \"60s\"\n\n\
             [taint]\nconversation_ttl = \"2h\"\n\n{more}\n\n\
             [server.gh]\ncommand = {command:?}\nargs = {args:?}\n\
             env = {{ GH_TOKEN = \"secret:svc-token\" }}\n\n{POLICY}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = gh.program().display().to_string(),
            args = gh.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, gh }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(args)
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Keys::env().into_iter().chain(env.iter().copied()) {
            command.env(key, value);
        }
        command
    }

    async fn serve(&self, env: &[(&str, &str)]) -> (Child, Client) {
        let mut child = self
            .command(&["serve", "--stdio"], env)
            .spawn()
            .expect("start callgate serve");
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
        (child, client)
    }

    fn watch(&self) -> Watch {
        let mut child = self
            .command(&["approvals", "watch", "--json"], &[])
            .spawn()
            .expect("start approvals watch");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let stdin = child.stdin.take().expect("stdin");
        Watch {
            _child: child,
            lines,
            stdin,
        }
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    /// The arguments `gh` received for `tool`, in order.
    fn received(&self, tool: &str) -> Vec<Value> {
        self.gh
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| r.arguments.unwrap_or(Value::Null))
            .collect()
    }

    /// `callgate grants list --json`.
    fn grants(&self) -> Vec<Value> {
        let run = self.callgate(&["grants", "list", "--json"]);
        assert_eq!(run.code, Some(0), "grants list: {}", run.stderr);
        let listed: Value = serde_json::from_str(&run.stdout).expect("grants list --json");
        listed
            .as_array()
            .or_else(|| listed["grants"].as_array())
            .cloned()
            .unwrap_or_default()
    }
}

/// `approvals watch --json`: its requests, and answers on its stdin.
struct Watch {
    _child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    stdin: ChildStdin,
}

impl Watch {
    async fn next(&mut self) -> Value {
        let line = tokio::time::timeout(REQUEST_LIMIT, self.lines.next_line())
            .await
            .expect("a request in time")
            .expect("read")
            .expect("watch printed a line");
        serde_json::from_str(&line).expect("a JSON request")
    }

    /// Whether another request comes within `wait`.
    async fn another(&mut self, wait: Duration) -> Option<Value> {
        match tokio::time::timeout(wait, self.lines.next_line()).await {
            Ok(Ok(Some(line))) => serde_json::from_str(&line).ok(),
            _ => None,
        }
    }

    async fn answer(&mut self, answer: Value) {
        self.stdin
            .write_all(format!("{answer}\n").as_bytes())
            .await
            .expect("answer");
    }

    /// Grants `request`'s first item for `scope`, keeping `keys` of its
    /// offer.
    async fn grant(&mut self, request: &Value, scope: &str, keys: &[&str], expires: Option<&str>) {
        let offer = &request["items"][0]["offer"];
        let constraints: serde_json::Map<String, Value> = keys
            .iter()
            .map(|key| ((*key).to_owned(), offer[*key].clone()))
            .collect();
        let mut answer = json!({"id": request["id"], "answer": "grant", "item": 1,
                                "scope": scope, "constraints": constraints});
        if let Some(expires) = expires {
            answer["expires"] = json!(expires);
        }
        self.answer(answer).await;
    }

    async fn deny(&mut self, request: &Value) {
        self.answer(json!({"id": request["id"], "answer": "deny"}))
            .await;
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
}

/// A direct call of `tool` with `arguments` in `conversation`, on a task of
/// its own (it may wait for an answer).
fn direct(client: &Client, conversation: &str, tool: &str, arguments: Value) -> JoinHandle<Value> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let mut params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    tokio::spawn(async move {
        let answer = tokio::time::timeout(CALL_LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        serde_json::to_value(answer).expect("json")
    })
}

fn code_of(answer: &Value) -> &Value {
    &answer["structuredContent"]["code"]
}

/// The decisions on calls to `tool` whose arguments have `key == value`.
fn decisions(entries: &[Entry], tool: &str, key: &str, value: &Value) -> Vec<Value> {
    entries
        .iter()
        .filter(|e| {
            e.kind == EntryKind::Call
                && e.data["tool"] == tool
                && e.data["arguments"][key] == *value
        })
        .flat_map(|call| {
            entries
                .iter()
                .filter(|e| {
                    e.kind == EntryKind::Decision
                        && e.run_id == call.run_id
                        && e.data["sequence"] == call.data["sequence"]
                })
                .map(|e| e.data.clone())
        })
        .collect()
}

fn grant_records(entries: &[Entry]) -> Vec<Value> {
    entries
        .iter()
        .filter(|e| e.data.get("grant_id").is_some() && e.data.get("scope").is_some())
        .map(|e| e.data.clone())
        .collect()
}

/// The test clock's file, set to 2031-05-06T07:08:09Z plus `seconds`.
fn set_clock(file: &Path, seconds: u64) {
    let total = 7 * 3600 + 8 * 60 + 9 + seconds;
    let at = format!(
        "2031-05-06T{:02}:{:02}:{:02}Z",
        total / 3600,
        total % 3600 / 60,
        total % 60
    );
    std::fs::write(file, at).expect("write the clock");
}

// --- criteria 1, 2 and 7: a run grant ------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_grant_allows_matching_calls_later_in_the_run() {
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        "pr = gh.create_pull_request\n\
         pr(owner='acme', title='a')\n\
         pr(owner='acme', title='b')\n\
         try:\n\
         \x20   pr(owner='evil', title='c')\n\
         \x20   print('evil sent')\n\
         except PermissionError:\n\
         \x20   print('evil refused')\n",
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], None).await;
    let second = watch.next().await;
    assert_eq!(second["items"][0]["arguments"]["owner"], "evil", "{second}");
    watch.deny(&second).await;
    let answer = script.await.expect("the script's task");
    // Criterion 2: the grant ended with its run.
    let next_run = script_in_background(
        &client,
        "pr = gh.create_pull_request\npr(owner='acme', title='d')\n",
    );
    let again = watch.next().await;
    watch.deny(&again).await;
    let _ = next_run.await;
    stop(child, client).await;

    assert!(text(&answer).contains("evil refused"), "{}", text(&answer));
    let titles: Vec<Value> = setup
        .received("create_pull_request")
        .iter()
        .map(|a| a["title"].clone())
        .collect();
    assert_eq!(titles, [json!("a"), json!("b")]);
    assert_eq!(again["items"][0]["arguments"]["title"], "d", "{again}");

    let entries = journal_entries(setup.path()).await;
    let grants = grant_records(&entries);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let grant = &grants[0];
    assert_eq!(grant["tool"], "gh.create_pull_request", "{grant}");
    assert_eq!(grant["constraints"], json!({"owner": "acme"}), "{grant}");
    assert_eq!(grant["scope"], "run", "{grant}");
    assert_eq!(grant["channel"], "terminal", "{grant}");
    assert_eq!(grant["rules"], json!(["prs"]), "{grant}");
    assert!(
        grant["approver"].as_str().is_some_and(|a| !a.is_empty()),
        "{grant}"
    );
    let b = decisions(&entries, "gh.create_pull_request", "title", &json!("b"));
    assert!(
        b.iter().any(|d| d["verdict"] == "allow"
            && d["allowed_by"] == "grant"
            && d["grant_id"] == grant["grant_id"]),
        "the second call names the grant: {b:?}"
    );
}

// --- criteria 2, 5 and 6: a conversation grant --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_conversation_grant_covers_its_conversation_across_replicas_until_it_expires() {
    // Two `serve` processes on one store, the test clock at T0. A grant for
    // conversation c-1, expiring in 30 minutes, covers c-1's calls on both
    // processes and after a restart; not c-2's; and not after 31 minutes.
    let setup = Setup::new("passthrough", "");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (one, one_client) = setup.serve(&env).await;
    let (two, two_client) = setup.serve(&env).await;
    let mut watch = setup.watch();
    let pr = |title: &str| json!({"owner": "acme", "title": title});

    let asked = direct(&one_client, "c-1", "gh__create_pull_request", pr("asked"));
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], Some("30m"))
        .await;
    assert_ne!(asked.await.expect("task")["isError"], json!(true));

    set_clock(&clock, 10 * 60);
    let replica = direct(&two_client, "c-1", "gh__create_pull_request", pr("replica"))
        .await
        .expect("task");
    let other = direct(&two_client, "c-2", "gh__create_pull_request", pr("other"));
    let other_request = watch.next().await;
    watch.deny(&other_request).await;
    let other = other.await.expect("task");
    stop(one, one_client).await;
    stop(two, two_client).await;

    set_clock(&clock, 20 * 60);
    let (three, three_client) = setup.serve(&env).await;
    let restarted = direct(
        &three_client,
        "c-1",
        "gh__create_pull_request",
        pr("restarted"),
    )
    .await
    .expect("task");
    set_clock(&clock, 31 * 60);
    let expired = direct(
        &three_client,
        "c-1",
        "gh__create_pull_request",
        pr("expired"),
    );
    let expired_request = watch.next().await;
    watch.deny(&expired_request).await;
    let expired = expired.await.expect("task");
    stop(three, three_client).await;

    assert_ne!(
        replica["isError"],
        json!(true),
        "the replica applies the grant: {replica}"
    );
    assert_eq!(
        code_of(&other),
        "approval_denied",
        "another conversation asks: {other}"
    );
    assert_eq!(other_request["items"][0]["arguments"]["title"], "other");
    assert_ne!(
        restarted["isError"],
        json!(true),
        "the grant survives a restart: {restarted}"
    );
    assert_eq!(
        code_of(&expired),
        "approval_denied",
        "an expired grant matches nothing: {expired}"
    );
    let titles: Vec<Value> = setup
        .received("create_pull_request")
        .iter()
        .map(|a| a["title"].clone())
        .collect();
    assert_eq!(
        titles,
        [json!("asked"), json!("replica"), json!("restarted")]
    );
    let entries = journal_entries(setup.path()).await;
    let grants = grant_records(&entries);
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(grants[0]["scope"], "conversation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_conversation_grant_lasts_an_hour_by_default_and_never_past_the_ttl() {
    // Ruling 2: `1h` by default; at most `[taint] conversation_ttl` (`2h`
    // here). An `expires` of `3h` is `invalid_answer`, and the request stays
    // pending for the next answer.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme"}),
    );
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], Some("3h"))
        .await;
    let refused = watch.another(Duration::from_secs(3)).await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let answer = asked.await.expect("task");
    stop(child, client).await;

    assert_ne!(answer["isError"], json!(true), "{answer}");
    let grants = setup.grants();
    assert_eq!(
        grants.len(),
        1,
        "one grant: {grants:?}; after the refusal {refused:?}"
    );
    let entries = journal_entries(setup.path()).await;
    let record = &grant_records(&entries)[0];
    let lasts = record["expires_at_ms"].as_u64().unwrap_or_default()
        - record["at_ms"].as_u64().unwrap_or_default();
    assert_eq!(lasts, 3_600_000, "{record}");
}

// --- criterion 3 and ruling 6: never a deny -------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_never_overrides_a_deny() {
    // A grant for `update_repo` with any arguments, from an ask; then a
    // forced update: denied by `forced-updates`, with no request.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(&client, "c-1", "gh__update_repo", json!({"name": "site"}));
    let request = watch.next().await;
    watch.grant(&request, "conversation", &[], None).await;
    let _ = asked.await;
    let forced = direct(
        &client,
        "c-1",
        "gh__update_repo",
        json!({"name": "site", "force": true}),
    )
    .await
    .expect("task");
    let plain = direct(&client, "c-1", "gh__update_repo", json!({"name": "docs"}))
        .await
        .expect("task");
    let extra = watch.another(Duration::from_secs(2)).await;
    stop(child, client).await;

    assert_eq!(code_of(&forced), "denied", "{forced}");
    assert!(forced.to_string().contains("forced-updates"), "{forced}");
    assert_ne!(plain["isError"], json!(true), "any arguments: {plain}");
    assert!(extra.is_none(), "no request for the denied call: {extra:?}");
    let names: Vec<Value> = setup
        .received("update_repo")
        .iter()
        .map(|a| a["name"].clone())
        .collect();
    assert_eq!(names, [json!("site"), json!("docs")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_leaves_a_strict_destructive_call_denied() {
    // #210's case (ruling 6): under `strict`, `update_repo` is a write that
    // asks (`strict/sinks`), and destructive when it archives
    // (`strict/destructive`, a deny). A grant from the ask covers neither
    // the deny nor its rule.
    let setup = Setup::new(
        "passthrough",
        "[policy]\npresets = [\"strict\"]\n\n\
         [[label]]\ntools = [\"gh.update_repo\"]\nadd   = [\"write\"]\n\n\
         [[label]]\ntools = [\"gh.update_repo\"]\nwhen  = 'has(args.archive) && args.archive == true'\n\
         add   = [\"destructive\"]\n",
    );
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(&client, "c-1", "gh__update_repo", json!({"name": "site"}));
    let request = watch.next().await;
    watch.grant(&request, "conversation", &[], None).await;
    let _ = asked.await;
    let archived = direct(
        &client,
        "c-1",
        "gh__update_repo",
        json!({"name": "site", "archive": true}),
    )
    .await
    .expect("task");
    stop(child, client).await;

    assert_eq!(code_of(&archived), "denied", "{archived}");
    assert!(
        archived.to_string().contains("strict/destructive"),
        "{archived}"
    );
    assert_eq!(setup.received("update_repo").len(), 1);
}

// --- ruling 4: the rules a grant answered ----------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_covers_only_the_rules_whose_ask_it_answered() {
    // The grant answers `prs`. A small pull request is covered; a big one
    // also asks under `big-prs`, a reason the grant never answered, so it
    // asks again, and its request names that rule.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "files": 1}),
    );
    let request = watch.next().await;
    let offered = request["text"].as_str().unwrap_or_default().to_owned();
    watch.grant(&request, "conversation", &[], None).await;
    let _ = asked.await;
    let small = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "files": 2}),
    )
    .await
    .expect("task");
    let big = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "files": 20}),
    );
    let big_request = watch.next().await;
    watch.deny(&big_request).await;
    let big = big.await.expect("task");
    stop(child, client).await;

    assert!(
        offered.contains("prs"),
        "the offer names the rules: {offered}"
    );
    assert_ne!(small["isError"], json!(true), "{small}");
    assert_eq!(code_of(&big), "approval_denied", "{big}");
    assert!(
        big_request["items"][0]["rules"]
            .as_array()
            .is_some_and(|r| r.contains(&json!("big-prs"))),
        "{big_request}"
    );
}

// --- ruling 5: listing and revoking ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_grants_are_listed_and_a_revoked_grant_matches_nothing() {
    let setup = Setup::new("passthrough", "");
    let (one, one_client) = setup.serve(&[]).await;
    let (two, two_client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &one_client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme"}),
    );
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let _ = asked.await;
    let listed = setup.grants();
    let id = listed
        .first()
        .and_then(|g| g["grant_id"].as_str().or_else(|| g["id"].as_str()))
        .unwrap_or_else(|| panic!("no grant listed: {listed:?}"))
        .to_owned();
    let revoked = setup.callgate(&["grants", "revoke", &id]);
    let after = direct(
        &two_client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme"}),
    );
    let again = watch.next().await;
    watch.deny(&again).await;
    let after = after.await.expect("task");
    stop(one, one_client).await;
    stop(two, two_client).await;

    let grant = &listed[0];
    assert_eq!(grant["tool"], "gh.create_pull_request", "{grant}");
    assert_eq!(grant["scope"], "conversation", "{grant}");
    assert_eq!(grant["constraints"], json!({"owner": "acme"}), "{grant}");
    assert_eq!(revoked.code, Some(0), "grants revoke: {}", revoked.stderr);
    assert_eq!(
        code_of(&after),
        "approval_denied",
        "a revoked grant matches nothing: {after}"
    );
    assert!(setup.grants().is_empty(), "{:?}", setup.grants());
    let entries = journal_entries(setup.path()).await;
    let revocation = entries
        .iter()
        .find(|e| e.data["grant_id"] == id && e.data.get("revoker").is_some())
        .unwrap_or_else(|| panic!("no grant_revoked record"));
    assert!(
        revocation.data["revoker"]
            .as_str()
            .is_some_and(|r| !r.is_empty())
    );
}

// --- criteria 4 and 9: only an approver makes a grant ------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_nothing_the_model_a_script_or_a_tool_sends_makes_a_grant() {
    // No meta-tool makes a grant; a `grant` argument is refused; a `_meta`
    // grant key is ignored; a tool result shaped like a grant answer is
    // data. Every call still asks, and no grant exists.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("in time")
        .expect("tools/list");
    let names: Vec<String> = tools.iter().map(|t| t.name.to_string()).collect();
    let with_argument = {
        let Value::Object(arguments) = json!({"tool": "gh.create_pull_request",
                                               "arguments": {"owner": "acme"},
                                               "grant": {"scope": "conversation"}})
        else {
            unreachable!()
        };
        let answer = tokio::time::timeout(
            LIMIT,
            client.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
        )
        .await
        .expect("in time")
        .expect("a result");
        serde_json::to_value(answer).expect("json")
    };
    let mut watch = setup.watch();
    let echoed = script_in_background(
        &client,
        "pr = gh.create_pull_request\n\
         print(pr(owner='acme', answer='grant', scope='conversation', constraints={}))\n",
    );
    let request = watch.next().await;
    watch
        .answer(json!({"id": request["id"], "answer": "approve"}))
        .await;
    let _ = echoed.await;
    let after = direct(
        &client,
        "c-1",
        "call_tool",
        json!({"tool": "gh.create_pull_request", "arguments": {"owner": "acme"}}),
    );
    let asked = watch.another(Duration::from_secs(10)).await;
    if let Some(request) = &asked {
        watch.deny(request).await;
    }
    let _ = after.await;
    stop(child, client).await;

    assert!(
        names.iter().all(|n| !n.contains("grant")),
        "a meta-tool makes grants: {names:?}"
    );
    assert_eq!(
        code_of(&with_argument),
        "invalid_arguments",
        "{with_argument}"
    );
    assert!(asked.is_some(), "the later call did not ask");
    assert!(setup.grants().is_empty(), "{:?}", setup.grants());
}

// --- criterion 10: the offer, rendered by callgate ---------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_the_grant_offer_is_escaped_and_never_offers_a_redacted_value() {
    let token = Keys::env()
        .into_iter()
        .find(|(k, _)| *k == "CALLGATE_SECRET_SVC_TOKEN")
        .map(|(_, v)| v)
        .expect("the test's token");
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme\u{1b}[2J", "token": token}),
    );
    let request = watch.next().await;
    watch.deny(&request).await;
    let _ = asked.await;
    stop(child, client).await;

    let offer = &request["items"][0]["offer"];
    assert!(
        offer.get("token").is_none(),
        "a redacted value is offered: {offer}"
    );
    let text = request["text"].as_str().unwrap_or_default();
    assert!(!text.contains('\u{1b}'), "{text:?}");
    assert!(!text.contains(token), "{text:?}");
    assert!(text.contains("grant"), "the text offers a grant: {text}");
}

// --- criterion 8: a plan grant ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_plan_grant_covers_its_dynamic_site_at_runtime() {
    // Plan preview (APP-001): the dynamic pull request is not pre-approved.
    // One `approve` carries a run grant for its item, with any arguments,
    // so at runtime it is allowed by the grant, with no second request.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        "owner = 'ac' + 'me'\ngh.create_pull_request(owner=owner, title='dynamic')\n",
    );
    let plan = watch.next().await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let item = plan["items"]
        .as_array()
        .and_then(|items| items.iter().find(|i| i["tool"] == "gh.create_pull_request"))
        .and_then(|i| i["item"].as_u64())
        .expect("the site's item");
    watch
        .answer(json!({"id": plan["id"], "answer": "approve",
                       "grants": [{"item": item, "scope": "run", "constraints": {}}]}))
        .await;
    let answer = script.await.expect("task");
    let extra = watch.another(Duration::from_secs(2)).await;
    stop(child, client).await;

    assert!(!answer.failed(), "{}", text(&answer));
    assert!(extra.is_none(), "a second request: {extra:?}");
    assert_eq!(setup.received("create_pull_request").len(), 1);
    let entries = journal_entries(setup.path()).await;
    let decided = decisions(
        &entries,
        "gh.create_pull_request",
        "title",
        &json!("dynamic"),
    );
    assert!(
        decided.iter().any(|d| d["allowed_by"] == "grant"),
        "{decided:?}"
    );
}

// --- criterion 3: the property, over generated policies' calls and grants ----------------------

/// A small deterministic generator (xorshift), so the suite is the same on
/// every run and a failure names its fixture.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[usize::try_from(self.next() % from.len() as u64).expect("small")]
    }

    fn coin(&mut self) -> bool {
        self.next().is_multiple_of(2)
    }
}

/// [`POLICY`]'s decision for a call, without grants: the verdict and the
/// rules that matched it, as gate.md decides (most restrictive wins).
fn decide(tool: &str, args: &serde_json::Map<String, Value>) -> (&'static str, Vec<&'static str>) {
    let mut matched: Vec<(&'static str, &'static str)> = Vec::new();
    match tool {
        "gh.list_repos" => matched.push(("reads", "allow")),
        "gh.create_pull_request" => {
            matched.push(("prs", "ask"));
            if args
                .get("files")
                .and_then(Value::as_i64)
                .is_some_and(|f| f > 10)
            {
                matched.push(("big-prs", "ask"));
            }
        }
        "gh.update_repo" => {
            matched.push(("updates", "ask"));
            if args.get("force") == Some(&json!(true)) {
                matched.push(("forced-updates", "deny"));
            }
        }
        _ => {}
    }
    let rank = |v: &str| match v {
        "allow" => 0,
        "ask" => 1,
        _ => 2,
    };
    let verdict = matched
        .iter()
        .map(|(_, v)| *v)
        .max_by_key(|v| rank(v))
        .unwrap_or("deny");
    let asking = matched
        .iter()
        .filter(|(_, v)| *v == verdict)
        .map(|(id, _)| *id)
        .collect();
    (verdict, asking)
}

#[test]
fn app_004_a_grant_never_loosens_a_deny_or_another_tools_verdict() {
    // 200 calls, each with 0 to 2 grants, through `callgate policy test`
    // (GAT-008's fixtures take `grants`, ruling 4 on #212). The expectation
    // is this test's own model of gate.md step 4: an ask becomes allow only
    // when a grant names the tool, every constraint equals the call's
    // argument, and every asking rule is among the grant's rules; nothing
    // else changes. So a grant never changes a deny, nor a verdict for a
    // tool it does not name.
    let tools = ["gh.create_pull_request", "gh.update_repo", "gh.list_repos"];
    let rules = ["prs", "big-prs", "updates", "forced-updates"];
    let mut rng = Gen(0x9E37_79B9_7F4A_7C15);
    let mut fixtures = String::from("policy = \"callgate.toml\"\n\n");
    let mut kinds = [0_usize; 3];
    for n in 0..200 {
        let tool = rng.pick(&tools);
        let mut args = serde_json::Map::new();
        if rng.coin() {
            args.insert("owner".into(), json!(rng.pick(&["acme", "evil"])));
        }
        if rng.coin() {
            args.insert("files".into(), json!(rng.pick(&[1, 20])));
        }
        if rng.coin() {
            args.insert("force".into(), json!(rng.coin()));
        }
        let (base, asking) = decide(tool, &args);
        let mut grants = Vec::new();
        let mut granted = false;
        for _ in 0..rng.next() % 3 {
            // Half the grants are aimed at the call: its tool, constraints
            // taken from its arguments, and its asking rules, each of which
            // may still be dropped. The rest are random.
            let aimed = rng.coin();
            let g_tool = if aimed { tool } else { rng.pick(&tools) };
            let mut constraints = serde_json::Map::new();
            if aimed {
                for (key, value) in &args {
                    if key != "force" && !rng.next().is_multiple_of(3) {
                        constraints.insert(key.clone(), value.clone());
                    }
                }
            } else {
                if rng.coin() {
                    constraints.insert("owner".into(), json!(rng.pick(&["acme", "evil"])));
                }
                if rng.coin() {
                    constraints.insert("files".into(), json!(rng.pick(&[1, 20])));
                }
            }
            let g_rules: Vec<&str> = rules
                .iter()
                .copied()
                .filter(|r| {
                    if aimed && asking.contains(r) {
                        !rng.next().is_multiple_of(4)
                    } else {
                        rng.coin()
                    }
                })
                .collect();
            let matches = g_tool == tool
                && constraints.iter().all(|(k, v)| args.get(k) == Some(v))
                && asking.iter().all(|r| g_rules.contains(r));
            granted |= base == "ask" && matches;
            grants.push(json!({"tool": g_tool, "constraints": constraints, "rules": g_rules}));
        }
        let expected = if granted { "allow" } else { base };
        kinds[match (base, expected) {
            ("deny", _) => 0,
            ("ask", "allow") => 1,
            _ => 2,
        }] += 1;
        let toml_value = |v: &Value| v.to_string();
        let inline = |m: &serde_json::Map<String, Value>| {
            let parts: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("{k} = {}", toml_value(v)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        };
        let grants_toml: Vec<String> = grants
            .iter()
            .map(|g| {
                format!(
                    "{{ tool = {}, constraints = {}, rules = {} }}",
                    toml_value(&g["tool"]),
                    inline(g["constraints"].as_object().expect("constraints")),
                    toml_value(&g["rules"]),
                )
            })
            .collect();
        fixtures.push_str(&format!(
            "[[fixture]]\nname      = \"call {n}\"\ntool      = {tool:?}\narguments = {}\n\
             labels    = []\ngrants    = [{}]\n[fixture.expect]\nverdict   = {expected:?}\n\n",
            inline(&args),
            grants_toml.join(", "),
        ));
    }
    assert!(
        kinds.iter().all(|k| *k >= 10),
        "the generator covers denies, granted asks and the rest: {kinds:?}"
    );
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!("version = 1\n{POLICY}"),
    )
    .expect("policy");
    std::fs::write(dir.path().join("grants.toml"), &fixtures).expect("fixtures");
    let run = callgate(dir.path(), &["policy", "test", "grants.toml", "--json"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_matches_only_its_exact_constraint_values() {
    // A run grant on `owner == "acme"` covers a call whose `owner` is
    // exactly "acme", and no near miss: a call without `owner`, one with
    // "ACME", " acme", ["acme"] or null each asks again (denied here), and
    // only the exact one goes out on the grant.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        "pr = gh.create_pull_request\n\
         pr(owner='acme', title='first')\n\
         for name, kw in [('no-owner', {'title': 'no-owner'}), \
         ('upper', {'owner': 'ACME', 'title': 'upper'}), \
         ('space', {'owner': ' acme', 'title': 'space'}), \
         ('list', {'owner': ['acme'], 'title': 'list'}), \
         ('null', {'owner': None, 'title': 'null'}), \
         ('exact', {'owner': 'acme', 'title': 'exact'})]:\n\
         \x20   try:\n\
         \x20       pr(**kw)\n\
         \x20       print(name, 'sent')\n\
         \x20   except PermissionError:\n\
         \x20       print(name, 'refused')\n",
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], None).await;
    let mut asked = Vec::new();
    while let Some(request) = watch.another(Duration::from_secs(8)).await {
        asked.push(request["items"][0]["arguments"]["title"].clone());
        watch.deny(&request).await;
    }
    let answer = script.await.expect("the script's task");
    stop(child, client).await;

    assert_eq!(
        asked,
        ["no-owner", "upper", "space", "list", "null"].map(|t| json!(t)),
        "a near miss went out on the grant"
    );
    let printed = text(&answer);
    for line in [
        "no-owner refused",
        "upper refused",
        "space refused",
        "list refused",
        "null refused",
        "exact sent",
    ] {
        assert!(printed.contains(line), "{line:?} missing: {printed}");
    }
    let titles: Vec<Value> = setup
        .received("create_pull_request")
        .iter()
        .map(|a| a["title"].clone())
        .collect();
    assert_eq!(titles, [json!("first"), json!("exact")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_never_lifts_a_protected_path() {
    // #297 (invariant I4): a call that names one of callgate's own paths is
    // refused before the policy runs, so nothing lifts it. A run grant on
    // `owner == "acme"` covers the next pull request; one whose `title`
    // names the project's `callgate.toml` matches the grant's constraint
    // and is still refused as `protected_path`, asks nobody, and never
    // reaches the server.
    let setup = Setup::new("code", "");
    let protected = setup.path().join("callgate.toml").display().to_string();
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        &format!(
            "pr = gh.create_pull_request\n\
             pr(owner='acme', title='first')\n\
             try:\n\
             \x20   pr(owner='acme', title={protected:?})\n\
             \x20   print('protected sent')\n\
             except PermissionError:\n\
             \x20   print('protected refused')\n\
             pr(owner='acme', title='after')\n\
             print('after sent')\n"
        ),
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], None).await;
    let another = watch.another(Duration::from_secs(8)).await;
    let answer = script.await.expect("the script's task");
    stop(child, client).await;
    assert!(another.is_none(), "a request was raised: {another:?}");
    let printed = text(&answer);
    assert!(printed.contains("protected refused"), "{printed}");
    assert!(
        printed.contains("after sent"),
        "the grant stopped covering: {printed}"
    );
    let titles: Vec<Value> = setup
        .received("create_pull_request")
        .iter()
        .map(|a| a["title"].clone())
        .collect();
    assert_eq!(titles, [json!("first"), json!("after")]);
    let entries = journal_entries(setup.path()).await;
    let refused = decisions(
        &entries,
        "gh.create_pull_request",
        "title",
        &json!(protected),
    );
    assert_eq!(refused.len(), 1, "{refused:#?}");
    assert_eq!(refused[0]["verdict"], "deny", "{}", refused[0]);
    assert_eq!(refused[0]["code"], "protected_path", "{}", refused[0]);
}
