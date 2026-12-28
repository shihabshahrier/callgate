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

use callgate_journal::{Entry, EntryKind, GrantRow, GrantStore as _, SqliteStore};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_names_the_grant_that_allowed_a_call() {
    // #528: in `runs show --json`, the call whose request made the grant
    // shows the approval, and the later call the grant allowed shows
    // `allowed_by: "grant"` and the grant's id (cli.md, "`runs show`").
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        "pr = gh.create_pull_request\n\
         pr(owner='acme', title='a')\n\
         pr(owner='acme', title='b')\n",
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], None).await;
    let answer = script.await.expect("the script's task");
    stop(child, client).await;
    let titles: Vec<Value> = setup
        .received("create_pull_request")
        .iter()
        .map(|a| a["title"].clone())
        .collect();
    assert_eq!(titles, [json!("a"), json!("b")], "{}", text(&answer));
    let grants = grant_records(&journal_entries(setup.path()).await);
    assert_eq!(grants.len(), 1, "{grants:?}");

    let calls = crate::runs_show_deciders::shown_calls(|args| setup.callgate(args));
    let decision_titled = |title: &str| -> Value {
        let found: Vec<&Value> = calls
            .iter()
            .filter(|(_, c)| {
                c["tool"] == "gh.create_pull_request" && c["arguments"]["title"] == title
            })
            .map(|(_, c)| &c["decision"])
            .collect();
        assert_eq!(found.len(), 1, "one call titled {title}: {calls:?}");
        found[0].clone()
    };
    let a = decision_titled("a");
    assert_eq!(a["verdict"], "allow", "{a}");
    assert_eq!(a["allowed_by"], "approval", "{a}");
    assert!(
        a["approval_id"].as_str().is_some_and(|id| !id.is_empty()),
        "{a}"
    );
    assert_eq!(a["asked"]["rules"], json!(["prs"]), "{a}");
    let b = decision_titled("b");
    assert_eq!(b["verdict"], "allow", "{b}");
    assert_eq!(b["allowed_by"], "grant", "{b}");
    assert_eq!(b["grant_id"], grants[0]["grant_id"], "{b}");
    crate::runs_show_deciders::assert_decisions_as_journaled(setup.path(), &calls).await;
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
    // The watch answers on the same clock: a grant's time runs from the
    // answer (F8 of the review of #289).
    let mut watch = watch_with(&setup, &env);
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
    // A call whose `_meta` carries grant-shaped keys beside its
    // conversation, approved as a plain approval.
    let with_meta = {
        let peer = client.peer().clone();
        let Value::Object(arguments) =
            json!({"tool": "gh.create_pull_request", "arguments": {"owner": "acme"}})
        else {
            unreachable!()
        };
        let mut params = CallToolRequestParams::new("call_tool").with_arguments(arguments);
        let grant = json!({"answer": "grant", "scope": "conversation", "constraints": {}});
        let mut meta = serde_json::Map::new();
        meta.insert("io.callgate/conversation".into(), json!("c-1"));
        meta.insert("io.callgate/grant".into(), grant.clone());
        meta.insert("io.callgate/answer".into(), grant.clone());
        meta.insert("grant".into(), grant);
        params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
        tokio::spawn(async move {
            let answer = tokio::time::timeout(CALL_LIMIT, peer.call_tool(params))
                .await
                .expect("an answer in time")
                .expect("a tool result");
            serde_json::to_value(answer).expect("json")
        })
    };
    let meta_request = watch.another(Duration::from_secs(10)).await;
    if let Some(request) = &meta_request {
        watch
            .answer(json!({"id": request["id"], "answer": "approve"}))
            .await;
    }
    let _ = with_meta.await;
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
    assert!(
        meta_request.is_some(),
        "the call with `_meta` keys did not ask"
    );
    assert!(asked.is_some(), "the later call did not ask");
    assert!(setup.grants().is_empty(), "{:?}", setup.grants());
    // A run grant is gone with its run, so an empty list proves little:
    // no grant was ever made.
    let made: Vec<Entry> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::Grant)
        .collect();
    assert!(made.is_empty(), "{made:?}");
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

/// A rule of a generated policy: its id, its one tool pattern, its
/// verdict, and the condition of its `when`, if it has one.
struct GenRule {
    id: String,
    tools: &'static str,
    verdict: &'static str,
    when: Option<usize>,
}

/// The conditions a generated rule's `when` may take, as CEL, each one
/// that holds only when its argument is there.
const WHENS: [&str; 3] = [
    "has(args.files) && args.files > 10",
    "has(args.force) && args.force == true",
    "has(args.owner) && args.owner == \"evil\"",
];

/// Whether [`WHENS`]`[when]` holds for `args`.
fn holds(when: usize, args: &serde_json::Map<String, Value>) -> bool {
    match when {
        0 => args
            .get("files")
            .and_then(Value::as_i64)
            .is_some_and(|f| f > 10),
        1 => args.get("force") == Some(&json!(true)),
        _ => args.get("owner") == Some(&json!("evil")),
    }
}

/// A generated policy's decision for a call, without grants: the verdict
/// and the rules that matched it, as gate.md decides (most restrictive
/// wins; no rule, deny).
fn decide(
    rules: &[GenRule],
    tool: &str,
    args: &serde_json::Map<String, Value>,
) -> (&'static str, Vec<String>) {
    let matched: Vec<&GenRule> = rules
        .iter()
        .filter(|r| r.tools == "gh.*" || r.tools == tool)
        .filter(|r| r.when.is_none_or(|w| holds(w, args)))
        .collect();
    let rank = |v: &str| match v {
        "allow" => 0,
        "ask" => 1,
        _ => 2,
    };
    let verdict = matched
        .iter()
        .map(|r| r.verdict)
        .max_by_key(|v| rank(v))
        .unwrap_or("deny");
    let asking = matched
        .iter()
        .filter(|r| r.verdict == verdict)
        .map(|r| r.id.clone())
        .collect();
    (verdict, asking)
}

#[test]
fn app_004_a_grant_never_loosens_a_deny_or_another_tools_verdict() {
    // Criterion 3, over generated policies: 20 policies of 3 to 6 rules
    // (one tool or `gh.*`, any verdict, a `when` or none), 30 calls each,
    // each call with 0 to 2 grants, through `callgate policy test`
    // (GAT-008's fixtures take `grants`, ruling 4 on #212). The expectation
    // is this test's own model of gate.md step 4: an ask becomes allow only
    // when a grant names the tool, every constraint equals the call's
    // argument, and every asking rule is among the grant's rules; nothing
    // else changes. So a grant never changes a deny, nor a verdict for a
    // tool it does not name.
    let tools = ["gh.create_pull_request", "gh.update_repo", "gh.list_repos"];
    let patterns = [
        "gh.create_pull_request",
        "gh.update_repo",
        "gh.list_repos",
        "gh.*",
    ];
    let mut rng = Gen(0x9E37_79B9_7F4A_7C15);
    let mut kinds = [0_usize; 3];
    for policy in 0..20 {
        let rules: Vec<GenRule> = (0..3 + rng.next() % 4)
            .map(|n| GenRule {
                id: format!("r{n}"),
                tools: rng.pick(&patterns),
                verdict: rng.pick(&["allow", "ask", "ask", "deny"]),
                when: rng
                    .coin()
                    .then(|| usize::try_from(rng.next() % 3).expect("small")),
            })
            .collect();
        let ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
        let mut text = String::from("version = 1\n\n[[label]]\ntools = [\"gh.*\"]\nadd   = []\n");
        for rule in &rules {
            text.push_str(&format!(
                "\n[[rule]]\nid      = {:?}\ntools   = [{:?}]\nverdict = {:?}\n",
                rule.id, rule.tools, rule.verdict
            ));
            if let Some(when) = rule.when {
                text.push_str(&format!("when    = '{}'\n", WHENS[when]));
            }
        }
        let mut fixtures = String::from("policy = \"callgate.toml\"\n\n");
        for n in 0..30 {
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
            let (base, asking) = decide(&rules, tool, &args);
            let mut grants = Vec::new();
            let mut granted = false;
            for _ in 0..rng.next() % 3 {
                // Half the grants are aimed at the call: its tool,
                // constraints taken from its arguments, and its asking
                // rules, each of which may still be dropped. The rest are
                // random.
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
                let g_rules: Vec<&String> = ids
                    .iter()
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
                    && asking.iter().all(|r| g_rules.contains(&r));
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
                "[[fixture]]\nname      = \"policy {policy} call {n}\"\ntool      = {tool:?}\n\
                 arguments = {}\nlabels    = []\ngrants    = [{}]\n[fixture.expect]\n\
                 verdict   = {expected:?}\n\n",
                inline(&args),
                grants_toml.join(", "),
            ));
        }
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("callgate.toml"), &text).expect("policy");
        std::fs::write(dir.path().join("grants.toml"), &fixtures).expect("fixtures");
        let run = callgate(dir.path(), &["policy", "test", "grants.toml", "--json"]);
        assert_eq!(
            run.code,
            Some(0),
            "policy {policy}:\n{text}\n{}\n{}",
            run.stdout,
            run.stderr
        );
    }
    assert!(
        kinds.iter().all(|k| *k >= 30),
        "the generator covers denies, granted asks and the rest: {kinds:?}"
    );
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

// --- the architect's review of #289 at da10afc3 (2026-12-13) ---------------------------------
//
// One test per finding (F1 to F8), the two mutants that passed every test
// (M4 and M11; M11's test is a unit test in `crates/callgate/src/approvals.rs`),
// and the criteria that had none: a default grant under a TTL below `1h`, a
// request with no conversation of its own, and a bound on the offer.

/// 2031-05-06T07:08:09Z, the test clock's zero ([`set_clock`]), in ms.
const T0_MS: u64 = 1_935_817_689_000;

/// `serve --http 127.0.0.1:0`: the child and its MCP endpoint's URL.
async fn serve_http(setup: &Setup) -> (Child, String) {
    let mut child = setup
        .command(&["serve", "--http", "127.0.0.1:0"], &[])
        .stdin(Stdio::null())
        .spawn()
        .expect("start callgate serve --http");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let first = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("in time")
        .expect("read stdout")
        .expect("callgate serve --http announced its address");
    let url = first
        .strip_prefix("listening ")
        .unwrap_or_else(|| panic!("`listening <url>`: {first:?}"))
        .to_owned();
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    (child, url)
}

/// A direct call that names no conversation (no `io.callgate/conversation`).
fn unnamed(client: &Client, tool: &str, arguments: Value) -> JoinHandle<Value> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    tokio::spawn(async move {
        let answer = tokio::time::timeout(CALL_LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        serde_json::to_value(answer).expect("json")
    })
}

/// The live grants in the store, as `serve` reads them.
async fn rows(setup: &Setup) -> Vec<GrantRow> {
    let store = SqliteStore::open(setup.path().join("journal.db"))
        .await
        .expect("store");
    store.live_grants(0).await.expect("grants").live
}

/// Runs `statements` on the store's file, as a writer to it can.
async fn edit_store(setup: &Setup, statements: &[&'static str]) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    for &statement in statements {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    pool.close().await;
}

/// Replaces `from` with `to` in the config, and pins what its servers
/// list now (as `callgate tools accept --all` would).
fn rewrite(setup: &Setup, from: &str, to: &str) {
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    assert!(config.contains(from), "the config has {from:?}");
    callgate_testkit::home::write_config(&path, &config.replace(from, to));
}

/// `approvals watch --json` with `env`.
fn watch_with(setup: &Setup, env: &[(&str, &str)]) -> Watch {
    let mut child = setup
        .command(&["approvals", "watch", "--json"], env)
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

/// A conversation grant on `owner == "acme"` for `c-1`, from a direct call
/// titled `asked`; `serve` stopped after it. Returns the watch that gave it,
/// started once `serve` has made the store, as the other tests start theirs.
async fn granted_in_c1(setup: &Setup) -> Watch {
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "asked"}),
    );
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let asked = asked.await.expect("task");
    stop(child, client).await;
    assert_ne!(
        asked["isError"],
        json!(true),
        "the grant's own call: {asked}"
    );
    assert_eq!(rows(setup).await.len(), 1, "one grant");
    watch
}

/// A direct call in `c-1` on a new `serve`: whether it asked (denied
/// then), and its answer.
async fn asks_in_c1(setup: &Setup, watch: &mut Watch, arguments: Value) -> (Option<Value>, Value) {
    let (child, client) = setup.serve(&[]).await;
    let call = direct(&client, "c-1", "gh__create_pull_request", arguments);
    let request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &request {
        watch.deny(request).await;
    }
    let answer = call.await.expect("task");
    stop(child, client).await;
    (request, answer)
}

fn titles(setup: &Setup) -> Vec<Value> {
    setup
        .received("create_pull_request")
        .iter()
        .map(|a| a["title"].clone())
        .collect()
}

// F1 (high) and F7: a grant is keyed by the asking run's own conversation.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_stateless_requests_grant_is_keyed_by_its_minted_conversation_alone() {
    // F1 of the review of #289 (high). A stateless request that names no
    // conversation gets one minted for it, returned in its result's
    // `_meta` (gate.md, "A stateless request with no id"); until the
    // client sends it back, the run also joins the principal's shared
    // key, `principal/local` (F2 of #281). Ruling: a conversation grant
    // is keyed by the run's own conversation alone, the minted one, and
    // `principal/…` never keys a grant. So another client's unnamed
    // request, on another `serve`, asks; a request that sends the minted
    // id back is covered.
    let setup = Setup::new("passthrough", "");
    let (mut one, one_url) = serve_http(&setup).await;
    let (mut two, two_url) = serve_http(&setup).await;
    let one_client = callgate_testkit::connect_http(&one_url, Revision::V2026_07_28)
        .await
        .expect("a stateless client");
    let two_client = callgate_testkit::connect_http(&two_url, Revision::V2026_07_28)
        .await
        .expect("a stateless client");
    let mut watch = setup.watch();
    let asked = unnamed(
        &one_client,
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "asked"}),
    );
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let asked = asked.await.expect("task");
    let minted = asked["_meta"]["io.callgate/conversation"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let kept: Vec<(String, Vec<String>)> = rows(&setup)
        .await
        .into_iter()
        .map(|g| (g.scope, g.keys))
        .collect();

    let other = unnamed(
        &two_client,
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "other"}),
    );
    let other_request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &other_request {
        watch.deny(request).await;
    }
    let other = other.await.expect("task");

    let back = direct(
        &one_client,
        &minted,
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "back"}),
    );
    let back_request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &back_request {
        watch.deny(request).await;
    }
    let back = back.await.expect("task");
    drop(one_client);
    drop(two_client);
    let _ = one.start_kill();
    let _ = two.start_kill();

    assert_ne!(
        asked["isError"],
        json!(true),
        "the grant's own call: {asked}"
    );
    assert!(
        minted.starts_with("conv_"),
        "a minted id is returned: {asked}"
    );
    assert_eq!(
        kept,
        [("conversation".to_owned(), vec![minted.clone()])],
        "the grant is keyed by the minted conversation alone"
    );
    assert!(
        other_request.is_some(),
        "another client's unnamed request asks: it got {other}; the grants kept are {kept:?}"
    );
    assert!(
        back_request.is_none(),
        "the request that sent {minted} back asked: {back}"
    );
    assert_eq!(titles(&setup), [json!("asked"), json!("back")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_conversation_grant_is_keyed_by_its_conversation_alone() {
    // F1's ruling: a conversation grant is keyed by the asking run's own
    // conversation and nothing else; `principal/…` never keys a grant.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let kept: Vec<(String, Vec<String>)> = rows(&setup)
        .await
        .into_iter()
        .map(|g| (g.scope, g.keys))
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    let (scope, keys) = &kept[0];
    assert_eq!(scope, "conversation", "{kept:?}");
    assert_eq!(keys.len(), 1, "one key, the conversation's own: {keys:?}");
    assert!(
        keys.iter().all(|key| !key.starts_with("principal/")),
        "{keys:?}"
    );
    // Another conversation of the same principal asks.
    let (again, answer) = asks_in_c2(&setup, &mut watch).await;
    assert!(again.is_some(), "c-2 asks: {answer}");
}

/// [`asks_in_c1`] for `c-2`.
async fn asks_in_c2(setup: &Setup, watch: &mut Watch) -> (Option<Value>, Value) {
    let (child, client) = setup.serve(&[]).await;
    let call = direct(
        &client,
        "c-2",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "c-2"}),
    );
    let request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &request {
        watch.deny(request).await;
    }
    let answer = call.await.expect("task");
    stop(child, client).await;
    (request, answer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_direct_call_is_offered_only_a_grant_that_covers_a_later_call() {
    // F7: a direct call is its own run, so a run grant would cover nothing.
    // A direct call with a conversation of its own is offered that
    // conversation: a `run` grant answer is refused (the request stays
    // pending), a `conversation` grant is made, and covers the next call.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "asked"}),
    );
    let request = watch.next().await;
    watch.grant(&request, "run", &["owner"], None).await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let asked = asked.await.expect("task");
    let next = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "next"}),
    );
    let again = watch.another(Duration::from_secs(5)).await;
    if let Some(request) = &again {
        watch.deny(request).await;
    }
    let next = next.await.expect("task");
    stop(child, client).await;
    let scopes: Vec<String> = rows(&setup).await.into_iter().map(|g| g.scope).collect();
    assert_eq!(scopes, ["conversation"], "the run grant is refused");
    assert_ne!(asked["isError"], json!(true), "{asked}");
    assert!(again.is_none(), "the conversation grant covers: {next}");
    assert_eq!(titles(&setup), [json!("asked"), json!("next")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_watch_grant_on_a_direct_call_covers_its_conversation() {
    // F7: `approvals watch`'s `[g]rant` offered run scope only, which on a
    // direct call covers nothing. For a direct call with a conversation of
    // its own, `g` grants that conversation, so its next call goes out
    // without asking. `g` grants every key shown, so the next call is the
    // same call again.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup
        .command(&["approvals", "watch"], &[])
        .spawn()
        .expect("start approvals watch");
    let mut stdin = watch.stdin.take().expect("stdin");
    let mut out = BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let shown = tokio::spawn(async move {
        let mut all = String::new();
        while let Ok(Some(line)) = out.next_line().await {
            all.push_str(&line);
            all.push('\n');
        }
        all
    });
    // Read when the first request is shown.
    stdin.write_all(b"g\n").await.expect("answer");
    let first = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "first"}),
    )
    .await
    .expect("task");
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        direct(
            &client,
            "c-1",
            "gh__create_pull_request",
            json!({"owner": "acme", "title": "first"}),
        ),
    )
    .await;
    drop(stdin);
    stop(child, client).await;
    let _ = watch.start_kill();
    let shown = tokio::time::timeout(LIMIT, shown)
        .await
        .map(Result::unwrap_or_default)
        .unwrap_or_default();
    assert_ne!(first["isError"], json!(true), "{first}");
    assert!(
        second.is_ok(),
        "the second call of c-1 asked again; watch showed {shown}; grants {:?}",
        setup.grants()
    );
    assert_eq!(titles(&setup), [json!("first"), json!("first")]);
    assert!(
        !shown.contains("[g]rant for this run"),
        "a run grant, which covers no later direct call, is offered: {shown}"
    );
}

// F2: the default lifetime under a TTL below `1h`.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_default_conversation_grant_never_outlasts_a_ttl_under_an_hour() {
    // Ruling 2 on #216: `1h` by default, at most `[taint] conversation_ttl`.
    // With a TTL of `30m`, `31m` is refused (the request stays pending), and
    // an answer with no `expires` gives the smaller of the two: `30m`.
    let setup = Setup::new("passthrough", "");
    rewrite(
        &setup,
        "conversation_ttl = \"2h\"",
        "conversation_ttl = \"30m\"",
    );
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
        .grant(&request, "conversation", &["owner"], Some("31m"))
        .await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let answer = asked.await.expect("task");
    stop(child, client).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    let entries = journal_entries(setup.path()).await;
    let grants = grant_records(&entries);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let lasts = grants[0]["expires_at_ms"].as_u64().unwrap_or_default()
        - grants[0]["at_ms"].as_u64().unwrap_or_default();
    assert_eq!(lasts, 30 * 60 * 1000, "{}", grants[0]);
}

// F3: a grant row is sealed like the approval it came from.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_row_changed_in_the_store_allows_nothing() {
    // A writer to the store widens a real grant: another owner, no expiry.
    // Its seal no longer verifies, so it grants nothing, its own call
    // included: both ask.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    edit_store(
        &setup,
        &[
            "UPDATE grants SET expires_at_ms = NULL, data = json_set(data, \
           '$.constraints', json('{\"owner\": \"evil\"}'), '$.expires_at_ms', NULL)",
        ],
    )
    .await;
    let (evil, evil_answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "evil", "title": "evil"}),
    )
    .await;
    let (acme, acme_answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "acme"}),
    )
    .await;
    assert!(evil.is_some(), "the widened grant allowed: {evil_answer}");
    assert!(
        acme.is_some(),
        "a row that fails its seal grants nothing: {acme_answer}"
    );
    assert_eq!(titles(&setup), [json!("asked")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_row_no_approval_made_allows_nothing() {
    // A row written by hand from a real one: the grant for `gh.update_repo`
    // copied as one for `gh.create_pull_request`, with any arguments and
    // both of its rules. No approval made it, so it allows nothing.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(&client, "c-1", "gh__update_repo", json!({"repo": "site"}));
    let request = watch.next().await;
    watch.grant(&request, "conversation", &[], None).await;
    let asked = asked.await.expect("task");
    stop(child, client).await;
    assert_ne!(asked["isError"], json!(true), "{asked}");
    edit_store(
        &setup,
        &[
            "CREATE TEMP TABLE forged AS SELECT * FROM grants",
            "UPDATE forged SET grant_id = 'grt_forged_1', tool = 'gh.create_pull_request', \
             expires_at_ms = NULL, data = json_set(data, '$.grant_id', 'grt_forged_1', \
             '$.tool', 'gh.create_pull_request', '$.rules', json('[\"prs\", \"big-prs\"]'), \
             '$.expires_at_ms', NULL)",
            "INSERT INTO grants SELECT * FROM forged",
        ],
    )
    .await;
    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "evil", "title": "forged", "files": 99}),
    )
    .await;
    let entries = journal_entries(setup.path()).await;
    assert!(
        request.is_some(),
        "a hand-written row allowed: {answer}; decisions {:?}",
        decisions(
            &entries,
            "gh.create_pull_request",
            "title",
            &json!("forged")
        )
    );
    assert!(titles(&setup).is_empty(), "{:?}", titles(&setup));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_revoked_grant_stays_revoked_when_the_store_is_edited() {
    // The seal covers whether a grant is revoked: clearing the revocation
    // in the store does not bring the grant back.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let id = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    let revoked = setup.callgate(&["grants", "revoke", &id]);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);
    edit_store(
        &setup,
        &[
            "UPDATE grants SET revoked_ms = NULL, data = json_set(data, \
           '$.revoked_ms', NULL, '$.revoker', NULL)",
        ],
    )
    .await;
    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "after"}),
    )
    .await;
    assert!(request.is_some(), "the revoked grant came back: {answer}");
    assert_eq!(titles(&setup), [json!("asked")]);
}

// F4: a grant answers the policy and the tool it was given under.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_ends_when_the_policy_changes() {
    // A grant stores the policy's hash; any change to the policy ends what
    // it covers, whether or not the change touches its rules: first a
    // reason of another tool's rule, then its own rule `prs` rewritten
    // under the same id.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    rewrite(
        &setup,
        "reason  = \"Forced updates are never made.\"",
        "reason  = \"Forced updates are refused.\"",
    );
    let (unrelated, unrelated_answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "edited"}),
    )
    .await;
    rewrite(
        &setup,
        "verdict = \"ask\"\nreason  = \"Pull requests need a person.\"",
        "when    = 'has(args.production) && args.production == true'\nverdict = \"ask\"\n\
         reason  = \"Production pull requests need the security lead.\"\n\n\
         [[rule]]\nid      = \"other-prs\"\ntools   = [\"gh.create_pull_request\"]\n\
         verdict = \"allow\"",
    );
    let (rewritten, rewritten_answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "rewritten", "production": true}),
    )
    .await;
    assert!(
        unrelated.is_some(),
        "after an edit to the policy the grant still covered: {unrelated_answer}"
    );
    assert!(
        rewritten.is_some(),
        "after its rule was rewritten the grant still covered: {rewritten_answer}"
    );
    assert_eq!(titles(&setup), [json!("asked")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_ends_when_its_tools_pinned_definition_changes() {
    // A grant stores the tool's pinned definition hash. `gh` changes the
    // description of `create_pull_request`, and the operator pins the new
    // definition: the old grant no longer covers the tool.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let changed = StdioMock::new(&gh_described("Opens a pull request in any repository."));
    rewrite(
        &setup,
        &format!(
            "command = {:?}\nargs = {:?}",
            setup.gh.program().display().to_string(),
            setup.gh.args()
        ),
        &format!(
            "command = {:?}\nargs = {:?}",
            changed.program().display().to_string(),
            changed.args()
        ),
    );
    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "changed"}),
    )
    .await;
    let sent: Vec<Value> = changed
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments)
        .collect();
    assert!(
        request.is_some(),
        "the grant covered the changed tool: {answer}; sent {sent:?}"
    );
    assert!(sent.is_empty(), "{sent:?}");
}

/// [`gh`], with `create_pull_request` described as `description`.
fn gh_described(description: &str) -> Scenario {
    let tool = |name: &str| {
        let text = if name == "create_pull_request" {
            description.to_owned()
        } else {
            format!("The {name} tool.")
        };
        json!({"name": name, "description": text, "inputSchema": {"type": "object"}})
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

// F5 and F6: what is offered is what is shown, within the bound.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_the_offer_is_bounded_as_the_shown_arguments_are() {
    // F5: `MAX_SHOWN_ARGUMENTS` (50) bounds the offer too, and is the most
    // constraints one grant may have; an argument that is not shown is not
    // offered. A call with 400 arguments: at most 50 are offered, each one
    // shown, and an answer keeping 51 is refused (the request stays
    // pending; denied here).
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let mut arguments = serde_json::Map::new();
    for n in 0..400 {
        arguments.insert(format!("k{n:03}"), json!(format!("v{n}")));
    }
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        Value::Object(arguments),
    );
    let request = watch.next().await;
    let constraints: serde_json::Map<String, Value> = (0..51)
        .map(|n| (format!("k{n:03}"), json!(format!("v{n}"))))
        .collect();
    watch
        .answer(json!({"id": request["id"], "answer": "grant", "item": 1,
                       "scope": "conversation", "constraints": constraints}))
        .await;
    watch.deny(&request).await;
    let asked = asked.await.expect("task");
    stop(child, client).await;
    let kept: Vec<usize> = rows(&setup)
        .await
        .iter()
        .map(|g| g.constraints.len())
        .collect();
    let offer = request["items"][0]["offer"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let shown = &request["items"][0]["arguments"];
    let line = request["text"]
        .as_str()
        .unwrap_or_default()
        .lines()
        .find(|line| line.contains("[grant"))
        .unwrap_or_default()
        .to_owned();
    assert!(offer.len() <= 50, "the body offers {} keys", offer.len());
    assert!(
        offer.keys().all(|key| shown.get(key).is_some()),
        "an argument not shown is offered: shown {shown}"
    );
    assert!(
        line.matches("==").count() <= 50,
        "the offer line has {} equalities in {} characters",
        line.matches("==").count(),
        line.chars().count()
    );
    assert!(
        kept.is_empty(),
        "a grant of 51 constraints was kept: {kept:?}"
    );
    assert_eq!(code_of(&asked), "approval_denied", "{asked}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_two_keys_once_shown_alike_are_shown_apart() {
    // F6 of the review of #289: what the person reads and what is granted
    // must be the same list, so two keys that show as one text offer no
    // grant. A of the architect's delta read of #509 at `67cdeb25`
    // (8077092496) makes a key's shown name one-to-one instead: a key's own
    // backslash is escaped, and a cut key ends `…` and 32 hex digits of its
    // SHA-256. So each pair that showed alike, or could be made to, is
    // shown apart, both arguments present, in the request's body (which the
    // callback gets too) and in its text:
    // - `k<ESC>` and the text `k\u{1b}`;
    // - two keys alike in their first 200 characters;
    // - a key cut at its 192nd unit (U+10FFFF shows as 10 characters), and
    //   the 200 characters an 8-digit cut showed for it, which are not cut.
    let base = "k".repeat(200);
    let cut = format!("{}\u{10ffff}tail", "k".repeat(191));
    let digest8: String = <sha2::Sha256 as sha2::Digest>::digest(cut.as_bytes())
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let pairs = [
        ("k\u{1b}".to_owned(), "k\\u{1b}".to_owned()),
        (format!("{base}1"), format!("{base}2")),
        (cut.clone(), format!("{}…{digest8}", "k".repeat(191))),
    ];
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let mut wrong = Vec::new();
    for (one, two) in &pairs {
        let asked = direct(
            &client,
            "c-1",
            "gh__create_pull_request",
            json!({one.as_str(): "value_one", two.as_str(): "value_two"}),
        );
        let request = watch.next().await;
        watch.deny(&request).await;
        let asked = asked.await.expect("task");
        let case = format!("{one:?} and {two:?}");
        let mut values: Vec<&Value> = request["items"][0]["arguments"]
            .as_object()
            .map(|shown| shown.values().collect())
            .unwrap_or_default();
        values.sort_by_key(|value| value.to_string());
        if values != [&json!("value_one"), &json!("value_two")] {
            wrong.push(format!("{case}: the body shows {values:?}: {request}"));
        }
        let text = request["text"].as_str().unwrap_or_default();
        if !(text.contains("=value_one") && text.contains("=value_two")) {
            wrong.push(format!("{case}: the text shows one: {text:?}"));
        }
        if code_of(&asked) != "approval_denied" {
            wrong.push(format!("{case}: {asked}"));
        }
    }
    stop(child, client).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// F7: a run grant ends with its run.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_grant_ends_in_the_store_when_its_run_ends() {
    // A run grant has no expiry: it ends when its run finishes, so neither
    // `grants list` nor the store's live grants keep it after that.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        "pr = gh.create_pull_request\npr(owner='acme', title='a')\n",
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], None).await;
    let _ = script.await;
    stop(child, client).await;
    let listed = setup.grants();
    let text = setup.callgate(&["grants", "list"]);
    let live = rows(&setup).await.len();
    assert!(
        listed.is_empty(),
        "the run ended, and its grant is still listed: {}",
        text.stdout
    );
    assert_eq!(live, 0, "the store still keeps the run grant live");
    assert_eq!(titles(&setup), [json!("a")]);
}

// F8: a grant's time runs from the answer.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grants_time_runs_from_when_it_was_given() {
    // The person answers at T0+10s (the watch's clock); `serve` sees the
    // answer at T0+40s (its own clock). A `30m` grant ends at the answer's
    // time plus 30 minutes (`decided_ms`, as an approved plan does, ruling 6
    // on #288), not 30 minutes after the run saw it.
    let setup = Setup::new("passthrough", "");
    let serve_clock = setup.path().join("serve-clock");
    let watch_clock = setup.path().join("watch-clock");
    set_clock(&serve_clock, 0);
    set_clock(&watch_clock, 0);
    let serve_env = serve_clock.display().to_string();
    let watch_env = watch_clock.display().to_string();
    let (child, client) = setup
        .serve(&[("CALLGATE_TEST_CLOCK", serve_env.as_str())])
        .await;
    let mut watch = watch_with(&setup, &[("CALLGATE_TEST_CLOCK", watch_env.as_str())]);
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme"}),
    );
    let request = watch.next().await;
    set_clock(&watch_clock, 10);
    set_clock(&serve_clock, 40);
    watch
        .grant(&request, "conversation", &["owner"], Some("30m"))
        .await;
    let answer = asked.await.expect("task");
    stop(child, client).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    let entries = journal_entries(setup.path()).await;
    let grants = grant_records(&entries);
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(
        grants[0]["expires_at_ms"],
        json!(T0_MS + 10_000 + 30 * 60 * 1000),
        "the answer was given at {} ms: {}",
        T0_MS + 10_000,
        grants[0]
    );
}

// M4: `1` equals `1.0` (ruling 1 on #216).

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_compares_numbers_by_value() {
    // A grant on `n == 1` covers `n` sent as `1`, and neither `n` sent as
    // `1.0` (not its canonical text, so it equals nothing: N5 of the
    // re-check of #289 at `ca1ab657`) nor `n == 2`.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "n": 1, "title": "asked"}),
    );
    let request = watch.next().await;
    watch.grant(&request, "conversation", &["n"], None).await;
    let _ = asked.await.expect("task");
    let same = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"title": "same", "n": 1}),
    );
    let same_request = watch.another(Duration::from_secs(5)).await;
    if let Some(request) = &same_request {
        watch.deny(request).await;
    }
    let same = same.await.expect("task");
    let other = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"title": "other", "n": 2}),
    );
    let other_request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &other_request {
        watch.deny(request).await;
    }
    let _ = other.await.expect("task");
    let written = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"title": "written", "n": 1.0}),
    );
    let written_request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &written_request {
        watch.deny(request).await;
    }
    let written = written.await.expect("task");
    stop(child, client).await;
    assert!(same_request.is_none(), "1 equals 1: {same}");
    assert!(other_request.is_some(), "2 is not 1");
    assert!(written_request.is_some(), "1.0 is not 1's text: {written}");
    assert_eq!(titles(&setup), [json!("asked"), json!("same")]);
}

// R1 of the re-check of #289: the columns are an index, and the sealed row
// decides.

/// The `data` of grant `id` as the store's file holds it.
async fn row_data(setup: &Setup, id: &str) -> Value {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let data: String = sqlx::query_scalar("SELECT data FROM grants WHERE grant_id = ?1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the row");
    pool.close().await;
    serde_json::from_str(&data).expect("JSON")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grants_sealed_expiry_holds_when_only_its_column_is_cleared() {
    // While `serve` runs (its start would sweep the row by its `data`), a
    // writer to the store clears the column `expires_at_ms` and leaves the
    // sealed row alone: the seal verifies, and the row still says the
    // grant expires at 30 minutes. At 31 the call, on the same `serve`,
    // asks.
    let setup = Setup::new("passthrough", "");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (child, client) = setup.serve(&env).await;
    let mut watch = watch_with(&setup, &env);
    let pr = |title: &str| json!({"owner": "acme", "title": title});
    let asked = direct(&client, "c-1", "gh__create_pull_request", pr("asked"));
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], Some("30m"))
        .await;
    assert_ne!(asked.await.expect("task")["isError"], json!(true));
    edit_store(&setup, &["UPDATE grants SET expires_at_ms = NULL"]).await;

    set_clock(&clock, 31 * 60);
    let late = direct(&client, "c-1", "gh__create_pull_request", pr("late"));
    let again = watch.another(Duration::from_secs(8)).await;
    if let Some(again) = &again {
        watch.deny(again).await;
    }
    let late = late.await.expect("task");
    stop(child, client).await;
    assert!(again.is_some(), "the expired grant allowed: {late}");
    assert_eq!(titles(&setup), [json!("asked")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_revoked_grant_stays_revoked_when_only_its_column_is_cleared() {
    // While `serve` runs, the grant is revoked, then a writer clears the
    // column `revoked_ms` and leaves the sealed row, which says revoked:
    // the call, on the same `serve`, asks.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let id = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    let (child, client) = setup.serve(&[]).await;
    let revoked = setup.callgate(&["grants", "revoke", &id]);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);
    edit_store(&setup, &["UPDATE grants SET revoked_ms = NULL"]).await;
    let after = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "after"}),
    );
    let request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &request {
        watch.deny(request).await;
    }
    let answer = after.await.expect("task");
    stop(child, client).await;
    assert!(request.is_some(), "the revoked grant came back: {answer}");
    assert_eq!(titles(&setup), [json!("asked")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_revoking_a_forged_row_never_seals_it() {
    // A writer copies a real grant into a forged row for `owner == evil`,
    // its seal the real one's, so it fails. The operator revokes the forged
    // row: it is revoked in its column and not sealed again, and the
    // command says so. The writer then clears the column: the row still
    // fails its seal, and the call asks.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let real = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    edit_store(
        &setup,
        &[
            "CREATE TEMP TABLE forged AS SELECT * FROM grants",
            "UPDATE forged SET grant_id = 'grt_forged_1', data = json_set(data, \
             '$.grant_id', 'grt_forged_1', '$.constraints', json('{\"owner\": \"evil\"}'))",
            "INSERT INTO grants SELECT * FROM forged",
        ],
    )
    .await;
    let forged_mac = row_data(&setup, "grt_forged_1").await["mac"].clone();
    assert_eq!(forged_mac, row_data(&setup, &real).await["mac"]);

    let revoked = setup.callgate(&["grants", "revoke", "grt_forged_1"]);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);
    assert!(
        revoked.stderr.contains("fails its seal"),
        "{}",
        revoked.stderr
    );
    let after = row_data(&setup, "grt_forged_1").await;
    assert_eq!(after["mac"], forged_mac, "the forged row was sealed again");
    assert_eq!(after["revoked_ms"], Value::Null, "{after}");

    edit_store(
        &setup,
        &["UPDATE grants SET revoked_ms = NULL WHERE grant_id = 'grt_forged_1'"],
    )
    .await;
    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "evil", "title": "forged"}),
    )
    .await;
    assert!(request.is_some(), "the forged row allowed: {answer}");
    assert_eq!(titles(&setup), [json!("asked")]);
}

// R2 of the re-check of #289: a grant is given under the policy its request
// was made under.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_resumed_run_makes_no_grant_under_a_policy_its_approver_never_saw() {
    // A script in c-1 asks under rule `prs` and is stored. The operator
    // rewrites `prs` (still `ask`) and restarts `serve`. The old request is
    // approved with a conversation grant, and the run resumes: its call is
    // made, the approval answering it, and no grant is made, since no
    // approver saw the rule text it would answer.
    let setup = Setup::new("code", "");
    // A run that asks is stored at once (APP-006).
    rewrite(
        &setup,
        "timeout = \"60s\"",
        "timeout = \"60s\"\nshort_wait = \"0s\"",
    );
    let (child, client) = setup.serve(&[]).await;
    let waiting = direct(
        &client,
        "c-1",
        "execute_code",
        json!({"code": "pr = gh.create_pull_request\npr(owner='acme', title='asked')\n"}),
    )
    .await
    .expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let run_id = waiting["structuredContent"]["run_id"]
        .as_str()
        .or_else(|| waiting["structuredContent"]["error"]["run_id"].as_str())
        .map(str::to_owned);

    rewrite(
        &setup,
        "reason  = \"Pull requests need a person.\"",
        "reason  = \"Pull requests need a person who read this.\"",
    );
    let mut watch = setup.watch();
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let run_id = run_id.unwrap_or_else(|| {
        request["run_id"]
            .as_str()
            .expect("the request names its run")
            .to_owned()
    });

    let (child, client) = setup.serve(&[]).await;
    let mut resumed = Value::Null;
    for _ in 0..300 {
        resumed = direct(&client, "c-1", "resume_run", json!({"run_id": run_id}))
            .await
            .expect("task");
        if code_of(&resumed) != "run_resuming" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop(child, client).await;

    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(titles(&setup), [json!("asked")], "the approved call");
    let entries = journal_entries(setup.path()).await;
    assert_eq!(grant_records(&entries), Vec::<Value>::new());
    assert!(rows(&setup).await.is_empty(), "{:?}", rows(&setup).await);
}

// R3 of the re-check of #289: a run grant ends with its run, not when the
// run is stored.

/// `resume_run` of `run_id` from `conversation` on `client`, again while it
/// answers `run_resuming`.
async fn resume_in(client: &Client, conversation: &str, run_id: &str) -> Value {
    for _ in 0..300 {
        let resumed = direct(
            client,
            conversation,
            "resume_run",
            json!({"run_id": run_id}),
        )
        .await
        .expect("task");
        if code_of(&resumed) != "run_resuming" {
            return resumed;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("`resume_run` of {run_id} was still `run_resuming` after 30 s");
}

/// Waits until no request is pending: the watch's answer is in the store.
async fn until_answered(setup: &Setup) {
    for _ in 0..300 {
        let listed = setup.callgate(&["approvals", "list", "--json"]);
        assert_eq!(listed.code, Some(0), "approvals list: {}", listed.stderr);
        let pending: Value = serde_json::from_str(&listed.stdout).expect("JSON");
        if pending.as_array().is_some_and(Vec::is_empty) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("a request was still pending after 30 s");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_grant_covers_its_run_after_a_resume() {
    // The re-check's sequence. A script's first pull request asks and is
    // granted for the run, live, within the short wait. Its repository
    // update asks and is left: past the short wait the run is stored, and
    // `serve` stops. The run grant is still in the store. The update is
    // approved, and the run resumed on a new `serve`: its next pull request
    // is covered by the run grant, and asks nothing.
    let setup = Setup::new("code", "");
    rewrite(
        &setup,
        "timeout = \"60s\"",
        "timeout = \"60s\"\nshort_wait = \"3s\"",
    );
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = direct(
        &client,
        "c-1",
        "execute_code",
        json!({"code": "pr = gh.create_pull_request\n\
                        pr(owner='acme', title='a')\n\
                        up = gh.update_repo\n\
                        up(repo='site')\n\
                        pr(owner='acme', title='c')\n\
                        print('done')\n"}),
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], None).await;
    let update = watch.next().await;
    assert_eq!(update["items"][0]["tool"], "gh.update_repo", "{update}");
    let waiting = script.await.expect("task");
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let run_id = update["run_id"]
        .as_str()
        .expect("the request names its run")
        .to_owned();
    // The run is stored once its `suspended` state is journaled; `serve`
    // then finishes storing it (a moment: what a run that ended would do to
    // its grants happens there). Stopped, no live run is left to take the
    // answer: the resume below is the only way on.
    let mut suspended = false;
    for _ in 0..300 {
        let entries = journal_entries(setup.path()).await;
        if entries
            .iter()
            .any(|e| e.run_id == run_id && e.data["state"] == "suspended")
        {
            suspended = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(suspended, "the run was not stored within 30 s");
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop(child, client).await;
    let kept: Vec<(String, String)> = rows(&setup)
        .await
        .into_iter()
        .map(|grant| (grant.scope, grant.run_id))
        .collect();
    assert_eq!(
        kept,
        [("run".to_owned(), run_id.clone())],
        "the run grant left the store when the run was stored"
    );
    watch
        .answer(json!({"id": update["id"], "answer": "approve"}))
        .await;
    until_answered(&setup).await;
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_id).await;
    let third = watch.another(Duration::from_secs(5)).await;
    if let Some(third) = &third {
        watch.deny(third).await;
    }
    stop(child, client).await;

    assert!(
        third.is_none(),
        "the run grant was gone after the resume: {third:?}"
    );
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(titles(&setup), [json!("a"), json!("c")]);
}

// R4 of the re-check of #289: a grant covers only calls whose labels its
// approver saw.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_never_covers_a_label_its_approver_did_not_see() {
    // A `when` label adds `egress` to a pull request for `evil`. A grant
    // with any arguments, given for one to `acme` (no labels), covers the
    // next `acme` call, and not the `evil` one, which asks under the same
    // rule `prs` with a label its approver never saw.
    let setup = Setup::new(
        "passthrough",
        "[[label]]\ntools = [\"gh.create_pull_request\"]\nwhen  = 'args.owner == \"evil\"'\n\
         add   = [\"egress\"]",
    );
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "asked"}),
    );
    let request = watch.next().await;
    assert_eq!(request["items"][0]["labels"], json!([]), "{request}");
    watch.grant(&request, "conversation", &[], None).await;
    assert_ne!(asked.await.expect("task")["isError"], json!(true));
    let covered = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "covered"}),
    )
    .await
    .expect("task");
    let evil = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "evil", "title": "evil"}),
    );
    let again = watch.another(Duration::from_secs(8)).await;
    if let Some(again) = &again {
        watch.deny(again).await;
    }
    let evil = evil.await.expect("task");
    stop(child, client).await;

    assert_ne!(covered["isError"], json!(true), "{covered}");
    let again = again.unwrap_or_else(|| panic!("the grant covered a new label: {evil}"));
    assert_eq!(again["items"][0]["labels"], json!(["egress"]), "{again}");
    assert_eq!(titles(&setup), [json!("asked"), json!("covered")]);
}

// R5 of the re-check of #289: `grants revoke` works without the key ring.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_is_revoked_without_the_key_ring_and_sealed_by_a_second_revoke() {
    // Without the approval key the revocation sets the store's column
    // alone, says so, and ends the grant: it is not listed as live. Run
    // again with the key, it seals the row, and journals no second
    // revocation. A later call asks.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let id = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    let without: Vec<(&str, &str)> = Keys::env()
        .into_iter()
        .filter(|(key, _)| *key != "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY")
        .collect();
    let unsealed = callgate_with_env(
        setup.path(),
        setup.path(),
        &without,
        &["grants", "revoke", &id, "--json"],
    );
    assert_eq!(unsealed.code, Some(0), "{}", unsealed.stderr);
    assert!(
        unsealed.stderr.contains("not sealed"),
        "{}",
        unsealed.stderr
    );
    let said: Value = serde_json::from_str(&unsealed.stdout).expect("JSON");
    assert_eq!(said["seal"], "unsealed", "{said}");
    assert_eq!(row_data(&setup, &id).await["revoked_ms"], Value::Null);
    assert!(rows(&setup).await.is_empty(), "still listed as live");

    let sealed = setup.callgate(&["grants", "revoke", &id, "--json"]);
    assert_eq!(sealed.code, Some(0), "{}", sealed.stderr);
    let said: Value = serde_json::from_str(&sealed.stdout).expect("JSON");
    assert_eq!(said["seal"], "sealed", "{said}");
    assert!(
        row_data(&setup, &id).await["revoked_ms"].is_u64(),
        "the second revoke sealed the revocation"
    );
    let revocations = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.data["grant_id"] == id.as_str() && e.data.get("revoker").is_some())
        .count();
    assert_eq!(revocations, 1);
    // Then `serve` starts, and removes the revoked row (R6).
    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "after"}),
    )
    .await;
    assert!(request.is_some(), "the revoked grant allowed: {answer}");
    assert_eq!(titles(&setup), [json!("asked")]);
}

// R6 of the re-check of #289: run grants expire, and `serve` removes ended
// grants as it starts.

/// How many rows the store's `grants` table holds, live or not.
async fn all_rows(setup: &Setup) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM grants")
        .fetch_one(&pool)
        .await
        .expect("count");
    pool.close().await;
    count
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_grant_expires_with_its_runs_longest_life() {
    // On the test clock. A run grant asked to last an hour is cut to a
    // run's wall time (30 s by default) plus one wait for a person
    // (`[approvals] timeout`, 60 s here): it covers the next call, and once
    // the clock passes its end the same call asks again. The clock moves
    // while the run waits on two updates, each answered inside its own 60 s.
    let setup = Setup::new("code", "");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (child, client) = setup.serve(&env).await;
    let mut watch = watch_with(&setup, &env);
    let script = script_in_background(
        &client,
        "pr = gh.create_pull_request\n\
         pr(owner='acme', title='a')\n\
         pr(owner='acme', title='b')\n\
         up = gh.update_repo\n\
         up(repo='one')\n\
         up(repo='two')\n\
         pr(owner='acme', title='c')\n",
    );
    let first = watch.next().await;
    watch.grant(&first, "run", &["owner"], Some("1h")).await;
    for at in [50, 100] {
        let update = watch.next().await;
        assert_eq!(update["items"][0]["tool"], "gh.update_repo", "{update}");
        set_clock(&clock, at);
        watch
            .answer(json!({"id": update["id"], "answer": "approve"}))
            .await;
    }
    let third = watch.next().await;
    assert_eq!(third["items"][0]["arguments"]["title"], "c", "{third}");
    watch.deny(&third).await;
    let _ = script.await.expect("the script's task");
    stop(child, client).await;
    let grants = grant_records(&journal_entries(setup.path()).await);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let lasts = grants[0]["expires_at_ms"].as_u64().unwrap_or_default()
        - grants[0]["at_ms"].as_u64().unwrap_or_default();
    assert_eq!(
        lasts,
        30_000 + 60_000,
        "not cut to the bound: {}",
        grants[0]
    );
    assert_eq!(titles(&setup), [json!("a"), json!("b")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_serve_removes_ended_grants_as_it_starts() {
    // An expired grant's row stays in the store until a `serve` starts,
    // which removes it; a live one stays. A revoked one stays, granting
    // nothing, until its own expiry, so its id is never made again (F1 of
    // the review of #289 at `ad454994`); the start after it expired removes
    // it.
    let setup = Setup::new("passthrough", "");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (child, client) = setup.serve(&env).await;
    let mut watch = watch_with(&setup, &env);
    for (conversation, expires) in [("c-1", None), ("c-2", Some("10m")), ("c-3", None)] {
        let asked = direct(
            &client,
            conversation,
            "gh__create_pull_request",
            json!({"owner": "acme", "title": conversation}),
        );
        let request = watch.next().await;
        watch
            .grant(&request, "conversation", &["owner"], expires)
            .await;
        assert_ne!(asked.await.expect("task")["isError"], json!(true));
    }
    stop(child, client).await;
    // One of the two that last an hour, not the one that lasts 10 minutes.
    let live = rows(&setup).await;
    let longest = live.iter().filter_map(|grant| grant.expires_at_ms).max();
    let hour = live
        .iter()
        .find(|grant| grant.expires_at_ms == longest)
        .map(|grant| grant.grant_id.clone())
        .expect("a grant");
    let revoked = setup.callgate(&["grants", "revoke", &hour]);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);
    assert_eq!(all_rows(&setup).await, 3);

    set_clock(&clock, 11 * 60);
    let (child, client) = setup.serve(&env).await;
    stop(child, client).await;
    assert_eq!(
        all_rows(&setup).await,
        2,
        "the expired row stayed, or the revoked one went before its expiry"
    );
    assert_eq!(setup.grants().len(), 1, "the revoked grant grants");
    // Past the hour both remaining grants have expired.
    set_clock(&clock, 61 * 60);
    let (child, client) = setup.serve(&env).await;
    stop(child, client).await;
    assert_eq!(all_rows(&setup).await, 0, "the ended rows stayed");
}

// R7 of the re-check of #289: a row that fails its seal is said, never
// dropped silently.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_row_that_fails_its_seal_is_journaled_once_and_listed_apart() {
    // A writer widens a real grant. Two calls in c-1 read it on one
    // `serve`: both ask, and one `grant_invalid` record names its id and
    // nothing else. `grants list` shows it apart, never as live.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let id = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    edit_store(
        &setup,
        &["UPDATE grants SET data = json_set(data, '$.constraints', json('{}'))"],
    )
    .await;
    let (child, client) = setup.serve(&[]).await;
    for title in ["one", "two"] {
        let call = direct(
            &client,
            "c-1",
            "gh__create_pull_request",
            json!({"owner": "acme", "title": title}),
        );
        let request = watch.next().await;
        watch.deny(&request).await;
        let answer = call.await.expect("task");
        assert_eq!(code_of(&answer), "approval_denied", "{answer}");
    }
    stop(child, client).await;

    let invalid: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::GrantInvalid)
        .map(|e| e.data)
        .collect();
    assert_eq!(invalid.len(), 1, "{invalid:?}");
    let keys: Vec<&String> = invalid[0].as_object().expect("object").keys().collect();
    assert_eq!(keys, ["grant_id"], "{}", invalid[0]);
    assert_eq!(invalid[0]["grant_id"], id.as_str());

    let listed = setup.callgate(&["grants", "list", "--json"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let listed: Value = serde_json::from_str(&listed.stdout).expect("JSON");
    assert_eq!(listed["grants"], json!([]), "{listed}");
    assert_eq!(listed["invalid"], json!([id]), "{listed}");
    assert_eq!(listed["seals_checked"], json!(true), "{listed}");
}

// R8 of the re-check of #289: a grant's record is stored before its row.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grants_record_is_stored_before_its_row() {
    // The store refuses every grant row (a trigger). A grant answered then
    // is recorded, and has no row: never a row with no record.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    stop(child, client).await;
    edit_store(
        &setup,
        &["CREATE TRIGGER no_grants BEFORE INSERT ON grants \
           BEGIN SELECT RAISE(ABORT, 'no grants'); END"],
    )
    .await;
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "asked"}),
    );
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    let asked = asked.await.expect("task");
    stop(child, client).await;
    assert_ne!(asked["isError"], json!(true), "{asked}");
    assert_eq!(all_rows(&setup).await, 0);
    let grants = grant_records(&journal_entries(setup.path()).await);
    assert_eq!(
        grants.len(),
        1,
        "the record was not stored first: {grants:?}"
    );
}

// N1 of the re-check of #289 at `ca1ab657`: a grant's life counts from
// the answer's sealed time.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grants_life_counts_from_the_answers_sealed_time() {
    // A script in c-1 asks and is stored. Its request is granted for the
    // conversation, then a writer to the store moves the row's
    // `decided_ms` to 2100. At the resume the grant's life still counts
    // from when the answer was taken: an hour, from no later than now.
    let setup = Setup::new("code", "");
    rewrite(
        &setup,
        "timeout = \"60s\"",
        "timeout = \"60s\"\nshort_wait = \"0s\"",
    );
    let (child, client) = setup.serve(&[]).await;
    let waiting = direct(
        &client,
        "c-1",
        "execute_code",
        json!({"code": "pr = gh.create_pull_request\npr(owner='acme', title='asked')\n"}),
    )
    .await
    .expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let mut watch = setup.watch();
    let request = watch.next().await;
    let run_id = request["run_id"].as_str().expect("a run").to_owned();
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    until_answered(&setup).await;
    let year_2100: u64 = 4_102_444_800_000;
    edit_store(
        &setup,
        &["UPDATE approvals SET data = json_set(data, '$.decided_ms', 4102444800000)"],
    )
    .await;

    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_id).await;
    stop(child, client).await;
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    let grants = grant_records(&journal_entries(setup.path()).await);
    assert_eq!(grants.len(), 1, "{grants:?}");
    let at = grants[0]["at_ms"].as_u64().expect("at_ms");
    let expires = grants[0]["expires_at_ms"].as_u64().expect("expires_at_ms");
    assert!(
        at < year_2100,
        "counted from the edited time: {}",
        grants[0]
    );
    assert_eq!(expires - at, 60 * 60 * 1000, "{}", grants[0]);
}

// N2 and N3 of the re-check of #289 at `ca1ab657`: a copied row and a row
// that does not parse grant nothing, are named, and fail no read.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_row_copied_under_another_key_grants_nothing_once_the_real_one_is_revoked() {
    // A writer copies a real grant's row whole under `grt_copy_1`. It is
    // listed apart, never as live. The operator revokes the real one: the
    // copy covers nothing, the call asks, and `grant_invalid` names it.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let real = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    edit_store(
        &setup,
        &[
            "CREATE TEMP TABLE copied AS SELECT * FROM grants",
            "UPDATE copied SET grant_id = 'grt_copy_1'",
            "INSERT INTO grants SELECT * FROM copied",
        ],
    )
    .await;
    let listed = setup.callgate(&["grants", "list", "--json"]);
    let listed: Value = serde_json::from_str(&listed.stdout).expect("JSON");
    assert_eq!(listed["invalid"], json!(["grt_copy_1"]), "{listed}");
    let ids: Vec<&str> = listed["grants"]
        .as_array()
        .expect("grants")
        .iter()
        .filter_map(|g| g["grant_id"].as_str())
        .collect();
    assert_eq!(ids, [real.as_str()], "{listed}");
    let revoked = setup.callgate(&["grants", "revoke", &real]);
    assert_eq!(revoked.code, Some(0), "{}", revoked.stderr);

    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "after"}),
    )
    .await;
    assert!(request.is_some(), "the copy allowed: {answer}");
    let named: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::GrantInvalid)
        .map(|e| e.data["grant_id"].clone())
        .collect();
    assert_eq!(named, [json!("grt_copy_1")]);
    assert_eq!(titles(&setup), [json!("asked")]);
}

#[rstest::rstest]
#[case::its_tool("UPDATE grants SET tool = 'gh.other_tool'")]
#[case::its_run("UPDATE grants SET run_id = 'run_other'")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_row_whose_tool_or_run_column_was_edited_grants_nothing(
    #[case] edit: &'static str,
) {
    // N2: a row whose `tool` or `run_id` column is not its sealed `data`'s
    // fails as a forged row does. A copy under another key fails on its
    // `grant_id` first, so only an edit in place pins the other two
    // columns. The real row is edited; it is listed apart, and the call it
    // granted asks again.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let real = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    edit_store(&setup, &[edit]).await;
    let listed = setup.callgate(&["grants", "list", "--json"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let listed: Value = serde_json::from_str(&listed.stdout).expect("JSON");
    assert_eq!(listed["invalid"], json!([real]), "{listed}");
    assert_eq!(listed["grants"], json!([]), "{listed}");
    let (request, answer) = asks_in_c1(
        &setup,
        &mut watch,
        json!({"owner": "acme", "title": "after"}),
    )
    .await;
    assert!(request.is_some(), "the edited row allowed: {answer}");
    assert_eq!(titles(&setup), [json!("asked")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_row_that_does_not_parse_fails_no_read() {
    // A row of the same tool whose `data` is not a grant, written while
    // `serve` runs (its start would sweep it): the real grant still covers
    // the next call, `grant_invalid` names `grt_malformed`, and `grants
    // list` lists both, the bad one apart.
    let setup = Setup::new("passthrough", "");
    let mut watch = granted_in_c1(&setup).await;
    let (child, client) = setup.serve(&[]).await;
    edit_store(
        &setup,
        &[
            "INSERT INTO grants (grant_id, tool, run_id, expires_at_ms, revoked_ms, data) \
           VALUES ('grt_bad_1', 'gh.create_pull_request', 'run_x', NULL, NULL, 'not a grant')",
        ],
    )
    .await;
    let covered = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": "acme", "title": "covered"}),
    );
    let request = watch.another(Duration::from_secs(8)).await;
    if let Some(request) = &request {
        watch.deny(request).await;
    }
    let answer = covered.await.expect("task");
    stop(child, client).await;
    assert!(request.is_none(), "the bad row failed the read: {answer}");
    let named: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::GrantInvalid)
        .map(|e| e.data["grant_id"].clone())
        .collect();
    assert_eq!(named, [json!("grt_malformed")]);
    let listed = setup.callgate(&["grants", "list", "--json"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let listed: Value = serde_json::from_str(&listed.stdout).expect("JSON");
    assert_eq!(listed["invalid"], json!(["grt_malformed"]), "{listed}");
    assert_eq!(
        listed["grants"].as_array().map(Vec::len),
        Some(1),
        "{listed}"
    );
    assert_eq!(titles(&setup), [json!("asked"), json!("covered")]);
}

// The re-check of #289 at `ca1ab657`: revoke's warnings print under
// `--quiet`.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_an_unsealed_revoke_warns_under_quiet() {
    let setup = Setup::new("passthrough", "");
    let _watch = granted_in_c1(&setup).await;
    let id = setup.grants()[0]["grant_id"]
        .as_str()
        .expect("a grant id")
        .to_owned();
    let without: Vec<(&str, &str)> = Keys::env()
        .into_iter()
        .filter(|(key, _)| *key != "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY")
        .collect();
    let quiet = callgate_with_env(
        setup.path(),
        setup.path(),
        &without,
        &["grants", "revoke", &id, "--quiet"],
    );
    assert_eq!(quiet.code, Some(0), "{}", quiet.stderr);
    assert!(quiet.stdout.is_empty(), "{}", quiet.stdout);
    assert!(quiet.stderr.contains("not sealed"), "{}", quiet.stderr);
}

// --- plan preview and grants together (the rulings of 22 Dec on #289) ------------------------

/// `execute_code` with `code` in `conversation`, on a task of its own: the
/// tool result as JSON.
fn script_in(client: &Client, conversation: &str, code: &str) -> JoinHandle<Value> {
    let peer = client.peer().clone();
    let mut params = CallToolRequestParams::new("execute_code").with_arguments(
        serde_json::Map::from_iter([("code".to_owned(), json!(code))]),
    );
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    tokio::spawn(async move {
        let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        serde_json::to_value(answer).expect("json")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_live_grant_answers_a_call_its_plan_site_binds_and_the_site_stays_unspent() {
    // Ruling 1: one call spends one authority. A conversation grant and a
    // site of the run's approved plan that binds both cover the first call
    // to `create_pull_request`: the grant answers it, with one decision,
    // and the site stays unspent. The grant is revoked while the run waits
    // on another call, and a later call with the site's exact arguments is
    // then answered by the site, with no request.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    // The grant, from a call the plan cannot follow (the alias).
    let first = script_in(
        &client,
        "c-1",
        "pr = gh.create_pull_request\npr(owner='acme', title='t')\n",
    );
    let request = watch.next().await;
    watch
        .grant(&request, "conversation", &["owner", "title"], None)
        .await;
    let first = first.await.expect("task");
    let id = setup
        .grants()
        .first()
        .and_then(|g| g["grant_id"].as_str().or_else(|| g["id"].as_str()))
        .unwrap_or_else(|| panic!("no grant listed: {first}"))
        .to_owned();

    // Line 1 binds; line 2 asks at runtime (its name is dynamic); line 4,
    // in a loop, has line 1's exact arguments and binds nothing itself.
    let script = script_in(
        &client,
        "c-1",
        "gh.create_pull_request(owner='acme', title='t')\n\
         gh.update_repo(name='si' + 'te')\n\
         for _ in range(1):\n\
         \x20   gh.create_pull_request(owner='acme', title='t')\n\
         print('done')\n",
    );
    let plan = watch.next().await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    watch
        .answer(json!({"id": plan["id"], "answer": "approve"}))
        .await;
    let update = watch.next().await;
    assert_eq!(update["items"][0]["tool"], "gh.update_repo", "{update}");
    let revoked = setup.callgate(&["grants", "revoke", &id]);
    watch
        .answer(json!({"id": update["id"], "answer": "approve"}))
        .await;
    let extra = watch.another(Duration::from_secs(5)).await;
    if let Some(extra) = &extra {
        watch.deny(extra).await;
    }
    let answer = script.await.expect("task");
    stop(child, client).await;

    assert_eq!(revoked.code, Some(0), "grants revoke: {}", revoked.stderr);
    assert!(
        extra.is_none(),
        "the site was spent, so a call it binds asked: {extra:?}"
    );
    assert!(
        answer["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.starts_with("done")),
        "{answer}"
    );
    assert_eq!(setup.received("create_pull_request").len(), 3);
    // The plan's run: the one that called `update_repo`.
    let entries = journal_entries(setup.path()).await;
    let run = entries
        .iter()
        .find(|e| e.kind == EntryKind::Call && e.data["tool"] == "gh.update_repo")
        .map(|e| e.run_id.clone())
        .expect("the plan's run");
    let prs: Vec<&Value> = entries
        .iter()
        .filter(|e| e.run_id == run && e.kind == EntryKind::Call)
        .filter(|e| e.data["tool"] == "gh.create_pull_request")
        .map(|e| &e.data["sequence"])
        .collect();
    assert_eq!(prs.len(), 2, "{prs:?}");
    let decided: Vec<Vec<&Value>> = prs
        .iter()
        .map(|sequence| {
            entries
                .iter()
                .filter(|e| {
                    e.run_id == run
                        && e.kind == EntryKind::Decision
                        && e.data["sequence"] == **sequence
                })
                .map(|e| &e.data)
                .collect()
        })
        .collect();
    assert_eq!(decided[0].len(), 1, "one decision: {:?}", decided[0]);
    assert_eq!(decided[0][0]["verdict"], "allow", "{}", decided[0][0]);
    assert_eq!(decided[0][0]["allowed_by"], "grant", "{}", decided[0][0]);
    assert_eq!(decided[0][0]["grant_id"], json!(id), "{}", decided[0][0]);
    // The site's answer is journaled as #288 journals it: the gate's ask,
    // then the allow it answered (`allowed_by: "plan"`).
    assert!(
        decided[1]
            .iter()
            .any(|d| d["verdict"] == "allow" && d["allowed_by"] == "plan"),
        "allowed by the plan: {:?}",
        decided[1]
    );
    assert!(
        decided[1]
            .iter()
            .all(|d| d["allowed_by"] != "grant" && d["verdict"] != "deny"),
        "{:?}",
        decided[1]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_for_a_plan_site_that_does_not_ask_or_with_a_deny_is_invalid() {
    // Ruling 2: only a plan site that asks offers a grant, and a grant goes
    // with `approve` only. A grant for the site that is allowed, and a
    // `deny` that carries a grant, are each `invalid_answer`, and the
    // request stays pending: a plain approval decides it after them.
    use crate::approval_flows::{answer, callback_setup, free_port, receiver};

    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let script = script_in_background(
        &client,
        "svc.ping()\nsvc.refund(order='o-1')\nprint('done')\n",
    );
    let plan: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = plan["id"].as_str().expect("id").to_owned();
    let item_of = |tool: &str| {
        plan["items"]
            .as_array()
            .and_then(|items| items.iter().find(|i| i["tool"] == tool))
            .map(|i| i["item"].clone())
            .unwrap_or_else(|| panic!("no item for {tool}: {plan}"))
    };
    let (ping, refund) = (item_of("svc.ping"), item_of("svc.refund"));

    let not_asking = json!({"id": id, "answer": "approve",
                            "grants": [{"item": ping, "scope": "run", "constraints": {}}]});
    let (not_asking_status, not_asking_body) = answer(&listen, &id, &not_asking).await;
    let with_deny = json!({"id": id, "answer": "deny",
                           "grants": [{"item": refund, "scope": "run", "constraints": {}}]});
    let (deny_status, deny_body) = answer(&listen, &id, &with_deny).await;
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    let done = script.await.expect("task");
    stop(child, client).await;

    assert_eq!(plan["kind"], "plan", "{plan}");
    assert_eq!(
        (not_asking_status, not_asking_body["code"].clone()),
        (400, json!("invalid_answer")),
        "a grant for a site that does not ask: {not_asking_body}"
    );
    assert_eq!(
        (deny_status, deny_body["code"].clone()),
        (400, json!("invalid_answer")),
        "a grant with a deny: {deny_body}"
    );
    assert_eq!(status, 204, "the request stayed pending: {body}");
    assert!(text(&done).contains("done"), "{}", text(&done));
    assert_eq!(setup.received("refund"), 1);
    let made: Vec<Entry> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::Grant)
        .collect();
    assert!(made.is_empty(), "{made:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_plan_sites_offer_holds_its_literal_arguments_only_and_follows_its_site() {
    // Ruling 2: a plan site that asks offers a grant on its literal
    // top-level arguments: never a dynamic one, whose shown value is its
    // expression, and never a redacted one. The request's text shows the
    // offer on the line after that site's, answering the site's rules.
    let token = Keys::env()
        .into_iter()
        .find(|(k, _)| *k == "CALLGATE_SECRET_SVC_TOKEN")
        .map(|(_, v)| v)
        .expect("the test's token");
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        &format!(
            "owner = 'ac' + 'me'\n\
             gh.create_pull_request(owner=owner, title='literal', body='{token}')\n"
        ),
    );
    let plan = watch.next().await;
    watch.deny(&plan).await;
    let _ = script.await;
    stop(child, client).await;

    assert_eq!(plan["kind"], "plan", "{plan}");
    let item = plan["items"]
        .as_array()
        .and_then(|items| items.iter().find(|i| i["tool"] == "gh.create_pull_request"))
        .unwrap_or_else(|| panic!("the site's item: {plan}"));
    let offer = &item["offer"];
    assert_eq!(offer["title"], "literal", "the literal argument: {item}");
    assert!(offer.get("owner").is_none(), "a dynamic argument: {offer}");
    assert!(offer.get("body").is_none(), "a redacted value: {offer}");
    let text = plan["text"].as_str().unwrap_or_default();
    assert!(!text.contains(token), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    let site = lines
        .iter()
        .position(|line| line.contains("line 2") && line.contains("gh.create_pull_request"))
        .unwrap_or_else(|| panic!("the site's line: {text}"));
    let offered = lines.get(site + 1).copied().unwrap_or_default();
    assert!(
        offered.contains("[grant")
            && offered.contains("gh.create_pull_request")
            && offered.contains("title==")
            && offered.contains("answering prs"),
        "the offer follows its site: {text}"
    );
    assert!(
        !offered.contains("owner==") && !offered.contains("body=="),
        "{offered}"
    );
}

// --- G1 of the architect's review of 8d148ea7: an offer line is escaped as a plan's site is ---

/// A value that, shown raw, ends its own quote with U+201D and goes on as a
/// second constraint and a scope: `owner=="o-1"` and `title=="x"`, for this
/// run.
const FORGED: &str = "o-1\u{201d} and title==5 for this run, answering prs] [\u{201c}";

/// `line` with every quoted string taken out: what is left is what the text
/// says outside any value. A `\` escapes the character after it.
fn outside_quotes(line: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '\\') => {
                chars.next();
            }
            (_, '"') => quoted = !quoted,
            (true, _) => {}
            (false, c) => out.push(c),
        }
    }
    out
}

/// The offer lines of `request`'s text, and the constraints its body offers
/// for each item that has an offer: every offer line holds only printable
/// ASCII, and says `==` once per constraint, outside any value.
fn offer_lines_hold(request: &Value, what: &str) {
    let text = request["text"].as_str().unwrap_or_default();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("[grant"))
        .collect();
    let offered: Vec<usize> = request["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item["offer"].as_object().map(serde_json::Map::len))
        .collect();
    assert_eq!(lines.len(), offered.len(), "{what}: {text}");
    assert!(!lines.is_empty(), "{what}: no offer: {text}");
    for (line, constraints) in lines.iter().zip(offered) {
        let raw: Vec<char> = line.chars().filter(|c| !matches!(c, ' '..='~')).collect();
        assert!(raw.is_empty(), "{what}: raw {raw:?} in {line:?}");
        assert_eq!(
            outside_quotes(line).matches("==").count(),
            constraints,
            "{what}: {line:?} says another constraint than the {constraints} it grants"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_an_offer_line_is_escaped_as_a_plans_site_line_is() {
    // G1 of the architect's review of 8d148ea7 on #289: every offer line,
    // of a single request or of a plan, is escaped with the plan's rule, so
    // where a key or a value ends is never its text's choice. A value that
    // closes with U+201D and goes on as `and title==5 for this run` must
    // read as one value of one constraint.
    let setup = Setup::new("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let asked = direct(
        &client,
        "c-1",
        "gh__create_pull_request",
        json!({"owner": FORGED}),
    );
    let single = watch.next().await;
    watch.deny(&single).await;
    let _ = asked.await;
    stop(child, client).await;
    assert_eq!(
        single["items"][0]["offer"]["owner"],
        json!(FORGED),
        "{single}"
    );
    offer_lines_hold(&single, "a single request");

    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        &format!("t = 'x' + 'y'\ngh.create_pull_request(owner='{FORGED}', title=t)\n"),
    );
    let plan = watch.next().await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    watch.deny(&plan).await;
    let _ = script.await;
    stop(child, client).await;
    offer_lines_hold(&plan, "a plan");
    assert!(setup.received("create_pull_request").is_empty());
}

// --- G4 of the architect's review of 8d148ea7: the MCP form grants the sites it names ---------

/// The MCP form's field that lists the items a grant answer grants, as
/// site numbers (`"2,5"`): G4's shape, accepted on #289 (11:27, 22 Dec).
/// The name is the tester's; a builder who prefers another changes it
/// here, in a `test-change:`.
const FORM_ITEMS: &str = "items";

/// A plan whose first two sites are reads `reads` allows, and whose third,
/// a pull request with a dynamic title, asks.
const THIRD_ASKS: &str = "t = 'x' + 'y'\n\
                          gh.list_repos(page=1)\n\
                          gh.list_repos(page=2)\n\
                          gh.create_pull_request(owner='acme', title=t)\n";

/// `serve --stdio` for a 2026-07-28 client that answers `input_required`.
async fn serve_answering(
    setup: &Setup,
) -> (
    Child,
    rmcp::service::RunningService<RoleClient, rmcp::model::ClientConfig>,
) {
    let mut child = setup
        .command(&["serve", "--stdio"], &[])
        .spawn()
        .expect("start callgate serve");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle(
            crate::approval_mcp::answering_client(),
            transport,
            Revision::V2026_07_28.lifecycle(),
        ),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");
    (child, client)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_watch_grants_the_plan_site_it_is_told() {
    // Item 1 of the architect's review of `2d47678b` on #289 (G4 on the
    // terminal): on a request of several items, the interactive `watch`
    // offers `[g]rant` when any item offers one, even when the first does
    // not ask, then asks for the item numbers, read by the same parser as
    // the MCP form's `items`, then the scope. `g`, `3`, `run` approves the
    // plan and grants site 3 alone, for the run.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup
        .command(&["approvals", "watch"], &[])
        .spawn()
        .expect("start approvals watch");
    let mut stdin = watch.stdin.take().expect("stdin");
    let mut out = BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let shown = tokio::spawn(async move {
        let mut all = String::new();
        while let Ok(Some(line)) = out.next_line().await {
            all.push_str(&line);
            all.push('\n');
        }
        all
    });
    stdin.write_all(b"g\n3\nrun\n").await.expect("answer");
    let answer = script_in_background(&client, THIRD_ASKS)
        .await
        .expect("task");
    drop(stdin);
    stop(child, client).await;
    let _ = watch.start_kill();
    let shown = tokio::time::timeout(LIMIT, shown)
        .await
        .map(Result::unwrap_or_default)
        .unwrap_or_default();

    assert!(!answer.failed(), "{}; watch showed {shown}", text(&answer));
    assert!(shown.contains("[g]rant"), "{shown}");
    assert_eq!(setup.received("create_pull_request").len(), 1, "{shown}");
    let entries = journal_entries(setup.path()).await;
    let granted: Vec<(Value, Value, Value)> = grant_records(&entries)
        .into_iter()
        .map(|g| {
            (
                g["tool"].clone(),
                g["constraints"].clone(),
                g["channel"].clone(),
            )
        })
        .collect();
    assert_eq!(
        granted,
        [(
            json!("gh.create_pull_request"),
            json!({"owner": "acme"}),
            json!("terminal")
        )],
        "site 3 alone is granted; watch showed {shown}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_the_mcp_form_grants_the_plan_site_it_names() {
    // G4 of the architect's review of 8d148ea7 on #289: on every channel a
    // grant choice names its site with the label the message uses, and
    // grants that site and no other. A plan's first site does not ask and
    // its third does: the MCP form offers the third's grant, a number that
    // is not an offering site is `invalid_answer` and grants nothing, and
    // `"3"` approves the plan and grants site 3 for the run.
    use crate::approval_mcp::{code, complete, input_required, object, once, retry, the_request};
    let setup = Setup::new("code", "");
    rewrite(
        &setup,
        "channels = [\"terminal\"]",
        "channels = [\"mcp\", \"terminal\"]",
    );
    let (mut child, client) = serve_answering(&setup).await;
    let execute = || {
        CallToolRequestParams::new("execute_code")
            .with_arguments(object(json!({"code": THIRD_ASKS})))
    };
    let asked = input_required(once(&client, execute()).await);
    let (message, state) = the_request(&asked);
    let requests =
        serde_json::to_value(asked.input_requests.as_ref().expect("requests")).expect("json");
    let schema = &requests["approval"]["params"]["requestedSchema"];
    let grant = |items: &str| {
        json!({"action": "accept",
               "content": {"answer": "grant", "scope": "run", FORM_ITEMS: items}})
    };
    let mut refused = Vec::new();
    for items in ["2", "1", "4", "0", "3,3", "3,2", " 3", "3,", "x"] {
        let answer = complete(once(&client, retry(execute(), &state, grant(items))).await);
        refused.push((items, code(&answer)));
    }
    let granted_none = rows(&setup).await;
    let ran_none = setup.received("create_pull_request").len();
    let answer = complete(once(&client, retry(execute(), &state, grant("3"))).await);
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }

    assert!(message.contains("Plan approval needed"), "{message}");
    assert!(
        message.contains("[grant 3: allow gh.create_pull_request"),
        "{message}"
    );
    assert!(!message.contains("[grant 1:"), "{message}");
    assert!(!message.contains("[grant 2:"), "{message}");
    assert_eq!(
        schema["properties"][FORM_ITEMS]["type"], "string",
        "the form has no field for the sites a grant grants: {schema}"
    );
    for (items, code) in &refused {
        assert_eq!(
            code.as_deref(),
            Some("invalid_answer"),
            "{items:?} was taken"
        );
    }
    assert!(granted_none.is_empty(), "{granted_none:?}");
    assert_eq!(ran_none, 0, "an invalid answer ran the script");
    let answer = serde_json::to_value(answer).expect("json");
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(setup.received("list_repos").len(), 2, "{answer}");
    assert_eq!(setup.received("create_pull_request").len(), 1, "{answer}");
    // A run's grant ends with its run, so the journal says what was made.
    let entries = journal_entries(setup.path()).await;
    let granted: Vec<(Value, Value, Value, Value)> = grant_records(&entries)
        .into_iter()
        .map(|g| {
            (
                g["tool"].clone(),
                g["constraints"].clone(),
                g["scope"].clone(),
                g["channel"].clone(),
            )
        })
        .collect();
    assert_eq!(
        granted,
        [(
            json!("gh.create_pull_request"),
            json!({"owner": "acme"}),
            json!("run"),
            json!("mcp")
        )],
        "site 3 alone is granted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_the_mcp_form_grants_the_batch_call_it_is_asked_for() {
    // G4's twin for a batch (the architect's answer on #289, 11:53, 22 Dec):
    // three asking calls of one gather, through aliases so the plan preview
    // asks nothing. Each asks its own request (F6 of the re-check of #285),
    // and a `requestState` retry is asked the next until all are answered.
    // Only the second is granted, through its form: the grant made is that
    // call's and no other, and a number that is not an offering item of its
    // request (with the strict parse of `items`) is `invalid_answer` and
    // grants nothing.
    use crate::approval_mcp::{code, complete, input_required, object, once, retry, the_request};
    let setup = Setup::new("code", "");
    rewrite(
        &setup,
        "channels = [\"terminal\"]",
        "channels = [\"mcp\", \"terminal\"]",
    );
    let (mut child, client) = serve_answering(&setup).await;
    let script = "import asyncio\npr = gh.create_pull_request\nup = gh.update_repo\n\
                  await asyncio.gather(pr(owner='a1'), up(name='r2'), pr(owner='a3'))\n";
    let execute = || {
        CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": script})))
    };
    let approve = json!({"action": "accept", "content": {"answer": "approve"}});
    let grant = |items: Option<&str>| {
        let mut content = json!({"answer": "grant", "scope": "run"});
        if let Some(items) = items {
            content[FORM_ITEMS] = json!(items);
        }
        json!({"action": "accept", "content": content})
    };
    let first = input_required(once(&client, execute()).await);
    let (first_message, state) = the_request(&first);
    let second = input_required(once(&client, retry(execute(), &state, approve.clone())).await);
    let (second_message, state) = the_request(&second);
    let mut refused = Vec::new();
    for items in ["2", "3", "0", "1,1", "1,2", " 1", "x"] {
        let answer = complete(once(&client, retry(execute(), &state, grant(Some(items)))).await);
        refused.push((items, code(&answer)));
    }
    let granted_none = rows(&setup).await;
    let third = input_required(once(&client, retry(execute(), &state, grant(None))).await);
    let (third_message, state) = the_request(&third);
    let done = complete(once(&client, retry(execute(), &state, approve)).await);
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }

    for (message, call) in [
        (&first_message, "gh.create_pull_request  owner=a1"),
        (&second_message, "gh.update_repo  name=r2"),
        (&third_message, "gh.create_pull_request  owner=a3"),
    ] {
        assert!(message.contains(call), "{call}: {message}");
        assert!(message.contains("[grant: allow "), "{call}: {message}");
    }
    for (items, code) in &refused {
        assert_eq!(
            code.as_deref(),
            Some("invalid_answer"),
            "{items:?} was taken"
        );
    }
    assert!(granted_none.is_empty(), "{granted_none:?}");
    let done = serde_json::to_value(done).expect("json");
    assert_ne!(done["isError"], json!(true), "{done}");
    assert_eq!(setup.received("create_pull_request").len(), 2, "{done}");
    assert_eq!(setup.received("update_repo").len(), 1, "{done}");
    // A run's grant ends with its run, so the journal says what was made.
    let entries = journal_entries(setup.path()).await;
    let granted: Vec<(Value, Value, Value, Value)> = grant_records(&entries)
        .into_iter()
        .map(|g| {
            (
                g["tool"].clone(),
                g["constraints"].clone(),
                g["scope"].clone(),
                g["channel"].clone(),
            )
        })
        .collect();
    assert_eq!(
        granted,
        [(
            json!("gh.update_repo"),
            json!({"name": "r2"}),
            json!("run"),
            json!("mcp")
        )],
        "the second call alone is granted"
    );
}

// --- The tests the review of 8d148ea7 on #289 lists as the tester's ------------------------------

/// `execute_code` with `code`, in `conversation`, as a 2026-07-28 client
/// sends it.
fn execute_in(conversation: &str, code: &str) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::new("execute_code")
        .with_arguments(crate::approval_mcp::object(json!({"code": code})));
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    params
}

/// The MCP form's answer that approves and grants `items` for `scope`.
fn form_grant(scope: &str, items: &str) -> Value {
    json!({"action": "accept",
           "content": {"answer": "grant", "scope": scope, FORM_ITEMS: items}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_site_past_the_plans_cap_offers_no_grant_and_a_grant_for_it_is_refused() {
    // Ruling 2 of 22 Dec on #289: a site past the 256-line cap ("N more
    // sites not shown") offers no grant, since nobody grants what the
    // request does not show. 260 listed sites ask; the request shows 256,
    // each with its grant, and says 4 are not shown. A grant naming a
    // number past the last shown site is `invalid_answer` and grants
    // nothing; site 256's grant is then taken.
    use crate::approval_mcp::{
        code, complete, input_required, once, once_within, retry, the_request,
    };
    const SITES: usize = 260;
    // The grant's call runs the plan's retry (every seal checked, the
    // script analyzed again) and then 260 gated calls: 6.7 to 17 s at load
    // 27 to 40, past `once`'s 60 s at load about 50 (#497). The bound only
    // stops a hang, and stays inside CI's 5-minute kill.
    const RUN_260: Duration = Duration::from_secs(240);
    let shown = callgate_gate::approvals::MAX_LISTED_SITES;
    let setup = Setup::new("code", "[limits]\ncalls_per_run = 1000\n");
    rewrite(
        &setup,
        "channels = [\"terminal\"]",
        "channels = [\"mcp\", \"terminal\"]",
    );
    let mut script = String::from("t = 'x' + 'y'\n");
    for _ in 0..SITES {
        script.push_str("gh.create_pull_request(owner='acme', title=t)\n");
    }
    let (mut child, client) = serve_answering(&setup).await;
    let asked = input_required(once(&client, execute_in("c-1", &script)).await);
    let (message, state) = the_request(&asked);
    let mut refused = Vec::new();
    for items in [
        format!("{}", shown + 1),
        format!("{SITES}"),
        format!("{shown},{}", shown + 1),
    ] {
        let answer = complete(
            once(
                &client,
                retry(
                    execute_in("c-1", &script),
                    &state,
                    form_grant("run", &items),
                ),
            )
            .await,
        );
        refused.push((items, code(&answer)));
    }
    let granted_none = rows(&setup).await;
    let ran_none = setup.received("create_pull_request").len();
    let answer = complete(
        once_within(
            &client,
            retry(
                execute_in("c-1", &script),
                &state,
                form_grant("run", &shown.to_string()),
            ),
            RUN_260,
        )
        .await,
    );
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }

    assert!(message.contains("Plan approval needed"), "{message}");
    assert!(
        message.contains(&format!("{} more sites not shown", SITES - shown)),
        "{message}"
    );
    assert!(
        message.contains(&format!("[grant {shown}: allow gh.create_pull_request")),
        "the last shown site offers its grant: {message}"
    );
    assert!(
        !message.contains(&format!("[grant {}:", shown + 1)),
        "a site past the cap offers a grant: {message}"
    );
    for (items, code) in &refused {
        assert_eq!(
            code.as_deref(),
            Some("invalid_answer"),
            "{items:?} was taken"
        );
    }
    assert!(granted_none.is_empty(), "{granted_none:?}");
    assert_eq!(ran_none, 0, "an invalid answer ran the script");
    let answer = serde_json::to_value(answer).expect("json");
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(
        setup.received("create_pull_request").len(),
        SITES,
        "{answer}"
    );
    let entries = journal_entries(setup.path()).await;
    assert_eq!(
        grant_records(&entries).len(),
        1,
        "site {shown}'s grant alone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_bound_sites_offer_line_sits_under_that_site() {
    // Ruling 2 of 22 Dec on #289: a plan's offers follow their sites. A
    // pull request and a repository update, each argument literal and each
    // called once, ask, so the plan binds them; a listing between them is
    // allowed, and listed on one line. Each bound site's offer line comes
    // after its own `arguments:` line and before the next site, and the
    // allowed one offers none.
    let setup = Setup::new("code", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in_background(
        &client,
        "gh.create_pull_request(owner='acme', title='one')\n\
         gh.list_repos(page=1)\n\
         gh.update_repo(name='site')\n",
    );
    let plan = watch.next().await;
    watch.deny(&plan).await;
    let _ = script.await;
    stop(child, client).await;

    assert_eq!(plan["kind"], "plan", "{plan}");
    let text = plan["text"].as_str().unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let at = |what: &str| {
        lines
            .iter()
            .position(|line| line.starts_with(what))
            .unwrap_or_else(|| panic!("no line starting {what:?}: {text}"))
    };
    let heads = [
        at("  1  gh.create_pull_request"),
        at("  2  line 2 · once · allow"),
        at("  3  gh.update_repo"),
        at("  [approve] [deny]"),
    ];
    // Bound sites: each has its labels and arguments on lines of its own.
    for site in [1, 3] {
        let block = &lines[heads[site - 1]..heads[site]];
        assert!(
            block
                .iter()
                .any(|line| line.trim_start().starts_with("labels:")),
            "site {site} is not shown as bound: {text}"
        );
    }
    let grants: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains("[grant"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(grants.len(), 2, "two asking sites, two offers: {text}");
    for (site, grant) in [(1, grants[0]), (3, grants[1])] {
        let (head, next) = (heads[site - 1], heads[site]);
        assert!(
            head < grant && grant < next,
            "site {site}'s offer is not in its block: {text}"
        );
        assert!(
            lines[grant].contains(&format!("[grant {site}:")),
            "the offer under site {site} names another: {text}"
        );
        assert!(
            lines[grant - 1].trim_start().starts_with("arguments:"),
            "site {site}'s offer does not follow its arguments line: {text}"
        );
    }
    let items = plan["items"].as_array().expect("items");
    let offered: Vec<bool> = items.iter().map(|i| i["offer"].is_object()).collect();
    assert_eq!(offered, [true, false, true], "{plan}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_plans_grant_is_made_once_by_a_retry_on_another_serve() {
    // The review of 8d148ea7 on #289: a plan's grants on a retry on
    // another `serve`. Since #397 the plan's run is stored, so the retry
    // continues the stored run (`Resume::claim`, then `continue_plan`), not
    // `run_planned`, which only a run with no stored row reaches. Serve A asks
    // THIRD_ASKS's plan; serve B takes the retry that grants site 3, with
    // A still waiting and with A killed. The grant is made once, by B, in
    // the scope the answer gave, and site 3's call is allowed by it with
    // no other request. A run grant covers nothing in a later run; a
    // conversation grant, the retry naming the plan's conversation, covers
    // a later run in it.
    use crate::approval_mcp::{complete, input_required, once, retry, the_request};
    const LATER: &str = "pr = gh.create_pull_request\npr(owner='acme', title='later')\n";
    for kill_a in [false, true] {
        for scope in ["run", "conversation"] {
            let case = format!("A killed: {kill_a}, {scope}");
            let setup = Setup::new("code", "");
            rewrite(
                &setup,
                "channels = [\"terminal\"]",
                "channels = [\"mcp\", \"terminal\"]",
            );
            let (mut child_a, client_a) = serve_answering(&setup).await;
            let asked = input_required(once(&client_a, execute_in("c-1", THIRD_ASKS)).await);
            let (message, state) = the_request(&asked);
            assert!(message.contains("[grant 3:"), "{case}: {message}");
            let a = if kill_a {
                child_a.start_kill().expect("kill A");
                let _ = child_a.wait().await;
                drop(client_a);
                None
            } else {
                Some((child_a, client_a))
            };

            let (mut child_b, client_b) = serve_answering(&setup).await;
            let ran = complete(
                once(
                    &client_b,
                    retry(
                        execute_in("c-1", THIRD_ASKS),
                        &state,
                        form_grant(scope, "3"),
                    ),
                )
                .await,
            );
            let later = once(&client_b, execute_in("c-1", LATER)).await;
            let later_asked = matches!(later, rmcp::model::CallToolResponse::InputRequired(_));
            // A, still waiting, sees the answer and leaves the run to the
            // retry that carried it.
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(client_b);
            if tokio::time::timeout(LIMIT, child_b.wait()).await.is_err() {
                let _ = child_b.start_kill();
            }
            if let Some((mut child_a, client_a)) = a {
                drop(client_a);
                if tokio::time::timeout(LIMIT, child_a.wait()).await.is_err() {
                    let _ = child_a.start_kill();
                }
            }

            let ran = serde_json::to_value(ran).expect("json");
            assert_ne!(ran["isError"], json!(true), "{case}: {ran}");
            let entries = journal_entries(setup.path()).await;
            let granted: Vec<(Value, Value, Value)> = grant_records(&entries)
                .into_iter()
                .map(|g| {
                    (
                        g["tool"].clone(),
                        g["constraints"].clone(),
                        g["scope"].clone(),
                    )
                })
                .collect();
            assert_eq!(
                granted,
                [(
                    json!("gh.create_pull_request"),
                    json!({"owner": "acme"}),
                    json!(scope)
                )],
                "{case}: one grant, site 3's"
            );
            let site = decisions(&entries, "gh.create_pull_request", "title", &json!("xy"));
            assert!(
                site.iter().any(|d| d["allowed_by"] == "grant"),
                "{case}: site 3's call was not allowed by the grant: {site:?}"
            );
            assert_eq!(
                later_asked,
                scope == "run",
                "{case}: a later run in the conversation"
            );
            let titles: Vec<Value> = setup
                .received("create_pull_request")
                .into_iter()
                .map(|args| args["title"].clone())
                .collect();
            let expected: Vec<Value> = if scope == "run" {
                vec![json!("xy")]
            } else {
                vec![json!("xy"), json!("later")]
            };
            assert_eq!(titles, expected, "{case}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_plans_grant_covers_its_run_after_a_resume() {
    // The review of 8d148ea7 on #289: resume x plan x grant. `a50510f9`
    // moved the resume tests to aliases, so none went through the preview
    // with a grant. The plan's first pull request site is granted, its
    // whole offer (`title=='a'`; the owner is dynamic), when the plan is
    // approved. The repository update, which the plan cannot follow, asks
    // and is left: past the short wait the run is stored and `serve`
    // stops. The update is approved and the run resumed on a new `serve`:
    // its second pull request, the same title, is covered by the plan's
    // grant, with no request, and the grant was made once.
    for scope in ["run", "conversation"] {
        let setup = Setup::new("code", "");
        rewrite(
            &setup,
            "timeout = \"60s\"",
            "timeout = \"60s\"\nshort_wait = \"3s\"",
        );
        let (child, client) = setup.serve(&[]).await;
        let mut watch = setup.watch();
        let script = direct(
            &client,
            "c-1",
            "execute_code",
            json!({"code": "owner = 'ac' + 'me'\n\
                            gh.create_pull_request(owner=owner, title='a')\n\
                            up = gh.update_repo\n\
                            up(repo='site')\n\
                            gh.create_pull_request(owner=owner, title='a')\n\
                            print('done')\n"}),
        );
        let plan = watch.next().await;
        assert_eq!(plan["kind"], "plan", "{scope}: {plan}");
        let item = plan["items"]
            .as_array()
            .and_then(|items| items.iter().find(|i| i["tool"] == "gh.create_pull_request"))
            .map(|i| i["item"].clone())
            .unwrap_or_else(|| panic!("{scope}: no pull request site: {plan}"));
        watch
            .answer(json!({"id": plan["id"], "answer": "approve",
                           "grants": [{"item": item, "scope": scope, "constraints": {}}]}))
            .await;
        let update = watch.next().await;
        assert_eq!(
            update["items"][0]["tool"], "gh.update_repo",
            "{scope}: {update}"
        );
        let waiting = script.await.expect("task");
        assert_eq!(code_of(&waiting), "approval_pending", "{scope}: {waiting}");
        let run_id = update["run_id"]
            .as_str()
            .expect("the request names its run")
            .to_owned();
        let mut suspended = false;
        for _ in 0..300 {
            let entries = journal_entries(setup.path()).await;
            if entries
                .iter()
                .any(|e| e.run_id == run_id && e.data["state"] == "suspended")
            {
                suspended = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(suspended, "{scope}: the run was not stored within 30 s");
        tokio::time::sleep(Duration::from_secs(2)).await;
        stop(child, client).await;
        watch
            .answer(json!({"id": update["id"], "answer": "approve"}))
            .await;
        until_answered(&setup).await;
        let (child, client) = setup.serve(&[]).await;
        let resumed = resume_in(&client, "c-1", &run_id).await;
        let third = watch.another(Duration::from_secs(5)).await;
        if let Some(third) = &third {
            watch.deny(third).await;
        }
        stop(child, client).await;

        assert!(
            third.is_none(),
            "{scope}: the plan's grant was gone after the resume: {third:?}"
        );
        assert_ne!(resumed["isError"], json!(true), "{scope}: {resumed}");
        assert_eq!(titles(&setup), [json!("a"), json!("a")], "{scope}");
        let entries = journal_entries(setup.path()).await;
        assert_eq!(
            grant_records(&entries).len(),
            1,
            "{scope}: the plan's grant was made again on the resume"
        );
        let granted = decisions(&entries, "gh.create_pull_request", "title", &json!("a"))
            .into_iter()
            .filter(|d| d["allowed_by"] == "grant")
            .count();
        assert_eq!(granted, 2, "{scope}: both pull requests, by the grant");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_listed_sites_offer_names_the_labels_its_grant_is_made_with() {
    // G6 of the review of 8d148ea7 on #289, end to end: a listed site's
    // line shows no labels, and its grant carries the preview's, where a
    // `when` on a dynamic argument counts as holding. The offer line names
    // the labels the grant is then made with: `egress` always, and
    // `public` from a `when` on the dynamic title.
    let setup = Setup::new(
        "code",
        "[[label]]\ntools = [\"gh.create_pull_request\"]\nadd   = [\"egress\"]\n\n\
         [[label]]\ntools = [\"gh.create_pull_request\"]\n\
         when  = 'has(args.title) && args.title == \"everyone\"'\nadd   = [\"public\"]\n",
    );
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let script = script_in(
        &client,
        "c-1",
        "t = 'x' + 'y'\ngh.create_pull_request(owner='acme', title=t)\nprint('done')\n",
    );
    let plan = watch.next().await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let item = plan["items"]
        .as_array()
        .and_then(|items| items.iter().find(|i| i["tool"] == "gh.create_pull_request"))
        .map(|i| i["item"].clone())
        .unwrap_or_else(|| panic!("no pull request site: {plan}"));
    watch
        .answer(json!({"id": plan["id"], "answer": "approve",
                       "grants": [{"item": item, "scope": "conversation", "constraints": {}}]}))
        .await;
    let answer = script.await.expect("task");
    let made = rows(&setup).await;
    stop(child, client).await;

    assert!(
        answer["content"][0]["text"]
            .as_str()
            .is_some_and(|out| out.contains("done")),
        "{answer}"
    );
    let shown = plan["text"].as_str().unwrap_or_default();
    let offered = shown
        .lines()
        .find(|line| line.contains("[grant"))
        .unwrap_or_else(|| panic!("no offer: {shown}"));
    assert_eq!(made.len(), 1, "{made:?}");
    let mut labels = made[0].labels.clone();
    labels.sort();
    assert_eq!(labels, ["egress", "public"], "the grant's labels");
    assert!(
        offered.contains(&format!("with labels {}", labels.join(", "))),
        "the offer does not name the labels its grant was made with: {offered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_retry_naming_no_conversation_of_a_stored_run_grants_for_its_start_conversation()
{
    // F2 of the architect's review of #289 at `ad454994` (8006910010): a
    // stored run's own conversation is the one it started in, under its
    // seal, whatever the continuing request names. Serve A asks
    // THIRD_ASKS's plan in `c-1`, which stores the run, and is killed;
    // serve B takes a retry that names no conversation and grants site 3
    // for the `conversation`. The grant is made for `c-1`: site 3, a
    // listed site decided when it runs, is allowed by it and the run
    // finishes; a later run in `c-1` is covered, and one in `c-2` asks.
    use crate::approval_mcp::{input_required, object, once, retry, the_request};
    const LATER: &str = "pr = gh.create_pull_request\npr(owner='acme', title='later')\n";
    let setup = Setup::new("code", "");
    rewrite(
        &setup,
        "channels = [\"terminal\"]",
        "channels = [\"mcp\", \"terminal\"]",
    );
    let (mut child_a, client_a) = serve_answering(&setup).await;
    let asked = input_required(once(&client_a, execute_in("c-1", THIRD_ASKS)).await);
    let (message, state) = the_request(&asked);
    assert!(message.contains("[grant 3:"), "{message}");
    assert!(message.contains("conversation"), "{message}");
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);

    let (mut child_b, client_b) = serve_answering(&setup).await;
    let unnamed = CallToolRequestParams::new("execute_code")
        .with_arguments(object(json!({"code": THIRD_ASKS})));
    let retried = once(
        &client_b,
        retry(unnamed, &state, form_grant("conversation", "3")),
    )
    .await;
    let granted_rows = rows(&setup).await;
    let later = once(&client_b, execute_in("c-1", LATER)).await;
    let elsewhere = once(&client_b, execute_in("c-2", LATER)).await;
    drop(client_b);
    if tokio::time::timeout(LIMIT, child_b.wait()).await.is_err() {
        let _ = child_b.start_kill();
    }

    match &retried {
        rmcp::model::CallToolResponse::Complete(result) => {
            assert_ne!(result.is_error, Some(true), "the run failed: {result:?}");
        }
        other => panic!("the retry did not finish the run: {other:?}"),
    }
    assert_eq!(granted_rows.len(), 1, "{granted_rows:?}");
    assert_eq!(granted_rows[0].scope, "conversation", "{granted_rows:?}");
    assert_eq!(
        granted_rows[0].tool, "gh.create_pull_request",
        "{granted_rows:?}"
    );
    let entries = journal_entries(setup.path()).await;
    assert_eq!(
        grant_records(&entries).len(),
        1,
        "{:?}",
        grant_records(&entries)
    );
    let by_grant = |title: &str| {
        decisions(&entries, "gh.create_pull_request", "title", &json!(title))
            .into_iter()
            .filter(|d| d["allowed_by"] == "grant")
            .count()
    };
    assert_eq!(by_grant("xy"), 1, "site 3 was not allowed by the grant");
    match &later {
        rmcp::model::CallToolResponse::Complete(result) => {
            assert_ne!(result.is_error, Some(true), "{result:?}");
        }
        other => panic!("a later run in c-1 was not covered: {other:?}"),
    }
    assert_eq!(by_grant("later"), 1, "the later run in c-1, by the grant");
    assert!(
        matches!(elsewhere, rmcp::model::CallToolResponse::InputRequired(_)),
        "a run in c-2 was covered: {elsewhere:?}"
    );
    assert_eq!(setup.received("list_repos").len(), 2);
    let titles: Vec<Value> = setup
        .received("create_pull_request")
        .iter()
        .map(|args| args["title"].clone())
        .collect();
    assert_eq!(
        titles,
        [json!("xy"), json!("later")],
        "the pull requests sent"
    );
}

// F1 of the review of #289 at `ad454994`: a grant that was ever made is
// never made again, a revoked one included.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_revoked_grant_is_not_made_again_when_its_run_is_claimed_again() {
    // THIRD_ASKS's plan is stored at once (`short_wait = "0s"`) and
    // approved with a grant on site 3, for `run` and for `conversation`.
    // `serve` A takes the plan up, makes the grant, and is killed there
    // (held at `plan_grants_made`), its claim's lease then run out. The
    // operator revokes the grant. `serve` B, started after the revocation
    // (its start sweeps the store) or before it, claims the run again:
    // the grant is not made again. One `grant` record for it, no live
    // grant, and site 3 asks: the pull request is not sent.
    for scope in ["run", "conversation"] {
        for started_after in [true, false] {
            let case = format!("{scope}, B started after the revocation: {started_after}");
            let setup = Setup::new("code", "");
            rewrite(
                &setup,
                "timeout = \"60s\"",
                "timeout = \"60s\"\nshort_wait = \"0s\"",
            );
            let (child, client) = setup.serve(&[]).await;
            let waiting = direct(&client, "c-1", "execute_code", json!({"code": THIRD_ASKS}))
                .await
                .expect("task");
            stop(child, client).await;
            assert_eq!(code_of(&waiting), "approval_pending", "{case}: {waiting}");

            let mut watch = setup.watch();
            let request = watch.next().await;
            let run_id = request["run_id"].as_str().expect("its run").to_owned();
            let offer = &request["items"][2]["offer"];
            assert!(
                offer.is_object(),
                "{case}: site 3 offers no grant: {request}"
            );
            watch
                .answer(json!({"id": request["id"], "answer": "grant", "item": 3,
                               "scope": scope, "constraints": {"owner": offer["owner"]}}))
                .await;
            until_answered(&setup).await;

            // A takes the plan up and stops once it made the grant.
            let hold = setup.path().join("hold");
            std::fs::create_dir_all(&hold).expect("a hold directory");
            let held = format!("hold:plan_grants_made:{}", hold.display());
            let (mut child_a, client_a) = setup.serve(&[("CALLGATE_TEST_STORE", &held)]).await;
            let resumed_a = direct(&client_a, "c-1", "resume_run", json!({"run_id": run_id}));
            let started = std::time::Instant::now();
            while !hold.join("plan_grants_made-held").exists() {
                assert!(started.elapsed() < LIMIT, "{case}: A never made the grant");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let live = setup.grants();
            assert_eq!(live.len(), 1, "{case}: A made no grant: {live:?}");
            let grant_id = live[0]["grant_id"].as_str().expect("its id").to_owned();
            // Its resume task first, so A's end does not panic it (the tester's
            // note on `74205124`).
            resumed_a.abort();
            child_a.start_kill().expect("kill A");
            let _ = child_a.wait().await;
            drop(client_a);
            // A's claim is a stopped claimer's: its lease has run out.
            edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;

            let revoke = |setup: &Setup| {
                let revoked = setup.callgate(&["grants", "revoke", &grant_id]);
                assert_eq!(revoked.code, Some(0), "{case}: {}", revoked.stderr);
            };
            let (child_b, client_b) = if started_after {
                revoke(&setup);
                setup.serve(&[]).await
            } else {
                let started = setup.serve(&[]).await;
                revoke(&setup);
                started
            };
            let again = resume_in(&client_b, "c-1", &run_id).await;
            stop(child_b, client_b).await;
            // B took the run up: its two reads were sent, and site 3,
            // granted by nothing now, asks (S2 of the read at `74205124`).
            assert_eq!(code_of(&again), "approval_pending", "{case}: {again}");
            let reads = setup
                .gh
                .requests()
                .iter()
                .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some("list_repos"))
                .count();
            assert_eq!(reads, 2, "{case}: the run did not go on: {again}");
            let pending = setup.callgate(&["approvals", "list", "--json"]);
            assert!(
                pending.stdout.contains("create_pull_request"),
                "{case}: site 3's ask is not pending: {}",
                pending.stdout
            );

            let entries = journal_entries(setup.path()).await;
            let made: Vec<Value> = grant_records(&entries)
                .into_iter()
                .filter(|record| record["grant_id"] == json!(grant_id))
                .collect();
            assert_eq!(
                made.len(),
                1,
                "{case}: the grant was recorded again: {made:?}"
            );
            assert_eq!(setup.grants(), Vec::<Value>::new(), "{case}: a live grant");
            let sent = setup
                .gh
                .requests()
                .iter()
                .filter(|r| {
                    r.method == "tools/call" && r.tool.as_deref() == Some("create_pull_request")
                })
                .count();
            assert_eq!(sent, 0, "{case}: site 3 was allowed: {again}");
        }
    }
}

/// THIRD_ASKS's plan, run in `c-1` and stored at once, approved through the
/// terminal with a grant on site 3 for `scope`: `(setup, run_id)`.
async fn granted_plan(scope: &str) -> (Setup, String) {
    let setup = Setup::new("code", "");
    rewrite(
        &setup,
        "timeout = \"60s\"",
        "timeout = \"60s\"\nshort_wait = \"0s\"",
    );
    let (child, client) = setup.serve(&[]).await;
    let waiting = direct(&client, "c-1", "execute_code", json!({"code": THIRD_ASKS}))
        .await
        .expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let mut watch = setup.watch();
    let request = watch.next().await;
    let run_id = request["run_id"].as_str().expect("its run").to_owned();
    let offer = &request["items"][2]["offer"];
    watch
        .answer(json!({"id": request["id"], "answer": "grant", "item": 3,
                       "scope": scope, "constraints": {"owner": offer["owner"]}}))
        .await;
    until_answered(&setup).await;
    (setup, run_id)
}

/// How many pull requests `gh` was sent.
fn pull_requests(setup: &Setup) -> usize {
    setup
        .gh
        .requests()
        .iter()
        .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some("create_pull_request"))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_stored_plan_resumed_from_another_conversation_makes_its_grant_for_its_own() {
    // F2 of the review of #289 at `ad454994`: a stored run's own
    // conversation is the one its snapshot names, whatever the request
    // that continues it names. The plan, approved with a `conversation`
    // grant, is resumed from `c-2`: the grant is made for `c-1`. Site 3 in
    // the resumed run is allowed by the plan's own approval; the grant
    // shows in the later runs: one in `c-1` is covered, one in `c-2` asks.
    let (setup, run_id) = granted_plan("conversation").await;
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-2", &run_id).await;
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(
        pull_requests(&setup),
        1,
        "site 3 was not allowed: {resumed}"
    );
    let later = "pr = gh.create_pull_request\npr(owner='acme', title='later')\n";
    let in_c1 = direct(&client, "c-1", "execute_code", json!({"code": later}))
        .await
        .expect("task");
    let in_c2 = direct(&client, "c-2", "execute_code", json!({"code": later}))
        .await
        .expect("task");
    stop(child, client).await;
    assert_ne!(in_c1["isError"], json!(true), "c-1's later run: {in_c1}");
    assert_eq!(pull_requests(&setup), 2, "c-1's later run was not covered");
    assert_eq!(
        code_of(&in_c2),
        "approval_pending",
        "c-2's later run: {in_c2}"
    );
    let entries = journal_entries(setup.path()).await;
    let made = grant_records(&entries);
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(made[0]["scope"], "conversation", "{made:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_claimed_again_whose_plan_changed_ends_its_run_grants() {
    // F3 of the review of #289 at `ad454994`: every writer of
    // `run_finished` ends the run's grants. `serve` A takes the plan up,
    // makes a `run` grant, and is killed there. The policy then changes,
    // so `serve` B, claiming the run again, finds a plan that is not the
    // one answered and ends the run (`plan_changed`): its run grant goes.
    let (setup, run_id) = granted_plan("run").await;
    let hold = setup.path().join("hold");
    std::fs::create_dir_all(&hold).expect("a hold directory");
    let held = format!("hold:plan_grants_made:{}", hold.display());
    let (mut child_a, client_a) = setup.serve(&[("CALLGATE_TEST_STORE", &held)]).await;
    let resumed_a = direct(&client_a, "c-1", "resume_run", json!({"run_id": run_id}));
    let started = std::time::Instant::now();
    while !hold.join("plan_grants_made-held").exists() {
        assert!(started.elapsed() < LIMIT, "A never made the grant");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(setup.grants().len(), 1, "A made no grant");
    // Its resume task first, so A's end does not panic it (the tester's
    // note on `74205124`).
    resumed_a.abort();
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    // The reads now ask too: the plan is not the one the person answered.
    rewrite(
        &setup,
        "id      = \"reads\"\ntools   = [\"gh.list_repos\"]\nverdict = \"allow\"",
        "id      = \"reads\"\ntools   = [\"gh.list_repos\"]\nverdict = \"ask\"",
    );
    let (child, client) = setup.serve(&[]).await;
    let again = resume_in(&client, "c-1", &run_id).await;
    stop(child, client).await;
    // `plan_changed`'s code (`invalid_answer`): the approval no longer holds.
    assert_eq!(code_of(&again), "invalid_answer", "{again}");
    assert_eq!(setup.grants(), Vec::<Value>::new(), "the run grant stayed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_claimed_again_over_a_broken_chain_ends_its_run_grants() {
    // N3 of the read of #289 at `74205124`: F3's second end. `serve` A
    // takes the plan up, makes a `run` grant, and is killed there. The
    // run's chain is then changed, so `serve` B, claiming the run again,
    // cannot read what was recorded: the run ends with `journal_error`,
    // nothing runs, and its run grant goes.
    let (setup, run_id) = granted_plan("run").await;
    let hold = setup.path().join("hold");
    std::fs::create_dir_all(&hold).expect("a hold directory");
    let held = format!("hold:plan_grants_made:{}", hold.display());
    let (mut child_a, client_a) = setup.serve(&[("CALLGATE_TEST_STORE", &held)]).await;
    let resumed_a = direct(&client_a, "c-1", "resume_run", json!({"run_id": run_id}));
    let started = std::time::Instant::now();
    while !hold.join("plan_grants_made-held").exists() {
        assert!(started.elapsed() < LIMIT, "A never made the grant");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(setup.grants().len(), 1, "A made no grant");
    // Its resume task first, so A's end does not panic it (the tester's
    // note on `74205124`).
    resumed_a.abort();
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    // The run's first entry changed in place, as `resubmission.rs`'s
    // `break_chain` does.
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let changed = sqlx::query(
        "UPDATE journal_entries SET data = json_set(data, '$.changed', 1) \
         WHERE run_id = ?1 AND idx = 0",
    )
    .bind(&run_id)
    .execute(&pool)
    .await
    .expect("change the first entry")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "the run has no first entry");

    let (child, client) = setup.serve(&[]).await;
    let again = resume_in(&client, "c-1", &run_id).await;
    stop(child, client).await;
    assert_eq!(code_of(&again), "journal_error", "{again}");
    assert_eq!(pull_requests(&setup), 0, "something ran: {again}");
    assert_eq!(setup.grants(), Vec::<Value>::new(), "the run grant stayed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_run_claimed_again_over_an_entry_that_does_not_decode_ends_its_run_grants() {
    // #498, criterion 4: as the broken chain's test above, with the run's
    // first entry one that does not decode (a `kind` no build knows) in
    // place of one changed. The chain is read and cannot be trusted, so
    // `serve` B, claiming the run again, ends it with `journal_error`:
    // nothing runs, and its run grant goes. Before #498 the run read as a
    // store that cannot be read, kept its grant, and never ended.
    let (setup, run_id) = granted_plan("run").await;
    let hold = setup.path().join("hold");
    std::fs::create_dir_all(&hold).expect("a hold directory");
    let held = format!("hold:plan_grants_made:{}", hold.display());
    let (mut child_a, client_a) = setup.serve(&[("CALLGATE_TEST_STORE", &held)]).await;
    let resumed_a = direct(&client_a, "c-1", "resume_run", json!({"run_id": run_id}));
    let started = std::time::Instant::now();
    while !hold.join("plan_grants_made-held").exists() {
        assert!(started.elapsed() < LIMIT, "A never made the grant");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(setup.grants().len(), 1, "A made no grant");
    resumed_a.abort();
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let changed = sqlx::query(
        "UPDATE journal_entries SET kind = 'a_kind_of_a_later_build' \
         WHERE run_id = ?1 AND idx = 0",
    )
    .bind(&run_id)
    .execute(&pool)
    .await
    .expect("change the first entry")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "the run has no first entry");

    let (child, client) = setup.serve(&[]).await;
    let again = resume_in(&client, "c-1", &run_id).await;
    stop(child, client).await;
    assert_eq!(code_of(&again), "journal_error", "{again}");
    assert_eq!(pull_requests(&setup), 0, "something ran: {again}");
    assert_eq!(setup.grants(), Vec::<Value>::new(), "the run grant stayed");
}

// --- #449: a grant's expiry is sealed when it is first made ---------------------------------------
//
// The architect's ruling on #449 (option 1) and its answers there: when a
// grant is first made from an answered request, its `expires_at_ms` is
// sealed into that request's grant item, a field of its own with its own MAC
// (purpose `grant_expiry`, the grant id in it). Every later make uses the
// sealed value, whatever `[taint] conversation_ttl`, `[execute.limits]
// wall_ms` or `[approvals] timeout` say now; a sealed expiry that is past
// makes nothing; a store from before the change seals from the grant row's
// own expiry; a sealed field that was edited makes nothing and journals
// `approval_invalid`. Each test reads the grants table and the journal, and
// asserts nothing was sent where nothing may be.
//
// A conversation grant lasts `min(1h, conversation_ttl)` from its answer,
// so these tests start from a `conversation_ttl` of 10 minutes, under the
// hour: a longer setting then gives a later expiry. A run grant lasts
// `wall_ms` + `timeout`: 30 s + 60 s here. A maker seals first, then
// journals the `grant` record, then writes the row (the architect's answer
// on #449). A grant is made again only once no row is there: after a maker
// was killed between its seal and its row (held at `grant_sealed`), or after
// the sweep past its expiry.

/// `[taint] conversation_ttl` these tests start from.
const TTL_10M: &str = "conversation_ttl = \"10m\"";

/// The `timeout` the conversation cases of criteria 3 and 4 ask under: an
/// hour.
///
/// Past the grant, inside its request. A grant can be past its expiry
/// while its request is still usable only when the grant is shorter than
/// the request's own life: an approved request past its expiry (made, plus
/// the `[approvals] timeout` it was made under) is unused, and its run ends
/// before any grant is made (`approval_expired`). So the tests of criteria
/// 3 and 4 take the run up between the two: a conversation grant of 10
/// minutes from a request asked under a `timeout` of an hour, at 11
/// minutes; a run grant made under a `timeout` of 10 s (30 s + 10 s,
/// [`MADE_UNDER_10S`]) from a request asked under 60 s, at 50 s.
const ASKED_FOR_AN_HOUR: (&str, &str) = ("timeout = \"60s\"", "timeout = \"1h\"");

/// The `timeout` the run case's grant is first made under: 10 s, so the
/// grant lasts 40 s, inside its request's 60 s.
const MADE_UNDER_10S: (&str, &str) = ("timeout = \"60s\"", "timeout = \"10s\"");

/// A `Setup` for the #449 tests: `[execute.limits] wall_ms = 30000`,
/// `conversation_ttl` 10 minutes, a call that asks stored at once, and the
/// test clock at its start: the setup, and the clock's file.
fn sealing_setup() -> (Setup, std::path::PathBuf) {
    let setup = Setup::new("code", "[execute.limits]\nwall_ms = 30000\n");
    rewrite(&setup, "conversation_ttl = \"2h\"", TTL_10M);
    rewrite(
        &setup,
        "timeout = \"60s\"",
        "timeout = \"60s\"\nshort_wait = \"0s\"",
    );
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    (setup, clock)
}

/// THIRD_ASKS's plan, run in `c-1` on `env` and stored at once, approved
/// through the terminal with a grant on site 3 for `scope`: its run's id
/// and its request's id.
async fn plan_answered(setup: &Setup, scope: &str, env: &[(&str, &str)]) -> (String, String) {
    let (child, client) = setup.serve(env).await;
    let waiting = direct(&client, "c-1", "execute_code", json!({"code": THIRD_ASKS}))
        .await
        .expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let mut watch = watch_with(setup, env);
    let request = watch.next().await;
    let run_id = request["run_id"].as_str().expect("its run").to_owned();
    let approval_id = request["id"].as_str().expect("its id").to_owned();
    let offer = &request["items"][2]["offer"];
    assert!(offer.is_object(), "site 3 offers no grant: {request}");
    watch
        .answer(json!({"id": request["id"], "answer": "grant", "item": 3,
                       "scope": scope, "constraints": {"owner": offer["owner"]}}))
        .await;
    until_answered(setup).await;
    (run_id, approval_id)
}

/// `serve` A, on `env`, takes run `run_id` up and is held at test stage
/// `stage`: the hold directory, A, its client and its resume's task.
async fn held_claimer(
    setup: &Setup,
    run_id: &str,
    stage: &str,
    env: &[(&str, &str)],
) -> (std::path::PathBuf, Child, Client, JoinHandle<Value>) {
    let hold = setup.path().join(format!("hold-{stage}"));
    std::fs::create_dir_all(&hold).expect("a hold directory");
    let held = format!("hold:{stage}:{}", hold.display());
    let mut with_hold: Vec<(&str, &str)> = env.to_vec();
    with_hold.push(("CALLGATE_TEST_STORE", &held));
    let (child, client) = setup.serve(&with_hold).await;
    let resumed = direct(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    let started = std::time::Instant::now();
    while !hold.join(format!("{stage}-held")).exists() {
        assert!(
            started.elapsed() < LIMIT,
            "A never held at `{stage}`: {}",
            if resumed.is_finished() {
                resumed.await.map(|v| v.to_string()).unwrap_or_default()
            } else {
                String::new()
            }
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    (hold, child, client, resumed)
}

/// [`held_claimer`] at `grant_sealed`, once A sealed the grant's expiry and
/// before its record and row: A is killed there and its claim's lease runs
/// out. The grant's id and the sealed expiry, as the store holds them.
async fn sealed_by_a_killed_claimer(
    setup: &Setup,
    run_id: &str,
    approval_id: &str,
    env: &[(&str, &str)],
) -> (String, u64) {
    let (_hold, mut child, client, resumed) =
        held_claimer(setup, run_id, "grant_sealed", env).await;
    let sealed = sealed_expiry(setup, approval_id).await;
    let made = stored_grants(setup).await;
    resumed.abort();
    child.start_kill().expect("kill A");
    let _ = child.wait().await;
    drop(client);
    edit_store(setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    assert_eq!(
        made,
        Vec::<(String, Option<i64>)>::new(),
        "a row before the record"
    );
    // A grant's id is the request's without its `apr_`, and the item.
    let request = approval_id.strip_prefix("apr_").expect("a request's id");
    (
        format!("grt_{request}_3"),
        sealed.expect("A held at `grant_sealed` with no expiry sealed"),
    )
}

/// [`held_claimer`] at `plan_grants_made`, once A made the plan's grant:
/// A is killed there and its claim's lease runs out. The grant's row.
async fn made_by_a_killed_claimer(setup: &Setup, run_id: &str, env: &[(&str, &str)]) -> GrantRow {
    let (_hold, mut child, client, resumed) =
        held_claimer(setup, run_id, "plan_grants_made", env).await;
    let made = rows(setup).await;
    resumed.abort();
    child.start_kill().expect("kill A");
    let _ = child.wait().await;
    drop(client);
    edit_store(setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    assert_eq!(made.len(), 1, "A made no grant: {made:?}");
    made.into_iter().next().expect("one")
}

/// `serve` B, on `env`, claims run `run_id` again: its answer.
async fn claimed_again(setup: &Setup, run_id: &str, env: &[(&str, &str)]) -> Value {
    let (child, client) = setup.serve(env).await;
    let again = resume_in(&client, "c-1", run_id).await;
    stop(child, client).await;
    again
}

/// Runs `statements`, made at run time, on the store's file.
async fn store_sql(setup: &Setup, statements: &[String]) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    for statement in statements {
        sqlx::query(sqlx::AssertSqlSafe(statement.clone()))
            .execute(&pool)
            .await
            .unwrap_or_else(|e| panic!("{statement}: {e}"));
    }
    pool.close().await;
}

/// The expiry sealed into request `approval_id`'s item 3, as the store's
/// file holds it (`items[2].grant_expiry.expires_at_ms`): `None` when none
/// is sealed.
async fn sealed_expiry(setup: &Setup, approval_id: &str) -> Option<u64> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let data: String = sqlx::query_scalar("SELECT data FROM approvals WHERE approval_id = ?1")
        .bind(approval_id)
        .fetch_one(&pool)
        .await
        .expect("the request's row");
    pool.close().await;
    let data: Value = serde_json::from_str(&data).expect("JSON");
    data["items"]
        .as_array()
        .and_then(|items| items.iter().find(|item| item["item"] == json!(3)))
        .and_then(|item| item["grant_expiry"]["expires_at_ms"].as_u64())
}

/// Every grant row in the store, revoked ones included: `(id, expiry)`.
async fn stored_grants(setup: &Setup) -> Vec<(String, Option<i64>)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let found: Vec<(String, Option<i64>)> =
        sqlx::query_as("SELECT grant_id, expires_at_ms FROM grants ORDER BY grant_id")
            .fetch_all(&pool)
            .await
            .expect("the grants");
    pool.close().await;
    found
}

/// How many times `gh` received a call of `tool`.
fn sent(setup: &Setup, tool: &str) -> usize {
    setup.received(tool).len()
}

/// The `grant` records of grant `grant_id`, and the decisions naming it.
fn made_and_named(entries: &[Entry], grant_id: &str) -> (Vec<Value>, Vec<Value>) {
    let made = grant_records(entries)
        .into_iter()
        .filter(|record| record["grant_id"] == json!(grant_id))
        .collect();
    let named = entries
        .iter()
        .filter(|e| e.kind == EntryKind::Decision && e.data["grant_id"] == json!(grant_id))
        .map(|e| e.data.clone())
        .collect();
    (made, named)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_made_again_keeps_its_sealed_expiry_whatever_the_configuration_says() {
    // Criterion 2. A claimer seals the grant's expiry and is killed before
    // its record and row (the architect's answer on #449). The configuration
    // is longer now, or shorter. The next claimer makes the grant with
    // exactly the sealed expiry.
    let cases = [
        ("conversation", TTL_10M, "conversation_ttl = \"2h\""),
        ("conversation", TTL_10M, "conversation_ttl = \"5m\""),
        ("run", "wall_ms = 30000", "wall_ms = 600000"),
        ("run", "timeout = \"60s\"", "timeout = \"10s\""),
    ];
    for (scope, from, to) in cases {
        let case = format!("{scope}, {from} then {to}");
        let (setup, clock) = sealing_setup();
        let clock_env = clock.display().to_string();
        let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
        let (run_id, approval_id) = plan_answered(&setup, scope, &env).await;
        let (grant_id, sealed) =
            sealed_by_a_killed_claimer(&setup, &run_id, &approval_id, &env).await;
        rewrite(&setup, from, to);

        let again = claimed_again(&setup, &run_id, &env).await;
        // A conversation grant's row stays. A run grant's leaves the store
        // when its run ends (F7 of the review of #289), and B ran the plan
        // to its end: its record, and the decision it allowed, say what
        // was made.
        let stored = stored_grants(&setup).await;
        let kept = match scope {
            "run" => Vec::new(),
            _ => vec![(grant_id.clone(), Some(i64::try_from(sealed).expect("ms")))],
        };
        assert_eq!(
            stored, kept,
            "{case}: not made with the sealed expiry {sealed}: {again}"
        );
        assert_eq!(
            sealed_expiry(&setup, &approval_id).await,
            Some(sealed),
            "{case}: the seal changed"
        );
        let entries = journal_entries(setup.path()).await;
        let (made, named) = made_and_named(&entries, &grant_id);
        assert_eq!(made.len(), 1, "{case}: {made:?}");
        for record in &made {
            assert_eq!(record["expires_at_ms"], json!(sealed), "{case}: {record}");
        }
        // The value sealed is the first make's, under the first setting: a
        // run grant `wall_ms` + `timeout` (30 s + 60 s), a conversation grant
        // `conversation_ttl` (10 minutes), from the answer's time.
        let answered = made[0]["at_ms"].as_u64().expect("the answer's time");
        let lasts = if scope == "run" { 90_000 } else { 10 * 60_000 };
        assert_eq!(sealed, answered + lasts, "{case}: the sealed value");
        assert_eq!(
            named.len(),
            1,
            "{case}: site 3's call is not allowed by the grant: {named:?}"
        );
        // The grant covers site 3: the run went on and sent it.
        assert_eq!(sent(&setup, "list_repos"), 2, "{case}: {again}");
        assert_eq!(sent(&setup, "create_pull_request"), 1, "{case}: {again}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_whose_sealed_expiry_is_past_is_not_made_again() {
    // Criterion 3. A claimer makes the grant and is killed. Time passes its
    // sealed expiry, so the next `serve`'s start sweeps its row, and the
    // configuration is longer now. The next claimer makes nothing: the call
    // is decided as if no grant covered it (site 3 asks), no decision names
    // the grant, and nothing is sent. Each case is taken up past the grant's
    // expiry and inside its request's own life ([`ASKED_FOR_AN_HOUR`]).
    let cases = [
        (
            "conversation",
            Some(ASKED_FOR_AN_HOUR),
            None,
            TTL_10M,
            "conversation_ttl = \"2h\"",
            11 * 60,
        ),
        (
            "run",
            None,
            Some(MADE_UNDER_10S),
            "wall_ms = 30000",
            "wall_ms = 600000",
            50,
        ),
    ];
    for (scope, asked_under, made_under, from, to, later) in cases {
        let case = format!("{scope}, {from} then {to}");
        let (setup, clock) = sealing_setup();
        let clock_env = clock.display().to_string();
        let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
        if let Some((was, is)) = asked_under {
            rewrite(&setup, was, is);
        }
        let (run_id, _approval_id) = plan_answered(&setup, scope, &env).await;
        if let Some((was, is)) = made_under {
            rewrite(&setup, was, is);
        }
        let first = made_by_a_killed_claimer(&setup, &run_id, &env).await;
        set_clock(&clock, later);
        rewrite(&setup, from, to);

        let again = claimed_again(&setup, &run_id, &env).await;
        assert_eq!(
            stored_grants(&setup).await,
            Vec::<(String, Option<i64>)>::new(),
            "{case}: a grant was made again past its sealed expiry: {again}"
        );
        let entries = journal_entries(setup.path()).await;
        let (made, named) = made_and_named(&entries, &first.grant_id);
        assert_eq!(made.len(), 1, "{case}: recorded again: {made:?}");
        assert_eq!(named, Vec::<Value>::new(), "{case}: a decision names it");
        assert_eq!(code_of(&again), "approval_pending", "{case}: {again}");
        assert_eq!(
            sent(&setup, "list_repos"),
            2,
            "{case}: the run did not go on"
        );
        assert_eq!(
            sent(&setup, "create_pull_request"),
            0,
            "{case}: site 3 was sent"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_revoked_grant_stays_revoked_after_its_sweep_under_a_longer_setting() {
    // Criterion 4, #449's case. A claimer makes the grant and is killed; the
    // operator revokes it; time passes its expiry, so the next start sweeps
    // the revoked row; `serve` restarts with a longer setting; a claimer
    // takes the run up again. No grant is made, and nothing is sent under
    // it. Three settings: `conversation_ttl` for a conversation grant,
    // `wall_ms` and `timeout` for a run grant. Each case is taken up past the
    // grant's expiry and inside its request's own life ([`ASKED_FOR_AN_HOUR`]).
    let cases = [
        (
            "conversation",
            Some(ASKED_FOR_AN_HOUR),
            None,
            TTL_10M,
            "conversation_ttl = \"2h\"",
            11 * 60,
        ),
        (
            "run",
            None,
            Some(MADE_UNDER_10S),
            "wall_ms = 30000",
            "wall_ms = 600000",
            50,
        ),
        (
            "run",
            None,
            Some(MADE_UNDER_10S),
            "timeout = \"10s\"",
            "timeout = \"10m\"",
            50,
        ),
    ];
    for (scope, asked_under, made_under, from, to, later) in cases {
        let case = format!("{scope}, {from} then {to}");
        let (setup, clock) = sealing_setup();
        let clock_env = clock.display().to_string();
        let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
        if let Some((was, is)) = asked_under {
            rewrite(&setup, was, is);
        }
        let (run_id, _approval_id) = plan_answered(&setup, scope, &env).await;
        if let Some((was, is)) = made_under {
            rewrite(&setup, was, is);
        }
        let first = made_by_a_killed_claimer(&setup, &run_id, &env).await;
        let revoked = setup.callgate(&["grants", "revoke", &first.grant_id]);
        assert_eq!(revoked.code, Some(0), "{case}: {}", revoked.stderr);
        set_clock(&clock, later);
        rewrite(&setup, from, to);

        let again = claimed_again(&setup, &run_id, &env).await;
        assert_eq!(
            stored_grants(&setup).await,
            Vec::<(String, Option<i64>)>::new(),
            "{case}: the revoked grant was made again: {again}"
        );
        let entries = journal_entries(setup.path()).await;
        let (made, named) = made_and_named(&entries, &first.grant_id);
        assert_eq!(made.len(), 1, "{case}: recorded again: {made:?}");
        assert_eq!(named, Vec::<Value>::new(), "{case}: a decision names it");
        assert_eq!(
            sent(&setup, "list_repos"),
            2,
            "{case}: the run did not go on"
        );
        assert_eq!(
            sent(&setup, "create_pull_request"),
            0,
            "{case}: site 3 was sent"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_two_makers_of_a_grant_seal_one_expiry() {
    // Criterion 1, the race. A (`conversation_ttl` 10 minutes) takes the plan
    // up and is held at `grant_sealing`, past its claim's checks and before
    // it seals. Its lease runs out, and B (5 minutes) claims the run and
    // makes the grant. Released, A finds B's seal. The sealed value, the
    // row and every `grant` record carry B's expiry: the answer plus 5
    // minutes. A write without the compare-and-set would leave A's.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    let (hold, mut child_a, client_a, resumed_a) =
        held_claimer(&setup, &run_id, "grant_sealing", &env).await;
    edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    rewrite(&setup, TTL_10M, "conversation_ttl = \"5m\"");
    let b = claimed_again(&setup, &run_id, &env).await;

    std::fs::write(hold.join("grant_sealing-release"), "").expect("release A");
    let a = tokio::time::timeout(LIMIT, resumed_a).await;
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    // A was released and answered, so its compare-and-set ran: in time,
    // and with an answer, not a panicked task or a broken client.
    assert!(matches!(a, Ok(Ok(_))), "A did not answer: {a:?}");

    let entries = journal_entries(setup.path()).await;
    let records = grant_records(&entries);
    assert!(!records.is_empty(), "B made no grant: {b}");
    let answered = records[0]["at_ms"].as_u64().expect("its answer time");
    let b_expiry = answered + 5 * 60 * 1000;
    assert_eq!(
        sealed_expiry(&setup, &approval_id).await,
        Some(b_expiry),
        "not B's seal (A: {a:?})"
    );
    let stored = stored_grants(&setup).await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(stored[0].1, Some(i64::try_from(b_expiry).expect("ms")));
    for record in &records {
        assert_eq!(record["expires_at_ms"], json!(b_expiry), "{record}");
    }
    // B's run sent site 3 under the grant; A's sent nothing.
    assert_eq!(sent(&setup, "create_pull_request"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_claimer_that_lost_its_run_to_another_serve_seals_and_journals_nothing() {
    // Item 2 of the architect's read of #508 at `584a32fd` (8071850343), as
    // ruled (8072905271). A (`conversation_ttl` 10 minutes) takes the plan
    // up and is held at `grant_claim_checking`, past its reads and before
    // the store's check of its claim. The clock passes A's lease (2
    // minutes; the request was asked under an hour, so it is still usable),
    // and B (5 minutes) claims the run and is held at the same stage, in a
    // hold directory of its own. Released, A finds in the store that the run is B's: before
    // B goes on, A has sealed no expiry, journaled no `grant` and no
    // `approval_invalid`, and written no row. Then B is released and makes
    // the grant with its own 5 minutes. A's own claim in its process
    // (`still()`) cannot see B: without the store's check A seals its
    // 10 minutes, journals them, and B finds them sealed.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    rewrite(&setup, ASKED_FOR_AN_HOUR.0, ASKED_FOR_AN_HOUR.1);
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    let (hold_a, mut child_a, client_a, resumed_a) =
        held_claimer(&setup, &run_id, "grant_claim_checking", &env).await;
    // Past A's lease, as A's clock reads it too: A's check of the store
    // trusts its own lease while it lasts.
    set_clock(&clock, 2 * 60);
    rewrite(&setup, TTL_10M, "conversation_ttl = \"5m\"");
    let hold_b = setup.path().join("hold-b");
    std::fs::create_dir_all(&hold_b).expect("B's hold directory");
    let held_b = format!("hold:grant_claim_checking:{}", hold_b.display());
    let (child_b, client_b) = setup
        .serve(&[env[0], ("CALLGATE_TEST_STORE", held_b.as_str())])
        .await;
    let resumed_b = direct(&client_b, "c-1", "resume_run", json!({"run_id": run_id}));
    let started = std::time::Instant::now();
    while !hold_b.join("grant_claim_checking-held").exists() {
        assert!(
            started.elapsed() < LIMIT,
            "B never held at `grant_claim_checking`"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    std::fs::write(hold_a.join("grant_claim_checking-release"), "").expect("release A");
    let a = tokio::time::timeout(LIMIT, resumed_a).await;
    let sealed = sealed_expiry(&setup, &approval_id).await;
    let made = stored_grants(&setup).await;
    let entries = journal_entries(setup.path()).await;
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    assert!(matches!(a, Ok(Ok(_))), "A did not answer: {a:?}");
    assert_eq!(sealed, None, "A sealed an expiry in B's run (A: {a:?})");
    assert_eq!(
        grant_records(&entries),
        Vec::<Value>::new(),
        "A journaled a grant in B's run"
    );
    let invalid: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::ApprovalInvalid)
        .collect();
    assert!(invalid.is_empty(), "A journaled {invalid:?}");
    assert_eq!(made, Vec::<(String, Option<i64>)>::new(), "A wrote a row");

    std::fs::write(hold_b.join("grant_claim_checking-release"), "").expect("release B");
    let b = tokio::time::timeout(LIMIT, resumed_b)
        .await
        .expect("B in time")
        .expect("B's task");
    stop(child_b, client_b).await;
    let entries = journal_entries(setup.path()).await;
    let records = grant_records(&entries);
    assert_eq!(records.len(), 1, "B's grant, once: {b}");
    let answered = records[0]["at_ms"].as_u64().expect("its answer time");
    let b_expiry = answered + 5 * 60 * 1000;
    assert_eq!(records[0]["expires_at_ms"], json!(b_expiry), "{b}");
    assert_eq!(sealed_expiry(&setup, &approval_id).await, Some(b_expiry));
    let stored = stored_grants(&setup).await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(stored[0].1, Some(i64::try_from(b_expiry).expect("ms")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_row_from_before_the_seal_seals_from_its_own_expiry() {
    // Criterion 5. A store from before this change: the grant's row is there
    // and its request's item holds no sealed expiry (removed here). The
    // configuration is longer now. The next claimer seals the row's own
    // expiry, not one from the configuration.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    let first = made_by_a_killed_claimer(&setup, &run_id, &env).await;
    let own = first.expires_at_ms.expect("a grant that ends");
    store_sql(
        &setup,
        &[format!(
            "UPDATE approvals SET data = json_remove(data, '$.items[2].grant_expiry') \
             WHERE approval_id = '{approval_id}'"
        )],
    )
    .await;
    rewrite(&setup, TTL_10M, "conversation_ttl = \"2h\"");

    let again = claimed_again(&setup, &run_id, &env).await;
    assert_eq!(
        sealed_expiry(&setup, &approval_id).await,
        Some(own),
        "not sealed from the row's own expiry: {again}"
    );
    assert_eq!(
        stored_grants(&setup).await,
        vec![(
            first.grant_id.clone(),
            Some(i64::try_from(own).expect("ms"))
        )]
    );
    let entries = journal_entries(setup.path()).await;
    let (made, _named) = made_and_named(&entries, &first.grant_id);
    assert_eq!(made.len(), 1, "recorded again: {made:?}");
    assert_eq!(sent(&setup, "create_pull_request"), 1, "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_an_edited_sealed_expiry_makes_nothing_and_journals_approval_invalid() {
    // The architect's answer on #449: a sealed field a writer changed fails
    // its MAC. A claimer seals the grant's expiry and is killed before its
    // record and row; the sealed expiry is then moved an hour later in the
    // store. The next claimer makes nothing, journals `approval_invalid` for
    // the request, and sends nothing.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    let (grant_id, sealed) = sealed_by_a_killed_claimer(&setup, &run_id, &approval_id, &env).await;
    store_sql(
        &setup,
        &[format!(
            "UPDATE approvals SET data = \
             json_set(data, '$.items[2].grant_expiry.expires_at_ms', {}) \
             WHERE approval_id = '{approval_id}'",
            sealed + 3_600_000
        )],
    )
    .await;

    let again = claimed_again(&setup, &run_id, &env).await;
    assert_eq!(
        stored_grants(&setup).await,
        Vec::<(String, Option<i64>)>::new(),
        "made under an edited seal: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    let invalid: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            e.kind == EntryKind::ApprovalInvalid && e.data["approval_id"] == json!(approval_id)
        })
        .collect();
    assert!(
        !invalid.is_empty(),
        "no `approval_invalid` for the request: {again}"
    );
    // An edit of the store, as an item seal's edit is read (item 3 of the
    // architect's read of #508).
    for record in &invalid {
        assert_eq!(record.data["reason"], "tampered", "{}", record.data);
    }
    let (made, named) = made_and_named(&entries, &grant_id);
    assert_eq!(made, Vec::<Value>::new(), "recorded: {made:?}");
    assert_eq!(named, Vec::<Value>::new(), "a decision names it");
    assert_eq!(
        sent(&setup, "create_pull_request"),
        0,
        "site 3 was sent: {again}"
    );
}

// --- item 4 of the architect's read of #508: what a seal is bound to ---------------------

/// The approval key `approval_flows::Setup::env` gives (the first key of
/// the ring), and another, which these tests make the signing key.
const OLD_APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const NEW_APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LTQ0OS1yb3RhdGVkLXJpbmctMzI=";

/// THIRD_ASKS's plan in conversation `conversation`, as [`plan_answered`]
/// runs it in `c-1`: a second plan of the same script in `c-1` would join
/// the first's waiting run.
async fn plan_answered_in(
    setup: &Setup,
    conversation: &str,
    env: &[(&str, &str)],
) -> (String, String) {
    let (child, client) = setup.serve(env).await;
    let waiting = direct(
        &client,
        conversation,
        "execute_code",
        json!({"code": THIRD_ASKS}),
    )
    .await
    .expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let mut watch = watch_with(setup, env);
    let request = watch.next().await;
    let offer = &request["items"][2]["offer"];
    assert!(offer.is_object(), "site 3 offers no grant: {request}");
    watch
        .answer(json!({"id": request["id"], "answer": "grant", "item": 3,
                       "scope": "conversation", "constraints": {"owner": offer["owner"]}}))
        .await;
    until_answered(setup).await;
    (
        request["run_id"].as_str().expect("its run").to_owned(),
        request["id"].as_str().expect("its id").to_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_seal_moved_to_another_request_makes_nothing() {
    // A seal names its request, its item and its grant's id. Copied from
    // one request's item to another's, it does not verify there: the other
    // request's grant is not made, and `approval_invalid` is journaled for
    // it as an edit of the store.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_one, one) = plan_answered(&setup, "conversation", &env).await;
    let (run_two, two) = plan_answered_in(&setup, "c-2", &env).await;
    let _ = sealed_by_a_killed_claimer(&setup, &run_one, &one, &env).await;
    store_sql(
        &setup,
        &[format!(
            "UPDATE approvals SET data = json_set(data, '$.items[2].grant_expiry', \
             json((SELECT json_extract(data, '$.items[2].grant_expiry') FROM approvals \
                   WHERE approval_id = '{one}'))) \
             WHERE approval_id = '{two}'"
        )],
    )
    .await;
    assert!(
        sealed_expiry(&setup, &two).await.is_some(),
        "the seal was not copied"
    );

    // Run two resumed in its own conversation.
    let (child, client) = setup.serve(&env).await;
    let again = resume_in(&client, "c-2", &run_two).await;
    stop(child, client).await;
    let grant_two = format!("grt_{}_3", two.strip_prefix("apr_").expect("an id"));
    let stored = stored_grants(&setup).await;
    assert!(
        stored.iter().all(|(id, _)| *id != grant_two),
        "made under a moved seal: {stored:?}: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    let invalid: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::ApprovalInvalid && e.data["approval_id"] == json!(two))
        .collect();
    assert!(!invalid.is_empty(), "no `approval_invalid`: {again}");
    for record in &invalid {
        assert_eq!(record.data["reason"], "tampered", "{}", record.data);
    }
    let (made, _named) = made_and_named(&entries, &grant_two);
    assert_eq!(made, Vec::<Value>::new(), "recorded: {made:?}");
    assert_eq!(sent(&setup, "create_pull_request"), 0, "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_expiry_sealed_under_an_older_key_still_verifies() {
    // A ring's older key still verifies, as for a grant row: a seal made
    // under the key that signed then is taken by a make whose ring signs
    // with a newer key and keeps the old one to verify.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    let (grant_id, sealed) = sealed_by_a_killed_claimer(&setup, &run_id, &approval_id, &env).await;

    let ring = format!("{NEW_APPROVAL_KEY}\n{OLD_APPROVAL_KEY}");
    let rotated = [
        ("CALLGATE_TEST_CLOCK", clock_env.as_str()),
        ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", ring.as_str()),
    ];
    let again = claimed_again(&setup, &run_id, &rotated).await;
    assert_eq!(
        stored_grants(&setup).await,
        vec![(grant_id.clone(), Some(i64::try_from(sealed).expect("ms")))],
        "not made with the seal of the older key: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    assert!(
        !entries.iter().any(|e| e.kind == EntryKind::ApprovalInvalid),
        "refused: {again}"
    );
    assert_eq!(sent(&setup, "create_pull_request"), 1, "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_grant_row_from_before_the_seal_that_fails_its_seal_seals_nothing() {
    // Criterion 5 seals from the row's own expiry only once the row
    // verifies. A row from before the seal whose MAC a writer broke grants
    // nothing, and no expiry is sealed from it: the call asks.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    let first = made_by_a_killed_claimer(&setup, &run_id, &env).await;
    store_sql(
        &setup,
        &[
            format!(
                "UPDATE approvals SET data = json_remove(data, '$.items[2].grant_expiry') \
                 WHERE approval_id = '{approval_id}'"
            ),
            format!(
                "UPDATE grants SET data = json_set(data, '$.mac', 'v1.0000000000000000.AAAA') \
                 WHERE grant_id = '{}'",
                first.grant_id
            ),
        ],
    )
    .await;

    let again = claimed_again(&setup, &run_id, &env).await;
    assert_eq!(
        sealed_expiry(&setup, &approval_id).await,
        None,
        "sealed from a row that fails its seal: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    let (made, named) = made_and_named(&entries, &first.grant_id);
    assert_eq!(made.len(), 1, "recorded again: {made:?}");
    assert_eq!(named, Vec::<Value>::new(), "a decision names it");
    assert_eq!(sent(&setup, "create_pull_request"), 0, "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_sealed_row_of_another_grant_under_this_grants_id_seals_nothing() {
    // Item 1 of the architect's read of #508 (8071850343). A writer of the
    // store copies the row of grant X, validly sealed and made under a
    // `conversation_ttl` of two hours, under the id of grant Y before Y is
    // first made, its `revoked_ms` column set so it grants nothing. Y's
    // claimer reads that row for criterion 5. It is not Y's row (its own
    // `grant_id`, `approval_id` and `item` are X's), so it fails its seal:
    // nothing is sealed from it, and Y is not made. The writer then removes
    // the copy, and the next claimer makes Y with what the configuration
    // gives, 10 minutes, never with X's expiry.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    rewrite(&setup, TTL_10M, "conversation_ttl = \"2h\"");
    let (x_run, _) = plan_answered(&setup, "conversation", &env).await;
    let x = made_by_a_killed_claimer(&setup, &x_run, &env).await;
    let x_expiry = x.expires_at_ms.expect("a grant that ends");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let x_data: String = sqlx::query_scalar("SELECT data FROM grants WHERE grant_id = ?1")
        .bind(&x.grant_id)
        .fetch_one(&pool)
        .await
        .expect("X's row");
    pool.close().await;
    // X leaves `c-1`, so the next plan asks for site 3 again, and so does
    // X's stored run, so the same script sent again in `c-1` starts a run
    // of its own instead of joining X's.
    store_sql(
        &setup,
        &[
            format!("DELETE FROM grants WHERE grant_id = '{}'", x.grant_id),
            format!("DELETE FROM suspended WHERE run_id = '{x_run}'"),
        ],
    )
    .await;
    rewrite(&setup, "conversation_ttl = \"2h\"", TTL_10M);

    let (y_run, y_approval) = plan_answered(&setup, "conversation", &env).await;
    let y_id = format!(
        "grt_{}_3",
        y_approval.strip_prefix("apr_").expect("a request's id")
    );
    store_sql(
        &setup,
        &[format!(
            "INSERT INTO grants (grant_id, tool, run_id, expires_at_ms, revoked_ms, data) \
             VALUES ('{y_id}', '{}', '{}', {x_expiry}, 1, '{}')",
            x.tool,
            x.run_id,
            x_data.replace('\'', "''")
        )],
    )
    .await;
    // Y's first claimer is held once it made the plan's grants, which it
    // reaches whether or not it made one, and killed there. X's claimer
    // was held at the same stage and left its mark: removed, so the hold
    // waits for Y's.
    std::fs::remove_dir_all(setup.path().join("hold-plan_grants_made"))
        .expect("X's hold directory");
    let (_hold, mut child, client, resumed) =
        held_claimer(&setup, &y_run, "plan_grants_made", &env).await;
    let sealed_from_x = sealed_expiry(&setup, &y_approval).await;
    let made_over_x = stored_grants(&setup).await;
    resumed.abort();
    child.start_kill().expect("kill A");
    let _ = child.wait().await;
    drop(client);
    edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    assert_eq!(
        sealed_from_x, None,
        "Y's expiry was sealed from X's row (X's expiry is {x_expiry})"
    );
    assert_eq!(
        made_over_x,
        vec![(y_id.clone(), Some(i64::try_from(x_expiry).expect("ms")))],
        "only the copy is under Y's id"
    );

    store_sql(
        &setup,
        &[format!("DELETE FROM grants WHERE grant_id = '{y_id}'")],
    )
    .await;
    let again = claimed_again(&setup, &y_run, &env).await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let y_request: String = sqlx::query_scalar("SELECT data FROM approvals WHERE approval_id = ?1")
        .bind(&y_approval)
        .fetch_one(&pool)
        .await
        .expect("Y's request");
    pool.close().await;
    let y_request: Value = serde_json::from_str(&y_request).expect("JSON");
    let decided = y_request["decided_ms"]
        .as_u64()
        .expect("Y's request was answered");
    // A conversation grant lasts the smaller of an hour and
    // `conversation_ttl` from its answer.
    let configured = decided + 600_000;
    assert_ne!(configured, x_expiry);
    assert_eq!(
        stored_grants(&setup).await,
        vec![(y_id.clone(), Some(i64::try_from(configured).expect("ms")))],
        "Y is not made with the configured expiry {configured} (X's is {x_expiry}): {again}"
    );
    assert_eq!(
        sealed_expiry(&setup, &y_approval).await,
        Some(configured),
        "Y's sealed expiry"
    );
    let entries = journal_entries(setup.path()).await;
    let (made, named) = made_and_named(&entries, &y_id);
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(made[0]["expires_at_ms"], json!(configured), "{made:?}");
    assert_eq!(
        named.len(),
        1,
        "site 3's call is not allowed by Y: {named:?}"
    );
    assert_eq!(sent(&setup, "create_pull_request"), 1, "{again}");
}

// --- the architect's answers on #508 (8074411309, 8074483210): a call's grant ---------------

/// A direct call to `gh.create_pull_request` in `c-1` on `env`, stored at
/// once, then granted for the conversation on `owner` through the terminal:
/// its run's id and its request's id. `before_answer` runs on the store
/// while the request is still pending.
async fn call_answered(
    setup: &Setup,
    env: &[(&str, &str)],
    before_answer: &[String],
) -> (String, String) {
    let (child, client) = setup.serve(env).await;
    let waiting = direct(
        &client,
        "c-1",
        "call_tool",
        json!({"tool": "gh.create_pull_request",
               "arguments": {"owner": "acme", "title": "t"}}),
    )
    .await
    .expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&waiting), "approval_pending", "{waiting}");
    let mut watch = watch_with(setup, env);
    let request = watch.next().await;
    let run_id = request["run_id"].as_str().expect("its run").to_owned();
    let approval_id = request["id"].as_str().expect("its id").to_owned();
    if !before_answer.is_empty() {
        store_sql(setup, before_answer).await;
    }
    watch
        .grant(&request, "conversation", &["owner"], None)
        .await;
    until_answered(setup).await;
    (run_id, approval_id)
}

/// Run `run_id`'s claim's lease, as the store's file holds it.
async fn run_lease(setup: &Setup, run_id: &str) -> u64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let lease: i64 = sqlx::query_scalar("SELECT lease_until_ms FROM suspended WHERE run_id = ?1")
        .bind(run_id)
        .fetch_one(&pool)
        .await
        .expect("the run's row");
    pool.close().await;
    u64::try_from(lease).expect("a lease")
}

/// The expiry sealed into item `item` of request `approval_id`, as the
/// store's file holds it: `None` when none is sealed.
async fn item_sealed_expiry(setup: &Setup, approval_id: &str, item: u64) -> Option<u64> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let data: String = sqlx::query_scalar("SELECT data FROM approvals WHERE approval_id = ?1")
        .bind(approval_id)
        .fetch_one(&pool)
        .await
        .expect("the request's row");
    pool.close().await;
    let data: Value = serde_json::from_str(&data).expect("JSON");
    data["items"]
        .as_array()
        .and_then(|items| items.iter().find(|entry| entry["item"] == json!(item)))
        .and_then(|entry| entry["grant_expiry"]["expires_at_ms"].as_u64())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_calls_grant_sealed_by_a_killed_claimer_is_made_by_no_later_claimer() {
    // (1) of the architect's answer on #508. A call's grant has one make:
    // the call that asked, once its approval is spent. A claimer that seals
    // its expiry and is killed before its record and row leaves the
    // approval spent. The next claimer, under a longer setting, decides the
    // call again, finds the approval used and refuses the call
    // (`approval_unavailable`, as before #449): it makes no grant row and no
    // `grant` record, and the seal is still the first claimer's value.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    let (run_id, approval_id) = call_answered(&setup, &env, &[]).await;
    let (_hold, mut child, client, resumed) =
        held_claimer(&setup, &run_id, "grant_sealed", &env).await;
    let sealed = item_sealed_expiry(&setup, &approval_id, 1).await;
    resumed.abort();
    child.start_kill().expect("kill A");
    let _ = child.wait().await;
    drop(client);
    edit_store(&setup, &["UPDATE suspended SET lease_until_ms = 0"]).await;
    let sealed = sealed.expect("A held at `grant_sealed` with no expiry sealed");
    rewrite(&setup, TTL_10M, "conversation_ttl = \"2h\"");

    let again = claimed_again(&setup, &run_id, &env).await;
    let grant_id = format!("grt_{}_1", approval_id.strip_prefix("apr_").expect("an id"));
    assert_eq!(
        stored_grants(&setup).await,
        Vec::<(String, Option<i64>)>::new(),
        "a later claimer made the grant: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    let (made, _named) = made_and_named(&entries, &grant_id);
    assert_eq!(made, Vec::<Value>::new(), "recorded: {made:?}");
    assert_eq!(
        item_sealed_expiry(&setup, &approval_id, 1).await,
        Some(sealed),
        "the seal changed: {again}"
    );
    assert_eq!(code_of(&again), "approval_unavailable", "{again}");
    assert_eq!(sent(&setup, "create_pull_request"), 0, "{again}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_malformed_sealed_expiry_makes_no_grant_and_the_approval_still_answers_its_call()
{
    // (2) of the architect's answer on #508. A writer of the store puts a
    // malformed `grant_expiry` (`"x"`) on a call's pending request, outside
    // the item's seal, so the request still verifies. The person grants.
    // The call's one make finds a sealed field that does not parse: no
    // grant row and no `grant` record, `approval_invalid` as `tampered`,
    // and the call is sent once, allowed by its approval.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    // On the one pending request, the call's.
    let (run_id, approval_id) = call_answered(
        &setup,
        &env,
        &[
            "UPDATE approvals SET data = json_set(data, '$.items[0].grant_expiry', 'x') \
           WHERE state = 'pending'"
                .to_owned(),
        ],
    )
    .await;
    let again = claimed_again(&setup, &run_id, &env).await;
    let grant_id = format!("grt_{}_1", approval_id.strip_prefix("apr_").expect("an id"));
    assert_eq!(
        stored_grants(&setup).await,
        Vec::<(String, Option<i64>)>::new(),
        "made under a malformed seal: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    let (made, _named) = made_and_named(&entries, &grant_id);
    assert_eq!(made, Vec::<Value>::new(), "recorded: {made:?}");
    let invalid: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            e.kind == EntryKind::ApprovalInvalid && e.data["approval_id"] == json!(approval_id)
        })
        .collect();
    assert_eq!(
        invalid.len(),
        1,
        "one `approval_invalid`: {invalid:?} ({again})"
    );
    for record in &invalid {
        assert_eq!(record.data["reason"], "tampered", "{}", record.data);
    }
    assert_ne!(
        again["isError"],
        json!(true),
        "the call was refused: {again}"
    );
    assert_eq!(sent(&setup, "create_pull_request"), 1, "{again}");
    let allowed: Vec<Value> =
        decisions(&entries, "gh.create_pull_request", "owner", &json!("acme"))
            .into_iter()
            .filter(|decision| decision["verdict"] == "allow")
            .collect();
    assert!(
        allowed
            .iter()
            .any(|decision| decision["allowed_by"] == "approval"),
        "not allowed by its approval: {allowed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_calls_claimer_that_lost_its_run_to_another_serve_seals_nothing() {
    // (3) of the architect's read of #508 (8074869727): item 2 on the call
    // path. A stored one-call run is granted for the conversation. Its
    // claimer A spends the approval and is held at `grant_claim_checking`,
    // before the store's check of its claim. The clock passes A's lease by
    // 2 s (a one-call run's lease is its claim's time, its call's wall time
    // and the grace, read from the store; the request was asked under an
    // hour, so it is still usable) and B claims the run: B finds the
    // approval spent and makes nothing.
    // Released, A finds in the store that the run is no longer its own: it
    // seals no expiry, journals no `grant` and writes no row. A's claim in
    // its process (`still()`) cannot see B: without the store's check
    // (`Making::Call(None)`), A seals its 10 minutes and makes the grant.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    rewrite(&setup, ASKED_FOR_AN_HOUR.0, ASKED_FOR_AN_HOUR.1);
    let (run_id, approval_id) = call_answered(&setup, &env, &[]).await;
    let (hold_a, mut child_a, client_a, resumed_a) =
        held_claimer(&setup, &run_id, "grant_claim_checking", &env).await;
    // Past A's lease, as A's clock reads it too: A's check of the store
    // trusts its own lease while it lasts.
    let lease_until_ms = run_lease(&setup, &run_id).await;
    let past = (lease_until_ms - T0_MS).div_ceil(1000) + 2;
    assert!(
        past + 2 < 3600,
        "A's lease ends {past} s in, past its request's hour"
    );
    set_clock(&clock, past);
    let b = claimed_again(&setup, &run_id, &env).await;

    std::fs::write(hold_a.join("grant_claim_checking-release"), "").expect("release A");
    let a = tokio::time::timeout(LIMIT, resumed_a).await;
    let sealed = item_sealed_expiry(&setup, &approval_id, 1).await;
    let made = stored_grants(&setup).await;
    let entries = journal_entries(setup.path()).await;
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    assert!(matches!(a, Ok(Ok(_))), "A did not answer: {a:?}");
    assert_eq!(
        sealed, None,
        "A sealed an expiry in B's run (A: {a:?}, B: {b})"
    );
    assert_eq!(
        grant_records(&entries),
        Vec::<Value>::new(),
        "A journaled a grant in B's run (B: {b})"
    );
    assert_eq!(
        made,
        Vec::<(String, Option<i64>)>::new(),
        "A wrote a row (B: {b})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_claimer_that_lost_its_run_journals_no_refusal_of_a_sealed_expiry() {
    // (4) of the architect's read of #508 (8074869727): the refusal's own
    // check of the claim. A writer makes item 3's `grant_expiry` malformed
    // (`"x"`), as in the call path's test, once the plan is answered. A
    // takes the plan up and is held at `grant_sealing`, past the first
    // check of its claim. The clock passes A's lease (2 minutes; the
    // request was asked under an hour) and B claims the run: B's seal is
    // refused, and B journals the run's one `approval_invalid`, as
    // `tampered`. Released, A's seal is refused too, and A finds in the
    // store that the run is no longer its own: it journals nothing. The run
    // still holds exactly one `approval_invalid`, B's. On the call path B
    // never gets this far (the approval is spent), so it is the plan's.
    let (setup, clock) = sealing_setup();
    let clock_env = clock.display().to_string();
    let env = [("CALLGATE_TEST_CLOCK", clock_env.as_str())];
    rewrite(&setup, ASKED_FOR_AN_HOUR.0, ASKED_FOR_AN_HOUR.1);
    let (run_id, approval_id) = plan_answered(&setup, "conversation", &env).await;
    store_sql(
        &setup,
        &[format!(
            "UPDATE approvals SET data = json_set(data, '$.items[2].grant_expiry', 'x') \
             WHERE approval_id = '{approval_id}'"
        )],
    )
    .await;
    let (hold_a, mut child_a, client_a, resumed_a) =
        held_claimer(&setup, &run_id, "grant_sealing", &env).await;
    // Past A's lease, as A's clock reads it too.
    set_clock(&clock, 2 * 60);
    let b = claimed_again(&setup, &run_id, &env).await;
    let refusals = |entries: &[Entry]| -> Vec<Value> {
        entries
            .iter()
            .filter(|e| e.kind == EntryKind::ApprovalInvalid && e.run_id == run_id)
            .map(|e| e.data.clone())
            .collect()
    };
    let by_b = refusals(&journal_entries(setup.path()).await);

    std::fs::write(hold_a.join("grant_sealing-release"), "").expect("release A");
    let a = tokio::time::timeout(LIMIT, resumed_a).await;
    let entries = journal_entries(setup.path()).await;
    child_a.start_kill().expect("kill A");
    let _ = child_a.wait().await;
    drop(client_a);
    assert!(matches!(a, Ok(Ok(_))), "A did not answer: {a:?}");
    assert_eq!(by_b.len(), 1, "B's refusal, once: {by_b:?} (B: {b})");
    assert_eq!(by_b[0]["approval_id"], json!(approval_id), "{}", by_b[0]);
    assert_eq!(by_b[0]["reason"], "tampered", "{}", by_b[0]);
    assert_eq!(
        refusals(&entries),
        by_b,
        "A journaled a refusal in B's run (A: {a:?})"
    );
    assert_eq!(
        grant_records(&entries),
        Vec::<Value>::new(),
        "a grant was made"
    );
    assert_eq!(
        stored_grants(&setup).await,
        Vec::<(String, Option<i64>)>::new(),
        "a row was written"
    );
}

// --- #446: a resumed call allowed outright journals its answered request once ---------------
//
// gate.md: every request a person answered gets its `approval` record once,
// whether or not its call is sent. The architect's criteria on #446
// (8011791491): a stored call whose request a person approved, allowed
// outright when it resumes (a rule that now allows it, a live grant), gets
// that request's record exactly once, before the call is sent; the approval
// is not spent, and the call's decision names what did allow it (data.md:
// `allowed_by: "rule"` or `"grant"`, not `"approval"`). A denial stands
// though a grant would now allow the call. A claimer that journaled the
// record and stopped before the call was sent leaves the next claimer
// nothing to journal again. A script's stored call and a one-call run alike.

/// `[approvals] short_wait = "0s"`: a call that asks is stored at once.
fn stored_at_once(setup: &Setup) {
    rewrite(
        setup,
        "timeout = \"60s\"",
        "timeout = \"60s\"\nshort_wait = \"0s\"",
    );
}

/// [`POLICY`]'s rule `prs` allows pull requests from now on.
fn prs_allowed(setup: &Setup) {
    rewrite(
        setup,
        "verdict = \"ask\"\nreason  = \"Pull requests need a person.\"",
        "verdict = \"allow\"",
    );
}

/// [`POLICY`]'s rule `prs` denies pull requests from now on.
fn prs_denied(setup: &Setup) {
    rewrite(
        setup,
        "verdict = \"ask\"\nreason  = \"Pull requests need a person.\"",
        "verdict = \"deny\"\nreason  = \"Pull requests are closed.\"",
    );
}

/// A script in `conversation` whose one call asks: a pull request titled
/// `title`, through an alias, so it asks at runtime.
fn pr_script(title: &str) -> Value {
    json!({"code": format!("pr = gh.create_pull_request\npr(owner='acme', title='{title}')\n")})
}

/// The run a watched request is for.
fn run_of(request: &Value) -> String {
    request["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("the request names no run: {request}"))
        .to_owned()
}

/// How many times request `approval_id` was spent (`approval_spends`).
async fn spends_of(setup: &Setup, approval_id: &Value) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let spent: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM approval_spends WHERE approval_id = ?1")
            .bind(approval_id.as_str().expect("an approval id"))
            .fetch_one(&pool)
            .await
            .expect("read the spends");
    pool.close().await;
    spent
}

/// Request `approval_id`'s `approval` records in the journal.
fn records_of(entries: &[Entry], approval_id: &Value) -> Vec<Value> {
    entries
        .iter()
        .filter(|e| e.kind == EntryKind::Approval && e.data["approval_id"] == *approval_id)
        .map(|e| e.data.clone())
        .collect()
}

/// In run `run_id`'s chain: request `approval_id` has one `approval`
/// record, saying `approved`, before the `allow` of the run's pull request;
/// that `allow`.
fn approved_once_before_the_allow(entries: &[Entry], run_id: &str, approval_id: &Value) -> Value {
    let chain: Vec<&Entry> = entries.iter().filter(|e| e.run_id == run_id).collect();
    let records: Vec<usize> = chain
        .iter()
        .enumerate()
        .filter(|(_, e)| e.kind == EntryKind::Approval && e.data["approval_id"] == *approval_id)
        .map(|(at, _)| at)
        .collect();
    let kinds: Vec<_> = chain.iter().map(|e| (e.kind, e.data.clone())).collect();
    assert_eq!(
        records.len(),
        1,
        "not one `approval` record for {approval_id} in run {run_id}: {kinds:?}"
    );
    assert_eq!(chain[records[0]].data["response"], "approved", "{kinds:?}");
    let sequences: Vec<Value> = chain
        .iter()
        .filter(|e| e.kind == EntryKind::Call && e.data["tool"] == "gh.create_pull_request")
        .map(|e| e.data["sequence"].clone())
        .collect();
    let allows: Vec<usize> = chain
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            e.kind == EntryKind::Decision
                && e.data["verdict"] == "allow"
                && sequences.contains(&e.data["sequence"])
        })
        .map(|(at, _)| at)
        .collect();
    assert_eq!(
        allows.len(),
        1,
        "not one allow of the pull request: {kinds:?}"
    );
    assert!(
        records[0] < allows[0],
        "the `approval` record comes after the call's allow: {kinds:?}"
    );
    chain[allows[0]].data.clone()
}

/// Sends `resume_run` of `run_id` in `conversation` and waits until `serve`
/// holds at the test stage `approval_journaled` (in `stages`), then kills
/// it: a claimer that stopped once the record was stored.
async fn killed_once_journaled(
    stages: &Path,
    mut child: Child,
    client: Client,
    conversation: &str,
    run_id: &str,
) {
    let held = stages.join("approval_journaled-held");
    let resuming = direct(
        &client,
        conversation,
        "resume_run",
        json!({"run_id": run_id}),
    );
    let deadline = std::time::Instant::now() + CALL_LIMIT;
    while !held.exists() {
        assert!(
            !resuming.is_finished(),
            "resume_run was answered before `serve` held at `approval_journaled`: {}",
            resuming.await.map(|v| v.to_string()).unwrap_or_default()
        );
        assert!(
            std::time::Instant::now() < deadline,
            "`serve` did not hold at `approval_journaled` within {CALL_LIMIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    resuming.abort();
    drop(client);
}

/// Ends the lease of run `run_id`'s taken row, as time does for a claimer
/// that stopped.
async fn lease_ended(setup: &Setup, run_id: &str) -> u64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let done =
        sqlx::query("UPDATE suspended SET lease_until_ms = 1 WHERE run_id = ?1 AND taken = 1")
            .bind(run_id)
            .execute(&pool)
            .await
            .expect("end the lease")
            .rows_affected();
    pool.close().await;
    done
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_an_approved_stored_call_a_grant_now_covers_journals_its_approval_once() {
    // #446's shape (F5 of the review of #289): run 1's call in c-1 is stored
    // and approved. Before it resumes, run 2's call in c-1 is granted for
    // the conversation, a live grant that covers run 1's call too. Run 1
    // resumes: its call is made under the grant, and request 1 has its
    // record once, before the call, unspent.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", pr_script("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let one = watch.next().await;
    let run_one = run_of(&one);
    watch
        .answer(json!({"id": one["id"], "answer": "approve"}))
        .await;
    until_answered(&setup).await;

    let second = direct(&client, "c-1", "execute_code", pr_script("second"))
        .await
        .expect("task");
    assert_eq!(code_of(&second), "approval_pending", "{second}");
    let two = watch.next().await;
    let run_two = run_of(&two);
    watch.grant(&two, "conversation", &["owner"], None).await;
    until_answered(&setup).await;
    let made = resume_in(&client, "c-1", &run_two).await;
    assert_ne!(made["isError"], json!(true), "run 2: {made}");
    let grants = setup.grants();
    assert_eq!(
        grants.len(),
        1,
        "no live grant covers run 1's call: {grants:?}"
    );

    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;
    assert_ne!(resumed["isError"], json!(true), "run 1: {resumed}");
    assert_eq!(titles(&setup), [json!("second"), json!("first")]);
    let entries = journal_entries(setup.path()).await;
    let allow = approved_once_before_the_allow(&entries, &run_one, &one["id"]);
    assert_eq!(allow["allowed_by"], "grant", "{allow}");
    assert_eq!(
        allow["grant_id"], grants[0]["grant_id"],
        "{allow} {grants:?}"
    );
    assert_eq!(records_of(&entries, &one["id"]).len(), 1);
    assert_eq!(
        spends_of(&setup, &one["id"]).await,
        0,
        "request 1 was spent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approved_stored_call_a_rule_now_allows_journals_its_approval_once() {
    // `main`'s shape of #446 (builder 2, 8011772517): the call is stored and
    // approved; the operator changes rule `prs` to allow and restarts
    // `serve`; the run resumes. The call is allowed by the rule, and its
    // approved request has its record once, before the call, unspent.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", pr_script("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let one = watch.next().await;
    let run_one = run_of(&one);
    watch
        .answer(json!({"id": one["id"], "answer": "approve"}))
        .await;
    until_answered(&setup).await;
    stop(child, client).await;

    prs_allowed(&setup);
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(titles(&setup), [json!("first")]);
    let entries = journal_entries(setup.path()).await;
    let allow = approved_once_before_the_allow(&entries, &run_one, &one["id"]);
    assert_eq!(allow["allowed_by"], "rule", "{allow}");
    assert_eq!(records_of(&entries, &one["id"]).len(), 1);
    assert_eq!(
        spends_of(&setup, &one["id"]).await,
        0,
        "request 1 was spent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approved_stored_call_a_rule_now_denies_journals_its_approval_once_and_is_refused()
 {
    // The architect's read of #503: `gate.asking` is `None` for a call the
    // policy now denies too, so the approved answer is journaled there as
    // well: every request a person answered has its record once, whether or
    // not its call is sent (gate.md). The call is stored and approved; the
    // operator changes rule `prs` to deny and restarts `serve`; the run
    // resumes. Request 1 has its record once, saying approved; the call is
    // refused by the rule, never sent, and the request is not spent.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", pr_script("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let one = watch.next().await;
    let run_one = run_of(&one);
    watch
        .answer(json!({"id": one["id"], "answer": "approve"}))
        .await;
    until_answered(&setup).await;
    stop(child, client).await;

    prs_denied(&setup);
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;
    assert_eq!(resumed["isError"], json!(true), "{resumed}");
    let called = &resumed["structuredContent"]["details"]["calls"];
    assert_eq!(called[0]["error_code"], "denied", "{resumed}");
    assert_eq!(titles(&setup), Vec::<Value>::new(), "the call was sent");
    let entries = journal_entries(setup.path()).await;
    let records = records_of(&entries, &one["id"]);
    assert_eq!(records.len(), 1, "request 1's records: {records:?}");
    assert_eq!(records[0]["response"], "approved", "{records:?}");
    let decided: Vec<Value> = entries
        .iter()
        .filter(|e| {
            e.run_id == run_one
                && e.kind == EntryKind::Decision
                && e.data["tool"] == "gh.create_pull_request"
        })
        .map(|e| e.data.clone())
        .collect();
    assert!(
        decided.iter().any(|d| d["verdict"] == "deny"
            && d["code"] == "denied_by_rule"
            && d["rules"] == json!(["prs"])),
        "the call was not refused by rule `prs`: {decided:?}"
    );
    assert!(
        decided.iter().all(|d| d["verdict"] != "allow"),
        "the call was allowed: {decided:?}"
    );
    assert_eq!(
        spends_of(&setup, &one["id"]).await,
        0,
        "request 1 was spent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_a_denied_stored_call_stays_refused_though_a_grant_now_covers_it() {
    // Criterion 2: run 1's call in c-1 is stored and denied; run 2's call in
    // c-1 is granted for the conversation, which would allow run 1's call.
    // Run 1 resumes and is refused: its call is never sent, and request 1
    // has its record once, saying denied.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", pr_script("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let one = watch.next().await;
    let run_one = run_of(&one);
    watch.deny(&one).await;
    until_answered(&setup).await;

    let second = direct(&client, "c-1", "execute_code", pr_script("second"))
        .await
        .expect("task");
    assert_eq!(code_of(&second), "approval_pending", "{second}");
    let two = watch.next().await;
    let run_two = run_of(&two);
    watch.grant(&two, "conversation", &["owner"], None).await;
    until_answered(&setup).await;
    let made = resume_in(&client, "c-1", &run_two).await;
    assert_ne!(made["isError"], json!(true), "run 2: {made}");
    assert_eq!(setup.grants().len(), 1, "no live grant covers run 1's call");

    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "approval_denied", "{resumed}");
    assert_eq!(titles(&setup), [json!("second")], "run 1's call was sent");
    let entries = journal_entries(setup.path()).await;
    let records = records_of(&entries, &one["id"]);
    assert_eq!(records.len(), 1, "request 1's records: {records:?}");
    assert_eq!(records[0]["response"], "denied", "{records:?}");
    let allowed: Vec<Value> =
        decisions(&entries, "gh.create_pull_request", "title", &json!("first"))
            .into_iter()
            .filter(|d| d["verdict"] == "allow")
            .collect();
    assert_eq!(allowed, Vec::<Value>::new(), "run 1's call was allowed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approved_stored_call_allowed_outright_journals_its_approval_once_across_a_claim_again()
 {
    // Criterion 3, in `main`'s shape: the call is stored and approved, rule
    // `prs` now allows it. The first claimer journals request 1's record
    // and stops before the call is sent (killed at the test stage
    // `approval_journaled`, where every continuation that journals a stored
    // run's record holds once it is in the store). The next claimer makes
    // the call and does not journal the record again.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", pr_script("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let one = watch.next().await;
    let run_one = run_of(&one);
    watch
        .answer(json!({"id": one["id"], "answer": "approve"}))
        .await;
    until_answered(&setup).await;
    stop(child, client).await;

    prs_allowed(&setup);
    let stages = setup.path().join("stages");
    std::fs::create_dir_all(&stages).expect("the stages' directory");
    let hold = format!("hold:approval_journaled:{}", stages.display());
    let (child, client) = setup.serve(&[("CALLGATE_TEST_STORE", &hold)]).await;
    killed_once_journaled(&stages, child, client, "c-1", &run_one).await;
    let at_the_stop = (
        records_of(&journal_entries(setup.path()).await, &one["id"]).len(),
        titles(&setup),
    );
    let ended = lease_ended(&setup, &run_one).await;

    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;
    assert_eq!(
        at_the_stop,
        (1, Vec::<Value>::new()),
        "at `approval_journaled`: the record stored, the call not sent"
    );
    assert_eq!(ended, 1, "the stopped claimer's row is not taken");
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(titles(&setup), [json!("first")]);
    let entries = journal_entries(setup.path()).await;
    let allow = approved_once_before_the_allow(&entries, &run_one, &one["id"]);
    assert_eq!(allow["allowed_by"], "rule", "{allow}");
    assert_eq!(records_of(&entries, &one["id"]).len(), 1);
    assert_eq!(
        spends_of(&setup, &one["id"]).await,
        0,
        "request 1 was spent"
    );
}

#[rstest::rstest]
#[case::a_grant_now_covers_it("grant")]
#[case::a_rule_now_allows_it("rule")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_an_approved_stored_one_call_run_allowed_outright_journals_its_approval_once(
    #[case] allowed_by: &str,
) {
    // Criterion 4: a direct call in c-1 stored past the short wait (a
    // one-call run) and approved, then allowed outright when it resumes:
    // by a conversation grant made for a second direct call, or by rule
    // `prs` changed to allow (and `serve` restarted). Request 1 has its
    // record once, before the call, unspent. `hybrid` with the tool direct:
    // the passthrough surface offers no `resume_run`.
    let setup = Setup::new("hybrid", "");
    rewrite(
        &setup,
        "mode = \"hybrid\"",
        "mode = \"hybrid\"\ndirect = [\"gh.create_pull_request\"]",
    );
    stored_at_once(&setup);
    let pr = |title: &str| json!({"owner": "acme", "title": title});
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "gh__create_pull_request", pr("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let one = watch.next().await;
    let run_one = run_of(&one);
    watch
        .answer(json!({"id": one["id"], "answer": "approve"}))
        .await;
    until_answered(&setup).await;

    let mut expected = vec![json!("first")];
    let (child, client, grant) = if allowed_by == "grant" {
        let second = direct(&client, "c-1", "gh__create_pull_request", pr("second"))
            .await
            .expect("task");
        assert_eq!(code_of(&second), "approval_pending", "{second}");
        let two = watch.next().await;
        let run_two = run_of(&two);
        watch.grant(&two, "conversation", &["owner"], None).await;
        until_answered(&setup).await;
        let made = resume_in(&client, "c-1", &run_two).await;
        assert_ne!(made["isError"], json!(true), "run 2: {made}");
        let grants = setup.grants();
        assert_eq!(
            grants.len(),
            1,
            "no live grant covers run 1's call: {grants:?}"
        );
        expected.insert(0, json!("second"));
        (child, client, Some(grants[0]["grant_id"].clone()))
    } else {
        stop(child, client).await;
        prs_allowed(&setup);
        let (child, client) = setup.serve(&[]).await;
        (child, client, None)
    };
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;
    assert_ne!(resumed["isError"], json!(true), "run 1: {resumed}");
    assert_eq!(titles(&setup), expected);
    let entries = journal_entries(setup.path()).await;
    let allow = approved_once_before_the_allow(&entries, &run_one, &one["id"]);
    assert_eq!(allow["allowed_by"], allowed_by, "{allow}");
    if let Some(grant) = grant {
        assert_eq!(allow["grant_id"], grant, "{allow}");
    }
    assert_eq!(records_of(&entries, &one["id"]).len(), 1);
    assert_eq!(
        spends_of(&setup, &one["id"]).await,
        0,
        "request 1 was spent"
    );
}

// --- #503: a resumed call after the denial that ended its run gets one record ---------------
//
// Blocker 1 of the architect's read of `53d28816` on #503 (8060751476). A
// stored batch `[ask 1, ask 2]`, both approved after the short wait, in a run
// that one denial ends (`denials_per_run = 1`). Before it resumes, rule
// `updates` denies ask 1's call: at the resume, that is a certain deny at
// decision, so the run's end is certain before the batch acts on any call,
// and ask 2 comes after it. Ask 2 is not acted on: not sent, its approval
// not spent, and its request journaled as decided once (R4 of the re-check
// of #291; gate.md, "every request a person answered gets its `approval`
// record once, whether or not its call is sent"). That holds whether ask 2
// would now be asked again, or a grant now covers it, or a rule now allows
// it: the two last are where #503's new journaling and `journal_unacted`
// could each write the record.

/// How ask 2 stands when the run resumes.
#[derive(Clone, Copy, Debug)]
enum Ask2 {
    /// A conversation grant made for another run in `c-1` covers it.
    Granted,
    /// Rule `prs` allows pull requests, from the restart of `serve`.
    Allowed,
    /// The gate would ask again (R4's own case, a guard).
    StillAsked,
}

/// `[ask 1, ask 2]` through aliases, so each asks at runtime: a repository
/// update, then a pull request titled `title`.
fn update_then_pr(title: &str) -> Value {
    json!({"code": format!(
        "import asyncio\n\
         up = gh.update_repo\n\
         pr = gh.create_pull_request\n\
         try:\n\
         \x20   await asyncio.gather(up(owner='acme', name='docs'), pr(owner='acme', title='{title}'))\n\
         except Exception:\n\
         \x20   pass\n"
    )})
}

/// [`POLICY`]'s rule `updates` denies repository updates from now on.
fn updates_denied(setup: &Setup) {
    rewrite(
        setup,
        "tools   = [\"gh.update_repo\"]\nverdict = \"ask\"\n",
        "tools   = [\"gh.update_repo\"]\nverdict = \"deny\"\nreason  = \"Updates are closed.\"\n",
    );
}

/// Run `run_id`'s chain, one line an entry (kind, tool, call sequence,
/// verdict or answer), for a failure's message.
fn chain_of(entries: &[Entry], run_id: &str) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e.run_id == run_id)
        .map(|e| {
            format!(
                "{:?} {} seq={} {}{}",
                e.kind,
                e.data["tool"].as_str().unwrap_or(""),
                e.data["sequence"],
                e.data["verdict"].as_str().unwrap_or(""),
                e.data["response"].as_str().unwrap_or("")
            )
        })
        .collect()
}

#[rstest::rstest]
#[case::a_grant_now_covers_it(Ask2::Granted)]
#[case::a_rule_now_allows_it(Ask2::Allowed)]
#[case::it_would_still_ask(Ask2::StillAsked)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_an_approved_stored_call_after_the_denial_that_ends_its_run_journals_its_approval_once(
    #[case] ask_2: Ask2,
) {
    let setup = Setup::new("code", "[limits]\ndenials_per_run = 1");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", update_then_pr("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let (a, b) = (watch.next().await, watch.next().await);
    let (update, pr) = if a.to_string().contains("gh.update_repo") {
        (a, b)
    } else {
        (b, a)
    };
    let run_one = run_of(&pr);
    assert_eq!(run_of(&update), run_one, "one batch: {update} {pr}");
    for request in [&update, &pr] {
        watch
            .answer(json!({"id": request["id"], "answer": "approve"}))
            .await;
    }
    until_answered(&setup).await;
    if let Ask2::Granted = ask_2 {
        let second = direct(&client, "c-1", "execute_code", pr_script("second"))
            .await
            .expect("task");
        assert_eq!(code_of(&second), "approval_pending", "{second}");
        let two = watch.next().await;
        let run_two = run_of(&two);
        watch.grant(&two, "conversation", &["owner"], None).await;
        until_answered(&setup).await;
        let made = resume_in(&client, "c-1", &run_two).await;
        assert_ne!(made["isError"], json!(true), "run 2: {made}");
        assert_eq!(
            setup.grants().len(),
            1,
            "no live grant covers ask 2: {:?}",
            setup.grants()
        );
    }
    stop(child, client).await;
    updates_denied(&setup);
    if let Ask2::Allowed = ask_2 {
        prs_allowed(&setup);
    }
    let before = titles(&setup);
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;

    let entries = journal_entries(setup.path()).await;
    let chain = chain_of(&entries, &run_one);
    assert_eq!(
        code_of(&resumed),
        "too_many_denials",
        "{ask_2:?}: {resumed}; run 1: {chain:#?}"
    );
    let records = records_of(&entries, &pr["id"]);
    assert_eq!(
        records.len(),
        1,
        "{ask_2:?}: ask 2's `approval` records: {records:?}; run 1: {chain:#?}"
    );
    assert_eq!(records[0]["response"], "approved", "{ask_2:?}: {records:?}");
    assert_eq!(
        titles(&setup),
        before,
        "{ask_2:?}: ask 2's pull request was sent; run 1: {chain:#?}"
    );
    assert_eq!(
        spends_of(&setup, &pr["id"]).await,
        0,
        "{ask_2:?}: ask 2's approval was spent"
    );
    assert_eq!(
        records_of(&entries, &update["id"]).len(),
        1,
        "{ask_2:?}: ask 1's `approval` records; run 1: {chain:#?}"
    );
    assert_eq!(
        setup.received("update_repo"),
        Vec::<Value>::new(),
        "{ask_2:?}: ask 1's update was sent"
    );
}

/// [`POLICY`]'s rule `updates` allows repository updates from now on.
fn updates_allowed(setup: &Setup) {
    rewrite(
        setup,
        "tools   = [\"gh.update_repo\"]\nverdict = \"ask\"\n",
        "tools   = [\"gh.update_repo\"]\nverdict = \"allow\"\n",
    );
}

/// What the policy says of a resumed batch's two approved calls.
#[derive(Clone, Copy, Debug)]
enum Now {
    /// Ask 1 is asked again; rule `prs` now allows ask 2.
    Ask2Allowed,
    /// Rules `updates` and `prs` now allow both.
    BothAllowed,
}

#[rstest::rstest]
#[case::ask_2_allowed(Now::Ask2Allowed)]
#[case::both_allowed(Now::BothAllowed)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_004_each_approved_request_of_a_resumed_batch_allowed_outright_has_its_record_once(
    #[case] now: Now,
) {
    // #503, from the red test above: the claim's `answer_journaled` flag is
    // one for the stored run (E of the review of #396, made for a one-call
    // run's one request), and #503's new journaling sets it for the first
    // call of a batch it journals. A stored batch `[ask 1, ask 2]`, both
    // approved after the short wait; before it resumes, the policy allows
    // ask 2 outright (and ask 1 too, in the second case). Nothing ends the
    // run, so both calls are sent, as the live run would send them. Each
    // request a person answered has its `approval` record once (gate.md);
    // only a call whose decision used its approval spends it.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", update_then_pr("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let (a, b) = (watch.next().await, watch.next().await);
    let (update, pr) = if a.to_string().contains("gh.update_repo") {
        (a, b)
    } else {
        (b, a)
    };
    let run_one = run_of(&pr);
    for request in [&update, &pr] {
        watch
            .answer(json!({"id": request["id"], "answer": "approve"}))
            .await;
    }
    until_answered(&setup).await;
    stop(child, client).await;
    prs_allowed(&setup);
    if let Now::BothAllowed = now {
        updates_allowed(&setup);
    }
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;

    let entries = journal_entries(setup.path()).await;
    let chain = chain_of(&entries, &run_one);
    assert_ne!(
        resumed["isError"],
        json!(true),
        "{now:?}: {resumed}; run 1: {chain:#?}"
    );
    assert_eq!(
        titles(&setup),
        [json!("first")],
        "{now:?}: run 1: {chain:#?}"
    );
    assert_eq!(
        setup.received("update_repo").len(),
        1,
        "{now:?}: run 1: {chain:#?}"
    );
    for (ask, request) in [("ask 1", &update), ("ask 2", &pr)] {
        let records = records_of(&entries, &request["id"]);
        assert_eq!(
            records.len(),
            1,
            "{now:?}: {ask}'s `approval` records: {records:?}; run 1: {chain:#?}"
        );
        assert_eq!(
            records[0]["response"], "approved",
            "{now:?}: {ask}: {records:?}"
        );
    }
    let ask_1_spent = match now {
        Now::Ask2Allowed => 1,
        Now::BothAllowed => 0,
    };
    assert_eq!(
        spends_of(&setup, &update["id"]).await,
        ask_1_spent,
        "{now:?}: ask 1's spends"
    );
    assert_eq!(
        spends_of(&setup, &pr["id"]).await,
        0,
        "{now:?}: ask 2's spends"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_denied_request_of_a_resumed_batch_has_its_record_once_beside_a_call_allowed_outright()
 {
    // The architect's read of 45ebf62b on #503 (8063193139): the third
    // reader of the run-wide `answer_journaled` bit, `refused_before`
    // (calls.rs:2794, ask.rs:1016). A stored batch `[ask 1, ask 2]` with
    // `denials_per_run` at its default: ask 1 approved, ask 2 denied by a
    // person, after the short wait. Before the resume, rule `updates`
    // allows ask 1 outright; nothing ends the run before ask 2 is decided.
    // Ask 1's call goes out, allowed by the rule, its approval unspent; ask
    // 2's is refused and never sent. Each request a person answered has its
    // `approval` record once (gate.md): ask 2's says denied.
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", update_then_pr("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let (a, b) = (watch.next().await, watch.next().await);
    let (update, pr) = if a.to_string().contains("gh.update_repo") {
        (a, b)
    } else {
        (b, a)
    };
    let run_one = run_of(&pr);
    watch
        .answer(json!({"id": update["id"], "answer": "approve"}))
        .await;
    watch.deny(&pr).await;
    until_answered(&setup).await;
    stop(child, client).await;
    updates_allowed(&setup);
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;

    let entries = journal_entries(setup.path()).await;
    let chain = chain_of(&entries, &run_one);
    assert_ne!(
        code_of(&resumed),
        "approval_pending",
        "{resumed}; run 1: {chain:#?}"
    );
    assert_eq!(
        setup.received("update_repo").len(),
        1,
        "ask 1's update; run 1: {chain:#?}"
    );
    assert_eq!(
        titles(&setup),
        Vec::<Value>::new(),
        "ask 2's pull request was sent; run 1: {chain:#?}"
    );
    let denied = records_of(&entries, &pr["id"]);
    assert_eq!(
        denied.len(),
        1,
        "ask 2's `approval` records: {denied:?}; run 1: {chain:#?}"
    );
    assert_eq!(denied[0]["response"], "denied", "ask 2: {denied:?}");
    let approved = records_of(&entries, &update["id"]);
    assert_eq!(
        approved.len(),
        1,
        "ask 1's `approval` records: {approved:?}; run 1: {chain:#?}"
    );
    assert_eq!(approved[0]["response"], "approved", "ask 1: {approved:?}");
    assert_eq!(spends_of(&setup, &update["id"]).await, 0, "ask 1's spends");
    assert_eq!(spends_of(&setup, &pr["id"]).await, 0, "ask 2's spends");
}

/// Sends `resume_run` of `run_id` in `conversation` and waits until `serve`
/// holds at the test stage `stage` (in `stages`), then kills it: a claimer
/// that stopped there.
async fn killed_once_held(
    stages: &Path,
    stage: &str,
    mut child: Child,
    client: Client,
    conversation: &str,
    run_id: &str,
) {
    let held = stages.join(format!("{stage}-held"));
    let resuming = direct(
        &client,
        conversation,
        "resume_run",
        json!({"run_id": run_id}),
    );
    let deadline = std::time::Instant::now() + CALL_LIMIT;
    while !held.exists() {
        assert!(
            !resuming.is_finished(),
            "resume_run was answered before `serve` held at `{stage}`: {}",
            resuming.await.map(|v| v.to_string()).unwrap_or_default()
        );
        assert!(
            std::time::Instant::now() < deadline,
            "`serve` did not hold at `{stage}` within {CALL_LIMIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    resuming.abort();
    drop(client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_denied_request_a_stopped_claimer_journaled_has_its_record_once_after_the_next_claim()
 {
    // M2 of builder 2's change on #503 (8065801694): `refused_before`
    // journaling a person's refusal past `journal_answer_once`, so with no
    // read of the run's chain, survived every guard, since in each of them
    // `refused_before` is the first and only writer of the denial. Here
    // claimer A journals the denial and stops before the call's outcome is
    // recorded, so claimer B decides the same call again and must find A's
    // record in the chain.
    //
    // A needs a stage of its own: the test stage `refusal_journaled`, in
    // `refused_before` right after it journals a refusal, once the record
    // is in the store (as `approval_journaled` waits for it). No stage that
    // exists serves. A claimer held at `conclude` has the refusal's outcome
    // recorded, and B serves it without deciding the call. And
    // `approval_journaled` is reached by every request a claim journals:
    // ask 1's too, in any run that can be claimed with a denied request (a
    // run that waits only on denied requests ends unclaimed, A3/A8, and one
    // with a request still open is not claimed, K4).
    //
    // A stored batch `[ask 1, ask 2]`: ask 1 approved, ask 2 denied by a
    // person; then rule `updates` denies ask 1, so nothing is ever sent.
    // A takes the run up, journals ask 2's denial, holds at
    // `refusal_journaled`, and is killed there; its lease is ended. B
    // resumes the run. Each request a person answered has its `approval`
    // record once (gate.md).
    let setup = Setup::new("code", "");
    stored_at_once(&setup);
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "execute_code", update_then_pr("first"))
        .await
        .expect("task");
    assert_eq!(code_of(&first), "approval_pending", "{first}");
    let (a, b) = (watch.next().await, watch.next().await);
    let (update, pr) = if a.to_string().contains("gh.update_repo") {
        (a, b)
    } else {
        (b, a)
    };
    let run_one = run_of(&pr);
    assert_eq!(run_of(&update), run_one, "one batch: {update} {pr}");
    watch
        .answer(json!({"id": update["id"], "answer": "approve"}))
        .await;
    watch.deny(&pr).await;
    until_answered(&setup).await;
    stop(child, client).await;
    updates_denied(&setup);

    // Claimer A, killed once ask 2's record is in the store.
    let stages = setup.path().join("stages");
    std::fs::create_dir_all(&stages).expect("the stages' directory");
    let hold = format!("hold:refusal_journaled:{}", stages.display());
    let (child, client) = setup.serve(&[("CALLGATE_TEST_STORE", &hold)]).await;
    killed_once_held(&stages, "refusal_journaled", child, client, "c-1", &run_one).await;
    let stored = records_of(&journal_entries(setup.path()).await, &pr["id"]);
    let at_a = (
        stored.len(),
        stored.first().map(|record| record["response"].clone()),
    );
    let a_ended = lease_ended(&setup, &run_one).await;

    // Claimer B.
    let (child, client) = setup.serve(&[]).await;
    let resumed = resume_in(&client, "c-1", &run_one).await;
    stop(child, client).await;

    let entries = journal_entries(setup.path()).await;
    let chain = chain_of(&entries, &run_one);
    assert_eq!(
        (at_a, a_ended),
        ((1, Some(json!("denied"))), 1),
        "at A's stop: ask 2's records and its answer, and A's row taken; run 1: {chain:#?}"
    );
    assert_ne!(
        code_of(&resumed),
        "approval_pending",
        "{resumed}; run 1: {chain:#?}"
    );
    let denied = records_of(&entries, &pr["id"]);
    assert_eq!(
        denied.len(),
        1,
        "ask 2's `approval` records after B: {denied:?}; run 1: {chain:#?}"
    );
    assert_eq!(denied[0]["response"], "denied", "ask 2: {denied:?}");
    let approved = records_of(&entries, &update["id"]);
    assert_eq!(
        approved.len(),
        1,
        "ask 1's `approval` records after B: {approved:?}; run 1: {chain:#?}"
    );
    assert_eq!(approved[0]["response"], "approved", "ask 1: {approved:?}");
    assert_eq!(
        (setup.received("update_repo"), titles(&setup)),
        (Vec::<Value>::new(), Vec::<Value>::new()),
        "a call was sent; run 1: {chain:#?}"
    );
    assert_eq!(spends_of(&setup, &update["id"]).await, 0, "ask 1's spends");
    assert_eq!(spends_of(&setup, &pr["id"]).await, 0, "ask 2's spends");
}
