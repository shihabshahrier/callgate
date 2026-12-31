//! TYP-001 (#399): a script's call to a parameter its stub renamed.
//!
//! The stub generator writes a tool property that is not an identifier, or
//! is a Python keyword, under an identifier of its own (interface.md,
//! "names": `from` → `from_`, `pull-request` → `pull_request`). The host maps
//! a script call's keywords back to the tool's property names before the
//! gate, with the renaming the run's stubs were generated with. So the
//! policy (`args.<property>`), the plan preview, an approval request, the
//! journal and the server all see a script's call as they see the same call
//! made directly. A keyword that is not one of the stub's parameter names
//! stays as written, and two keywords that land on one property are a
//! `TypeError` in the script, refused before the gate.
//!
//! The fixture: `svc.send` takes `from`, `pull-request` and `to`, and echoes
//! its arguments; `svc.plain` takes `to` alone, which no stub renames.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::home::{LOCK_FILE, lock_text};
use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

use crate::approval_flows::Setup as Keys;
use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);

fn scenario() -> Scenario {
    let send = json!({
        "name": "send",
        "description": "Sends a message.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "from": {"type": "string"},
                "pull-request": {"type": "integer"},
                "to": {"type": "string"}
            }
        }
    });
    let plain = json!({
        "name": "plain",
        "description": "Takes one plain argument.",
        "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}}
    });
    // Item 3 of the review of `ca192107` on #401: properties named as a
    // plan site's markers for a position (`#1`) and a mapping (`**`); the
    // stub names them `_1` and `__`.
    let odd = json!({
        "name": "odd",
        "description": "Takes arguments named like a site's markers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "#1": {"type": "string"},
                "**": {"type": "string"},
                "to": {"type": "string"}
            }
        }
    });
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [send, plain, odd],
            "responses": {"send": "echo", "plain": "echo", "odd": "echo"}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// Every call allowed, but: a deny on `args.from == "x"`, a deny on
/// `args["pull-request"] == 7`, an ask on `args.from == "y"`, an ask on
/// every `svc.odd`, and a deny on its `args["#1"] == "x"`.
const POLICY: &str = r##"
[[rule]]
id      = "calls"
tools   = ["svc.*"]
verdict = "allow"

[[rule]]
id      = "ask-odd"
tools   = ["svc.odd"]
verdict = "ask"

[[rule]]
id      = "not-odd-x"
tools   = ["svc.odd"]
when    = '"#1" in args && args["#1"] == "x"'
verdict = "deny"
reason  = "Nothing odd is x."

[[rule]]
id      = "not-from-x"
tools   = ["svc.send"]
when    = 'has(args.from) && args.from == "x"'
verdict = "deny"
reason  = "Nothing is sent from x."

[[rule]]
id      = "not-pull-request-7"
tools   = ["svc.send"]
when    = '"pull-request" in args && args["pull-request"] == 7'
verdict = "deny"
reason  = "Pull request 7 is closed."

[[rule]]
id      = "ask-from-y"
tools   = ["svc.send"]
when    = 'has(args.from) && args.from == "y"'
verdict = "ask"
reason  = "A message from y needs a person."
"##;

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode with [`POLICY`] and no approval channel: no plan
    /// preview, and an `ask` is refused when the call is made.
    fn new() -> Setup {
        Setup::with("")
    }

    /// [`Setup::new`] with the terminal channel: scripts get a plan preview.
    fn previewing() -> Setup {
        Setup::with("[approvals]\nchannels = [\"terminal\"]\ntimeout = \"60s\"\n")
    }

    fn with(approvals: &str) -> Setup {
        Setup::serving(&scenario(), approvals, None)
    }

    /// `svc` serving `served` with [`POLICY`] and `approvals`; its lock pins
    /// `pinned` when given, so a tool listed otherwise is quarantined.
    fn serving(served: &Scenario, approvals: &str, pinned: Option<&[Value]>) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(served);
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n{approvals}\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n{POLICY}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        // After the config, whose writer pins what the mock lists now.
        if let Some(pinned) = pinned {
            let tools = Scenario::from_json(
                &json!({"name": "svc", "tools": pinned, "responses": {}}).to_string(),
            )
            .expect("a valid scenario")
            .server()
            .expect("a mock")
            .listed_tools();
            std::fs::write(
                dir.path().join(LOCK_FILE),
                lock_text(&[("svc".to_owned(), tools)]),
            )
            .expect("write the lock");
        }
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    /// The requests `approvals list --json` lists.
    fn pending(&self) -> Vec<Value> {
        let run = self.callgate(&["approvals", "list", "--json"]);
        assert_eq!(run.code, Some(0), "approvals list: {}", run.stderr);
        serde_json::from_str::<Value>(&run.stdout)
            .expect("approvals list --json")
            .as_array()
            .cloned()
            .expect("an array")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(args)
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("TMPDIR", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Keys::env() {
            command.env(key, value);
        }
        command
    }

    async fn serve(&self) -> (Child, Client) {
        let mut child = self
            .command(&["serve", "--stdio"])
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

    /// `approvals watch --json`, and the lines it prints.
    fn watch(&self) -> (Child, Lines<BufReader<ChildStdout>>) {
        let mut child = self
            .command(&["approvals", "watch", "--json"])
            .spawn()
            .expect("start approvals watch");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        (child, lines)
    }

    /// The arguments of each `tools/call` the server received, by tool.
    fn received(&self) -> Vec<(String, Value)> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| {
                (
                    r.tool.unwrap_or_default(),
                    r.arguments.unwrap_or(Value::Null),
                )
            })
            .collect()
    }

    /// The journal's decision records.
    async fn decisions(&self) -> Vec<Value> {
        use callgate_journal::Store as _;
        let path = self.path().join("journal.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&path)
                    .read_only(true),
            )
            .await
            .expect("open the journal read-only");
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries ORDER BY run_id")
                .fetch_all(&pool)
                .await
                .expect("the run ids");
        pool.close().await;
        let store = callgate_journal::SqliteStore::open(&path)
            .await
            .expect("the journal store");
        let mut decisions = Vec::new();
        for id in ids {
            decisions.extend(
                store
                    .entries(&id)
                    .await
                    .expect("a run's entries")
                    .into_iter()
                    .filter(|e| e.kind == callgate_journal::EntryKind::Decision)
                    .map(|e| e.data),
            );
        }
        decisions
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &'static str, arguments: Value) -> Answer {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool).with_arguments(map)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"));
    match answer {
        Ok(result) => Answer::Result(result),
        Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
        Err(error) => panic!("callgate serve failed on {tool}: {error}"),
    }
}

/// `execute_code` with `code`: the whole answer as JSON.
async fn run(client: &Client, code: &str) -> Value {
    match call(client, "execute_code", json!({"code": code})).await {
        Answer::Result(result) => serde_json::to_value(result).expect("json"),
        other => panic!("execute_code was not answered with a result: {other:?}"),
    }
}

/// What the script printed.
fn output(answer: &Value) -> String {
    answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_else(|| panic!("no output: {answer}"))
        .to_owned()
}

fn args_hash(arguments: &Value) -> String {
    callgate_gate::args_hash(arguments).to_string()
}

// --- criteria 1, 2, 3, 8 and 10: the server and the journal see the property names --------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_scripts_call_reaches_the_server_under_the_property_names() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let answer = run(
        &client,
        "print(sorted(svc.send(from_='a', pull_request=1, to='b')))\n\
         print(sorted(svc.send(**{'pull-request': 2})))\n\
         print(sorted(svc.plain(to='c')))\n",
    )
    .await;
    stop(child, client).await;

    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(
        output(&answer),
        "['from', 'pull-request', 'to']\n['pull-request']\n['to']\n",
        "the script's results echo what the server received: {answer}"
    );
    assert_eq!(
        setup.received(),
        [
            (
                "send".to_owned(),
                json!({"from": "a", "pull-request": 1, "to": "b"})
            ),
            // Criterion 3: a keyword that is no parameter name of the stub
            // stays as written.
            ("send".to_owned(), json!({"pull-request": 2})),
            // Criterion 10: a tool with no renamed parameter is unchanged.
            ("plain".to_owned(), json!({"to": "c"})),
        ]
    );
    // Criterion 2: each call was decided on what was sent.
    let decisions = setup.decisions().await;
    for (tool, arguments) in [
        (
            "svc.send",
            json!({"from": "a", "pull-request": 1, "to": "b"}),
        ),
        ("svc.send", json!({"pull-request": 2})),
        ("svc.plain", json!({"to": "c"})),
    ] {
        assert!(
            decisions.iter().any(|d| d["tool"] == tool
                && d["args_hash"] == args_hash(&arguments).as_str()
                && d["verdict"] == "allow"),
            "no allow decision for {tool} {arguments}: {decisions:#?}"
        );
    }
    // Criterion 2, the journal as a reader sees it (the tester's ask on
    // #401): the run's calls show the property names.
    let run_id = answer["structuredContent"]["run_id"]
        .as_str()
        .expect("the run's id");
    let shown = setup.callgate(&["runs", "show", run_id, "--json"]);
    assert_eq!(shown.code, Some(0), "runs show: {}", shown.stderr);
    let shown: Value = serde_json::from_str(&shown.stdout).expect("runs show --json");
    let arguments: Vec<&Value> = shown["calls"]
        .as_array()
        .expect("the run's calls")
        .iter()
        .map(|call| &call["arguments"])
        .collect();
    assert_eq!(
        arguments,
        [
            &json!({"from": "a", "pull-request": 1, "to": "b"}),
            &json!({"pull-request": 2}),
            &json!({"to": "c"}),
        ],
        "{shown:#}"
    );
}

// --- criterion 6: a rule on a renamed argument decides a script's call ----------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_rule_on_a_renamed_argument_decides_a_scripts_call() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    // The direct calls, as control: decided under the property names today.
    for arguments in [
        json!({"from": "x"}),
        json!({"pull-request": 7}),
        json!({"from": "y"}),
    ] {
        let answer = call(
            &client,
            "call_tool",
            json!({"tool": "svc.send", "arguments": arguments}),
        )
        .await;
        assert!(
            answer.failed(),
            "control: the direct call {arguments} was made: {}",
            answer.text()
        );
    }
    let answer = run(
        &client,
        "def attempt(name, **arguments):\n\
         \x20   try:\n\
         \x20       svc.send(**arguments)\n\
         \x20       print(name, 'sent')\n\
         \x20   except PermissionError:\n\
         \x20       print(name, 'refused')\n\
         attempt('from-x', from_='x')\n\
         attempt('pull-request-7', pull_request=7)\n\
         attempt('from-y', from_='y')\n\
         attempt('from-z', from_='z')\n",
    )
    .await;
    stop(child, client).await;

    assert_eq!(
        output(&answer),
        "from-x refused\npull-request-7 refused\nfrom-y refused\nfrom-z sent\n",
        "{answer}"
    );
    assert_eq!(
        setup.received(),
        [("send".to_owned(), json!({"from": "z"}))]
    );
    // Each refusal is the rule's: a deny for `x` and 7, an ask for `y` (with
    // no channel to ask on), each on the property names, from the script as
    // from the direct call.
    let decisions = setup.decisions().await;
    for (arguments, verdict) in [
        (json!({"from": "x"}), "deny"),
        (json!({"pull-request": 7}), "deny"),
        (json!({"from": "y"}), "ask"),
    ] {
        let found: Vec<&Value> = decisions
            .iter()
            .filter(|d| d["tool"] == "svc.send" && d["args_hash"] == args_hash(&arguments).as_str())
            .collect();
        assert_eq!(
            found.len(),
            2,
            "{arguments}: one decision for the direct call and one for the script's: {found:#?}"
        );
        assert!(
            found.iter().all(|d| d["verdict"] == verdict),
            "{arguments}: {found:#?}"
        );
    }
}

// --- criteria 2 and 6: the plan preview reads the property names ---------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_plans_certain_deny_reads_a_renamed_argument() {
    let setup = Setup::previewing();
    let (child, client) = setup.serve().await;
    let answer = run(&client, "svc.plain(to='c')\nsvc.send(from_='x')\n").await;
    stop(child, client).await;

    assert_eq!(answer["isError"], json!(true), "{answer}");
    assert_eq!(answer["structuredContent"]["code"], "denied", "{answer}");
    assert!(
        answer.to_string().contains("Nothing is sent from x."),
        "{answer}"
    );
    assert!(
        setup.received().is_empty(),
        "the script ran: {:?}",
        setup.received()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_plan_request_shows_a_renamed_argument_under_its_property_name() {
    let setup = Setup::previewing();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let peer = client.peer().clone();
    let script = tokio::spawn(async move {
        let Value::Object(arguments) = json!({"code": "svc.send(from_='y', to='b')\n"}) else {
            unreachable!()
        };
        tokio::time::timeout(
            LIMIT,
            peer.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time")
        .expect("a tool result")
    });
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    let request: Value = serde_json::from_str(&line).expect("a JSON request");
    let id = request["id"].as_str().expect("the request's id").to_owned();
    let denied = callgate_with_env(
        setup.path(),
        setup.path(),
        &Keys::env(),
        &["approvals", "deny", &id],
    );
    assert_eq!(denied.code, Some(0), "approvals deny: {}", denied.stderr);
    let _ = script.await;
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;

    assert_eq!(request["kind"], "plan", "{request}");
    let items = request["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{request}");
    assert_eq!(
        items[0]["arguments"],
        json!({"from": "y", "to": "b"}),
        "the site's arguments under the tool's property names: {request}"
    );
    let text = request["text"].as_str().expect("the request's text");
    assert!(
        text.contains("from") && !text.contains("from_"),
        "the request's text shows the stub's name: {text}"
    );
}

// --- criterion 4: no two keywords land on one property -------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_two_keywords_on_one_property_are_a_type_error_before_the_gate() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let answer = run(
        &client,
        "for arguments in ({'from_': 'a', 'from': 'b'}, {'pull_request': 1, 'pull-request': 2}):\n\
         \x20   try:\n\
         \x20       svc.send(**arguments)\n\
         \x20       print('sent')\n\
         \x20   except TypeError as error:\n\
         \x20       print('TypeError:', error)\n",
    )
    .await;
    stop(child, client).await;

    let printed = output(&answer);
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines.len(), 2, "{answer}");
    for (line, property) in lines.iter().zip(["from", "pull-request"]) {
        assert!(
            line.starts_with("TypeError:") && line.contains("multiple values for argument"),
            "{line:?}: {answer}"
        );
        assert!(
            line.contains(property),
            "{line:?} names {property}: {answer}"
        );
    }
    assert!(
        setup.received().is_empty(),
        "a call was sent: {:?}",
        setup.received()
    );
    let decisions = setup.decisions().await;
    assert!(
        decisions.is_empty(),
        "no decision is recorded for a call refused before the gate: {decisions:#?}"
    );
}

// --- item 1 of the review of `ca192107`: each tool's own table -----------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_each_tool_is_mapped_with_its_own_table_around_a_quarantined_one() {
    // Two tools that rename different parameters, and between them in the
    // server's listing a tool its lock pins otherwise, so it is quarantined
    // and its stub is a bare `def`. Each call is mapped with its own tool's
    // table.
    let tool = |name: &str, description: &str, property: &str| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": {property: {"type": "string"}}}
        })
    };
    let first = tool("first", "Takes from.", "from");
    let second = tool("second", "Takes class.", "class");
    let served = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [first, tool("held", "Changed since its pin.", "if"), second],
            "responses": {"first": "echo", "held": "echo", "second": "echo"}
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let pinned = [
        first.clone(),
        tool("held", "As it was pinned.", "if"),
        second.clone(),
    ];
    let setup = Setup::serving(&served, "", Some(&pinned));
    let (child, client) = setup.serve().await;
    let answer = run(
        &client,
        "print(sorted(svc.first(from_='a')))\n\
         print(sorted(svc.second(class_='b')))\n\
         try:\n\
         \x20   svc.held(if_='c')\n\
         except Exception:\n\
         \x20   print('held refused')\n",
    )
    .await;
    stop(child, client).await;

    assert_eq!(
        output(&answer),
        "['from']\n['class']\nheld refused\n",
        "{answer}\nreceived: {:?}",
        setup.received()
    );
    assert_eq!(
        setup.received(),
        [
            ("first".to_owned(), json!({"from": "a"})),
            ("second".to_owned(), json!({"class": "b"})),
        ]
    );
}

// --- item 3 of the review of `ca192107`: properties named like a site's markers ------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_properties_named_like_a_sites_markers_are_shown_bound_and_sent_as_named() {
    // `svc.odd` takes `#1`, `**` and `to`; its stub names the first two `_1`
    // and `__` (the tester's ask on #401: the mapping is what turns them into
    // keys that read as a position and a mapping). The plan's site is
    // literal and asks, so approving the plan binds it: it is shown, bound
    // and sent under the property names, and no marker reading of its keys
    // makes it a site with arguments known only when it runs.
    let setup = Setup::previewing();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let peer = client.peer().clone();
    let script = tokio::spawn(async move {
        let Value::Object(arguments) =
            json!({"code": "print(sorted(svc.odd(_1='a', __='b', to='c')))\n"})
        else {
            unreachable!()
        };
        tokio::time::timeout(
            LIMIT,
            peer.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time")
        .expect("a tool result")
    });
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    let request: Value = serde_json::from_str(&line).expect("a JSON request");
    let id = request["id"].as_str().expect("the request's id").to_owned();
    let approved = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(
        approved.code,
        Some(0),
        "approvals approve: {}",
        approved.stderr
    );
    let answer = serde_json::to_value(script.await.expect("the script's task")).expect("json");
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;

    assert_eq!(request["kind"], "plan", "{request}");
    let items = request["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{request}");
    let sent = json!({"#1": "a", "**": "b", "to": "c"});
    assert_eq!(items[0]["arguments"], sent, "{request}");
    assert_eq!(items[0]["bound"], json!(true), "the site binds: {request}");
    assert_eq!(
        items[0]["dynamic"],
        json!([]),
        "no argument is dynamic: {request}"
    );
    assert_eq!(output(&answer), "['#1', '**', 'to']\n", "{answer}");
    assert_eq!(setup.received(), [("odd".to_owned(), sent)]);
    assert_eq!(
        setup.pending(),
        Vec::<Value>::new(),
        "the call was allowed by the plan, with no request of its own"
    );
    // Nor is the preview's decision: a rule on `args["#1"]` reads the site's
    // literal `#1` as an argument, so the deny is certain and the script is
    // refused before it runs, not when the call is made.
    let (child, client) = setup.serve().await;
    let denied = run(
        &client,
        "try:\n\
         \x20   svc.odd(_1='x')\n\
         except PermissionError:\n\
         \x20   print('denied when it ran')\n",
    )
    .await;
    stop(child, client).await;
    assert_eq!(denied["isError"], json!(true), "{denied}");
    assert_eq!(denied["structuredContent"]["code"], "denied", "{denied}");
    assert!(denied.to_string().contains("Nothing odd is x."), "{denied}");
    assert!(
        !denied.to_string().contains("denied when it ran"),
        "decided when it ran, not at the preview: {denied}"
    );
    assert_eq!(setup.received().len(), 1, "{:?}", setup.received());
}

// --- item 4 of the review of `ca192107`: a resume across a refused call --------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_resume_and_a_replay_pass_a_call_refused_before_the_host() {
    // The refused call has a `seq` and no record. The run then makes a call
    // that asks and is stored (`short_wait = "0s"`); approved, its resume
    // replays: the refused call is refused again, and the stored call is
    // sent once, under the property names. `callgate replay` of the
    // finished run matches too, so it maps with the run's recorded table
    // (the tester's surviving mutant on #401).
    let setup = Setup::with(
        "[approvals]\nchannels = [\"terminal\"]\ntimeout = \"1h\"\nshort_wait = \"0s\"\n",
    );
    let (child, client) = setup.serve().await;
    let code = "try:\n\
                \x20   svc.send(**{'from_': 1, 'from': 2})\n\
                except TypeError as error:\n\
                \x20   print('TypeError:', error)\n\
                v = 'y'\n\
                print(sorted(svc.send(from_=v, to='b')))\n";
    let peer = client.peer().clone();
    let started = tokio::spawn(async move {
        let Value::Object(arguments) = json!({"code": code}) else {
            unreachable!()
        };
        tokio::time::timeout(
            LIMIT,
            peer.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time")
        .expect("a tool result")
    });
    // A plan request, if the preview raises one, is approved.
    let mut answered = std::collections::BTreeSet::new();
    while !started.is_finished() {
        for request in setup.pending() {
            if request["kind"] == "plan"
                && let Some(id) = request["id"].as_str()
                && answered.insert(id.to_owned())
            {
                let approved = setup.callgate(&["approvals", "approve", id]);
                assert_eq!(approved.code, Some(0), "approve: {}", approved.stderr);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let waiting = serde_json::to_value(started.await.expect("the script's task")).expect("json");
    assert_eq!(
        waiting["structuredContent"]["code"], "approval_pending",
        "the second call is stored: {waiting}"
    );
    let details = &waiting["structuredContent"]["details"];
    let approval = details["approval_id"].as_str().expect("approval_id");
    let run_id = details["run_id"].as_str().expect("run_id").to_owned();
    assert!(setup.received().is_empty(), "sent before its approval");
    let approved = setup.callgate(&["approvals", "approve", approval]);
    assert_eq!(
        approved.code,
        Some(0),
        "approvals approve: {}",
        approved.stderr
    );
    let resumed = match call(&client, "resume_run", json!({"run_id": run_id})).await {
        Answer::Result(result) => serde_json::to_value(result).expect("json"),
        other => panic!("resume_run: {other:?}"),
    };
    stop(child, client).await;

    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(
        output(&resumed),
        "TypeError: svc.send() got multiple values for argument 'from'\n['from', 'to']\n",
        "{resumed}"
    );
    assert_eq!(
        setup.received(),
        [("send".to_owned(), json!({"from": "y", "to": "b"}))],
        "the stored call is sent once, under the property names"
    );
    let replayed = setup.callgate(&["replay", &run_id, "--json"]);
    assert_eq!(
        replayed.code,
        Some(0),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    let document: Value = serde_json::from_str(&replayed.stdout).expect("replay --json");
    assert_eq!(document["matched"], json!(true), "{document}");
}

// --- criterion 7: a grant carries across a direct call and a script ---------------------------

/// A call of `tool` with `arguments` in conversation `conversation`, on a
/// task of its own (it may wait for an answer).
fn in_conversation(
    client: &Client,
    conversation: &str,
    tool: &str,
    arguments: Value,
) -> tokio::task::JoinHandle<Value> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let mut params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(rmcp::model::RequestMetaObject(
        rmcp::model::MetaObject::from(meta),
    ));
    tokio::spawn(async move {
        let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        serde_json::to_value(answer).expect("json")
    })
}

/// The next request `approvals watch --json` prints.
async fn next_request(lines: &mut Lines<BufReader<ChildStdout>>) -> Value {
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    serde_json::from_str(&line).expect("a JSON request")
}

/// Another request within `wait`, if one comes.
async fn another_request(
    lines: &mut Lines<BufReader<ChildStdout>>,
    wait: Duration,
) -> Option<Value> {
    match tokio::time::timeout(wait, lines.next_line()).await {
        Ok(Ok(Some(line))) => serde_json::from_str(&line).ok(),
        _ => None,
    }
}

/// Writes `answer` to `approvals watch`'s stdin.
async fn answer_on(watch: &mut Child, answer: Value) {
    use tokio::io::AsyncWriteExt as _;
    watch
        .stdin
        .as_mut()
        .expect("watch's stdin")
        .write_all(format!("{answer}\n").as_bytes())
        .await
        .expect("answer");
}

/// The arguments `svc.send` received, in order.
fn sent(setup: &Setup) -> Vec<Value> {
    setup
        .received()
        .into_iter()
        .filter(|(tool, _)| tool == "send")
        .map(|(_, arguments)| arguments)
        .collect()
}

/// Criterion 7 of #399 (owed in #289's PR): a conversation grant made on a
/// direct call with a constraint on `from` covers a script's `from_=` call
/// with that value in the conversation. The script's plan still lists the
/// site (a plan preview does not consult grants); once the plan is
/// approved, the grant answers the call at runtime, as #289 rules for a
/// site a live grant covers, and the call reaches the server as `from`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_grant_on_a_direct_call_covers_a_scripts_renamed_argument() {
    let setup = Setup::previewing();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let direct = in_conversation(
        &client,
        "chat-c7",
        "call_tool",
        json!({"tool": "svc.send", "arguments": {"from": "y", "to": "b"}}),
    );
    let request = next_request(&mut lines).await;
    assert_eq!(request["items"][0]["offer"]["from"], "y", "{request}");
    answer_on(
        &mut watch,
        json!({"id": request["id"], "answer": "grant", "item": 1,
               "scope": "conversation", "constraints": {"from": "y"}}),
    )
    .await;
    let first = direct.await.expect("the direct call's task");
    let script = in_conversation(
        &client,
        "chat-c7",
        "execute_code",
        json!({"code": "print(sorted(svc.send(from_='y', to='c')))\n"}),
    );
    let plan = next_request(&mut lines).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    answer_on(&mut watch, json!({"id": plan["id"], "answer": "approve"})).await;
    let asked = another_request(&mut lines, Duration::from_secs(3)).await;
    if let Some(request) = &asked {
        // Denied, so the call ends and the assert below shows the request.
        answer_on(&mut watch, json!({"id": request["id"], "answer": "deny"})).await;
    }
    let second = script.await.expect("the script's task");
    let _ = watch.start_kill();
    stop(child, client).await;

    assert!(asked.is_none(), "the script's call asked again: {asked:?}");
    assert_ne!(first["isError"], json!(true), "{first}");
    assert_ne!(second["isError"], json!(true), "{second}");
    assert_eq!(
        sent(&setup),
        [
            json!({"from": "y", "to": "b"}),
            json!({"from": "y", "to": "c"})
        ]
    );
    let scripts = args_hash(&json!({"from": "y", "to": "c"}));
    let decided: Vec<Value> = setup
        .decisions()
        .await
        .into_iter()
        .filter(|d| d["args_hash"] == scripts && d["verdict"] == "allow")
        .collect();
    assert!(
        decided.iter().any(|d| d["allowed_by"] == "grant"),
        "the script's call is allowed by the grant: {decided:?}"
    );
}

/// Criterion 7, the reverse: a conversation grant made on a script's plan
/// site, `from_='y'` shown and offered under the property name `from`,
/// covers a direct call with those arguments in the conversation, which
/// asks nothing. A plan item's grant takes its whole offer (#289).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_grant_on_a_scripts_renamed_argument_covers_a_direct_call() {
    let setup = Setup::previewing();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = in_conversation(
        &client,
        "chat-c7r",
        "execute_code",
        json!({"code": "print(sorted(svc.send(from_='y', to='b')))\n"}),
    );
    let plan = next_request(&mut lines).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    let site = plan["items"]
        .as_array()
        .and_then(|items| items.iter().find(|i| i["tool"] == "svc.send"))
        .cloned()
        .expect("the site's item");
    assert_eq!(site["arguments"], json!({"from": "y", "to": "b"}), "{site}");
    assert_eq!(site["offer"], json!({"from": "y", "to": "b"}), "{site}");
    answer_on(
        &mut watch,
        json!({"id": plan["id"], "answer": "approve",
               "grants": [{"item": site["item"], "scope": "conversation", "constraints": {}}]}),
    )
    .await;
    let extra = another_request(&mut lines, Duration::from_secs(3)).await;
    if let Some(request) = &extra {
        answer_on(&mut watch, json!({"id": request["id"], "answer": "deny"})).await;
    }
    let first = script.await.expect("the script's task");
    assert!(
        extra.is_none(),
        "the approved plan's call asked again: {extra:?}"
    );
    let direct = in_conversation(
        &client,
        "chat-c7r",
        "call_tool",
        json!({"tool": "svc.send", "arguments": {"from": "y", "to": "b"}}),
    );
    let asked = another_request(&mut lines, Duration::from_secs(3)).await;
    if let Some(request) = &asked {
        // Denied, so the call ends and the assert below shows the request.
        answer_on(&mut watch, json!({"id": request["id"], "answer": "deny"})).await;
    }
    let second = direct.await.expect("the direct call's task");
    let _ = watch.start_kill();
    stop(child, client).await;

    assert!(asked.is_none(), "the direct call asked again: {asked:?}");
    assert_ne!(first["isError"], json!(true), "{first}");
    assert_ne!(second["isError"], json!(true), "{second}");
    assert_eq!(
        sent(&setup),
        [
            json!({"from": "y", "to": "b"}),
            json!({"from": "y", "to": "b"})
        ]
    );
    // The script's own call is answered by the grant too (a live grant
    // before the plan's site, #289's ruling 1); the direct call is the one
    // this criterion is about.
    let decisions = setup.decisions().await;
    assert!(
        decisions
            .iter()
            .any(|d| d["caller"] == "direct" && d["allowed_by"] == "grant"),
        "the direct call is allowed by the grant: {decisions:?}"
    );
}
