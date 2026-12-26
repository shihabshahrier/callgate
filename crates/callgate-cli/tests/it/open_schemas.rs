//! EXE-005 and TYP-001 (#251; the architect's answer (B), comment
//! 8012359249): a tool whose input schema declares no properties and is not
//! closed takes any keyword. Its stub says `**kwargs: Any`, so a script
//! that calls it with a keyword passes the type check: its plan is asked
//! and, once approved, the call is made with the arguments as written.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::approval_flows::{Setup as Keys, script_in_background, stop, text};
use crate::support::{Run, approve_plan, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);

/// `svc`: `refund`, whose schema is `{"type": "object"}` (no properties,
/// not closed), and `ping`, whose schema is closed with no properties.
fn scenario() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "refund", "description": "Refunds an order.",
                 "inputSchema": {"type": "object"}},
                {"name": "ping", "description": "Answers pong.",
                 "inputSchema": {"type": "object", "additionalProperties": false}}
            ],
            "responses": {"refund": {"text": "refunded"}, "ping": {"text": "pong"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, the terminal channel, `refund` asked about and
    /// `ping` allowed.
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [approvals]\nchannels = [\"terminal\"]\ntimeout = \"60s\"\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"ping\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n\
             reason = \"Refunds need a person.\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    async fn serve(&self) -> (Child, Client) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("TMPDIR", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .envs(Keys::env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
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

    /// The arguments of each `tools/call` `svc` received for `tool`.
    fn calls_to(&self, tool: &str) -> Vec<Value> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| {
                r.params
                    .and_then(|p| p.get("arguments").cloned())
                    .unwrap_or(Value::Null)
            })
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_a_tool_with_an_open_schema_is_called_with_its_keywords_once_its_plan_is_approved()
{
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let script = script_in_background(
        &client,
        "print(svc.ping())\nprint(svc.refund(order='o-1', note='late'))\n",
    );
    // The type check let the script go on, so its plan is asked.
    let (_, run_id) = approve_plan(|args| setup.callgate(args)).await;
    let answer = script.await.expect("the script's task");
    stop(child, client).await;

    assert!(!answer.failed(), "run {run_id}: {}", text(&answer));
    assert!(
        text(&answer).contains("pong\nrefunded"),
        "{}",
        text(&answer)
    );
    assert_eq!(
        setup.calls_to("refund"),
        [json!({"order": "o-1", "note": "late"})],
        "the call is made once, with the keywords as written"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_a_keyword_to_a_closed_tool_without_properties_is_still_refused() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let answer = script_in_background(&client, "print(svc.ping(n=1))\n")
        .await
        .expect("the script's task");
    stop(child, client).await;

    assert!(answer.failed(), "{}", text(&answer));
    assert!(
        text(&answer).starts_with("type_error: Line 1: svc.ping() got unexpected argument \"n\""),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.calls_to("ping"), Vec::<Value>::new());
}

// --- E2 of the architect's review of #251: answer (B)'s open rows, end to end ---------------

/// `svc` for E2: `search` declares `q` (required) and is open
/// (`additionalProperties: true`, row 4 of answer (B)); `tag` declares a
/// property named `kwargs` and is open, so its `**` parameter is
/// `kwargs_2`; `refund` is `{"type": "object"}` (row 1); `lookup`
/// requires `id` and declares no `properties`.
fn open_scenario() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "search", "description": "Searches.",
                 "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}},
                                 "required": ["q"], "additionalProperties": true}},
                {"name": "tag", "description": "Tags.",
                 "inputSchema": {"type": "object", "properties": {"kwargs": {"type": "string"}},
                                 "additionalProperties": true}},
                {"name": "refund", "description": "Refunds an order.",
                 "inputSchema": {"type": "object"}},
                {"name": "lookup", "description": "Looks one up.",
                 "inputSchema": {"type": "object", "required": ["id"]}}
            ],
            "responses": {"search": {"text": "found"}, "tag": {"text": "tagged"},
                          "refund": {"text": "refunded"}, "lookup": {"text": "looked"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

impl Setup {
    /// [`open_scenario`] in code mode, with no approval channel and every
    /// call allowed: what is checked is the type check's verdict and the
    /// arguments the server gets.
    fn open() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&open_scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }
}

/// Every run of `setup`'s journal was type-checked: none has a
/// `type_check` record, so a test that passes is not passing because the
/// check was skipped (the delta read of #251: these pass with a dead
/// checker too).
fn no_script_went_unchecked(setup: &Setup) {
    let list = setup.callgate(&["runs", "list", "--json", "--limit", "1000"]);
    assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
    let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
    let runs = runs["runs"].as_array().expect("runs");
    assert!(!runs.is_empty(), "no runs");
    for run in runs {
        let id = run["id"].as_str().expect("a run id");
        let show = setup.callgate(&["runs", "show", id, "--json"]);
        assert_eq!(show.code, Some(0), "runs show: {}", show.stderr);
        let shown: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
        assert!(
            shown["run"].get("type_check").is_none(),
            "the check skipped a script: {shown:#}"
        );
    }
}

/// Each script's answer, in order, on one `serve`.
async fn answers(setup: &Setup, scripts: &[&str]) -> Vec<callgate_testkit::model::Answer> {
    let (child, client) = setup.serve().await;
    let mut answers = Vec::new();
    for script in scripts {
        answers.push(
            script_in_background(&client, script)
                .await
                .expect("the script's task"),
        );
    }
    stop(child, client).await;
    answers
}

/// Row 4 of answer (B): the declared parameters, then `**kwargs`. Keywords
/// the schema does not declare pass the check and reach the server as
/// written; a positional argument and a missing required one are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_an_open_tool_with_properties_takes_its_names_and_any_other() {
    let setup = Setup::open();
    let answers = answers(
        &setup,
        &[
            "print(svc.search(q='x', page=2, sort='new'))\n",
            "print(svc.search('x'))\n",
            "print(svc.search(page=2))\n",
        ],
    )
    .await;
    assert!(!answers[0].failed(), "{}", text(&answers[0]));
    assert!(text(&answers[0]).contains("found"), "{}", text(&answers[0]));
    // Each refusal names its own finding (the delta read of #251).
    for (refused, finding) in answers[1..].iter().zip([
        "svc.search() takes keyword arguments only",
        "svc.search() is missing its required argument \"q\"",
    ]) {
        assert!(
            refused.failed()
                && text(refused).starts_with("type_error:")
                && text(refused).contains(finding),
            "{finding}: {}",
            text(refused)
        );
    }
    assert_eq!(
        setup.calls_to("search"),
        [json!({"q": "x", "page": 2, "sort": "new"})]
    );
}

/// A tool with a property named `kwargs` takes its other keywords through
/// `**kwargs_2`: `kwargs=` is the property, and `color=` and even
/// `kwargs_2=` reach the server as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_property_named_kwargs_leaves_the_others_to_kwargs_2() {
    let setup = Setup::open();
    let answers = answers(
        &setup,
        &[
            "print(svc.tag(kwargs='a', color='red'))\n",
            "print(svc.tag(kwargs_2='b'))\n",
        ],
    )
    .await;
    for answer in &answers {
        assert!(!answer.failed(), "{}", text(answer));
    }
    no_script_went_unchecked(&setup);
    assert_eq!(
        setup.calls_to("tag"),
        [
            json!({"kwargs": "a", "color": "red"}),
            json!({"kwargs_2": "b"})
        ]
    );
}

/// A key that is no identifier reaches an open tool through `**{...}`,
/// which the check does not read, as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_key_that_is_no_identifier_reaches_an_open_tool() {
    let setup = Setup::open();
    let answers = answers(
        &setup,
        &["print(svc.refund(**{'pull-request': 1, 'order': 'o-1'}))\n"],
    )
    .await;
    assert!(!answers[0].failed(), "{}", text(&answers[0]));
    no_script_went_unchecked(&setup);
    assert_eq!(
        setup.calls_to("refund"),
        [json!({"pull-request": 1, "order": "o-1"})]
    );
}

/// A tool that requires `id` and declares no `properties`: `id` is a
/// required parameter of any type, and the rest is open. Left out, the
/// check refuses the script; given, any other keyword goes with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_a_required_name_without_properties_is_a_parameter_and_the_rest_open() {
    let setup = Setup::open();
    let answers = answers(
        &setup,
        &[
            "print(svc.lookup(id=7, extra=True))\n",
            "print(svc.lookup(extra=True))\n",
        ],
    )
    .await;
    assert!(!answers[0].failed(), "{}", text(&answers[0]));
    assert!(
        answers[1].failed()
            && text(&answers[1]).starts_with("type_error:")
            && text(&answers[1]).contains("svc.lookup() is missing its required argument \"id\""),
        "{}",
        text(&answers[1])
    );
    assert_eq!(setup.calls_to("lookup"), [json!({"id": 7, "extra": true})]);
}

// --- A4 of the architect's review of #251: the way through, end to end ------------------------

/// `svc` with one closed tool with declared parameters: `cancel` declares
/// `order` (required) and says nothing of other names, so its stub takes
/// `order` only (row 5 of answer (B)).
fn closed_scenario() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "cancel", "description": "Cancels an order.",
                 "inputSchema": {"type": "object", "properties": {"order": {"type": "string"}},
                                 "required": ["order"]}}
            ],
            "responses": {"cancel": {"text": "cancelled"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

impl Setup {
    /// [`closed_scenario`] in code mode, as [`Setup::open`] is set up.
    fn closed() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&closed_scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }
}

/// A4 of the architect's review of #251, as its delta read asks: an
/// unknown keyword to a closed tool with declared parameters is refused,
/// and the text names the way through, `**{"name": value}`, which the
/// check does not read. Taken, the call passes the check and reaches the
/// server with the keyword as written; both scripts were checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_the_way_an_unknown_argument_names_reaches_a_closed_tool() {
    let setup = Setup::closed();
    let answers = answers(
        &setup,
        &[
            "print(svc.cancel(order='o-1', reason='late'))\n",
            "print(svc.cancel(order='o-1', **{'reason': 'late'}))\n",
        ],
    )
    .await;
    let refused = text(&answers[0]);
    assert!(answers[0].failed(), "{refused}");
    assert!(
        refused.starts_with(
            "type_error: Line 1: svc.cancel() got unexpected argument \"reason\"; expected order"
        ),
        "{refused}"
    );
    assert!(
        refused.contains("pass it with **{\"name\": value}"),
        "{refused}"
    );
    assert!(!answers[1].failed(), "{}", text(&answers[1]));
    assert!(
        text(&answers[1]).contains("cancelled"),
        "{}",
        text(&answers[1])
    );
    no_script_went_unchecked(&setup);
    assert_eq!(
        setup.calls_to("cancel"),
        [json!({"order": "o-1", "reason": "late"})]
    );
}
