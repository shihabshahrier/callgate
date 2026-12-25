//! APP-001 (#403): whether a plan site's argument is a keyword, a position
//! or a `**mapping` is its kind, never text in its key.
//!
//! The fixture: `svc.mark` takes the properties `#1`, `**` and `to`, which
//! its stub names `_1`, `__` and `to`, and echoes its arguments. A script's
//! `svc.mark(_1='k')` is a keyword argument for the property `#1`;
//! `svc.mark('k')` is a position, and `svc.mark(**m)` a mapping. Before
//! #403 a site keys a position `#1` and a mapping `**`, so each pair reads
//! alike: what a person is shown, what is offered and what the preview
//! decides take one for the other.
//!
//! Criterion 2's certain deny is `5f1960f8` in `renamed_parameters.rs`.
//! Criterion 4 (a stored plan from before the change) is the builder's to
//! test with the choice it makes; criterion 5's property test waits for the
//! shape of the shown form (the tester's note on #403).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::approval_flows::Setup as Keys;
use crate::support::{Run, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);

/// A string the request's text and an offer line cut (both show at most
/// 200 characters of a value).
fn long() -> String {
    "l".repeat(300)
}

fn scenario() -> Scenario {
    let mark = json!({
        "name": "mark",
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
        &json!({"name": "svc", "tools": [mark], "responses": {"mark": "echo"}}).to_string(),
    )
    .expect("a valid scenario")
}

/// Every call allowed, and an ask on every `svc.mark`.
const ASK_EVERY_MARK: &str = r#"
[[rule]]
id      = "calls"
tools   = ["svc.*"]
verdict = "allow"

[[rule]]
id      = "ask-mark"
tools   = ["svc.mark"]
verdict = "ask"
"#;

/// Every call allowed, and an ask on `svc.mark` when its property
/// `property` is `"y"`.
fn ask_when(property: &str) -> String {
    format!(
        r#"
[[rule]]
id      = "calls"
tools   = ["svc.*"]
verdict = "allow"

[[rule]]
id      = "ask-y"
tools   = ["svc.mark"]
when    = '"{property}" in args && args["{property}"] == "y"'
verdict = "ask"
reason  = "A y needs a person."
"#
    )
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode with `policy` and the terminal channel, so a
    /// script gets a plan preview.
    fn new(policy: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [approvals]\nchannels = [\"terminal\"]\ntimeout = \"60s\"\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n{policy}",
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

    /// The arguments of each `tools/call` the server received.
    fn received(&self) -> Vec<Value> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| r.arguments.unwrap_or(Value::Null))
            .collect()
    }

    /// Runs `code` and answers each request `approvals watch --json` prints
    /// with the next of `answers` (`approve` or `deny`), and any request
    /// past them with `deny`: every request, and the script's answer.
    async fn requests(&self, code: &str, answers: &[&str]) -> (Vec<Value>, Value) {
        let (child, client) = self.serve().await;
        let mut watch = self
            .command(&["approvals", "watch", "--json"])
            .spawn()
            .expect("start approvals watch");
        let mut lines = BufReader::new(watch.stdout.take().expect("stdout")).lines();
        let peer = client.peer().clone();
        let Value::Object(arguments) = json!({ "code": code }) else {
            unreachable!()
        };
        let mut script = tokio::spawn(async move {
            peer.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments))
                .await
                .expect("a tool result")
        });
        let mut requests = Vec::new();
        let deadline = tokio::time::Instant::now() + LIMIT;
        let answer = loop {
            tokio::select! {
                answer = &mut script => break answer.expect("the script's task"),
                line = lines.next_line() => {
                    let line = line.expect("read").expect("watch printed a line");
                    let request: Value = serde_json::from_str(&line).expect("a JSON request");
                    let id = request["id"].as_str().expect("the request's id").to_owned();
                    let answer = answers.get(requests.len()).copied().unwrap_or("deny");
                    requests.push(request);
                    let run = self.callgate(&["approvals", answer, &id]);
                    assert_eq!(run.code, Some(0), "approvals {answer}: {}", run.stderr);
                }
                () = tokio::time::sleep_until(deadline) => {
                    panic!("no answer in time; the requests so far: {requests:?}")
                }
            }
        };
        let _ = watch.start_kill();
        let _ = watch.wait().await;
        drop(client);
        if tokio::time::timeout(LIMIT, { child }.wait()).await.is_err() {
            panic!("serve did not stop");
        }
        (requests, serde_json::to_value(answer).expect("json"))
    }

    /// The first request `code`'s run makes, denied: its one plan item, and
    /// the request.
    async fn plan_item(&self, code: &str) -> (Value, Value) {
        let (requests, answer) = self.requests(code, &["deny"]).await;
        assert_eq!(requests.len(), 1, "{requests:?}\n{answer}");
        let request = requests.into_iter().next().expect("one request");
        assert_eq!(request["kind"], "plan", "{request}");
        let items = request["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{request}");
        (items[0].clone(), request)
    }

    /// The data of each `approval` record in the journal.
    async fn approval_records(&self) -> Vec<Value> {
        journal_entries(self.path())
            .await
            .into_iter()
            .filter(|e| e.kind == callgate_journal::EntryKind::Approval)
            .map(|e| e.data)
            .collect()
    }
}

/// The lines of a request's text that hold `value`.
fn lines_with(request: &Value, value: &str) -> Vec<String> {
    request["text"]
        .as_str()
        .expect("the request's text")
        .lines()
        .filter(|line| line.contains(value))
        .map(str::to_owned)
        .collect()
}

// --- criterion 2: the preview is certain again ---------------------------------------------

/// With an `ask` on a property named like a marker, the literal site that
/// passes it is certain to ask: the plan lists it bound, approving the plan
/// approves its call, and the call is sent once under the property names
/// with no request of its own. Before #403 the key reads as a position or
/// a mapping, every argument is unknown, the ask depends on the run, and
/// the call asks again when it runs.
#[rstest::rstest]
#[case::position_marker("#1", "_1")]
#[case::mapping_marker("**", "__")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_an_ask_on_a_property_named_like_a_marker_is_certain_at_the_preview(
    #[case] property: &str,
    #[case] keyword: &str,
) {
    let setup = Setup::new(&ask_when(property));
    let (requests, answer) = setup
        .requests(
            &format!("print(sorted(svc.mark({keyword}='y', to='c')))\n"),
            &["approve"],
        )
        .await;
    let plan = &requests[0];
    assert_eq!(
        plan["kind"], "plan",
        "no plan request: the preview left the ask to the run: {requests:?}"
    );
    let items = plan["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{plan}");
    let sent = json!({ property: "y", "to": "c" });
    assert_eq!(items[0]["arguments"], sent, "{plan}");
    assert_eq!(items[0]["verdict"], "ask", "{plan}");
    assert_eq!(
        items[0]["depends"],
        json!(false),
        "the ask depends on nothing the run decides: {plan}"
    );
    assert_eq!(items[0]["dynamic"], json!([]), "{plan}");
    assert_eq!(items[0]["bound"], json!(true), "the site binds: {plan}");
    assert_eq!(
        requests.len(),
        1,
        "the call asked again when it ran: {requests:?}"
    );
    let mut keys = [property, "to"];
    keys.sort_unstable();
    assert_eq!(
        answer["structuredContent"]["output"],
        json!(format!("['{}', '{}']\n", keys[0], keys[1])),
        "{answer}"
    );
    assert_eq!(setup.received(), [sent]);
}

// --- criterion 3: no collision in what is shown, stored or hashed --------------------------

/// A site with a position and the property `#1`, or with a `**mapping` and
/// the property `**`, shows both, in the request's JSON, in its text and in
/// the journal's `approval` record. Before #403 both are keyed alike and
/// the request shows one of them. The text shows a dynamic argument's
/// expression quoted, `dynamic("m")` (R4 of the re-check of #288), and the
/// JSON and the record as `"dynamic(m)"`.
#[rstest::rstest]
#[case::position_and_property("svc.mark('pos-value', _1='kw-value')\n", "pos-value", "pos-value")]
#[case::mapping_and_property(
    "m = {'to': 'c'}\nsvc.mark(**m, __='kw-value')\n",
    "dynamic(m)",
    "dynamic(\"m\")"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_site_with_a_marker_and_a_property_named_like_it_shows_both(
    #[case] code: &str,
    #[case] other: &str,
    #[case] other_in_text: &str,
) {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (item, request) = setup.plan_item(code).await;
    let records = setup.approval_records().await;
    let shown = item.to_string();
    assert!(
        shown.contains("kw-value") && shown.contains(other),
        "the item does not show both `kw-value` and `{other}`: {item}"
    );
    let text = request["text"].as_str().expect("the request's text");
    assert!(
        text.contains("kw-value") && text.contains(other_in_text),
        "the text does not show both `kw-value` and `{other_in_text}`: {text}"
    );
    assert_eq!(records.len(), 1, "{records:?}");
    let recorded = records[0].to_string();
    assert!(
        recorded.contains("kw-value") && recorded.contains(other),
        "the `approval` record does not keep both `kw-value` and `{other}`: {}",
        records[0]
    );
}

/// A position and the property `#1` with one value, and a `**` mapping and
/// the property `**` with one value, are shown apart: the two sites'
/// arguments differ in the request's JSON, and so does how its text shows
/// the value. So what is hashed differs too. Before #403 each pair shows
/// as one argument keyed `#1` or `**`.
#[rstest::rstest]
#[case::position("svc.mark('v-1')\n", "svc.mark(_1='v-1')\n", "v-1")]
#[case::mapping("svc.mark(**{'to': 'v-2'})\n", "svc.mark(__={'to': 'v-2'})\n", "v-2")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_marker_and_a_property_named_like_it_are_shown_apart(
    #[case] marker: &str,
    #[case] property: &str,
    #[case] value: &str,
) {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (by_marker, marker_request) = setup.plan_item(marker).await;
    let (by_property, property_request) = setup.plan_item(property).await;
    assert_ne!(
        by_marker["arguments"], by_property["arguments"],
        "a marker and a property named like it are shown alike:\n{by_marker}\n{by_property}"
    );
    // Only the argument's own part of each site line: the site's
    // annotations (bound, literal) differ between the two anyway, and so
    // does the offer line the bound site adds (`     [grant…`), which holds
    // the value too and would tell the two apart whatever the site lines
    // say (mutant K3 on #509).
    let shown = |request: &Value| -> Vec<String> {
        lines_with(request, value)
            .iter()
            .filter(|line| !line.trim_start().starts_with("[grant"))
            .map(|line| {
                let at = line.find(value).expect("the value");
                let start = line[..at].rfind([' ', '(', ',']).map_or(0, |i| i + 1);
                line[start..at + value.len()].to_owned()
            })
            .collect()
    };
    assert_ne!(
        shown(&marker_request),
        shown(&property_request),
        "the text shows a marker and a property named like it alike:\n{}\n---\n{}",
        marker_request["text"].as_str().unwrap_or_default(),
        property_request["text"].as_str().unwrap_or_default()
    );
}

// --- criterion 8: an offer is made from keyword arguments only, by kind --------------------

/// A property named `#1` or `**` is offered like any other keyword.
#[rstest::rstest]
#[case::position_marker("#1", "_1")]
#[case::mapping_marker("**", "__")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_property_named_like_a_marker_is_offered_like_any_keyword(
    #[case] property: &str,
    #[case] keyword: &str,
) {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (item, _) = setup
        .plan_item(&format!("svc.mark({keyword}='k', to='c')\n"))
        .await;
    assert_eq!(item["bound"], json!(true), "{item}");
    assert_eq!(
        item["offer"],
        json!({ property: "k", "to": "c" }),
        "the offer leaves out a keyword argument: {item}"
    );
}

/// A call's own request offers a property named `#1` or `**` like any
/// other keyword: a call's arguments are all keywords, under the property
/// names. Before #403 the offer skips the key's text.
#[rstest::rstest]
#[case::position_marker("#1", "_1")]
#[case::mapping_marker("**", "__")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_calls_request_offers_a_property_named_like_a_marker(
    #[case] property: &str,
    #[case] keyword: &str,
) {
    let setup = Setup::new(ASK_EVERY_MARK);
    // In a loop, so the plan does not bind the site and the call asks a
    // request of its own when it runs.
    let (requests, answer) = setup
        .requests(
            &format!("for _ in range(1):\n    svc.mark({keyword}='k', to='c')\n"),
            &["approve", "deny"],
        )
        .await;
    assert_eq!(requests.len(), 2, "{requests:?}\n{answer}");
    assert_eq!(requests[0]["kind"], "plan", "{}", requests[0]);
    let call = &requests[1];
    assert_eq!(call["kind"], "call", "{call}");
    assert_eq!(
        call["items"][0]["offer"],
        json!({ property: "k", "to": "c" }),
        "the call's offer leaves out a keyword argument: {call}"
    );
}

/// A position or a mapping is never offered.
#[rstest::rstest]
#[case::position("svc.mark('k', to='c')\n")]
#[case::mapping("svc.mark(**{'to': 'k'})\n")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_position_or_a_mapping_is_never_offered(#[case] code: &str) {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (item, _) = setup.plan_item(code).await;
    let offered = item["offer"].as_object().cloned().unwrap_or_default();
    assert!(
        !offered.contains_key("#1") && !offered.contains_key("**"),
        "a position or a mapping is offered: {item}"
    );
    assert!(
        !item["offer"].to_string().contains('k'),
        "the value of a position or a mapping is offered: {item}"
    );
}

/// The addition to criterion 8: `left free` names keyword arguments only.
/// A plan site with a long positional literal never names the position
/// there. Before #403 it offers on its keywords and says
/// `(left free: "#1")`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_long_position_is_never_named_left_free() {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (item, request) = setup
        .plan_item(&format!("svc.mark('{}', to='c')\n", long()))
        .await;
    let text = request["text"].as_str().expect("the request's text");
    assert!(
        !text.contains("left free"),
        "a position is named left free: {text}\n{item}"
    );
}

/// The addition to criterion 8: a property called `#1` with a cut literal
/// is named left free in a single request, as any other property is. This
/// holds before #403 too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_property_named_like_a_position_with_a_cut_literal_is_named_left_free() {
    let setup = Setup::new(ASK_EVERY_MARK);
    // In a loop, so the plan does not bind the site and the call asks a
    // request of its own when it runs.
    let (requests, answer) = setup
        .requests(
            &format!(
                "for _ in range(1):\n    svc.mark(_1='{}', to='c')\n",
                long()
            ),
            &["approve", "deny"],
        )
        .await;
    assert_eq!(requests.len(), 2, "{requests:?}\n{answer}");
    assert_eq!(requests[0]["kind"], "plan", "{}", requests[0]);
    let call = &requests[1];
    assert_eq!(call["kind"], "call", "{call}");
    let text = call["text"].as_str().expect("the request's text");
    assert!(
        text.contains(r##"(left free: "#1")"##),
        "the property `#1` is not named left free: {text}\n{call}"
    );
}

/// The addition to criterion 8: at a plan site, a property called `#1`
/// with a cut literal makes the site offer nothing, as any other property
/// does: its offer is the offer of the same site with `to` cut instead.
/// Before #403 the offer skips the key `#1` and offers on `to`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_property_named_like_a_position_with_a_cut_literal_makes_a_plan_site_offer_nothing()
 {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (item, _) = setup
        .plan_item(&format!("svc.mark(_1='{}', to='c')\n", long()))
        .await;
    let (control, _) = setup
        .plan_item(&format!("svc.mark(_1='c', to='{}')\n", long()))
        .await;
    assert_eq!(item["literal"], json!(true), "{item}");
    assert!(
        control["offer"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "the control site, `to` cut, offers a constraint: {control}"
    );
    assert_eq!(
        item["offer"], control["offer"],
        "the site with `#1` cut offers what the site with `to` cut does not:\n{item}\n{control}"
    );
}
