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
//! test with the choice it makes. Criterion 5's property test is
//! `app_001_a_sites_shown_arguments_are_what_its_script_wrote_by_kind`, over
//! the shown form's shape: `arguments` for keywords, and `positional` and
//! `mapping`, each a list of `{"value", "dynamic"}`.
//!
//! EXE-005's type check refuses a positional argument before anything
//! runs, so no checked script reaches the preview with one. #403's rules
//! for positions are the fail-open path's (the architect's ruling
//! 8083816106 on #251): each test of a position runs its scripts
//! unchecked, by a checker that cannot start ([`Check::Unchecked`]), and
//! checks that the run's `type_check` record says so. A `**mapping` is not
//! refused, so the mapping cases run checked.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use proptest::prelude::*;
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::approval_flows::Setup as Keys;
use crate::support::{
    Run, TYPECHECK_ENV, absent_checker, assert_scripts_ran_unchecked, callgate_with_env,
    journal_entries,
};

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

/// Whether a test's scripts meet the type check (EXE-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    /// `serve` finds its checker, as it is installed.
    Checked,
    /// `serve` cannot start a checker ([`absent_checker`]), so each script
    /// fails open, `crash`, and runs unchecked; every run of
    /// [`Setup::requests`] checks that the journal says so.
    Unchecked,
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    check: Check,
}

impl Setup {
    /// `svc` in code mode with `policy` and the terminal channel, so a
    /// script gets a plan preview.
    fn new(policy: &str) -> Setup {
        Setup::serving(policy, &scenario())
    }

    /// [`Setup::new`], with `scenario` as the server.
    fn serving(policy: &str, scenario: &Scenario) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(scenario);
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
        Setup {
            dir,
            svc,
            check: Check::Checked,
        }
    }

    /// This setup, its scripts meeting the type check as `check` says.
    fn checking(self, check: Check) -> Setup {
        Setup { check, ..self }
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
        if self.check == Check::Unchecked {
            command.env(TYPECHECK_ENV, absent_checker(self.path()));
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
    /// past them with `deny`: every request, and the script's answer. With
    /// [`Check::Unchecked`], it also checks that every script run so far
    /// ran unchecked, `crash`.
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
        if self.check == Check::Unchecked {
            assert_scripts_ran_unchecked(self.path()).await;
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
#[case::position_and_property(
    "svc.mark('pos-value', _1='kw-value')\n",
    "pos-value",
    "pos-value",
    Check::Unchecked
)]
#[case::mapping_and_property(
    "m = {'to': 'c'}\nsvc.mark(**m, __='kw-value')\n",
    "dynamic(m)",
    "dynamic(\"m\")",
    Check::Checked
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_site_with_a_marker_and_a_property_named_like_it_shows_both(
    #[case] code: &str,
    #[case] other: &str,
    #[case] other_in_text: &str,
    #[case] check: Check,
) {
    let setup = Setup::new(ASK_EVERY_MARK).checking(check);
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
#[case::position("svc.mark('v-1')\n", "svc.mark(_1='v-1')\n", "v-1", Check::Unchecked)]
#[case::mapping(
    "svc.mark(**{'to': 'v-2'})\n",
    "svc.mark(__={'to': 'v-2'})\n",
    "v-2",
    Check::Checked
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_marker_and_a_property_named_like_it_are_shown_apart(
    #[case] marker: &str,
    #[case] property: &str,
    #[case] value: &str,
    #[case] check: Check,
) {
    let setup = Setup::new(ASK_EVERY_MARK).checking(check);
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

/// interface.md, as #509 has it: a position's or a mapping's value is
/// "shown as a keyword's is", so escaped by the fail-safe rule and cut
/// (APP-005), an object as its compact JSON. A value with a right-to-left
/// override and 300 characters shows in `positional` or `mapping` exactly
/// as the same value shows as the keyword `to` of a site the plan lists.
#[rstest::rstest]
#[case::position("positional", Check::Unchecked)]
#[case::mapping("mapping", Check::Checked)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_position_or_a_mapping_is_shown_as_a_keyword_is(
    #[case] kind: &str,
    #[case] check: Check,
) {
    // The script's literal escapes U+202E, so the value holds the character.
    let value = format!("'\\u202e{}'", long());
    let (unnamed_code, keyword_code) = if kind == "positional" {
        (
            format!("svc.mark({value})\n"),
            format!("svc.mark(to={value})\n"),
        )
    } else {
        (
            format!("svc.mark(**{{'to': {value}}})\n"),
            format!("svc.mark(to={{'to': {value}}})\n"),
        )
    };
    let setup = Setup::new(ASK_EVERY_MARK).checking(check);
    let (unnamed, _) = setup.plan_item(&unnamed_code).await;
    let (keyword, _) = setup.plan_item(&keyword_code).await;
    // Both sites are listed, not bound: neither is shown whole.
    assert_eq!(unnamed["bound"], json!(false), "{unnamed}");
    assert_eq!(keyword["bound"], json!(false), "{keyword}");
    let shown = &keyword["arguments"]["to"];
    assert!(
        shown
            .as_str()
            .is_some_and(|text| text.contains("\\u{202e}") && text.ends_with('…')),
        "the keyword's value is escaped and cut: {keyword}"
    );
    assert_eq!(
        unnamed[kind],
        json!([{"value": shown, "dynamic": false}]),
        "the {kind} value is not shown as a keyword's is:\n{unnamed}"
    );
}

// --- criterion 5: a site shows what its script wrote, by kind -------------------------------

/// A value a script writes: a literal, or a variable it set before the
/// call, so the extractor reads the value as dynamic.
#[derive(Debug, Clone)]
enum Written {
    Literal(Value),
    Dynamic(usize),
}

impl Written {
    /// As the script writes it.
    fn python(&self) -> String {
        match self {
            Written::Literal(value) => python(value),
            Written::Dynamic(n) => format!("d{n}"),
        }
    }

    /// As a site shows it: a literal as its value, a dynamic one as
    /// `"dynamic(<expression text>)"`.
    fn shown(&self) -> Value {
        match self {
            Written::Literal(value) => value.clone(),
            Written::Dynamic(n) => json!(format!("dynamic(d{n})")),
        }
    }

    fn dynamic(&self) -> bool {
        matches!(self, Written::Dynamic(_))
    }
}

/// The variables a script sets before its call, each from a call the
/// extractor does not follow: `d0` a mapping, `d1` a string, `d2` a list.
const VARIABLES: &str = "d0 = dict(to='c')\nd1 = str(1)\nd2 = [len('ab')]\n";

/// A JSON value as a Python literal. A JSON string's escapes are Python's.
fn python(value: &Value) -> String {
    match value {
        Value::Null => "None".to_owned(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Number(number) => number.to_string(),
        Value::String(_) => value.to_string(),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(python).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(key, value)| format!("{}: {}", Value::from(key.as_str()), python(value)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// A call to `svc.mark`: its positions; its keywords, each a parameter of
/// the stub by its index in the stub's table; and its mappings, each
/// written after that many of its keywords.
#[derive(Debug, Clone)]
struct Call {
    positional: Vec<Written>,
    keywords: Vec<(usize, Written)>,
    mappings: Vec<(usize, Written)>,
}

/// A property name: any text, the markers and names like them included.
fn any_property() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "#1", "#2", "#", "**", "*", "*1", "to", "from", "a-b", "a_b", "_1", "__", "1x", "x y",
            "ключ", "",
        ])
        .prop_map(str::to_owned),
        "[#*_a-z0-9\\-]{1,4}",
        "\\PC{0,5}",
    ]
}

/// A literal the extractor reads as one, small enough that a site of a few
/// is shown whole.
fn literal() -> impl Strategy<Value = Value> {
    let ascii = "[a-z#*= '\"\\\\]{0,6}";
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        (-1000i64..1000).prop_map(Value::from),
        ascii.prop_map(Value::from),
    ];
    let nested = leaf.clone().prop_recursive(2, 4, 2, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            prop::collection::btree_map("[a-z#*]{0,3}", inner, 0..3)
                .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    });
    prop_oneof![leaf, "\\PC{0,6}".prop_map(Value::from), nested]
}

fn written() -> impl Strategy<Value = Written> {
    prop_oneof![
        3 => literal().prop_map(Written::Literal),
        1 => (0usize..3).prop_map(Written::Dynamic),
    ]
}

/// A `**` argument: a dict literal, or a variable.
fn mapping() -> impl Strategy<Value = Written> {
    prop_oneof![
        prop::collection::btree_map("\\PC{0,3}", literal(), 0..3)
            .prop_map(|map| Written::Literal(Value::Object(map.into_iter().collect()))),
        (0usize..3).prop_map(Written::Dynamic),
    ]
}

/// Half literal sites, keywords only and each a literal, so the run sends
/// them; half any call the extractor accepts.
fn call() -> impl Strategy<Value = Call> {
    prop_oneof![
        prop::collection::vec((any::<usize>(), literal().prop_map(Written::Literal)), 0..4)
            .prop_map(|keywords| Call {
                positional: Vec::new(),
                keywords,
                mappings: Vec::new(),
            }),
        (
            prop::collection::vec(written(), 0..3),
            prop::collection::vec((any::<usize>(), written()), 0..4),
            prop::collection::vec((any::<usize>(), mapping()), 0..3),
        )
            .prop_map(|(positional, keywords, mappings)| Call {
                positional,
                keywords,
                mappings,
            }),
    ]
}

/// A server whose one tool, `mark`, takes `properties`, none required and
/// each of any type, and echoes its arguments.
fn mark_with(properties: &[String]) -> (Scenario, rmcp::model::Tool) {
    let schema: Map<String, Value> = properties
        .iter()
        .map(|name| (name.clone(), json!({})))
        .collect();
    let mark = json!({
        "name": "mark",
        "description": "Takes the properties a test chose.",
        "inputSchema": {"type": "object", "properties": schema}
    });
    let scenario = Scenario::from_json(
        &json!({"name": "svc", "tools": [mark.clone()], "responses": {"mark": "echo"}}).to_string(),
    )
    .expect("a valid scenario");
    (scenario, serde_json::from_value(mark).expect("a tool"))
}

/// What a script wrote, by kind: its keywords by property name, the
/// dynamic ones among them, and its positions and mappings in the order
/// written, each a value and whether it is dynamic.
#[derive(Debug, Default)]
struct Wrote {
    keywords: Map<String, Value>,
    dynamic: BTreeSet<String>,
    positional: Vec<(Value, bool)>,
    mapping: Vec<(Value, bool)>,
}

impl Wrote {
    /// Whether every argument is a keyword with a literal value.
    fn literal(&self) -> bool {
        self.positional.is_empty() && self.mapping.is_empty() && self.dynamic.is_empty()
    }
}

/// One value as the request's JSON shows an argument's (APP-005): escaped
/// by the fail-safe rule and cut, an object or array as its compact JSON.
fn shown_value(value: &Value) -> Value {
    callgate_gate::approvals::shown_arguments(&json!({ "v": value }))["v"].clone()
}

/// Positions or mappings as interface.md says a plan item shows them: each
/// `{"value", "dynamic"}`, its value shown as a keyword's is, and the key
/// there only when the site has any.
fn shown_unnamed(unnamed: &[(Value, bool)]) -> Option<Value> {
    (!unnamed.is_empty()).then(|| {
        unnamed
            .iter()
            .map(|(value, dynamic)| json!({"value": shown_value(value), "dynamic": dynamic}))
            .collect()
    })
}

/// `call` as a script writes it with the stub's `table`, and what it
/// wrote. Keywords that name one parameter twice keep the first.
fn written_call(call: &Call, table: &[(String, String)]) -> (String, Wrote) {
    let mut seen = BTreeSet::new();
    let keywords: Vec<&(usize, Written)> = call
        .keywords
        .iter()
        .filter(|(index, _)| !table.is_empty() && seen.insert(index % table.len()))
        .collect();
    let mut parts: Vec<String> = call.positional.iter().map(Written::python).collect();
    let mut wrote = Wrote {
        positional: call
            .positional
            .iter()
            .map(|written| (written.shown(), written.dynamic()))
            .collect(),
        ..Wrote::default()
    };
    let mut mappings: Vec<&(usize, Written)> = call.mappings.iter().collect();
    mappings.sort_by_key(|(after, _)| after % (keywords.len() + 1));
    let mut mappings = mappings.into_iter().peekable();
    for at in 0..=keywords.len() {
        while let Some((_, written)) =
            mappings.next_if(|(after, _)| after % (keywords.len() + 1) == at)
        {
            parts.push(format!("**{}", written.python()));
            wrote.mapping.push((written.shown(), written.dynamic()));
        }
        if let Some((index, written)) = keywords.get(at) {
            let (name, property) = &table[index % table.len()];
            parts.push(format!("{name}={}", written.python()));
            wrote.keywords.insert(property.clone(), written.shown());
            if written.dynamic() {
                wrote.dynamic.insert(property.clone());
            }
        }
    }
    (
        format!("{VARIABLES}svc.mark({})\n", parts.join(", ")),
        wrote,
    )
}

/// Criterion 5: for a schema of any property names, `#n` and `**` among
/// them, and a call of positions, keywords and mappings, the plan
/// request's item shows what the script wrote, by kind, each value as
/// interface.md says the JSON shows it. A bound site's `arguments_json`,
/// parsed back, are exactly the keywords written. A literal site is bound
/// when it is shown whole, and approved, its call is sent with its bound
/// arguments and decided on them.
async fn site_shows_what_was_written(
    properties: Vec<String>,
    call: Call,
) -> Result<(), TestCaseError> {
    let (scenario, tool) = mark_with(&properties);
    let stub = callgate_catalog::python_module_stub("svc", &[tool], &[], None);
    let table = &stub.parameters[0].1;
    // Only a schema the stub generator accepts, whose every property has
    // a parameter.
    prop_assume!(table.len() == properties.len());
    let (code, wrote) = written_call(&call, table);
    let literal = wrote.literal();
    let keywords = Value::Object(wrote.keywords.clone());
    let binds = literal && callgate_gate::approvals::plan_binds_whole(&keywords);
    // Unchecked, since the type check refuses a call with a position (the
    // architect's ruling 8083816106 on #251).
    let setup = Setup::serving(ASK_EVERY_MARK, &scenario).checking(Check::Unchecked);
    let (requests, answer) = setup
        .requests(&code, &[if binds { "approve" } else { "deny" }])
        .await;
    prop_assert!(!requests.is_empty(), "no request:\n{}\n{}", code, answer);
    let plan = &requests[0];
    prop_assert_eq!(&plan["kind"], "plan", "{}\n{}", code, plan);
    let items = plan["items"].as_array().cloned().unwrap_or_default();
    prop_assert_eq!(items.len(), 1, "{}\n{}", code, plan);
    let item = &items[0];
    let at = format!("{code}\n{item}");

    prop_assert_eq!(&item["literal"], &json!(literal), "{}", at);
    prop_assert_eq!(&item["bound"], &json!(binds), "{}", at);
    // The keywords, under the property names: a bound site's whole, and
    // as values in `arguments_json`; another's in at most 256 bytes
    // (interface.md), with `more_arguments` counting the rest.
    let shown = if binds {
        prop_assert_eq!(&item["arguments_json"], &keywords, "{}", at);
        prop_assert_eq!(item.get("more_arguments"), None, "{}", at);
        callgate_gate::approvals::shown_arguments(&keywords)
    } else {
        let (shown, more) = callgate_gate::approvals::shown_arguments_within(&keywords, 256);
        prop_assert_eq!(item.get("arguments_json"), None, "{}", at);
        prop_assert_eq!(
            item.get("more_arguments").cloned(),
            (more > 0).then(|| json!(more)),
            "{}",
            at
        );
        shown
    };
    prop_assert_eq!(&item["arguments"], &shown, "{}", at);
    // Each as JSON text, so a name that is not a string counts too.
    let dynamic: BTreeSet<String> = item["dynamic"]
        .as_array()
        .into_iter()
        .flatten()
        .map(Value::to_string)
        .collect();
    let shown_dynamic: BTreeSet<String> = wrote
        .dynamic
        .iter()
        .map(|key| callgate_gate::approvals::shown_key(key))
        .filter(|key| shown.get(key).is_some())
        .map(|key| Value::String(key).to_string())
        .collect();
    prop_assert_eq!(dynamic, shown_dynamic, "{}", at);
    // Its positions and mappings, apart from the keywords.
    prop_assert_eq!(
        item.get("positional").cloned(),
        shown_unnamed(&wrote.positional),
        "{}",
        at
    );
    prop_assert_eq!(
        item.get("mapping").cloned(),
        shown_unnamed(&wrote.mapping),
        "{}",
        at
    );
    if !binds {
        return Ok(());
    }

    prop_assert_eq!(
        requests.len(),
        1,
        "the bound call asked again:\n{}\n{:?}",
        code,
        requests
    );
    let received = setup.received();
    prop_assert_eq!(&received, &vec![keywords], "{}", at);
    let hash = callgate_gate::args_hash(&received[0]).to_string();
    prop_assert_eq!(item["args_hash"].as_str(), Some(hash.as_str()), "{}", at);
    let decided: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Decision && e.data["tool"] == "svc.mark")
        .map(|e| e.data["args_hash"].clone())
        .collect();
    prop_assert!(!decided.is_empty(), "no decision on the call:\n{}", code);
    for decision in &decided {
        prop_assert_eq!(decision, &json!(hash), "{}\n{:?}", code, decided);
    }
    Ok(())
}

/// The architect's addition to criterion 5 on #403 (8071700881): two
/// property names whose shown keys would be one text are shown apart.
/// `arguments` is an object keyed by the shown name, so two such names
/// would share a place, and a person would be shown one argument where
/// the call passes two.
///
/// - `escaped`: a name holding U+202E, which the fail-safe rule writes as
///   `\u{202e}`, and a second name that is that text, backslash and all.
/// - `cut`: two names of 201 characters that differ only in the last,
///   past the 200 characters a key is cut at.
///
/// One script has each pair on a literal site the plan binds (only the
/// short pair binds: a cut key is not shown whole), and on a site in a
/// loop, which the plan lists. A site the plan does not bind asks a
/// request of its own when it runs. A listed site's `arguments` hold at most 256 bytes, so there the
/// two are shown apart or one is counted in `more_arguments`; never one
/// shown for both.
#[rstest::rstest]
#[case::escaped("a\u{202e}b", "a\\u{202e}b")]
#[case::cut("k", "k")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_two_properties_whose_shown_names_are_alike_are_shown_apart(
    #[case] first: &str,
    #[case] second: &str,
) {
    let cut = first == second;
    let (first, second) = if cut {
        (
            format!("{}1", "k".repeat(200)),
            format!("{}2", "k".repeat(200)),
        )
    } else {
        (first.to_owned(), second.to_owned())
    };
    let properties = [first.clone(), second.clone()];
    let (scenario, tool) = mark_with(&properties);
    let stub = callgate_catalog::python_module_stub("svc", &[tool], &[], None);
    let table = &stub.parameters[0].1;
    let name = |property: &str| -> String {
        table
            .iter()
            .find(|(_, mapped)| mapped == property)
            .map(|(name, _)| name.clone())
            .expect("a parameter for each property")
    };
    let (one, two) = (name(&first), name(&second));
    let code = format!(
        "svc.mark({one}='a', {two}='b')\n\
         for _ in range(1):\n    svc.mark({one}='c', {two}='d')\n"
    );
    let setup = Setup::serving(ASK_EVERY_MARK, &scenario);
    let (requests, answer) = setup.requests(&code, &["approve", "deny"]).await;
    assert_eq!(requests.len(), 2, "{code}\n{requests:?}\n{answer}");
    let plan = &requests[0];
    assert_eq!(plan["kind"], "plan", "{plan}");
    let items = plan["items"].as_array().expect("items");
    assert_eq!(items.len(), 2, "{plan}");
    // The values each item shows, and how many more it counts.
    let shown = |item: &Value| -> (Vec<String>, u64) {
        let mut values: Vec<String> = item["arguments"]
            .as_object()
            .expect("arguments")
            .values()
            .map(Value::to_string)
            .collect();
        values.sort();
        (values, item["more_arguments"].as_u64().unwrap_or(0))
    };
    // The literal site: bound when its keys are shown whole.
    let bound = &items[0];
    assert_eq!(bound["bound"], json!(!cut), "{bound}");
    if cut {
        let (values, more) = shown(bound);
        assert_eq!(values.len() as u64 + more, 2, "one place for two: {bound}");
    } else {
        assert_eq!(
            bound["arguments_json"],
            json!({ first.as_str(): "a", second.as_str(): "b" }),
            "{bound}"
        );
        assert_eq!(
            shown(bound),
            (vec!["\"a\"".to_owned(), "\"b\"".to_owned()], 0),
            "the bound site shows one argument for two: {bound}"
        );
    }
    // The site in a loop: listed.
    let listed = &items[1];
    assert_eq!(listed["bound"], json!(false), "{listed}");
    let (values, more) = shown(listed);
    assert_eq!(
        values.len() as u64 + more,
        2,
        "the listed site shows one argument for two: {listed}"
    );
    // The first site the plan does not bind, when it runs, asks a request
    // of its own, which shows every argument: the loop's (`c`, `d`), or,
    // for the cut pair, the first site's (`a`, `b`), which is listed too.
    let call = &requests[1];
    assert_eq!(call["kind"], "call", "{call}");
    let (c, d) = if cut { ("a", "b") } else { ("c", "d") };
    assert_eq!(
        shown(&call["items"][0]),
        (vec![json!(c).to_string(), json!(d).to_string()], 0),
        "the call's request shows one argument for two: {call}"
    );
}

proptest! {
    // Each case runs `callgate serve` and a script, under a second each.
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 32,
        ..ProptestConfig::default()
    })]

    #[test]
    fn app_001_a_sites_shown_arguments_are_what_its_script_wrote_by_kind(
        properties in prop::collection::btree_set(any_property(), 0..6),
        call in call(),
    ) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("a runtime");
        runtime.block_on(site_shows_what_was_written(properties.into_iter().collect(), call))?;
    }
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
#[case::position("svc.mark('k', to='c')\n", Check::Unchecked)]
#[case::mapping("svc.mark(**{'to': 'k'})\n", Check::Checked)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_position_or_a_mapping_is_never_offered(
    #[case] code: &str,
    #[case] check: Check,
) {
    let setup = Setup::new(ASK_EVERY_MARK).checking(check);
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
    let setup = Setup::new(ASK_EVERY_MARK).checking(Check::Unchecked);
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

// --- EXE-005: the checked path refuses a position first ------------------------------------

/// EXE-005, the checked path (the architect's ruling 8083816106 on #251):
/// the position script of `app_001_a_position_or_a_mapping_is_never_offered`,
/// with the checker present, is refused `type_error` before anything runs.
/// No approval request is made, nothing is sent and no `approval` record is
/// written. The journal has no `type_check` record, since the script was
/// checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_a_position_is_refused_before_the_plan_preview() {
    let setup = Setup::new(ASK_EVERY_MARK);
    let (requests, answer) = setup.requests("svc.mark('k', to='c')\n", &[]).await;
    assert!(
        requests.is_empty(),
        "a request was made: {requests:?}\n{answer}"
    );
    let result: rmcp::model::CallToolResult =
        serde_json::from_value(answer.clone()).expect("a tool result");
    let answer = callgate_testkit::model::Answer::Result(result);
    assert_eq!(
        answer.error_code().as_deref(),
        Some("type_error"),
        "{answer:?}"
    );
    assert!(
        answer.text().contains("takes keyword arguments only"),
        "{}",
        answer.text()
    );
    assert!(setup.received().is_empty(), "{:?}", setup.received());
    assert!(setup.approval_records().await.is_empty());
    let entries = journal_entries(setup.path()).await;
    assert!(
        !entries
            .iter()
            .any(|e| e.kind == callgate_journal::EntryKind::TypeCheck),
        "the script was checked, so no type_check record: {entries:?}"
    );
}
