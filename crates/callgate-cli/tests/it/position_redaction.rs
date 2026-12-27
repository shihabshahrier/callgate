//! JRN-001, APP-001 (#512): `[journal] redact` paths reach a plan site's
//! positional arguments.
//!
//! The fixture: `auth.login` takes `user` and `password`, both required, so
//! its stub is `login(*, user: str, password: str)` and its positions name
//! `user`, then `password`; `auth.rotate` takes the one required property
//! `old-secret`, which its stub names `old_secret`. Every `auth` call asks,
//! so each site of a script is listed in a plan request.
//!
//! A script passes the secret with an escape (`'\x68unter2-…'`), so the
//! script's own text, which the journal keeps and `runs show` prints, never
//! holds the secret's bytes: wherever they appear, a site's shown argument
//! put them there. `app_001_a_position_with_no_name_is_shown_when_no_path_is_configured`
//! shows the extractor reads the escape as the secret.
//!
//! A positional call is a type error once the type check runs (EXE-005,
//! #251), and that check fails open: a script it cannot check runs, and its
//! plan request goes out. So each `serve` here has a checker that cannot
//! start ([`absent_checker`]), which is the path where what a preview shows
//! of a position still reaches a person, and each test asserts its script
//! ran unchecked for that cause, `crash` ([`assert_scripts_ran_unchecked`];
//! the architect's ruling 8083816106 on #251).
//!
//! Before #512 a position is redacted as if it were the arguments' root:
//! `auth.login('alice', 'hunter2')` with `redact = ["args.password"]` shows
//! the password in clear, and `auth.login({'password': 'x'}, 'y')` redacts
//! the `user` literal's own key.
//!
//! The issue's surface `approvals show` is no command: `approvals list`
//! (text and `--json`) is the one that shows a pending request. Criterion 7
//! (docs) has no test here.
//!
//! The last section is the `**` rule of the ruling on #535 (comment
//! 8087256533): a value in a literal `**` mapping is redacted when a path
//! names it under its key as written or under the property the executor
//! maps that key to (#401). Before it, `auth.rotate(**{'old_secret': …})`
//! with `redact = ["args.old-secret"]` shows the value in clear, though the
//! call itself is redacted.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::approval_flows::{Setup as Keys, free_port, receiver, script_in_background, stop};
use crate::approval_mcp::{answering_client, input_required, object, once};
use crate::support::{
    Run, TYPECHECK_ENV, absent_checker, assert_scripts_ran_unchecked, callgate_with_env,
    journal_entries,
};

const LIMIT: Duration = Duration::from_secs(60);

/// The secret a script passes by position. Scripts write it as
/// [`SECRET_IN_SCRIPT`].
const SECRET: &str = "hunter2-by-position";

/// [`SECRET`] as a Python literal's body, with its first character escaped.
const SECRET_IN_SCRIPT: &str = "\\x68unter2-by-position";

/// What `[journal] redact` puts in place of a value.
const REDACTED: &str = "[redacted]";

/// An object as a site shows it (`shown_argument_value`): its compact
/// JSON, as text. Keys are written in sorted order, as it shows them.
fn as_shown(object: Value) -> Value {
    json!(object.to_string())
}

/// The script of criterion 5's surfaces: the secret as `login`'s second
/// position, which the stub names `password`.
fn by_position() -> String {
    format!("auth.login('alice', '{SECRET_IN_SCRIPT}')\n")
}

fn scenario() -> Scenario {
    let login = json!({
        "name": "login",
        "description": "Signs a user in.",
        "inputSchema": {
            "type": "object",
            "properties": {"user": {"type": "string"}, "password": {"type": "string"}},
            "required": ["user", "password"]
        }
    });
    let rotate = json!({
        "name": "rotate",
        "description": "Rotates a secret.",
        "inputSchema": {
            "type": "object",
            "properties": {"old-secret": {"type": "string"}},
            "required": ["old-secret"]
        }
    });
    Scenario::from_json(
        &json!({"name": "auth", "tools": [login, rotate],
                "responses": {"login": "echo", "rotate": "echo"}})
        .to_string(),
    )
    .expect("a valid scenario")
}

/// The terminal channel, which `approvals watch` and `approvals list` read.
const TERMINAL: &str = "channels = [\"terminal\"]\ntimeout = \"60s\"";

/// What one plan request showed.
struct Asked {
    /// The request as `approvals watch --json` printed it.
    request: Value,
    /// `approvals list`, then `approvals list --json`, while it was pending.
    listed: String,
}

struct Setup {
    dir: tempfile::TempDir,
    // Kept for the life of the test: it is `auth`'s program.
    _auth: StdioMock,
}

impl Setup {
    /// `auth` in code mode, every call allowed and every `auth` call asked
    /// about, with `[journal] redact = redact`, `approvals` as the body of
    /// `[approvals]` and `more` after it.
    fn new(redact: &[&str], approvals: &str, more: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let auth = StdioMock::new(&scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n\
             [journal]\nstore = {journal:?}\nredact = {redact:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\n{approvals}\n\n{more}\n\n\
             [server.auth]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"calls\"\ntools = [\"auth.*\"]\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"ask-auth\"\ntools = [\"auth.login\", \"auth.rotate\"]\n\
             verdict = \"ask\"\nreason = \"Secrets need a person.\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = auth.program().display().to_string(),
            args = auth.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _auth: auth }
    }

    /// [`Setup::new`] with the terminal channel.
    fn terminal(redact: &[&str]) -> Setup {
        Setup::new(redact, TERMINAL, "")
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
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
            .env(TYPECHECK_ENV, absent_checker(self.path()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Keys::env() {
            command.env(key, value);
        }
        command
    }

    /// `serve --stdio`, and a client of `revision` whose handler is
    /// `handler`.
    async fn serve_with<H: ClientHandler>(
        &self,
        handler: H,
        revision: Revision,
    ) -> (Child, RunningService<RoleClient, H>) {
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
            rmcp::serve_client_with_lifecycle(handler, transport, revision.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// Runs `code`, reads its one plan request as `approvals watch --json`
    /// prints it, lists the pending requests, and denies it.
    async fn asked(&self, code: &str) -> Asked {
        let (child, client) = self.serve_with((), Revision::V2026_07_28).await;
        let mut watch = self
            .command(&["approvals", "watch", "--json"])
            .spawn()
            .expect("start approvals watch");
        let mut lines = BufReader::new(watch.stdout.take().expect("stdout")).lines();
        let mut script = script_in_background(&client, code);
        let mut requests: Vec<Value> = Vec::new();
        let mut listed = String::new();
        let deadline = tokio::time::Instant::now() + LIMIT;
        let answer = loop {
            tokio::select! {
                answer = &mut script => break answer.expect("the script's task"),
                line = lines.next_line() => {
                    let line = line.expect("read").expect("watch printed a line");
                    let request: Value = serde_json::from_str(&line).expect("a JSON request");
                    let id = request["id"].as_str().expect("the request's id").to_owned();
                    if requests.is_empty() {
                        for args in [&["approvals", "list"][..], &["approvals", "list", "--json"]] {
                            let run = self.callgate(args);
                            assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
                            listed.push_str(&run.stdout);
                        }
                    }
                    requests.push(request);
                    let run = self.callgate(&["approvals", "deny", &id]);
                    assert_eq!(run.code, Some(0), "approvals deny: {}", run.stderr);
                }
                () = tokio::time::sleep_until(deadline) => {
                    panic!("no answer in time; the requests so far: {requests:?}")
                }
            }
        };
        let _ = watch.start_kill();
        let _ = watch.wait().await;
        stop(child, client).await;
        assert_scripts_ran_unchecked(self.path()).await;
        let answer = serde_json::to_value(crate::approval_flows::text(&answer)).expect("json");
        assert_eq!(requests.len(), 1, "{requests:?}\n{answer}");
        let request = requests.remove(0);
        assert_eq!(request["kind"], "plan", "{request}");
        Asked { request, listed }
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

    /// The stored `data` of each approval request.
    async fn stored_requests(&self) -> Vec<String> {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new().filename(self.path().join("journal.db")),
            )
            .await
            .expect("open the store");
        let data: Vec<String> = sqlx::query_scalar("SELECT data FROM approvals")
            .fetch_all(&pool)
            .await
            .expect("read the approvals");
        pool.close().await;
        data
    }
}

/// The one item of a plan request.
fn item(request: &Value) -> &Value {
    let items = request["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{request}");
    &items[0]
}

/// The values of a shown site's `positional` (or `mapping`), in order.
fn values(item: &Value, list: &str) -> Vec<Value> {
    item[list]
        .as_array()
        .unwrap_or_else(|| panic!("no `{list}`: {item}"))
        .iter()
        .map(|unnamed| unnamed["value"].clone())
        .collect()
}

/// Panics when `shown` holds [`SECRET`]'s bytes.
fn no_secret(surface: &str, shown: &str) {
    assert!(
        !shown.contains(SECRET),
        "{surface} shows the secret: {shown}"
    );
}

// --- criterion 1: a position the stub names is redacted as that property ----------------------

/// A position the stub's table names is redacted by the paths as if it
/// were written by keyword under that property: `login`'s second position
/// is `password`, and `rotate`'s first is `old-secret`, which the stub
/// names `old_secret` (the executor's lookup, #401, maps the name back).
/// The other position is shown as it is, and the site still records each
/// as a position, with no keyword.
#[rstest::rstest]
#[case::second_position(
    &["args.password"],
    format!("auth.login('alice', '{SECRET_IN_SCRIPT}')\n"),
    vec![json!("alice"), json!(REDACTED)]
)]
#[case::renamed_property(
    &["args.old-secret"],
    format!("auth.rotate('{SECRET_IN_SCRIPT}')\n"),
    vec![json!(REDACTED)]
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_position_the_stub_names_is_redacted_as_that_property(
    #[case] redact: &[&str],
    #[case] code: String,
    #[case] expected: Vec<Value>,
) {
    let setup = Setup::terminal(redact);
    let asked = setup.asked(&code).await;
    let item = item(&asked.request);
    assert_eq!(values(item, "positional"), expected, "{item}");
    assert_eq!(
        item["arguments"],
        json!({}),
        "a position is recorded as a keyword: {item}"
    );
    no_secret("the request", &asked.request.to_string());
}

// --- criterion 2: a position with no name -----------------------------------------------------

/// `login` has two parameters, so a third position has no name. With a
/// path configured that names an argument of the tool, it is shown
/// redacted; the named positions are redacted by their names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_position_with_no_name_is_redacted_when_a_path_could_apply() {
    let setup = Setup::terminal(&["args.password"]);
    let code = format!("auth.login('alice', 'pw-value', '{SECRET_IN_SCRIPT}')\n");
    let asked = setup.asked(&code).await;
    let item = item(&asked.request);
    assert_eq!(
        values(item, "positional"),
        [json!("alice"), json!(REDACTED), json!(REDACTED)],
        "{item}"
    );
    no_secret("the request", &asked.request.to_string());
}

/// With no path configured, a position is shown as it was written, named
/// or not: what is shown today. It also shows that the extractor reads the
/// script's escaped literal as [`SECRET`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_position_with_no_name_is_shown_when_no_path_is_configured() {
    let setup = Setup::terminal(&[]);
    let code = format!("auth.login('alice', 'pw-value', '{SECRET_IN_SCRIPT}')\n");
    let asked = setup.asked(&code).await;
    let item = item(&asked.request);
    assert_eq!(
        values(item, "positional"),
        [json!("alice"), json!("pw-value"), json!(SECRET)],
        "{item}"
    );
}

// --- criterion 3: a `**mapping` ---------------------------------------------------------------

/// A `**mapping` literal is redacted by the paths with its keys as the
/// arguments' own names, and a dynamic mapping shows its expression: what
/// is done today, pinned.
#[rstest::rstest]
#[case::literal(
    format!("auth.login(**{{'user': 'alice', 'password': '{SECRET_IN_SCRIPT}'}})\n"),
    as_shown(json!({"password": REDACTED, "user": "alice"}))
)]
#[case::dynamic(
    format!("m = dict(user='alice', password='{SECRET_IN_SCRIPT}')\nauth.login(**m)\n"),
    json!("dynamic(m)")
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_mapping_is_redacted_by_path_with_its_keys_as_the_arguments_names(
    #[case] code: String,
    #[case] expected: Value,
) {
    let setup = Setup::terminal(&["args.password"]);
    let asked = setup.asked(&code).await;
    let item = item(&asked.request);
    assert_eq!(values(item, "mapping"), [expected], "{item}");
    no_secret("the request", &asked.request.to_string());
}

// --- criterion 4: no path applies below a position as if it were the root ---------------------

/// A position's own value is not the arguments' root. `login`'s first
/// position is `user`: with `args.password`, a `user` literal that has a
/// key `password` is shown as it is, and the second position is redacted;
/// with `args.user.password`, the path reaches into the first position
/// through its name.
#[rstest::rstest]
#[case::own_key_named_like_a_path(
    &["args.password"],
    format!("auth.login({{'password': 'shown-in-clear'}}, '{SECRET_IN_SCRIPT}')\n"),
    vec![as_shown(json!({"password": "shown-in-clear"})), json!(REDACTED)]
)]
#[case::path_through_the_positions_name(
    &["args.user.password"],
    format!("auth.login({{'password': '{SECRET_IN_SCRIPT}'}}, 'pw-value')\n"),
    vec![as_shown(json!({"password": REDACTED})), json!("pw-value")]
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_no_path_applies_below_a_positions_own_value_as_if_it_were_the_root(
    #[case] redact: &[&str],
    #[case] code: String,
    #[case] expected: Vec<Value>,
) {
    let setup = Setup::terminal(redact);
    let asked = setup.asked(&code).await;
    let item = item(&asked.request);
    assert_eq!(values(item, "positional"), expected, "{item}");
    no_secret("the request", &asked.request.to_string());
}

/// The journal's `approval` record keeps each position as the site's entry
/// `{"value", "dynamic"}`, and that entry is not the arguments' root
/// either: `login` has no argument `value` or `dynamic`, so with either
/// path each position is recorded as the request shows it, its value and
/// its flag as they are, and the item does not say it was redacted. (Since
/// #509's write-time pass, the record runs the paths on the whole entry.)
#[rstest::rstest]
#[case::value(&["args.value"])]
#[case::dynamic(&["args.dynamic"])]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_no_path_applies_to_a_recorded_positions_entry_as_if_it_were_the_root(
    #[case] redact: &[&str],
) {
    let setup = Setup::terminal(redact);
    let asked = setup.asked("auth.login('alice', 'pw-value')\n").await;
    let shown = item(&asked.request);
    assert_eq!(
        values(shown, "positional"),
        [json!("alice"), json!("pw-value")],
        "{shown}"
    );
    let records = setup.approval_records().await;
    assert_eq!(records.len(), 1, "{records:?}");
    let recorded = &records[0]["items"][0];
    assert_eq!(
        recorded["positional"], shown["positional"],
        "the record's positions are not the request's: {recorded}"
    );
    assert_ne!(
        recorded.get("redacted"),
        Some(&json!(true)),
        "nothing was redacted: {recorded}"
    );
}

// --- criterion 5: every surface, the secret's bytes searched for ------------------------------

/// The approval text a person reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_named_positions_secret_is_not_in_the_approval_text() {
    let setup = Setup::terminal(&["args.password"]);
    let asked = setup.asked(&by_position()).await;
    let text = asked.request["text"].as_str().expect("the request's text");
    assert!(text.contains("alice"), "not the site's text: {text}");
    no_secret("the approval text", text);
}

/// The body the callback channel posts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_named_positions_secret_is_not_in_the_callback_body() {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = Setup::new(
        &["args.password"],
        "channels = [\"callback\"]\ntimeout = \"60s\"",
        &format!(
            "[approvals.callback]\nurl = {:?}\nlisten = {listen:?}\n\
             secret = \"secret:approvals-callback\"\n",
            receiver.url
        ),
    );
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let script = script_in_background(&client, &by_position());
    let body = receiver.delivery(1).await.body;
    script.abort();
    stop(child, client).await;
    assert_scripts_ran_unchecked(setup.path()).await;
    let body = String::from_utf8(body).expect("a UTF-8 body");
    let request: Value = serde_json::from_str(&body).expect("a JSON body");
    assert_eq!(request["kind"], "plan", "{request}");
    assert!(body.contains("alice"), "not the site's request: {body}");
    no_secret("the callback's body", &body);
}

/// The MCP channel's form: its message and its `requestedSchema`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_named_positions_secret_is_not_in_the_mcp_form() {
    let setup = Setup::new(
        &["args.password"],
        "channels = [\"mcp\"]\ntimeout = \"60s\"",
        "",
    );
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let execute = CallToolRequestParams::new("execute_code")
        .with_arguments(object(json!({"code": by_position()})));
    let asked = input_required(once(&client, execute).await);
    stop(child, client).await;
    assert_scripts_ran_unchecked(setup.path()).await;
    let form = serde_json::to_string(&asked).expect("json");
    assert!(
        form.contains("requestedSchema") && form.contains("alice"),
        "not the site's form: {form}"
    );
    no_secret("the MCP form", &form);
}

/// The request as the store keeps it, which every channel and a restart
/// read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_named_positions_secret_is_not_in_the_stored_request() {
    let setup = Setup::terminal(&["args.password"]);
    setup.asked(&by_position()).await;
    let stored = setup.stored_requests().await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert!(
        stored[0].contains("alice"),
        "not the site's request: {}",
        stored[0]
    );
    no_secret("the stored request", &stored[0]);
}

/// The journal's `approval` record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_named_positions_secret_is_not_in_the_journals_approval_record() {
    let setup = Setup::terminal(&["args.password"]);
    setup.asked(&by_position()).await;
    let records = setup.approval_records().await;
    assert_eq!(records.len(), 1, "{records:?}");
    let record = records[0].to_string();
    assert!(record.contains("alice"), "not the site's record: {record}");
    no_secret("the `approval` record", &record);
}

/// `approvals list` and `approvals list --json` while the request is
/// pending (the issue's `approvals show`, which callgate does not have).
/// Neither prints a site's positions today, so this passes before the fix
/// too: it keeps the fix from adding them in clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_named_positions_secret_is_not_in_approvals_list() {
    let setup = Setup::terminal(&["args.password"]);
    let asked = setup.asked(&by_position()).await;
    assert!(
        asked.listed.contains("auth.login"),
        "the request is not listed: {}",
        asked.listed
    );
    no_secret("approvals list", &asked.listed);
}

/// `runs show` and `runs show --json`: the run's script is printed too,
/// with the secret escaped, so the whole output is searched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_named_positions_secret_is_not_in_runs_show() {
    let setup = Setup::terminal(&["args.password"]);
    let asked = setup.asked(&by_position()).await;
    let run_id = asked.request["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run id: {}", asked.request))
        .to_owned();
    let mut shown = String::new();
    for args in [
        &["runs", "show", run_id.as_str()][..],
        &["runs", "show", run_id.as_str(), "--json"],
    ] {
        let run = setup.callgate(args);
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        shown.push_str(&run.stdout);
    }
    assert!(
        shown.contains(SECRET_IN_SCRIPT),
        "not the run's script: {shown}"
    );
    let json: Value = serde_json::from_str(
        &setup
            .callgate(&["runs", "show", run_id.as_str(), "--json"])
            .stdout,
    )
    .expect("runs show --json");
    assert!(
        json["approvals"].to_string().contains("alice"),
        "the run's `approval` record is not shown: {json}"
    );
    no_secret("runs show", &shown);
}

// --- criterion 6: the journal's item says a position was redacted ----------------------------

/// A plan item whose position a path redacted has `"redacted": true` in the
/// journal's `approval` record; one where nothing was redacted does not.
#[rstest::rstest]
#[case::by_path(&["args.password"], Some(true))]
#[case::nothing_to_redact(&[], None)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_journal_item_whose_position_was_redacted_says_so(
    #[case] redact: &[&str],
    #[case] expected: Option<bool>,
) {
    let setup = Setup::terminal(redact);
    setup.asked(&by_position()).await;
    let records = setup.approval_records().await;
    assert_eq!(records.len(), 1, "{records:?}");
    let items = records[0]["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{}", records[0]);
    let redacted = items[0].get("redacted").and_then(Value::as_bool);
    assert_eq!(
        redacted.filter(|redacted| *redacted),
        expected,
        "{}",
        items[0]
    );
}

// --- the `**` rule (#535, ruling 8087256533): a mapping key the stub renames ------------------

/// The script of the `**` rule: the secret in a literal mapping under the
/// key `old_secret`, which the executor maps to `rotate`'s property
/// `old-secret` (#401), beside a key that no path names.
fn by_renamed_key() -> String {
    format!("auth.rotate(**{{'old_secret': '{SECRET_IN_SCRIPT}', 'user': 'alice'}})\n")
}

/// A value in a literal `**` mapping is redacted when a path names it under
/// the property its key maps to, and still when a path names the key as
/// written. The key is shown as written. Two keys that are one property
/// are each redacted, neither dropped nor merged. A key no path names, and
/// a dynamic mapping's expression, are shown as they are today.
#[rstest::rstest]
#[case::renamed_key(
    &["args.old-secret"],
    by_renamed_key(),
    as_shown(json!({"old_secret": REDACTED, "user": "alice"}))
)]
#[case::both_spellings_of_one_property(
    &["args.old-secret"],
    format!("auth.rotate(**{{'old_secret': '{SECRET_IN_SCRIPT}', 'old-secret': 'second-secret'}})\n"),
    as_shown(json!({"old-secret": REDACTED, "old_secret": REDACTED}))
)]
#[case::key_no_path_names(
    &["args.old-secret"],
    "auth.rotate(**{'user': 'alice'})\n".to_owned(),
    as_shown(json!({"user": "alice"}))
)]
#[case::path_names_the_key_as_written(
    &["args.old_secret"],
    format!("auth.rotate(**{{'old_secret': '{SECRET_IN_SCRIPT}'}})\n"),
    as_shown(json!({"old_secret": REDACTED}))
)]
#[case::dynamic(
    &["args.old-secret"],
    format!("m = dict(old_secret='{SECRET_IN_SCRIPT}')\nauth.rotate(**m)\n"),
    json!("dynamic(m)")
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_mapping_key_the_stub_renames_is_redacted_as_its_property(
    #[case] redact: &[&str],
    #[case] code: String,
    #[case] expected: Value,
) {
    let setup = Setup::terminal(redact);
    let asked = setup.asked(&code).await;
    let item = item(&asked.request);
    assert_eq!(values(item, "mapping"), [expected], "{item}");
    no_secret("the request", &asked.request.to_string());
}

/// Where a plan request's shown arguments go: to a person, or to a store
/// that every channel and a restart read again.
#[derive(Clone, Copy, Debug)]
enum Surface {
    ApprovalText,
    CallbackBody,
    McpForm,
    ApprovalsList,
    RunsShow,
    StoredRequest,
    ApprovalRecord,
}

/// What `surface` shows of the one plan request `code` makes, with
/// `[journal] redact = redact`, read as criterion 5's test of that surface
/// reads it. Each surface must show the site (`alice`, or for `approvals
/// list` the tool's name), so one that shows nothing of it cannot pass.
async fn shown_on(surface: Surface, redact: &[&str], code: &str) -> String {
    match surface {
        Surface::CallbackBody => {
            let receiver = receiver(0).await;
            let listen = format!("127.0.0.1:{}", free_port());
            let setup = Setup::new(
                redact,
                "channels = [\"callback\"]\ntimeout = \"60s\"",
                &format!(
                    "[approvals.callback]\nurl = {:?}\nlisten = {listen:?}\n\
                     secret = \"secret:approvals-callback\"\n",
                    receiver.url
                ),
            );
            let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
            let script = script_in_background(&client, code);
            let body = receiver.delivery(1).await.body;
            script.abort();
            stop(child, client).await;
            assert_scripts_ran_unchecked(setup.path()).await;
            let body = String::from_utf8(body).expect("a UTF-8 body");
            let request: Value = serde_json::from_str(&body).expect("a JSON body");
            assert_eq!(request["kind"], "plan", "{request}");
            assert!(body.contains("alice"), "not the site's request: {body}");
            body
        }
        Surface::McpForm => {
            let setup = Setup::new(redact, "channels = [\"mcp\"]\ntimeout = \"60s\"", "");
            let (child, client) = setup
                .serve_with(answering_client(), Revision::V2026_07_28)
                .await;
            let execute = CallToolRequestParams::new("execute_code")
                .with_arguments(object(json!({"code": code})));
            let asked = input_required(once(&client, execute).await);
            stop(child, client).await;
            assert_scripts_ran_unchecked(setup.path()).await;
            let form = serde_json::to_string(&asked).expect("json");
            assert!(
                form.contains("requestedSchema") && form.contains("alice"),
                "not the site's form: {form}"
            );
            form
        }
        Surface::ApprovalText
        | Surface::ApprovalsList
        | Surface::RunsShow
        | Surface::StoredRequest
        | Surface::ApprovalRecord => {
            let setup = Setup::terminal(redact);
            let asked = setup.asked(code).await;
            let shown = match surface {
                Surface::ApprovalText => asked.request["text"]
                    .as_str()
                    .expect("the request's text")
                    .to_owned(),
                Surface::ApprovalsList => {
                    assert!(
                        asked.listed.contains("auth.rotate"),
                        "the request is not listed: {}",
                        asked.listed
                    );
                    return asked.listed;
                }
                Surface::RunsShow => {
                    let run_id = asked.request["run_id"]
                        .as_str()
                        .unwrap_or_else(|| panic!("no run id: {}", asked.request))
                        .to_owned();
                    let mut shown = String::new();
                    for args in [
                        &["runs", "show", run_id.as_str()][..],
                        &["runs", "show", run_id.as_str(), "--json"],
                    ] {
                        let run = setup.callgate(args);
                        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
                        shown.push_str(&run.stdout);
                    }
                    assert!(
                        shown.contains(SECRET_IN_SCRIPT),
                        "not the run's script: {shown}"
                    );
                    let json: Value = serde_json::from_str(
                        &setup
                            .callgate(&["runs", "show", run_id.as_str(), "--json"])
                            .stdout,
                    )
                    .expect("runs show --json");
                    assert!(
                        json["approvals"].to_string().contains("alice"),
                        "the run's `approval` record is not shown: {json}"
                    );
                    shown
                }
                Surface::StoredRequest => {
                    let stored = setup.stored_requests().await;
                    assert_eq!(stored.len(), 1, "{stored:?}");
                    stored[0].clone()
                }
                Surface::ApprovalRecord => {
                    let records = setup.approval_records().await;
                    assert_eq!(records.len(), 1, "{records:?}");
                    records[0].to_string()
                }
                Surface::CallbackBody | Surface::McpForm => unreachable!("read above"),
            };
            assert!(
                shown.contains("alice"),
                "{surface:?} does not show the site: {shown}"
            );
            shown
        }
    }
}

/// The secret under a mapping key the stub renames reaches no surface a
/// person reads. `approvals list` prints no site's arguments, so its case
/// passes before the rule too: it keeps the fix from adding them in clear.
#[rstest::rstest]
#[case::approval_text(Surface::ApprovalText)]
#[case::callback_body(Surface::CallbackBody)]
#[case::mcp_form(Surface::McpForm)]
#[case::approvals_list(Surface::ApprovalsList)]
#[case::runs_show(Surface::RunsShow)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_secret_under_a_mapping_key_the_stub_renames_is_not_shown(
    #[case] surface: Surface,
) {
    let shown = shown_on(surface, &["args.old-secret"], &by_renamed_key()).await;
    no_secret(&format!("{surface:?}"), &shown);
}

/// The secret under a mapping key the stub renames is in neither the stored
/// request nor the journal's `approval` record.
#[rstest::rstest]
#[case::stored_request(Surface::StoredRequest)]
#[case::approval_record(Surface::ApprovalRecord)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_secret_under_a_mapping_key_the_stub_renames_is_not_stored(
    #[case] surface: Surface,
) {
    let shown = shown_on(surface, &["args.old-secret"], &by_renamed_key()).await;
    no_secret(&format!("{surface:?}"), &shown);
}

/// A plan item whose mapping value a path redacted under the property its
/// key maps to has `"redacted": true` in the journal's `approval` record;
/// one where no path names any key does not.
#[rstest::rstest]
#[case::renamed_key(by_renamed_key(), Some(true))]
#[case::key_no_path_names("auth.rotate(**{'user': 'alice'})\n".to_owned(), None)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_journal_item_whose_mapping_key_was_redacted_as_its_property_says_so(
    #[case] code: String,
    #[case] expected: Option<bool>,
) {
    let setup = Setup::terminal(&["args.old-secret"]);
    setup.asked(&code).await;
    let records = setup.approval_records().await;
    assert_eq!(records.len(), 1, "{records:?}");
    let items = records[0]["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{}", records[0]);
    let redacted = items[0].get("redacted").and_then(Value::as_bool);
    assert_eq!(
        redacted.filter(|redacted| *redacted),
        expected,
        "{}",
        items[0]
    );
}

// ---- #571: a redact path below a dynamic argument -----------------------------------------
//
// A configured `[journal] redact` path that reaches below a dynamic argument
// (a keyword the path goes through, or a `**` mapping, which every path
// reaches below) shows the argument as `[redacted]` unless its text is one
// name: any other expression can hold a literal (the ruling on #571). The
// literal here is written plain in the script, as a person would: the site
// shows the expression's source, so an escaped literal would prove nothing.

/// The literal a path points at in #571's scripts.
const LITERAL_571: &str = "hunter2-571";

/// The five places one plan request's site is shown: the approval text,
/// the callback's body, the MCP form, the stored request and the journal's
/// `approval` record, each as text, all from the one request `code` makes,
/// with `[journal] redact = redact`, and the item's sealed detail. The
/// site is `login`'s.
async fn five_places(redact: &[&str], code: &str) -> (Vec<(&'static str, String)>, Value) {
    five_places_at("login", redact, code).await
}

/// [`five_places`] for a site of the tool `tool`, which each place must
/// name.
async fn five_places_at(
    tool: &str,
    redact: &[&str],
    code: &str,
) -> (Vec<(&'static str, String)>, Value) {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = Setup::new(
        redact,
        "channels = [\"terminal\", \"callback\", \"mcp\"]\ntimeout = \"60s\"",
        &format!(
            "[approvals.callback]\nurl = {:?}\nlisten = {listen:?}\n\
             secret = \"secret:approvals-callback\"\n",
            receiver.url
        ),
    );
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let mut watch = setup
        .command(&["approvals", "watch", "--json"])
        .spawn()
        .expect("start approvals watch");
    let mut lines = BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let execute =
        CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})));
    let asked = input_required(once(&client, execute).await);
    let form = serde_json::to_string(&asked).expect("json");
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("approvals watch printed in time")
        .expect("read")
        .expect("a line");
    let request: Value = serde_json::from_str(&line).expect("a JSON request");
    assert_eq!(request["kind"], "plan", "{request}");
    let text = request["text"]
        .as_str()
        .expect("the request's text")
        .to_owned();
    let body = String::from_utf8(receiver.delivery(1).await.body).expect("a UTF-8 body");
    // Denied, so the journal's `approval` record is written.
    let id = request["id"].as_str().expect("the request's id");
    let run = setup.callgate(&["approvals", "deny", id]);
    assert_eq!(run.code, Some(0), "approvals deny: {}", run.stderr);
    // The running `serve` writes the record once it reads the answer.
    let deadline = tokio::time::Instant::now() + LIMIT;
    let records = loop {
        let records = setup.approval_records().await;
        if !records.is_empty() || tokio::time::Instant::now() >= deadline {
            break records;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
    let stored = setup.stored_requests().await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert_eq!(records.len(), 1, "{records:?}");
    let places = vec![
        ("the approval text", text),
        ("the callback's body", body),
        ("the MCP form", form),
        ("the stored request", stored[0].clone()),
        ("the journal's approval record", records[0].to_string()),
    ];
    // Each place shows the site: its tool's name, so a place that shows
    // nothing of it cannot pass.
    for (place, shown) in &places {
        assert!(
            shown.contains(tool),
            "{place} does not show the site: {shown}"
        );
    }
    let detail: Value = serde_json::from_str(&stored[0]).expect("the stored request's data");
    (places, detail)
}

/// The one site's sealed detail in a stored request's data.
fn sealed_detail(data: &Value) -> &Value {
    let items = data["items"]
        .as_array()
        .expect("the stored request's items");
    assert_eq!(items.len(), 1, "{data}");
    &items[0]["detail"]
}

/// `LITERAL_571` is in none of `places`.
fn literal_nowhere(places: &[(&str, String)]) {
    for (place, shown) in places {
        assert!(
            !shown.contains(LITERAL_571),
            "{place} shows the literal a path points at: {shown}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_literal_inside_a_dynamic_mapping_is_redacted_everywhere() {
    // Case 1 of #571: a `**` mapping is the arguments' root, so every path
    // reaches below it; with a dynamic value in it, its text holds the
    // literal.
    let code = format!(
        "name = str(len('ab'))\nauth.login(**{{'user': name, 'password': '{LITERAL_571}'}})\n"
    );
    let (places, data) = five_places(&["args.password"], &code).await;
    literal_nowhere(&places);
    let detail = sealed_detail(&data);
    let mapping = detail["mapping"].as_array().expect("the site's mappings");
    assert_eq!(mapping.len(), 1, "{detail}");
    assert_eq!(mapping[0]["value"], REDACTED, "{detail}");
    assert_eq!(detail["unkeyed_redacted"], true, "{detail}");
    record_says_redacted(&places);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_literal_inside_a_dynamic_keyword_is_redacted_everywhere() {
    // Case 2 of #571: `args.user.password` reaches below `user`, whose
    // value is a dict with a dynamic part.
    let code = format!(
        "n = len('ab')\np = str(n)\n\
         auth.login(user={{'id': n, 'password': '{LITERAL_571}'}}, password=p)\n"
    );
    let (places, data) = five_places(&["args.user.password"], &code).await;
    literal_nowhere(&places);
    let detail = sealed_detail(&data);
    assert_eq!(detail["arguments"]["user"], REDACTED, "{detail}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_dynamic_argument_that_is_one_name_keeps_its_text() {
    // Criterion 2 of #571: a name holds no literal, so `**m` and `user=u`
    // keep their text under a path below them.
    let mapping = five_places(
        &["args.password"],
        "m = {'user': str(len('ab'))}\nauth.login(**m)\n",
    )
    .await
    .1;
    let shown = sealed_detail(&mapping)["mapping"][0]["value"].clone();
    assert_eq!(shown, "dynamic(m)", "{mapping}");
    let keyword = five_places(
        &["args.user.password"],
        "u = {'id': len('ab')}\nauth.login(user=u, password='x')\n",
    )
    .await
    .1;
    let shown = sealed_detail(&keyword)["arguments"]["user"].clone();
    assert_eq!(shown, "dynamic(u)", "{keyword}");
}

/// Criterion 3 of #571: each shape with a string literal where the path
/// points and at least one dynamic part (`n`) is shown as `[redacted]`,
/// and the literal is in none of the five places. A name longer than the
/// shown cut, then the literal, is not one name: the decision reads the
/// whole text, and its row fails on the shown value, since the cut alone
/// hides that literal.
#[rstest::rstest]
#[case::a_dict_display("{'password': 'LIT', 'id': n}", "args.user.password")]
#[case::a_nested_dict("{'id': n, 'auth': {'password': 'LIT'}}", "args.user.auth.password")]
#[case::a_dict_call("dict(password='LIT', id=n)", "args.user.password")]
#[case::an_f_string("f'{n}:LIT'", "args.user.password")]
#[case::a_conditional("{'password': 'LIT'} if n else {}", "args.user.password")]
#[case::a_concatenation("'LIT' + str(n)", "args.user.password")]
#[case::a_subscript("[{'password': 'LIT'}][n - 2]", "args.user.password")]
#[case::a_long_name(LONG_NAME_ROW, "args.user.password")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_literal_in_any_shape_of_dynamic_argument_is_redacted(
    #[case] shape: &str,
    #[case] path: &str,
) {
    let long = "n".repeat(300);
    let user = shape.replace("LONG", &long).replace("LIT", LITERAL_571);
    let code = format!("n = len('ab')\n{long} = n\nauth.login(user={user}, password=str(n))\n");
    let (places, data) = five_places(&[path], &code).await;
    literal_nowhere(&places);
    let detail = sealed_detail(&data);
    assert_eq!(detail["arguments"]["user"], REDACTED, "{detail}");
}

/// The long name's row: a name of 300 characters, past the shown cut of
/// 256, then the literal.
const LONG_NAME_ROW: &str = "{'id': LONG, 'password': 'LIT'}";

/// The journal's `approval` record, among `places`, says its one item was
/// redacted (#512's mark, from the sealed `unkeyed_redacted`).
fn record_says_redacted(places: &[(&str, String)]) {
    let (_, record) = places
        .iter()
        .find(|(place, _)| *place == "the journal's approval record")
        .expect("the record among the places");
    let record: Value = serde_json::from_str(record).expect("the record's JSON");
    assert_eq!(record["items"][0]["redacted"], true, "{record}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_literal_inside_a_dynamic_named_position_is_redacted_everywhere() {
    // Point 6 of the design note on #571: `login`'s first position is
    // `user` by its stub, so `args.user.password` reaches below it as it
    // does below the keyword.
    let code =
        format!("n = len('ab')\nauth.login({{'id': n, 'password': '{LITERAL_571}'}}, str(n))\n");
    let (places, data) = five_places(&["args.user.password"], &code).await;
    literal_nowhere(&places);
    let detail = sealed_detail(&data);
    assert_eq!(detail["positional"][0]["value"], REDACTED, "{detail}");
    assert_eq!(detail["unkeyed_redacted"], true, "{detail}");
    record_says_redacted(&places);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_dynamic_keyword_the_stub_renames_is_reached_by_its_property() {
    // Condition 2 of the design check on #571: the keyword `old_secret` is
    // `rotate`'s property `old-secret` by its stub (#399), and the site
    // holds it under the property, so a path below the property reaches it.
    let code = format!(
        "n = len('ab')\nauth.rotate(old_secret={{'id': n, 'password': '{LITERAL_571}'}})\n"
    );
    let (places, data) = five_places_at("rotate", &["args.old-secret.password"], &code).await;
    literal_nowhere(&places);
    let detail = sealed_detail(&data);
    assert_eq!(detail["arguments"]["old-secret"], REDACTED, "{detail}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_plan_with_hidden_arguments_is_retried_on_another_serve() {
    // The architect's test on #574: a plan with a hidden keyword, bound by
    // MAC, and a hidden `**` mapping asks. Serve A is killed; serve B,
    // over the same state, takes the retry. A retry whose hidden keyword
    // holds another literal does not match and runs nothing; the retry of
    // the same script, approved, runs it to its end, each call approved as
    // it asks. The literals are f-strings, so `login`'s string properties
    // accept them when it runs.
    let script = |literal: &str| {
        format!(
            "n = len('ab')\nprint(auth.login(user=str(n), password=f'{{n}}:{literal}'))\n\
             print(auth.login(**{{'user': str(n), 'password': f'{{n}}:{literal}'}}))\n"
        )
    };
    let code = script(LITERAL_571);
    let changed = script("another-571");
    let execute = |code: &str| {
        CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})))
    };
    let setup = Setup::new(
        &["args.password.key"],
        "channels = [\"mcp\"]\ntimeout = \"5m\"",
        "",
    );
    let (mut child_a, client_a) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let plan = input_required(once(&client_a, execute(&code)).await);
    let (message, state) = crate::approval_mcp::the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    assert!(!message.contains(LITERAL_571), "{message}");
    child_a.start_kill().expect("kill serve A");
    let _ = child_a.wait().await;
    drop(client_a);

    let stored = setup.stored_requests().await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    let data: Value = serde_json::from_str(&stored[0]).expect("the stored request");
    let run_id = data["run_id"].as_str().expect("its run").to_owned();
    let items = data["items"].as_array().expect("its items");
    assert_eq!(items.len(), 2, "{data}");
    assert_eq!(
        items[0]["detail"]["arguments"]["password"], REDACTED,
        "{data}"
    );
    assert!(
        items[0]["args"]
            .as_str()
            .is_some_and(|args| args.starts_with("mac ")),
        "the hidden keyword is not bound by MAC: {data}"
    );
    assert_eq!(
        items[1]["detail"]["mapping"][0]["value"], REDACTED,
        "{data}"
    );

    let (child_b, client_b) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let refused = crate::approval_mcp::complete(
        once(
            &client_b,
            crate::approval_mcp::retry(execute(&changed), &state, crate::approval_mcp::approve()),
        )
        .await,
    );
    assert_eq!(
        crate::approval_mcp::code(&refused).as_deref(),
        Some("invalid_answer"),
        "{refused:?}"
    );
    let calls = |entries: &[callgate_journal::Entry]| {
        entries
            .iter()
            .filter(|e| e.run_id == run_id && e.kind == callgate_journal::EntryKind::Call)
            .count()
    };
    assert_eq!(
        calls(&journal_entries(setup.path()).await),
        0,
        "the changed plan ran"
    );

    // The plan approved, the script runs. Each site's argument is dynamic,
    // so each call is decided when it runs, and asks again: each is
    // approved too, by a retry the waiting run takes live.
    let mut response = once(
        &client_b,
        crate::approval_mcp::retry(execute(&code), &state, crate::approval_mcp::approve()),
    )
    .await;
    let mut asks = 0;
    let ran = loop {
        match response {
            rmcp::model::CallToolResponse::InputRequired(asked) => {
                asks += 1;
                assert!(asks <= 2, "more asks than the plan's two calls: {asked:?}");
                let (_, next) = crate::approval_mcp::the_request(&asked);
                response = once(
                    &client_b,
                    crate::approval_mcp::retry(
                        execute(&code),
                        &next,
                        crate::approval_mcp::approve(),
                    ),
                )
                .await;
            }
            other => break crate::approval_mcp::complete(other),
        }
    };
    // Each of the plan's two sites is dynamic, so each call asks once.
    assert_eq!(asks, 2, "the plan's two calls did not each ask once");
    let ran = serde_json::to_value(ran).expect("json");
    assert_ne!(ran["isError"], json!(true), "{ran}");
    assert_eq!(
        ran["structuredContent"]["run_id"],
        json!(run_id),
        "not the plan's run: {ran}"
    );
    stop(child_b, client_b).await;
    let entries = journal_entries(setup.path()).await;
    assert_eq!(calls(&entries), 2, "the plan's two calls did not both run");
    let ended = entries
        .iter()
        .filter(|e| e.run_id == run_id && e.kind == callgate_journal::EntryKind::RunFinished)
        .count();
    assert_eq!(ended, 1, "the run did not end once");
}
