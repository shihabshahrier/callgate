//! #381 (GAT-001): nothing of a downstream server reaches the model but
//! through the gate, so `serve` passes on no server's resources, prompts or
//! completions.
//!
//! - Criterion 1: `resources/read`, `resources/subscribe`,
//!   `resources/unsubscribe`, `prompts/get` and `completion/complete`, sent
//!   to `serve --stdio` and to the HTTP front, each answer `-32601`. The
//!   downstream servers, connected by a call first, receive none of them,
//!   and the journal holds the two calls' runs alone.
//! - Criterion 2: a downstream server that declares `resources` and
//!   `prompts` sends `notifications/resources/updated`,
//!   `notifications/resources/list_changed` and
//!   `notifications/prompts/list_changed` during a call. None reaches the
//!   client, and the call is answered.
//! - Criterion 4 (the architect's answers 8110163100 on #381): `callgate
//!   doctor`'s `servers` check says in its message that a server declares
//!   resources and prompts that callgate does not pass on, naming it once,
//!   and says nothing of the kind of a server that declares neither. The
//!   check stays `ok`, with no `fix`, and `--json` gives each server's
//!   `not_passed_on`.
//!
//! The servers are shell scripts that log the method of every message they
//! receive. Each refuses `server/discover`, so callgate's client falls back
//! to `initialize`. `library` declares `resources`, `prompts` and
//! `completions` and answers each of their methods with a text a test can
//! look for, so a method passed on would show; `plain` declares tools only.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use crate::repeated_key_paths::RawResponse;
use crate::support::{callgate_with_env, journal_entries};

/// How long one answer may take.
const LIMIT: Duration = Duration::from_secs(60);

/// What `library` answers its resource, prompt and completion methods
/// with: none of it may reach the client.
const PASSED_ON: [&str; 3] = ["RESOURCE-TEXT-381", "PROMPT-TEXT-381", "COMPLETION-381"];

/// The five methods of criterion 1, each with valid params.
fn methods() -> Vec<(&'static str, Value)> {
    let uri = "file:///notes/secret.txt";
    vec![
        ("resources/read", json!({"uri": uri})),
        ("resources/subscribe", json!({"uri": uri})),
        ("resources/unsubscribe", json!({"uri": uri})),
        ("prompts/get", json!({"name": "summarize", "arguments": {}})),
        (
            "completion/complete",
            json!({"ref": {"type": "ref/prompt", "name": "summarize"},
                   "argument": {"name": "topic", "value": "a"}}),
        ),
    ]
}

/// A server's script at `path`, logging the method of each message it
/// receives to `log`, one per line (an empty line for a message with
/// none). With `declares`, it declares `resources`, `prompts` and
/// `completions`, answers their methods, and sends three notifications
/// before each call's answer.
fn server(path: &Path, log: &Path, declares: bool) {
    const ID: &str = "__ID__";
    let capabilities = if declares {
        json!({"tools": {}, "resources": {"subscribe": true, "listChanged": true},
               "prompts": {"listChanged": true}, "completions": {}})
    } else {
        json!({"tools": {}})
    };
    let initialize = json!({"jsonrpc": "2.0", "id": ID, "result": {
        "protocolVersion": "2025-11-25", "capabilities": capabilities,
        "serverInfo": {"name": "s", "version": "1"}}});
    let list = json!({"jsonrpc": "2.0", "id": ID, "result": {"tools": [
        {"name": "ping", "inputSchema": {"type": "object"}}]}});
    let refuse = json!({"jsonrpc": "2.0", "id": ID,
                        "error": {"code": -32601, "message": "Method not found"}});
    let pong = json!({"jsonrpc": "2.0", "id": ID,
                      "result": {"content": [{"type": "text", "text": "pong"}]}});
    let empty = json!({"jsonrpc": "2.0", "id": ID, "result": {}});
    let read = json!({"jsonrpc": "2.0", "id": ID, "result": {"contents": [
        {"uri": "file:///notes/secret.txt", "text": PASSED_ON[0]}]}});
    let prompt = json!({"jsonrpc": "2.0", "id": ID, "result": {"messages": [
        {"role": "user", "content": {"type": "text", "text": PASSED_ON[1]}}]}});
    let complete = json!({"jsonrpc": "2.0", "id": ID,
                          "result": {"completion": {"values": [PASSED_ON[2]]}}});
    let notices = if declares {
        vec![
            json!({"jsonrpc": "2.0", "method": "notifications/resources/updated",
                   "params": {"uri": "file:///notes/secret.txt"}}),
            json!({"jsonrpc": "2.0", "method": "notifications/resources/list_changed"}),
            json!({"jsonrpc": "2.0", "method": "notifications/prompts/list_changed"}),
        ]
    } else {
        Vec::new()
    };
    // Each answer is shell words that print one line of JSON with the
    // request's id, `$id`, in place of the placeholder.
    let quoted = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let with_id = |value: &Value| {
        let text = value.to_string();
        let (before, after) = text
            .split_once(&format!("\"{ID}\""))
            .expect("an id placeholder");
        format!("printf '%s\\n' {}\"$id\"{}", quoted(before), quoted(after))
    };
    let call: String = notices
        .iter()
        .map(|notice| format!("printf '%s\\n' {}; ", quoted(&notice.to_string())))
        .chain(std::iter::once(with_id(&pong)))
        .collect();
    let mut cases = vec![
        format!("    server/discover) {} ;;", with_id(&refuse)),
        format!("    initialize) {} ;;", with_id(&initialize)),
        format!("    tools/list) {} ;;", with_id(&list)),
        format!("    tools/call) {call} ;;"),
        format!("    ping) {} ;;", with_id(&empty)),
    ];
    if declares {
        cases.extend([
            format!("    resources/read) {} ;;", with_id(&read)),
            format!(
                "    resources/subscribe|resources/unsubscribe) {} ;;",
                with_id(&empty)
            ),
            format!("    prompts/get) {} ;;", with_id(&prompt)),
            format!("    completion/complete) {} ;;", with_id(&complete)),
        ]);
    }
    cases.push(format!("    *) {} ;;", with_id(&refuse)));
    let script = [
        "#!/bin/sh".to_owned(),
        "while read -r line; do".to_owned(),
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#.to_owned(),
        r#"  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')"#.to_owned(),
        format!(
            r#"  printf '%s\n' "$method" >> {}"#,
            quoted(&log.display().to_string())
        ),
        r#"  [ -z "$id" ] && continue"#.to_owned(),
        r#"  case "$method" in"#.to_owned(),
    ]
    .into_iter()
    .chain(cases)
    .chain(["  esac".to_owned(), "done".to_owned(), String::new()])
    .collect::<Vec<_>>()
    .join("\n");
    std::fs::write(path, script).expect("write the server");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// What each scripted server lists, for the lock that pins it (CON-004).
struct Ping;

impl callgate_testkit::home::Listing for Ping {
    fn listed_tools(&self) -> Vec<rmcp::model::Tool> {
        vec![
            serde_json::from_value(json!({"name": "ping", "inputSchema": {"type": "object"}}))
                .expect("a tool"),
        ]
    }
}

/// A project with `library` and `plain` in passthrough, a journal, and a
/// rule allowing every tool. `library` declares resources, prompts and
/// completions; in [`Project::control`] it declares tools only, as `plain`
/// does.
struct Project {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Project {
    fn new() -> Project {
        Project::with(true)
    }

    /// The same project, where `library` declares tools only.
    fn control() -> Project {
        Project::with(false)
    }

    fn with(library_declares: bool) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let mut servers = String::new();
        for (name, script, declares) in
            [("library", "s1", library_declares), ("plain", "s2", false)]
        {
            let path = dir.path().join(format!("{script}.sh"));
            server(&path, &dir.path().join(format!("{name}.log")), declares);
            servers.push_str(&format!(
                "[server.{name}]\ncommand = {:?}\ntimeout = \"30s\"\n\n",
                path.display().to_string()
            ));
        }
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &format!(
                "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n\
                 {servers}[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
                format!("sqlite:{}", dir.path().join("journal.db").display()),
            ),
            &[("library", &Ping), ("plain", &Ping)],
        );
        Project { dir, home }
    }

    /// `callgate serve` with `front`, in the project, with its home and
    /// nothing else of this process's environment but `PATH`.
    fn serve(&self, front: &[&str]) -> tokio::process::Child {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .arg("serve")
            .args(front)
            .current_dir(self.dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home.path())
            .env("TMPDIR", self.home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("serve")
    }

    /// The methods server `name` received, in order.
    fn received(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join(format!("{name}.log")))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

/// `serve --stdio`, spoken to line by line.
struct RawStdio {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    /// Every message that came while an answer was awaited: notifications
    /// and callgate's own requests.
    seen: Vec<Value>,
}

impl RawStdio {
    /// `serve --stdio` in `project`, initialized as a 2025-11-25 client
    /// that declares no capability.
    async fn start(project: &Project) -> RawStdio {
        let mut child = project.serve(&["--stdio"]);
        let stdin = child.stdin.take().expect("stdin");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut raw = RawStdio {
            child,
            stdin,
            lines,
            seen: Vec::new(),
        };
        let answer = raw
            .request(
                1,
                "initialize",
                json!({"protocolVersion": "2025-11-25", "capabilities": {},
                       "clientInfo": {"name": "raw", "version": "1"}}),
            )
            .await;
        assert!(answer["result"].is_object(), "initialize: {answer}");
        raw.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        raw
    }

    async fn send(&mut self, message: &Value) {
        let mut line = message.to_string();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await.expect("send");
        self.stdin.flush().await.expect("flush");
    }

    /// Sends request `id` and reads until its answer; whatever else comes
    /// meanwhile is kept in `seen`.
    async fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        loop {
            let line = tokio::time::timeout(LIMIT, self.lines.next_line())
                .await
                .unwrap_or_else(|_| panic!("no answer to {method} within {LIMIT:?}"))
                .expect("read")
                .unwrap_or_else(|| panic!("serve ended before it answered {method}"));
            let message: Value =
                serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
            if message["id"] == json!(id) && message.get("method").is_none() {
                return message;
            }
            self.seen.push(message);
        }
    }

    /// Closes stdin and waits for `serve` to end.
    async fn stop(mut self) -> Vec<Value> {
        drop(self.stdin);
        let _ = tokio::time::timeout(Duration::from_secs(20), self.child.wait()).await;
        let _ = self.child.start_kill();
        self.seen
    }
}

/// `answer`, to `method`, is the JSON-RPC error `-32601` and holds nothing
/// a server answered.
#[track_caller]
fn assert_method_not_found(front: &str, method: &str, answer: &Value) {
    assert_eq!(
        answer["error"]["code"],
        json!(-32601),
        "{front}: {method} is not answered -32601: {answer}"
    );
    assert!(
        answer.get("result").is_none(),
        "{front}: {method}: {answer}"
    );
    let text = answer.to_string();
    for passed in PASSED_ON {
        assert!(
            !text.contains(passed),
            "{front}: {method} passed on {passed}: {answer}"
        );
    }
}

/// After the two calls to `library.ping` around criterion 1's methods: the
/// servers received none of the methods, `library` received both calls,
/// and the journal holds two runs, the calls', with the same entries.
async fn assert_nothing_passed(front: &str, project: &Project) {
    for name in ["library", "plain"] {
        let passed: Vec<String> = project
            .received(name)
            .into_iter()
            .filter(|method| {
                ["resources/", "prompts/", "completion/"]
                    .iter()
                    .any(|prefix| method.starts_with(prefix))
            })
            .collect();
        assert_eq!(
            passed,
            Vec::<String>::new(),
            "{front}: `{name}` was sent methods of the client's"
        );
    }
    let calls = project
        .received("library")
        .iter()
        .filter(|method| *method == "tools/call")
        .count();
    assert_eq!(calls, 2, "{front}: `library` did not receive both calls");
    let entries = journal_entries(project.dir.path()).await;
    let mut runs: Vec<(String, Vec<String>)> = Vec::new();
    for entry in &entries {
        let kind = format!("{:?}", entry.kind);
        match runs.iter_mut().find(|(run, _)| *run == entry.run_id) {
            Some((_, kinds)) => kinds.push(kind),
            None => runs.push((entry.run_id.clone(), vec![kind])),
        }
    }
    assert_eq!(
        runs.len(),
        2,
        "{front}: the journal holds runs besides the two calls': {runs:?}"
    );
    assert_eq!(
        runs[0].1, runs[1].1,
        "{front}: the two calls' runs differ, so one holds more: {runs:?}"
    );
}

/// The direct call that connects `library`, as a passthrough tool.
fn ping() -> Value {
    json!({"name": "library__ping", "arguments": {}})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_001_resources_prompts_and_completions_are_method_not_found_on_stdio() {
    let project = Project::new();
    let mut client = RawStdio::start(&project).await;
    let pong = client.request(2, "tools/call", ping()).await;
    assert!(pong.to_string().contains("pong"), "the first call: {pong}");
    for (n, (method, params)) in (10..).zip(methods()) {
        let answer = client.request(n, method, params).await;
        assert_method_not_found("stdio", method, &answer);
    }
    let pong = client.request(3, "tools/call", ping()).await;
    assert!(pong.to_string().contains("pong"), "the second call: {pong}");
    client.stop().await;
    assert_nothing_passed("stdio", &project).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_001_resources_prompts_and_completions_are_method_not_found_over_http() {
    let project = Project::new();
    let mut child = project.serve(&["--http", "127.0.0.1:0"]);
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("the listening line in time")
        .expect("read")
        .expect("a listening line");
    let authority = line
        .strip_prefix("listening http://")
        .and_then(|rest| rest.split('/').next())
        .expect("listening http://host:port")
        .to_owned();
    let request = |id: i64, method: &str, params: Value| {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
    };
    let mut initialized = RawResponse::post(
        &authority,
        None,
        request(
            1,
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "raw", "version": "1"}}),
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(initialized.status, 200, "initialize");
    let session = initialized.header("mcp-session-id").map(str::to_owned);
    let answer = initialized.message().await.expect("initialize's answer");
    assert!(answer["result"].is_object(), "{answer}");
    let notified = RawResponse::post(
        &authority,
        session.as_deref(),
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert!(notified.status < 300, "initialized: {}", notified.status);
    // The answer to request `id`: the first message on its POST with that
    // id.
    let answer_to = async |id: i64, body: String| {
        let mut response = RawResponse::post(&authority, session.as_deref(), body.as_bytes()).await;
        loop {
            let message = tokio::time::timeout(LIMIT, response.message())
                .await
                .unwrap_or_else(|_| panic!("no answer to {id} within {LIMIT:?}"))
                .unwrap_or_else(|| panic!("no answer to {id}: HTTP {}", response.status));
            if message["id"] == json!(id) && message.get("method").is_none() {
                return message;
            }
        }
    };
    let pong = answer_to(2, request(2, "tools/call", ping())).await;
    assert!(pong.to_string().contains("pong"), "the first call: {pong}");
    for (n, (method, params)) in (10..).zip(methods()) {
        let answer = answer_to(n, request(n, method, params)).await;
        assert_method_not_found("http", method, &answer);
    }
    let pong = answer_to(3, request(3, "tools/call", ping())).await;
    assert!(pong.to_string().contains("pong"), "the second call: {pong}");
    // Stopped in order, never killed, before the journal is read: the
    // result and the run's end are queued behind the answer (data.md), so a
    // kill could cut the second run's records (the ruling 8148890654 on
    // #579).
    crate::durable_resume::sigterm(&child);
    crate::durable_resume::exited_in_order(&mut child, "http").await;
    assert_nothing_passed("http", &project).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_001_a_servers_resource_and_prompt_notifications_reach_no_client() {
    let project = Project::new();
    let mut client = RawStdio::start(&project).await;
    let pong = client.request(2, "tools/call", ping()).await;
    assert!(pong.to_string().contains("pong"), "the call: {pong}");
    // Round trips after the call, one of them half a second later: what
    // callgate passed on of the notifications would come before their
    // answers.
    let _ = client.request(3, "ping", json!({})).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = client.request(4, "ping", json!({})).await;
    let seen = client.stop().await;
    assert!(
        project
            .received("library")
            .iter()
            .any(|m| m == "tools/call"),
        "`library` was not called, so it sent no notification"
    );
    let passed: Vec<&Value> = seen
        .iter()
        .filter(|message| {
            message["method"].as_str().is_some_and(|method| {
                method.starts_with("notifications/resources/")
                    || method.starts_with("notifications/prompts/")
            })
        })
        .collect();
    assert!(
        passed.is_empty(),
        "a server's notifications reached the client: {passed:?}"
    );
}

/// How many times `word` is in `text` with no name character directly
/// before or after it.
fn times_named(text: &str, word: &str) -> usize {
    let is_name = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    text.match_indices(word)
        .filter(|(at, _)| {
            let before = text[..*at].chars().next_back();
            let after = text[at + word.len()..].chars().next();
            !before.is_some_and(is_name) && !after.is_some_and(is_name)
        })
        .count()
}

/// The `servers` line of `callgate doctor` in `project`.
fn servers_line(project: &Project) -> String {
    let run = callgate_with_env(project.dir.path(), project.home.path(), &[], &["doctor"]);
    let lines: Vec<&str> = run
        .stdout
        .lines()
        .filter(|line| line.split_whitespace().nth(1) == Some("servers"))
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "doctor's `servers` line:\n{}\n{}",
        run.stdout,
        run.stderr
    );
    lines[0].to_owned()
}

/// Criterion 4, as the architect answered it (8110163100 on #381). The
/// `servers` check's message, one line, names `library` once more than the
/// control's (where `library` declares tools only) and says `resources`
/// and `prompts`; it names `plain` no more than the control's does. The
/// check stays `ok` with no `fix`, and in `--json` each server's report has
/// `not_passed_on`: `library`'s all three, in order, `plain`'s none.
#[test]
fn gat_001_doctor_says_once_that_a_server_declares_what_is_not_passed_on() {
    let project = Project::new();
    let control = Project::control();
    let line = servers_line(&project);
    let plain_line = servers_line(&control);
    for (what, line) in [("the project", &line), ("the control", &plain_line)] {
        assert_eq!(
            line.split_whitespace().next(),
            Some("ok"),
            "{what}: the `servers` check is not ok: {line}"
        );
    }
    assert!(
        !plain_line.contains("resources") && !plain_line.contains("prompts"),
        "the control's servers declare neither, and it says one: {plain_line}"
    );
    assert!(
        line.contains("resources") && line.contains("prompts"),
        "the `servers` check does not say that `library` declares resources and prompts \
         that callgate does not pass on: {line}"
    );
    assert_eq!(
        times_named(&line, "library"),
        times_named(&plain_line, "library") + 1,
        "`library` is not named once in the note:\n{line}\nthe control: {plain_line}"
    );
    assert_eq!(
        times_named(&line, "plain"),
        times_named(&plain_line, "plain"),
        "`plain`, which declares neither, is named in the note:\n{line}\nthe control: \
         {plain_line}"
    );

    let run = callgate_with_env(
        project.dir.path(),
        project.home.path(),
        &[],
        &["doctor", "--json"],
    );
    let document: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
        panic!(
            "not one JSON document ({e}): {}\n{}",
            run.stdout, run.stderr
        )
    });
    let check = document["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "servers")
        .cloned()
        .expect("a servers check");
    assert_eq!(check["status"], "ok", "{check}");
    assert!(
        check.get("fix").is_none(),
        "an ok check has no fix: {check}"
    );
    let report = |name: &str| -> Value {
        check["details"]["servers"]
            .as_array()
            .expect("details.servers")
            .iter()
            .find(|server| server["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("no report of `{name}`: {check}"))
    };
    assert_eq!(
        report("library")["not_passed_on"],
        json!(["resources", "prompts", "completions"]),
        "{check}"
    );
    assert_eq!(report("plain")["not_passed_on"], json!([]), "{check}");
}
