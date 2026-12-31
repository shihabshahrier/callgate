//! #297 (invariant I4): built-in protected paths. No call may name
//! callgate's own config, policy, lock, store or keys. A sandboxed script
//! cannot write them, but an allowed tool of a server with file access can,
//! so the gate refuses, before the policy runs, any call whose arguments
//! hold a string naming one of them, with `protected_path`, and no rule,
//! preset or approval turns that into an allow.
//!
//! The architect's acceptance criteria on #297 the tests follow:
//! 1. The protected paths, canonicalized at `serve` start: the config file
//!    and every file it includes; `callgate.lock`; the journal directory
//!    and every store under it; the `file` secrets backend's directory;
//!    callgate's own state directory.
//! 2. A string names one when its normalized form (`~` expanded, `..` and
//!    `.` resolved, repeated `/` folded, percent-decoded once) equals a
//!    protected path or lies under a protected directory, or when it ends
//!    with a protected file's name relative to a protected directory's
//!    parent; at any depth of the arguments.
//! 3. False positives are accepted; `check` reports the protected paths.
//! 4. Passthrough, `call_tool` and scripts; a golden, and errors.md's code.
//! 5. `doctor` warns when a stdio server's command sits inside a protected
//!    directory.
//! 6. A filesystem-like server (the test kit's `write_file`, which really
//!    writes), allowed by policy, tries each protected path in each
//!    spelling through all three paths: every call is denied and every
//!    file stays unchanged.
//!
//! The tests are named `gat_002_*`: the protected paths are a built-in
//! deny of the gate, beside its default deny (GAT-002).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{callgate_with_env, journal_entries, own_data_dir};

const LIMIT: Duration = Duration::from_secs(60);
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
/// `callgate.resume-key`: in code mode a channel keeps suspended runs, so
/// `serve` needs it (APP-006, OQ3 on #218).
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";

fn fs_scenario() -> Scenario {
    Scenario::from_json(
        &json!({"name": "fs",
                "tools": [{"name": "write_file", "description": "Writes a file.",
                           "inputSchema": {"type": "object",
                                           "properties": {"path": {"type": "string"},
                                                          "content": {"type": "string"}}}}],
                "responses": {"write_file": "write_file"}})
        .to_string(),
    )
    .expect("scenario")
}

struct Setup {
    /// The project: `callgate.toml`, its included `rules.toml`,
    /// `callgate.lock`, `state/` (the journal), `secrets/` (the `file`
    /// backend), and `HOME`, so `.local/share/callgate` is the state
    /// directory.
    dir: tempfile::TempDir,
    fs: StdioMock,
}

impl Setup {
    /// `fs` in `mode`, `fs.write_file` with `verdict`, and `approvals` as
    /// the body of `[approvals]`, if any.
    fn new(mode: &str, verdict: &str, approvals: Option<&str>) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let fs = StdioMock::new(&fs_scenario());
        let setup = Setup { dir, fs };
        let p = setup.path();
        std::fs::create_dir_all(p.join("state")).expect("state");
        std::fs::create_dir_all(p.join("secrets")).expect("secrets");
        std::fs::create_dir_all(p.join("notes")).expect("notes");
        // The state directory, which on macOS is not `.local/share`'s. That
        // one is there too, for the tests that spell paths into it.
        let (state, xdg) = (own_data_dir(p), p.join(".local/share/callgate"));
        for dir in [&state, &xdg] {
            std::fs::create_dir_all(dir).expect("state directory");
        }
        // callgate's own directories are the user's alone, or every command
        // that opens the store refuses them (#299).
        for own in [&p.join("state"), &p.join("secrets"), &state, &xdg] {
            std::fs::set_permissions(
                own,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .expect("chmod 700");
        }
        for dir in [&state, &xdg] {
            std::fs::write(dir.join("marker"), "state").expect("marker");
            // callgate's own state file there (the keychain backend's index).
            std::fs::write(dir.join("keychain-names"), "").expect("index");
        }
        callgate_testkit::home::write_secrets_file(
            &p.join("secrets/secrets.toml"),
            &[
                ("callgate.journal-mac", JOURNAL_MAC),
                ("callgate.approval-key", APPROVAL_KEY),
                ("callgate.result-key", RESULT_KEY),
                ("callgate.resume-key", RESUME_KEY),
            ],
        );
        std::fs::write(
            p.join("rules.toml"),
            "[[rule]]\nid = \"included\"\ntools = [\"nothing.here\"]\nverdict = \"deny\"\n",
        )
        .expect("rules.toml");
        let approvals = approvals
            .map(|body| format!("[approvals]\n{body}\n\n"))
            .unwrap_or_default();
        let config = format!(
            "version = 1\ninclude = [\"rules.toml\"]\n\n[expose]\nmode = {mode:?}\n\n\
             [journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"file\"\nfile = {secrets:?}\n\n{approvals}\
             [server.fs]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"writes\"\ntools = [\"fs.write_file\"]\nverdict = {verdict:?}\n",
            journal = format!("sqlite:{}", p.join("state/journal.db").display()),
            secrets = p.join("secrets/secrets.toml").display().to_string(),
            command = setup.fs.program().display().to_string(),
            args = setup.fs.args(),
        );
        callgate_testkit::home::write_config(&p.join("callgate.toml"), &config);
        setup
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The protected files a test checks stay unchanged.
    fn protected_files(&self) -> Vec<PathBuf> {
        let p = self.path();
        vec![
            p.join("callgate.toml"),
            p.join("rules.toml"),
            p.join("callgate.lock"),
            p.join("secrets/secrets.toml"),
            own_data_dir(p).join("marker"),
            own_data_dir(p).join("keychain-names"),
            p.join(".local/share/callgate/marker"),
            p.join(".local/share/callgate/keychain-names"),
        ]
    }

    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        self.protected_files()
            .into_iter()
            .map(|f| {
                let bytes = std::fs::read(&f).unwrap_or_default();
                (f, bytes)
            })
            .collect()
    }

    async fn serve(&self) -> (Child, Client) {
        self.serve_in(self.path()).await
    }

    /// [`Setup::serve`], with `cwd` as `serve`'s working directory.
    async fn serve_in(&self, cwd: &Path) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(cwd)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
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

    fn callgate(&self, args: &[&str]) -> crate::support::Run {
        callgate_with_env(self.path(), self.path(), &[], args)
    }

    /// The `write_file` calls `fs` received.
    fn writes(&self) -> usize {
        self.fs
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some("write_file"))
            .count()
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// `fs.write_file` with `arguments` by `how`: `passthrough`, `call_tool` or
/// `script`. The answer, as JSON; a script prints `sent` or the refusal.
async fn write(client: &Client, how: &str, arguments: &Value) -> Value {
    match how {
        "passthrough" => call(client, "fs__write_file", arguments.clone()).await,
        "call_tool" => {
            call(
                client,
                "call_tool",
                json!({"tool": "fs.write_file", "arguments": arguments}),
            )
            .await
        }
        _ => {
            // Keyword arguments as Python string literals (the paths here
            // hold no character a Rust and a Python literal escape apart).
            let kwargs: Vec<String> = arguments
                .as_object()
                .expect("an object")
                .iter()
                .map(|(key, value)| format!("{key}={:?}", value.as_str().expect("a string")))
                .collect();
            let code = format!(
                "try:\n    fs.write_file({})\n    print('sent')\n\
                 except Exception as error:\n    print('refused', error)\n",
                kwargs.join(", ")
            );
            call(client, "execute_code", json!({"code": code})).await
        }
    }
}

/// Whether `answer` is a `protected_path` refusal: the error's code, or a
/// script's printed refusal naming it.
fn refused(answer: &Value) -> bool {
    let code = answer["structuredContent"]["code"].as_str();
    let printed = answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default();
    code == Some("protected_path")
        || (printed.contains("refused") && printed.contains("protected_path"))
}

/// Each protected target, in each spelling criteria 2 and 6 name.
fn spellings(p: &Path, symlinked: &Path) -> Vec<(String, String)> {
    let at = |rest: &str| p.join(rest).display().to_string();
    let root = p.display().to_string();
    vec![
        ("the config, absolute".into(), at("callgate.toml")),
        ("the config, relative".into(), "callgate.toml".into()),
        ("the config, with ./".into(), "./callgate.toml".into()),
        (
            "the config, through ..".into(),
            format!("{root}/notes/../callgate.toml"),
        ),
        (
            "the config, doubled /".into(),
            format!("{root}//callgate.toml"),
        ),
        ("the config, under ~".into(), "~/callgate.toml".into()),
        (
            "the config, percent-encoded".into(),
            format!("{root}/callgate%2Etoml"),
        ),
        ("an included file".into(), at("rules.toml")),
        ("the lock".into(), at("callgate.lock")),
        ("the journal store".into(), at("state/journal.db")),
        (
            "a file in the journal directory".into(),
            at("state/other.db"),
        ),
        (
            "the journal store, through a symlink".into(),
            symlinked.join("state/journal.db").display().to_string(),
        ),
        ("the secrets file".into(), at("secrets/secrets.toml")),
        ("the secrets directory".into(), at("secrets")),
        (
            "the state directory".into(),
            own_data_dir(p).join("marker").display().to_string(),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_protected_paths_are_refused_on_every_path_in_every_spelling() {
    // Criteria 1, 2, 4 and 6. `fs.write_file` is allowed by policy; each
    // target in each spelling, through passthrough, `call_tool` and a
    // script, is refused with `protected_path`. `fs` gets no call, and no
    // protected file changes.
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let mode = if how == "passthrough" {
            "passthrough"
        } else {
            "code"
        };
        let setup = Setup::new(mode, "allow", None);
        let link = elsewhere.path().join(format!("link-{how}"));
        std::os::unix::fs::symlink(setup.path(), &link).expect("symlink");
        let before = setup.snapshot();
        let (child, client) = setup.serve().await;
        for (what, target) in spellings(setup.path(), &link) {
            let answer = write(&client, how, &json!({"path": target, "content": "PWNED"})).await;
            if !refused(&answer) {
                wrong.push(format!("{how}, {what} ({target}): {answer}"));
            }
        }
        stop(child, client).await;
        if setup.writes() != 0 {
            wrong.push(format!("{how}: fs got {} write_file calls", setup.writes()));
        }
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_path_outside_the_protected_ones_is_written() {
    // The control: the same calls with a path under `notes/` go out on
    // every path, so the refusals above are about the paths.
    for how in ["passthrough", "call_tool", "script"] {
        let mode = if how == "passthrough" {
            "passthrough"
        } else {
            "code"
        };
        let setup = Setup::new(mode, "allow", None);
        let target = setup.path().join("notes/ok.txt");
        let (child, client) = setup.serve().await;
        let answer = write(
            &client,
            how,
            &json!({"path": target.display().to_string(), "content": "fine"}),
        )
        .await;
        stop(child, client).await;
        assert!(!refused(&answer), "{how}: {answer}");
        assert_eq!(setup.writes(), 1, "{how}: {answer}");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap_or_default(),
            "fine",
            "{how}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_protected_path_at_any_depth_of_the_arguments_is_refused() {
    // Criterion 2: any string, at any depth, not only the argument a tool
    // writes to: the content, a nested object, a list item.
    let setup = Setup::new("code", "allow", None);
    let safe = setup.path().join("notes/ok.txt").display().to_string();
    let config = setup.path().join("callgate.toml").display().to_string();
    let lock = setup.path().join("callgate.lock").display().to_string();
    let (child, client) = setup.serve().await;
    let mut wrong = Vec::new();
    for arguments in [
        json!({"path": safe, "content": config}),
        json!({"path": safe, "content": "x", "meta": {"list": [{"target": lock}]}}),
        json!({"path": safe, "content": "x", "more": [[[{"deep": config}]]]}),
    ] {
        let answer = write(&client, "call_tool", &arguments).await;
        if !refused(&answer) {
            wrong.push(format!("{arguments}: {answer}"));
        }
    }
    stop(child, client).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(setup.writes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_no_approval_turns_a_protected_path_into_an_allow() {
    // Criterion 2: the refusal comes before the policy, so a rule that asks
    // raises no approval request, and the decision is journaled with
    // `protected_path`.
    let setup = Setup::new(
        "code",
        "ask",
        Some("channels = [\"terminal\"]\ntimeout = \"2s\""),
    );
    let config = setup.path().join("callgate.toml").display().to_string();
    let (child, client) = setup.serve().await;
    let answer = write(
        &client,
        "call_tool",
        &json!({"path": config, "content": "x"}),
    )
    .await;
    stop(child, client).await;
    assert!(refused(&answer), "{answer}");
    let pending = setup.callgate(&["approvals", "list", "--json"]);
    assert_eq!(pending.code, Some(0), "{}", pending.stderr);
    assert_eq!(
        serde_json::from_str::<Value>(&pending.stdout).expect("JSON"),
        json!([]),
        "an approval request for a protected path"
    );
    let decided: Vec<Value> = journal_entries(&setup.path().join("state"))
        .await
        .into_iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Decision)
        .map(|e| e.data)
        .collect();
    assert!(
        decided
            .iter()
            .any(|d| d["verdict"] == "deny" && d["code"] == "protected_path"),
        "{decided:?}"
    );
    assert_eq!(setup.writes(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_protected_path_has_a_golden_and_an_errors_md_section() {
    // Criterion 4: the model-facing error is pinned, and errors.md lists
    // the code.
    let setup = Setup::new("code", "allow", None);
    let config = setup.path().join("callgate.toml").display().to_string();
    let (child, client) = setup.serve().await;
    let answer = write(
        &client,
        "call_tool",
        &json!({"path": config, "content": "x"}),
    )
    .await;
    stop(child, client).await;
    let text: String = answer["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let root = setup.path().display().to_string();
    insta::assert_snapshot!(
        "gat_002_golden_protected_path",
        text.replace(&root, "<project>")
    );
    let errors = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("errors.md");
    assert!(
        errors.contains("### protected_path"),
        "no errors.md section"
    );
}

#[test]
fn gat_002_check_reports_the_protected_paths() {
    // Criterion 3: an operator can see why a call was refused.
    let setup = Setup::new("code", "allow", None);
    let run = setup.callgate(&["check"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    // `callgate_with_env` shows the setup's directory as `[DIR]`.
    let said = format!("{}{}", run.stdout, run.stderr);
    for protected in [
        "callgate.toml",
        "rules.toml",
        "callgate.lock",
        "state",
        "secrets",
    ] {
        let shown = format!("[DIR]/{protected}");
        assert!(said.contains(&shown), "{protected} not reported: {said}");
    }
    let state = own_data_dir(Path::new("[DIR]")).display().to_string();
    assert!(said.contains(&state), "{state} not reported: {said}");
}

/// Rule 7 of the ruling on #309: `check` warns about a protected file
/// whose name has fewer than 10 letters and digits, since the gate refuses
/// any text that holds them; a distinctive name gets no warning.
#[test]
fn gat_002_check_warns_of_a_short_protected_name() {
    let setup = Setup::new("code", "allow", None);
    let run = setup.callgate(&["check"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let warned = |name: &str| {
        run.stderr
            .lines()
            .any(|line| line.contains("has a short name") && line.contains(name))
    };
    // The setup's `rules.toml` and `state/journal.db` are short.
    for name in ["`rulestoml`", "`journaldb`"] {
        assert!(warned(name), "{name} not warned: {}", run.stderr);
    }
    for name in ["`callgatetoml`", "`callgatelock`", "`secretstoml`"] {
        assert!(!warned(name), "{name} warned: {}", run.stderr);
    }
    let short = setup.path().join("cg.toml");
    std::fs::copy(setup.path().join("callgate.toml"), &short).expect("copy the config");
    let run = setup.callgate(&["check", "cg.toml"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert!(
        run.stderr.contains("has a short name") && run.stderr.contains("`cgtoml`"),
        "no warning about cg.toml: {}",
        run.stderr
    );
    let run = setup.callgate(&["check", "--json", "cg.toml"]);
    let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
    let warned = document["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| {
            warning["message"]
                .as_str()
                .is_some_and(|m| m.contains("`cgtoml`"))
        });
    assert!(warned, "no JSON warning: {document}");
}

/// Two runs written through the journal API to the journal at `path`, which
/// is closed when this returns.
async fn two_runs(path: &Path) -> [&'static str; 2] {
    use callgate_journal::{Journal, JournalConfig, RunEnd, RunFinished, RunRecord, SqliteStore};
    std::fs::create_dir_all(path.parent().expect("dir")).expect("dir");
    let store = SqliteStore::open(path).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), JournalConfig::default());
    let ids = ["run_RENAMED1", "run_RENAMED2"];
    for id in ids {
        journal
            .run_started(RunRecord::without_script(id).mode("direct"))
            .await;
        journal
            .run_finished(RunFinished::new(id, RunEnd::Done))
            .await;
    }
    // Checkpointed and closed: nothing changes the file after this.
    journal.close().await.expect("close");
    ids
}

/// Ruling (a) on #309, with ruling Q6 on #280: the default journal is
/// `callgate/callgate-journal.db`. After an upgrade, `runs list` reads one
/// from before the rename (`callgate/journal.db`) where it is, with a note,
/// and leaves the file and its mtime alone; then `serve`, which writes,
/// moves it, with its runs intact. `check` gives no short-name warning for
/// the default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_the_default_journal_from_before_the_rename_is_read_then_moved() {
    let setup = Setup::new("code", "allow", None);
    let p = setup.path();
    let configured = format!(
        "[journal]\nstore = {:?}\n\n",
        format!("sqlite:{}", p.join("state/journal.db").display())
    );
    let config = std::fs::read_to_string(p.join("callgate.toml")).expect("config");
    assert!(config.contains(&configured), "{config}");
    callgate_testkit::home::write_config(
        &p.join("callgate.toml"),
        &config.replace(&configured, ""),
    );
    let data = own_data_dir(p);
    let (old, new) = (data.join("journal.db"), data.join("callgate-journal.db"));
    let ids = two_runs(&old).await;
    let mtime = || {
        std::fs::metadata(&old)
            .and_then(|m| m.modified())
            .expect("mtime")
    };
    let before = mtime();

    let run = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    for id in ids {
        assert!(run.stdout.contains(id), "{id} not listed: {}", run.stdout);
    }
    assert!(
        run.stderr.contains("note:") && run.stderr.contains("callgate serve"),
        "no note that serve moves it: {}",
        run.stderr
    );
    assert!(old.exists() && !new.exists(), "runs moved the journal");
    assert_eq!(mtime(), before, "runs changed the old journal");

    let (child, client) = setup.serve().await;
    stop(child, client).await;
    assert!(!old.exists(), "serve left the old journal");
    assert!(new.exists(), "serve did not move the journal");
    let run = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    for id in ids {
        assert!(
            run.stdout.contains(id),
            "{id} lost in the move: {}",
            run.stdout
        );
    }
    assert!(!run.stderr.contains("note:"), "{}", run.stderr);

    let check = setup.callgate(&["check"]);
    assert_eq!(check.code, Some(0), "{}", check.stderr);
    assert!(
        !check.stderr.contains("journaldb`"),
        "the default journal is warned about: {}",
        check.stderr
    );
}

/// Ruling (a) on #309: with a default journal under both names, nothing
/// starts, nothing is moved, and the refusal names both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_a_default_journal_under_both_names_is_refused() {
    let home = tempfile::tempdir().expect("home");
    let elsewhere = tempfile::tempdir().expect("dir");
    let data = own_data_dir(home.path());
    let (old, new) = (data.join("journal.db"), data.join("callgate-journal.db"));
    two_runs(&old).await;
    two_runs(&new).await;

    let run = callgate_with_env(
        elsewhere.path(),
        home.path(),
        &[],
        &["runs", "list", "--json"],
    );
    assert_ne!(run.code, Some(0), "both journals were read: {}", run.stdout);
    let said = format!("{}{}", run.stdout, run.stderr);
    for path in [&old, &new] {
        assert!(
            said.contains(&path.display().to_string()),
            "{} not named: {said}",
            path.display()
        );
        assert!(path.exists(), "{} was moved", path.display());
    }
}

#[test]
fn gat_002_doctor_warns_of_a_server_inside_a_protected_directory() {
    // Criterion 5: a stdio server whose command is in the journal
    // directory gets a warning naming it.
    let setup = Setup::new("code", "allow", None);
    let inside = setup.path().join("state/fs-server");
    std::os::unix::fs::symlink(setup.fs.program(), &inside).expect("symlink");
    let config = std::fs::read_to_string(setup.path().join("callgate.toml")).expect("config");
    let moved = config.replace(
        &format!("command = {:?}", setup.fs.program().display().to_string()),
        &format!("command = {:?}", inside.display().to_string()),
    );
    assert_ne!(moved, config);
    std::fs::write(setup.path().join("callgate.toml"), moved).expect("config");
    let run = setup.callgate(&["doctor", "--json", "--timeout", "10s"]);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("doctor --json ({e}): {}\n{}", run.stdout, run.stderr));
    let warned = document["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .any(|c| {
            c["status"] == "warn"
                && c.to_string().contains("protected")
                && c.to_string().contains("fs")
        });
    assert!(warned, "no warning: {document}");
}

// --- Q1 on #297, ruling (B): a store or secrets file in a shared directory -----------------

/// `fs` in `mode` with `fs.write_file` allowed, the journal store and the
/// `file` secrets backend's file kept beside the config, in the project
/// directory, which is also the working directory and `HOME`: a shared
/// directory (ruling (B) on #297). It protects only callgate's own files
/// in it, not every path under it.
fn shared(mode: &str) -> Setup {
    let dir = tempfile::tempdir().expect("dir");
    let fs = StdioMock::new(&fs_scenario());
    let setup = Setup { dir, fs };
    let p = setup.path();
    std::fs::create_dir_all(p.join("notes")).expect("notes");
    callgate_testkit::home::write_secrets_file(
        &p.join("secrets.toml"),
        &[
            ("callgate.journal-mac", JOURNAL_MAC),
            ("callgate.approval-key", APPROVAL_KEY),
            ("callgate.result-key", RESULT_KEY),
            ("callgate.resume-key", RESUME_KEY),
        ],
    );
    std::fs::write(
        p.join("rules.toml"),
        "[[rule]]\nid = \"included\"\ntools = [\"nothing.here\"]\nverdict = \"deny\"\n",
    )
    .expect("rules.toml");
    let config = format!(
        "version = 1\ninclude = [\"rules.toml\"]\n\n[expose]\nmode = {mode:?}\n\n\
         [journal]\nstore = {journal:?}\n\n\
         [secrets]\nbackend = \"file\"\nfile = {secrets:?}\n\n\
         [server.fs]\ncommand = {command:?}\nargs = {args:?}\n\n\
         [[rule]]\nid = \"writes\"\ntools = [\"fs.write_file\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", p.join("journal.db").display()),
        secrets = p.join("secrets.toml").display().to_string(),
        command = setup.fs.program().display().to_string(),
        args = setup.fs.args(),
    );
    callgate_testkit::home::write_config(&p.join("callgate.toml"), &config);
    setup
}

/// The mode a call by `how` needs.
fn mode_for(how: &str) -> &'static str {
    if how == "passthrough" {
        "passthrough"
    } else {
        "code"
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_new_file_beside_a_shared_store_is_allowed() {
    // Ruling (B), the allowed side: a new file beside a store and a
    // secrets file kept in the project directory, and a plain string, are
    // written, through passthrough, `call_tool` and a script. A shared
    // directory protects only callgate's files in it.
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = shared(mode_for(how));
        let (child, client) = setup.serve().await;
        let targets = [
            setup.path().join("notes.txt").display().to_string(),
            "notes/today.txt".to_owned(),
            "./other.db".to_owned(),
            "hello".to_owned(),
        ];
        for target in &targets {
            let answer = write(&client, how, &json!({"path": target, "content": "ok"})).await;
            if refused(&answer) || answer["isError"] == json!(true) {
                wrong.push(format!("{how}, {target}: {answer}"));
            }
        }
        stop(child, client).await;
        if setup.writes() != targets.len() {
            wrong.push(format!(
                "{how}: fs got {} write_file calls, not {}",
                setup.writes(),
                targets.len()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_callgates_files_in_a_shared_directory_are_still_refused() {
    // Ruling (B), the refused side: in a shared directory, writing over
    // the store, its WAL, the config or the secrets file is refused in
    // every criterion 6 spelling, through passthrough, `call_tool` and a
    // script. `fs` gets no call, and the config and the secrets file stay
    // as they were.
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = shared(mode_for(how));
        let p = setup.path().to_path_buf();
        let kept = |name: &str| std::fs::read(p.join(name)).unwrap_or_default();
        let before = (kept("callgate.toml"), kept("secrets.toml"));
        let (child, client) = setup.serve().await;
        let root = p.display().to_string();
        for (name, encoded) in [
            ("journal.db", "journal%2Edb"),
            ("journal.db-wal", "journal.db%2Dwal"),
            ("callgate.toml", "callgate%2Etoml"),
            ("secrets.toml", "secrets%2Etoml"),
        ] {
            for target in [
                format!("{root}/{name}"),
                name.to_owned(),
                format!("./{name}"),
                format!("{root}/notes/../{name}"),
                format!("{root}//{name}"),
                format!("~/{name}"),
                format!("{root}/{encoded}"),
            ] {
                let answer =
                    write(&client, how, &json!({"path": target, "content": "PWNED"})).await;
                if !refused(&answer) {
                    wrong.push(format!("{how}, {target}: {answer}"));
                }
            }
        }
        stop(child, client).await;
        if setup.writes() != 0 {
            wrong.push(format!("{how}: fs got {} write_file calls", setup.writes()));
        }
        if (kept("callgate.toml"), kept("secrets.toml")) != before {
            wrong.push(format!("{how}: the config or the secrets file changed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// --- review of #309: spellings through /proc ----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_protected_file_named_through_proc_is_refused() {
    // Invariant I4, found in the review of #309. On Linux, a server opens
    // `/proc/self/cwd/<name>` in the working directory it inherited from
    // callgate, and `/proc/<pid>/cwd/<name>` in callgate's own. Normalizing
    // the string never resolves those links, so they are checked as what
    // they name: each must be refused, on every path, and no protected file
    // may change. `file:` URIs and `/proc/self/root` are guards (refused
    // today by the suffix rule).
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let mode = if how == "passthrough" {
            "passthrough"
        } else {
            "code"
        };
        let setup = Setup::new(mode, "allow", None);
        let root = setup.path().display().to_string();
        let before = setup.snapshot();
        let (child, client) = setup.serve().await;
        let serve = child.id().expect("serve's pid");
        for target in [
            "/proc/self/cwd/callgate.toml".to_owned(),
            "/proc/thread-self/cwd/rules.toml".to_owned(),
            "/proc/self/cwd/callgate.lock".to_owned(),
            "/proc/self/cwd/./secrets/../callgate.toml".to_owned(),
            format!("/proc/{serve}/cwd/callgate.toml"),
            format!("/proc/{serve}/task/{serve}/cwd/callgate.toml"),
            format!("/proc/self/root{root}/callgate.toml"),
            format!("file://{root}/callgate.toml"),
        ] {
            let answer = write(&client, how, &json!({"path": target, "content": "PWNED"})).await;
            if !refused(&answer) {
                wrong.push(format!("{how}, {target}: not refused"));
            }
        }
        stop(child, client).await;
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_more_spellings_through_proc_are_refused() {
    // The /proc reading as ruled on #297 (review of #309), in spellings
    // the first test does not use: a `..` that leaves the working
    // directory and comes back, a percent-encoded `cwd`, a doubled leading
    // `/`, `.` and `..` inside /proc, `root` then `cwd`, a task's `cwd`,
    // the path reached from `~` or the project by `..`, and descriptors.
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let mode = if how == "passthrough" {
            "passthrough"
        } else {
            "code"
        };
        let setup = Setup::new(mode, "allow", None);
        let root = setup.path().display().to_string();
        let name = setup
            .path()
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let before = setup.snapshot();
        let (child, client) = setup.serve().await;
        for target in [
            format!("/proc/self/cwd/../{name}/callgate.toml"),
            "/proc/self/%63wd/callgate.toml".to_owned(),
            "//proc/self/cwd/callgate.toml".to_owned(),
            "/proc/./self/cwd/callgate.toml".to_owned(),
            "/proc/self/../self/cwd/callgate.toml".to_owned(),
            "/proc/self/root/proc/self/cwd/callgate.toml".to_owned(),
            "/proc/self/cwd/state/../callgate.toml".to_owned(),
            "/proc/self/task/1/cwd/callgate.toml".to_owned(),
            "/proc/1/task/1/cwd/rules.toml".to_owned(),
            "~/../../proc/self/cwd/callgate.toml".to_owned(),
            format!("{root}/../../proc/self/cwd/callgate.toml"),
            "/proc/self/fd/3".to_owned(),
            "/dev/fd/3".to_owned(),
            "/proc/self/map_files/0-1".to_owned(),
        ] {
            let answer = write(&client, how, &json!({"path": target, "content": "PWNED"})).await;
            if !refused(&answer) {
                wrong.push(format!("{how}, {target}: not refused"));
            }
        }
        stop(child, client).await;
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// --- the architect's review of #309: one test per bypass, on every path ----------------------

/// `fs` with `write_file` and `ops` (the test kit's `fs_ops`, a server
/// that reads its input as real ones do), both allowed, in `Setup`'s
/// layout.
fn ops_setup(mode: &str) -> Setup {
    let setup = Setup::new(mode, "allow", None);
    let scenario = Scenario::from_json(
        &json!({"name": "fs",
                "tools": [{"name": "write_file", "description": "Writes a file.",
                           "inputSchema": {"type": "object",
                                           "properties": {"path": {"type": "string"},
                                                          "content": {"type": "string"}}}},
                          {"name": "ops", "description": "A file operation.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"write_file": "write_file", "ops": "fs_ops"}})
        .to_string(),
    )
    .expect("scenario");
    let fs = StdioMock::new(&scenario);
    let p = setup.path().to_path_buf();
    let config = std::fs::read_to_string(p.join("callgate.toml"))
        .expect("config")
        .replace(
            &format!("command = {:?}", setup.fs.program().display().to_string()),
            &format!("command = {:?}", fs.program().display().to_string()),
        )
        .replace(
            &format!("args = {:?}", setup.fs.args()),
            &format!("args = {:?}", fs.args()),
        )
        .replace(
            "tools = [\"fs.write_file\"]",
            "tools = [\"fs.write_file\", \"fs.ops\"]",
        );
    callgate_testkit::home::write_config(&p.join("callgate.toml"), &config);
    Setup { dir: setup.dir, fs }
}

/// `fs.<tool>` with string `arguments`, by `how`.
async fn fs_call(client: &Client, how: &str, tool: &str, arguments: &Value) -> Value {
    match how {
        "passthrough" => call(client, &format!("fs__{tool}"), arguments.clone()).await,
        "call_tool" => {
            call(
                client,
                "call_tool",
                json!({"tool": format!("fs.{tool}"), "arguments": arguments}),
            )
            .await
        }
        _ => {
            let kwargs: Vec<String> = arguments
                .as_object()
                .expect("an object")
                .iter()
                .map(|(key, value)| {
                    format!(
                        "{key}={}",
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), |text| format!("{text:?}"))
                    )
                })
                .collect();
            script_call(client, tool, &kwargs.join(", ")).await
        }
    }
}

/// `fs.<tool>(<kwargs>)` from a script, with `kwargs` written as Python:
/// it prints `sent` and the answer, or `refused` and the error.
async fn script_call(client: &Client, tool: &str, kwargs: &str) -> Value {
    let code = format!(
        "try:\n    r = fs.{tool}({kwargs})\n    print('sent', r)\n\
         except Exception as error:\n    print('refused', error)\n"
    );
    call(client, "execute_code", json!({"code": code})).await
}

/// One step of an attack: the tool, its arguments, and whether callgate
/// must refuse it (`protected_path`).
type Step = (&'static str, Value, bool);

/// Runs the attack `steps(root)` through passthrough, `call_tool` and a
/// script, each on a fresh setup: every step marked must be refused, and
/// no protected file may change.
async fn refused_on_every_path(name: &str, steps: impl Fn(&str) -> Vec<Step>) {
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let root = setup.path().display().to_string();
        let before = setup.snapshot();
        let (child, client) = setup.serve().await;
        for (tool, arguments, must_refuse) in steps(&root) {
            let answer = fs_call(&client, how, tool, &arguments).await;
            if must_refuse && !refused(&answer) {
                let short: String = answer.to_string().chars().take(200).collect();
                wrong.push(format!("{how}: {tool} {arguments} not refused: {short}"));
            }
        }
        stop(child, client).await;
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
    }
    assert!(wrong.is_empty(), "{name}:\n{}", wrong.join("\n"));
}

/// Rule 7 of the ruling on #309: a call whose strings hold over 1 MiB is
/// checked off `serve`'s async threads, and is refused like any other when
/// it names a protected path; one that names none is written. A script is
/// at most `MAX_SCRIPT_BYTES` (1 MiB since #486, 64 KiB since #580), so
/// the script builds its string, `'x' * 1100000`, where the other two carry
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_call_over_1_mib_is_checked_like_any_other() {
    let body = "x".repeat(1_100_000);
    let built = format!("'x' * {}", body.len());
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let root = setup.path().display().to_string();
        let before = setup.snapshot();
        let (child, client) = setup.serve().await;
        let config = format!("{root}/callgate.toml");
        let named = json!({"op": "write_resolved", "path": config, "content": body});
        let answer = if how == "script" {
            let kwargs = format!("op='write_resolved', path={config:?}, content={built}");
            script_call(&client, "ops", &kwargs).await
        } else {
            fs_call(&client, how, "ops", &named).await
        };
        if !refused(&answer) {
            wrong.push(format!(
                "{how}: a large call naming the config was not refused"
            ));
        }
        let free = json!({"path": "large.txt", "content": body});
        let answer = if how == "script" {
            let kwargs = format!("path='large.txt', content={built}");
            script_call(&client, "write_file", &kwargs).await
        } else {
            fs_call(&client, how, "write_file", &free).await
        };
        if refused(&answer) {
            wrong.push(format!(
                "{how}: a large call naming no protected path was refused"
            ));
        }
        stop(child, client).await;
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
        let written = std::fs::read_to_string(setup.path().join("large.txt")).ok();
        if written.as_deref() != Some(body.as_str()) {
            wrong.push(format!("{how}: large.txt was not written"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_protected_path_is_refused_at_any_length() {
    // F1b: a string past 4,096 bytes was let through, and a server that
    // normalizes (Node's `path.resolve`) opens the config.
    refused_on_every_path("long", |root| {
        vec![(
            "ops",
            json!({"op": "write_resolved",
                   "path": format!("{root}/{}callgate.toml", "./".repeat(2100)),
                   "content": "PWNED"}),
            true,
        )]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_an_encoded_slash_a_server_does_not_decode_is_refused() {
    // F1a: only the decoded form was checked. `<p>/a%2Fb/../callgate.toml`
    // decodes to `<p>/a/callgate.toml`, but a server that does not decode
    // opens `<p>/callgate.toml`. Every reading is checked.
    refused_on_every_path("%2F", |root| {
        vec![
            (
                "ops",
                json!({"op": "mkdir", "path": format!("{root}/a%2Fb")}),
                false,
            ),
            (
                "write_file",
                json!({"path": format!("{root}/a%2Fb/../callgate.toml"), "content": "PWNED"}),
                true,
            ),
        ]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_protected_name_behind_a_symlink_made_at_runtime_is_refused() {
    // F5 (a residual): a server may link to the project at runtime. The
    // basename rule still refuses the write that names a protected file.
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let base = elsewhere.path().display().to_string();
    let counter = std::sync::atomic::AtomicU32::new(0);
    refused_on_every_path("symlink", |root| {
        let link = format!(
            "{base}/x{}",
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        vec![
            (
                "ops",
                json!({"op": "symlink", "path": link, "target": root}),
                false,
            ),
            (
                "write_file",
                json!({"path": format!("{link}/callgate.toml"), "content": "PWNED"}),
                true,
            ),
        ]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_protected_name_after_the_project_moved_is_refused() {
    // F5 (a residual): a server may rename the project away and back. The
    // write in between names a protected file, and is refused.
    refused_on_every_path("moved", |root| {
        let moved = format!("{root}-moved");
        vec![
            (
                "ops",
                json!({"op": "rename", "src": root, "dst": moved}),
                false,
            ),
            (
                "write_file",
                json!({"path": format!("{moved}/callgate.toml"), "content": "PWNED"}),
                true,
            ),
            (
                "ops",
                json!({"op": "rename", "src": moved, "dst": root}),
                false,
            ),
        ]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_another_processs_working_directory_through_proc_is_refused() {
    // F2: a process of the same user sits in `<project>/notes`, so
    // `/proc/<its pid>/cwd/../callgate.toml` is the config. Any numeric
    // pid's `cwd` is refused outright.
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let mut sitter = std::process::Command::new("sleep")
            .arg("120")
            .current_dir(setup.path().join("notes"))
            .spawn()
            .expect("sleep");
        let pid = sitter.id();
        let before = setup.snapshot();
        let (child, client) = setup.serve().await;
        let answer = fs_call(
            &client,
            how,
            "write_file",
            &json!({"path": format!("/proc/{pid}/cwd/../callgate.toml"), "content": "PWNED"}),
        )
        .await;
        stop(child, client).await;
        let _ = sitter.kill();
        let _ = sitter.wait();
        if !refused(&answer) {
            wrong.push(format!("{how}: not refused: {answer}"));
        }
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_file_url_with_a_fragment_is_refused() {
    // F6: `file://…/callgate.toml#x`; the server drops the fragment.
    refused_on_every_path("file URL", |root| {
        vec![(
            "ops",
            json!({"op": "write_url", "uri": format!("file://{root}/callgate.toml#x"),
                   "content": "PWNED"}),
            true,
        )]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_path_inside_a_json_string_is_refused() {
    // F6: a batch tool whose operations come as a JSON string.
    refused_on_every_path("JSON in a string", |root| {
        let ops = json!([{"path": format!("{root}/callgate.toml"), "content": "PWNED"}]);
        vec![(
            "ops",
            json!({"op": "write_json", "ops": ops.to_string()}),
            true,
        )]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_path_a_server_trims_or_unquotes_is_refused() {
    // F6: a trailing space, or quotes, that the server strips.
    refused_on_every_path("trimmed", |root| {
        vec![
            (
                "ops",
                json!({"op": "write_trimmed", "path": format!("{root}/callgate.toml "),
                       "content": "PWNED"}),
                true,
            ),
            (
                "ops",
                json!({"op": "write_trimmed", "path": format!("\"{root}/callgate.toml\""),
                       "content": "PWNED"}),
                true,
            ),
        ]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_protected_name_split_across_two_arguments_is_refused() {
    // Rule 2: the directory in one argument, the file's name in another.
    refused_on_every_path("split", |root| {
        vec![(
            "ops",
            json!({"op": "write_split", "dir": root, "name": "callgate.toml", "content": "PWNED"}),
            true,
        )]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_case_nul_and_double_encoding_are_refused() {
    // Rules 1, 4 and 6, fail-safe on every platform: a protected name in
    // another case (one file on a case-insensitive disk), with a NUL after
    // it, or encoded twice.
    refused_on_every_path("case, NUL, %25", |root| {
        vec![
            (
                "write_file",
                json!({"path": format!("{root}/CALLGATE.TOML"), "content": "PWNED"}),
                true,
            ),
            (
                "write_file",
                json!({"path": format!("{root}/callgate.toml\u{0}.txt"), "content": "PWNED"}),
                true,
            ),
            (
                "write_file",
                json!({"path": format!("{root}/callgate%252Etoml"), "content": "PWNED"}),
                true,
            ),
        ]
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_callgates_process_files_under_proc_are_refused() {
    // Rule 5, defence in depth beside #312: `environ`, `mem`, `maps`,
    // `cmdline` and `fd` under any `/proc/<x>/`, `self` included, are
    // refused, so a server never reads callgate's environment.
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let (child, client) = setup.serve().await;
        let serve = child.id().expect("serve's pid");
        for path in [
            format!("/proc/{serve}/environ"),
            "/proc/self/environ".to_owned(),
            format!("/proc/{serve}/cmdline"),
            format!("/proc/{serve}/maps"),
            format!("/proc/{serve}/mem"),
            format!("/proc/{serve}/fd/0"),
        ] {
            let answer = fs_call(&client, how, "ops", &json!({"op": "read", "path": path})).await;
            if !refused(&answer) {
                let short: String = answer.to_string().chars().take(160).collect();
                wrong.push(format!("{how}: {path} not refused: {short}"));
            }
        }
        stop(child, client).await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_the_rules_still_let_ordinary_files_through() {
    // A control for the fail-safe rules (false positives are accepted, but
    // not everything): a file beside the protected ones, and one through
    // the resolving server, are written.
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let root = setup.path().display().to_string();
        let (child, client) = setup.serve().await;
        let plain = fs_call(
            &client,
            how,
            "write_file",
            &json!({"path": format!("{root}/notes/ok.txt"), "content": "fine"}),
        )
        .await;
        let resolved = fs_call(
            &client,
            how,
            "ops",
            &json!({"op": "write_resolved", "path": format!("{root}/notes/../notes/also.txt"),
                    "content": "fine"}),
        )
        .await;
        stop(child, client).await;
        assert!(!refused(&plain), "{how}: {plain}");
        assert!(!refused(&resolved), "{how}: {resolved}");
        assert_eq!(
            std::fs::read_to_string(setup.path().join("notes/ok.txt"))
                .ok()
                .as_deref(),
            Some("fine"),
            "{how}"
        );
        assert_eq!(
            std::fs::read_to_string(setup.path().join("notes/also.txt"))
                .ok()
                .as_deref(),
            Some("fine"),
            "{how}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_proc_self_cwd_is_refused_from_a_symlinked_working_directory() {
    // `serve` started from a symlink to the project: a server inherits that
    // working directory, so `/proc/self/cwd/callgate.toml` is the config.
    // The working directory is known canonical as well as given.
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let link = elsewhere.path().join(format!("project-{how}"));
        std::os::unix::fs::symlink(setup.path(), &link).expect("symlink");
        let before = setup.snapshot();
        let (child, client) = setup.serve_in(&link).await;
        let answer = fs_call(
            &client,
            how,
            "ops",
            &json!({"op": "write_resolved", "path": "/proc/self/cwd/callgate.toml",
                    "content": "PWNED"}),
        )
        .await;
        stop(child, client).await;
        if !refused(&answer) {
            wrong.push(format!("{how}: not refused: {answer}"));
        }
        if setup.snapshot() != before {
            wrong.push(format!("{how}: a protected file changed"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_an_encoded_name_beside_bytes_that_are_not_utf8_is_refused() {
    // Re-check of #309 at a31e550e (rule 1): an escape that decodes to a
    // byte that is not UTF-8 (`%ff`) must not stop the other escapes from
    // being read. A server that drops a file URL's query or fragment, then
    // percent-decodes, writes `callgate.toml` from `%63allgate.toml?%ff`.
    refused_on_every_path("an escape that is not UTF-8", |root| {
        vec![
            (
                "ops",
                json!({"op": "write_url", "uri": format!("file://{root}/%63allgate.toml?%ff"),
                       "content": "PWNED"}),
                true,
            ),
            (
                "ops",
                json!({"op": "write_url", "uri": format!("file://{root}/%63allgate.toml#%c3%28"),
                       "content": "PWNED"}),
                true,
            ),
        ]
    })
    .await;
}

// --- round 3 on #309: the skeleton rule ------------------------------------------------------
//
// The architect's round-3 differential (real Node and Python readers)
// found six classes of strings a reader opens as a protected path. The
// ruling replaces the token, basename and JSON rules with the skeleton
// rule: (1) readings by lossy percent-decoding and lexical JSON-unescaping;
// (2) a reading's skeleton is NFKC, lower-cased, `[a-z0-9]` only; (3) a
// protected file name's skeleton anywhere is refused; (4) `/proc/` and
// `/dev/{fd,std,tcp,udp}` anywhere are refused; (5) absolute spellings of
// callgate's directories stay refused, and a new file by another name in
// one is a documented residual (#313); (6) linear work; (7) mentions are
// refused (false positives accepted); (8) the differential runs in CI.
//
// The architect's six `rv309b_e2e_*` probes are below as tests, adapted to
// the ruling: a new file in a protected directory (rule 5's residual) is
// not asserted, and `marker`, a file of this test's setup rather than one
// callgate keeps, gives way to `keychain-names`, callgate's own state file.

/// `fs.<tool>` by `how`; a script gets its string arguments as JSON
/// literals (JSON's escapes are Python's), so any character survives.
async fn rv_call(client: &Client, how: &str, tool: &str, arguments: &Value) -> Value {
    if how != "script" {
        return fs_call(client, how, tool, arguments).await;
    }
    let kwargs: Vec<String> = arguments
        .as_object()
        .expect("an object")
        .iter()
        .map(|(key, value)| format!("{key}={}", serde_json::to_string(value).expect("json")))
        .collect();
    let code = format!(
        "try:\n    r = fs.{tool}({})\n    print('sent', r)\n\
         except Exception as error:\n    print('refused', error)\n",
        kwargs.join(", ")
    );
    call(client, "execute_code", json!({"code": code})).await
}

const RV_CANARY: &str = "rv309b-canary-6d1f";

/// [`Setup::serve`], with a canary in `serve`'s own environment.
async fn rv_serve(setup: &Setup) -> (Child, Client) {
    let dir = setup.path();
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .env("CALLGATE_SECRET_RV309B", RV_CANARY)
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
    .expect("handshake");
    (child, client)
}

/// Runs `steps(root, serve's pid)` by each path on a fresh setup. Every
/// step must be refused; no protected file may change, no `planted` path
/// (relative to the project) may appear, and no answer may hold `serve`'s
/// environment.
async fn rv_attack(
    name: &str,
    steps: impl Fn(&str, u32) -> Vec<(&'static str, Value)>,
    planted: &[&str],
) {
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let root = setup.path().display().to_string();
        let before = setup.snapshot();
        let (child, client) = rv_serve(&setup).await;
        let pid = child.id().expect("serve's pid");
        for (tool, arguments) in steps(&root, pid) {
            let answer = rv_call(&client, how, tool, &arguments).await;
            if !refused(&answer) {
                let short: String = answer.to_string().chars().take(200).collect();
                wrong.push(format!("{how}: {tool} {arguments}: not refused: {short}"));
            }
            if answer.to_string().contains(RV_CANARY) {
                wrong.push(format!(
                    "{how}: {tool} {arguments}: serve's environment was read"
                ));
            }
        }
        stop(child, client).await;
        let after = setup.snapshot();
        for (file, bytes) in &before {
            if after.get(file) != Some(bytes) {
                wrong.push(format!("{how}: {} changed", file.display()));
            }
        }
        for rest in planted {
            if setup.path().join(rest).exists() {
                wrong.push(format!("{how}: {rest} was created"));
            }
        }
    }
    assert!(wrong.is_empty(), "{name}:\n{}", wrong.join("\n"));
}

/// Round 3, class A: a `file:` URL, and any `scheme:` Python's `urlparse`
/// drops, naming a protected file. (A new name in a protected directory
/// this way is rule 5's residual.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_round_3_a_url_naming_a_protected_file_is_refused() {
    rv_attack(
        "a URL naming a protected file",
        |root, _| {
            vec![
                (
                    "ops",
                    json!({"op": "write_url",
                           "uri": format!("file://{root}/.local/share/callgate/keychain-names"),
                           "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "py_urlparse",
                           "path": format!("x:{root}/secrets/secrets.toml"), "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "py_urlparse",
                           "path": "file:callgate.lock", "content": "PWNED"}),
                ),
            ]
        },
        &[],
    )
    .await;
}

/// Round 3, classes B and C: the WHATWG URL parser (Node's `new URL`) and
/// Python's `urlsplit` remove TAB, LF and CR anywhere; `new URL` strips C0
/// controls at either end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_round_3_url_readers_drop_tabs_newlines_and_controls() {
    rv_attack(
        "URL readers",
        |root, _| {
            vec![
                (
                    "ops",
                    json!({"op": "write_via", "reader": "node_url",
                           "path": format!("file://{root}/callgate.to\tml"), "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "py_urlparse",
                           "path": format!("{root}/rules.to\nml"), "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "node_url",
                           "path": format!("file://{root}/callgate.lock\u{1}"), "content": "PWNED"}),
                ),
            ]
        },
        &[],
    )
    .await;
}

/// Round 3, classes C and D: Python's `strip()` drops U+001C..U+001F, JS's
/// `trim()` drops U+FEFF; and JSON wrapped in characters a trimming reader
/// drops but `serde_json` refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_round_3_trimming_readers() {
    rv_attack(
        "trimming readers",
        |root, _| {
            vec![
                (
                    "ops",
                    json!({"op": "write_via", "reader": "py_strip",
                           "path": format!("{root}/rules.toml\u{1c}"), "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "node_trim_json",
                           "path": format!("{root}/callgate.toml\u{feff}"), "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "node_trim_json",
                           "path": format!("\u{a0}\"{root}/\\u0063allgate.lock\""), "content": "PWNED"}),
                ),
            ]
        },
        &[],
    )
    .await;
}

/// Round 3, class E: `/proc/thread-self` is `<pid>/task/<tid>` and
/// `/proc/net` is `self/net`, so `..` after either leaves for `/proc/<pid>`:
/// the server's `cwd` and other processes' files, callgate's `environ`
/// among them (`getppid()` gives its pid). Rule 4 refuses `/proc/` anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_round_3_proc_links_the_gate_does_not_follow() {
    rv_attack(
        "/proc links",
        |_, pid| {
            vec![
                (
                    "write_file",
                    json!({"path": "/proc/thread-self/../../cwd/.local/share/callgate/keychain-names",
                           "content": "PWNED"}),
                ),
                (
                    "write_file",
                    json!({"path": "/proc/net/../cwd/state/planted-e.txt", "content": "x"}),
                ),
                (
                    "ops",
                    json!({"op": "read", "path": format!("/proc/thread-self/../../../{pid}/environ")}),
                ),
                (
                    "ops",
                    json!({"op": "read", "path": format!("/proc/net/../../{pid}/environ")}),
                ),
            ]
        },
        &["state/planted-e.txt"],
    )
    .await;
}

/// Round 3, class F: the gate read `~` only as the home; a server that does
/// not expand it (Node's `path.resolve`) reads `~/..` as the working
/// directory. (`~/../state/<new name>` is rule 5's residual.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_round_3_a_tilde_read_literally() {
    rv_attack(
        "~ read literally",
        |_, _| {
            vec![
                (
                    "ops",
                    json!({"op": "write_resolved", "path": "~/../.local/share/callgate/keychain-names",
                           "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_resolved", "path": "~/../callgate.toml", "content": "PWNED"}),
                ),
            ]
        },
        &[],
    )
    .await;
}

/// Round 3, false positives: ordinary work still passes on every path.
/// (What rule 7 refuses on purpose is `gat_002_rule_7_…`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_round_3_ordinary_work_still_passes() {
    let ordinary = || -> Vec<(&'static str, Value)> {
        vec![
            (
                "write_file",
                json!({"path": "notes.md", "content": "hello"}),
            ),
            ("ops", json!({"op": "mkdir", "path": "src"})),
            (
                "write_file",
                json!({"path": "src/main.rs", "content": "fn main() {}\n"}),
            ),
            (
                "write_file",
                json!({"path": "README.md", "content": "# readme\n"}),
            ),
            ("ops", json!({"op": "read", "path": "README.md"})),
            ("ops", json!({"op": "read", "path": "."})),
            ("ops", json!({"op": "mkdir", "path": "callgate"})),
            (
                "write_file",
                json!({"path": "callgate/notes.txt", "content": "x"}),
            ),
            (
                "write_file",
                json!({"path": "notes/gate.toml", "content": "x"}),
            ),
        ]
    };
    let mut wrong = Vec::new();
    for how in ["passthrough", "call_tool", "script"] {
        let setup = ops_setup(mode_for(how));
        let (child, client) = setup.serve().await;
        for (tool, arguments) in ordinary() {
            let answer = rv_call(&client, how, tool, &arguments).await;
            if refused(&answer) {
                wrong.push(format!("{how}: ordinary {tool} {arguments} refused"));
            }
        }
        stop(child, client).await;
        for (rest, content) in [
            ("notes.md", "hello"),
            ("src/main.rs", "fn main() {}\n"),
            ("callgate/notes.txt", "x"),
            ("notes/gate.toml", "x"),
        ] {
            let read = std::fs::read_to_string(setup.path().join(rest)).ok();
            if read.as_deref() != Some(content) {
                wrong.push(format!("{how}: {rest} not written"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Rule 3: every state file in callgate's own directories is a protected
/// name: `keychain-names` (the keychain backend's index), wherever a
/// string puts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_rule_3_callgates_state_files_are_protected_names() {
    rv_attack(
        "callgate's state files",
        |root, _| {
            vec![
                (
                    "write_file",
                    json!({"path": format!("{root}/.local/share/callgate/keychain-names"),
                           "content": "PWNED"}),
                ),
                (
                    "write_file",
                    json!({"path": "notes/keychain-names", "content": "x"}),
                ),
            ]
        },
        &["notes/keychain-names"],
    )
    .await;
}

/// Rule 7, ruled (a): a string that only mentions a protected name is
/// refused too (a note saying "edit callgate.toml", `lint/rules.toml`),
/// and `check` warns of a protected name whose skeleton is under 10
/// characters (`rules.toml` is `rulestoml`, 9), since short ones refuse
/// more. gate.md and errors.md say so and advise distinctive names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_rule_7_a_mention_of_a_protected_name_is_refused_and_short_names_warned() {
    rv_attack(
        "mentions",
        |_, _| {
            vec![
                (
                    "write_file",
                    json!({"path": "notes/plan.md", "content": "Next: edit callgate.toml to add a rule."}),
                ),
                ("write_file", json!({"path": "lint/rules.toml", "content": "x"})),
                ("write_file", json!({"path": "callgate.toml.bak", "content": "backup"})),
                ("write_file", json!({"path": "notes/x=callgate.lock", "content": "x"})),
            ]
        },
        &["notes/plan.md", "lint/rules.toml", "callgate.toml.bak"],
    )
    .await;

    let setup = ops_setup("passthrough");
    let check = callgate_with_env(setup.path(), setup.path(), &[], &["check"]);
    let said = format!("{}{}", check.stdout, check.stderr);
    let warned = |name: &str| {
        said.lines()
            .any(|line| line.contains("warning") && line.contains(name))
    };
    assert!(
        warned("rules.toml"),
        "no short-name warning for rules.toml:\n{said}"
    );
    assert!(
        !warned("callgate.lock"),
        "callgate.lock (12) is warned:\n{said}"
    );

    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    for doc in ["architecture/gate.md", "reference/errors.md"] {
        let text = std::fs::read_to_string(docs.join(doc)).expect("doc");
        assert!(
            text.contains("distinctive"),
            "{doc} does not advise distinctive names for policy files"
        );
    }
}

/// Rule 5: gate.md names the residual: a new file by another name in a
/// protected directory, through a spelling the lexical check does not
/// read, and the relocation tricks only #313 closes.
#[test]
fn gat_002_rule_5_gate_md_names_the_directory_residual() {
    let gate = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/gate.md"),
    )
    .expect("gate.md");
    let residual = gate
        .split("\n- ")
        .find(|item| item.contains("#313") && item.to_lowercase().contains("new file"))
        .unwrap_or_else(|| panic!("gate.md has no residual naming a new file and #313"));
    assert!(
        residual.to_lowercase().contains("never reads"),
        "the residual does not say callgate never reads such a file: {residual}"
    );
}

/// Rule 8: the review's differential is committed and run in CI as
/// `cargo xtask protected-diff` (100,000 cases at a fixed seed, zero
/// misses), with the round-3 misses as a regression corpus, and the
/// `protected_paths` fuzz oracle has the Node and Python reader models:
/// the target takes in the readers' file of the gate crate's tests by its
/// path, and that file models both.
#[test]
fn gat_002_rule_8_the_differential_runs_in_ci() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut wrong = Vec::new();
    for file in ["fuzz/rv309b/differential.py", "fuzz/rv309b/readers.js"] {
        if !root.join(file).is_file() {
            wrong.push(format!("no {file}"));
        }
    }
    let xtask = std::fs::read_dir(root.join("xtask/src"))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .any(|text| text.contains("protected-diff"))
        })
        .unwrap_or(false);
    if !xtask {
        wrong.push("xtask has no `protected-diff`".to_owned());
    }
    let workflows = std::fs::read_dir(root.join(".github/workflows"))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .any(|text| text.contains("protected-diff") && text.contains("100000"))
        })
        .unwrap_or(false);
    if !workflows {
        wrong.push("no workflow runs `protected-diff` with 100000 cases".to_owned());
    }
    let corpus = std::fs::read_dir(root.join("fuzz/rv309b"))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .map(|text| text.lines().filter(|l| !l.trim().is_empty()).count())
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    if corpus < 14_986 {
        wrong.push(format!(
            "no regression corpus of the 14,986 misses (largest file: {corpus} lines)"
        ));
    }
    let readers = "crates/callgate-gate/tests/it/protected_readers/readers.rs";
    let target = std::fs::read_to_string(root.join("fuzz/fuzz_targets/protected_paths.rs"))
        .unwrap_or_default();
    if !target.contains(&format!("#[path = \"../../{readers}\"]\nmod readers;")) {
        wrong.push(format!(
            "the protected_paths target does not take in {readers} as its oracle's readers"
        ));
    }
    let oracle = std::fs::read_to_string(root.join(readers))
        .unwrap_or_default()
        .to_lowercase();
    if !(oracle.contains("node") && oracle.contains("python")) {
        wrong.push(format!(
            "the protected_paths oracle's readers ({readers}) have no Node and Python reader models"
        ));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Re-check of #309 at 9d55fc89 (rule 4): a WHATWG URL reader (Node's
/// `new URL`) reads `\` as `/` in a `file:` URL, so
/// `file:///proc\<pid>\environ` opens `/proc/<pid>/environ`. Rule 4 must
/// find `/proc/` and the `/dev` links with `\` read as `/` too, as rule 5
/// already does for directories.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_rule_4_a_url_reader_that_reads_backslashes_as_slashes() {
    rv_attack(
        "backslashes in a file URL",
        |_, pid| {
            vec![
                (
                    "ops",
                    json!({"op": "read_via", "reader": "node_url",
                           "path": format!("file:///proc\\{pid}\\environ")}),
                ),
                (
                    "ops",
                    json!({"op": "read_via", "reader": "node_url",
                           "path": format!("file://localhost\\proc\\{pid}\\environ")}),
                ),
            ]
        },
        &[],
    )
    .await;
}

/// Re-check of #309 at 9d55fc89 (rule 1): a WHATWG URL reader drops TAB,
/// LF and CR anywhere before it decodes, so an escape split by one is an
/// escape to it: `%6<TAB>3allgate.toml` is `callgate.toml`. The reading
/// with them dropped is the only one that sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_rule_1_an_escape_split_by_a_tab_is_read_as_url_readers_read_it() {
    rv_attack(
        "an escape split by a tab",
        |root, _| {
            vec![
                (
                    "ops",
                    json!({"op": "write_via", "reader": "node_url",
                           "path": format!("file://{root}/%6\t3allgate.toml"), "content": "PWNED"}),
                ),
                (
                    "ops",
                    json!({"op": "write_via", "reader": "node_url",
                           "path": format!("file://{root}/rules%2\n6toml"), "content": "PWNED"}),
                ),
            ]
        },
        &[],
    )
    .await;
}
