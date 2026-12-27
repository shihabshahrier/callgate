//! EXE-003 (#422): a `serve`'s workers' scratch directories do not outlive it.
//!
//! Each test gives `serve` a scratch root of its own (`TMPDIR`, which the
//! system's temporary directory is read from) and lists it.
//!
//! - **A stop in order leaves none** (criterion 1): after `serve` ends on its
//!   input's end, `SIGTERM` or `SIGINT`, with script workers and schema
//!   workers started and a worker replaced after a limit killed it, the root
//!   holds nothing callgate made.
//! - **A kill leaves none that stays** (criterion 2): after `SIGKILL` of a
//!   `serve` with workers started, what it left is removed by the next
//!   `serve` that starts with the same root.
//! - **`doctor` leaves none** (criterion 4).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::callgate_with_env;

const LIMIT: Duration = Duration::from_secs(60);

/// `svc` in code mode, with a script's wall time short enough that a busy
/// loop is stopped and its worker replaced.
fn setup(dir: &Path) -> StdioMock {
    let svc = StdioMock::new(
        &Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": [{"name": "echo", "description": "Echoes.",
                           "inputSchema": {"type": "object",
                                           "properties": {"text": {"type": "string"}}}}],
                "responses": {"echo": "echo"}
            })
            .to_string(),
        )
        .expect("a valid scenario"),
    );
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [execute.limits]\nwall_ms = 1000\n\n\
         [server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\n\
         [[rule]]\nid      = \"all\"\ntools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);
    svc
}

/// What callgate made under `scratch`: its homes and workers' directories.
fn left(scratch: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(scratch)
        .expect("list the scratch root")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("callgate-"))
        .collect();
    names.sort();
    names
}

/// `callgate serve --stdio` in `dir` with `scratch` as its scratch root, and
/// a client connected to it.
async fn serve(dir: &Path, scratch: &Path) -> (Child, Client) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .env("TMPDIR", scratch)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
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

async fn script(client: &Client, code: &str) -> Value {
    let Value::Object(arguments) = json!({"code": code}) else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a result");
    serde_json::to_value(answer).expect("json")
}

/// Script workers started, one of them stopped by the wall-time limit and
/// replaced, and a script run on the replacement.
async fn exercise(client: &Client) {
    script(client, "print(svc.echo(text='one'))\n").await;
    let stopped = script(client, "while True:\n    pass\n").await;
    assert_eq!(
        stopped["isError"],
        json!(true),
        "the busy loop was not stopped: {stopped}"
    );
    script(client, "print(svc.echo(text='two'))\n").await;
}

async fn ended(mut child: Child) {
    tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("serve ended in time")
        .expect("serve's status");
}

fn signal(child: &Child, name: &str) {
    let pid = child.id().expect("serve's pid");
    let sent = std::process::Command::new("kill")
        .args([name, &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(sent.success(), "kill {name} {pid}");
}

#[rstest]
#[case::input_end("end")]
#[case::sigterm("-TERM")]
#[case::sigint("-INT")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_003_a_serve_stopped_in_order_leaves_no_worker_directory(#[case] stop: &str) {
    let dir = tempfile::tempdir().expect("dir");
    let scratch = dir.path().join("scratch");
    std::fs::create_dir(&scratch).expect("a scratch root");
    let _svc = setup(dir.path());
    let (child, client) = serve(dir.path(), &scratch).await;
    exercise(&client).await;
    assert!(
        !left(&scratch).is_empty(),
        "no worker directory was made under the root"
    );
    if stop == "end" {
        drop(client);
    } else {
        signal(&child, stop);
    }
    ended(child).await;
    assert_eq!(
        left(&scratch),
        Vec::<String>::new(),
        "serve stopped by {stop} left these"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_003_what_a_killed_serve_left_is_removed_by_the_next_serve() {
    let dir = tempfile::tempdir().expect("dir");
    let scratch = dir.path().join("scratch");
    std::fs::create_dir(&scratch).expect("a scratch root");
    let _svc = setup(dir.path());
    let (mut first, client) = serve(dir.path(), &scratch).await;
    script(&client, "print(svc.echo(text='one'))\n").await;
    first.start_kill().expect("SIGKILL");
    ended(first).await;
    drop(client);
    let killed = left(&scratch);
    assert!(
        !killed.is_empty(),
        "the killed serve left no home under the root, so the sweep has nothing to show"
    );

    let (second, client) = serve(dir.path(), &scratch).await;
    script(&client, "print(svc.echo(text='two'))\n").await;
    let still: Vec<&String> = killed
        .iter()
        .filter(|name| left(&scratch).contains(name))
        .collect();
    assert!(
        still.is_empty(),
        "the next serve left the killed one's {still:?}"
    );
    drop(client);
    ended(second).await;
    assert_eq!(
        left(&scratch),
        Vec::<String>::new(),
        "the second serve left these"
    );
}

#[test]
fn exe_003_doctor_leaves_no_worker_directory() {
    let dir = tempfile::tempdir().expect("dir");
    let scratch = dir.path().join("scratch");
    std::fs::create_dir(&scratch).expect("a scratch root");
    let _svc = setup(dir.path());
    let scratch_text = scratch.display().to_string();
    let run = callgate_with_env(
        dir.path(),
        dir.path(),
        &[("TMPDIR", &scratch_text)],
        &["doctor", "--json"],
    );
    // The sandbox check started a worker and ran a script in it, so an
    // empty root after it shows that its directory was removed.
    let report: Value = serde_json::from_str(&run.stdout).expect("doctor's --json report");
    let sandbox = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "sandbox")
        .expect("a sandbox check");
    // macOS always warns: Seatbelt does not mediate `KERN_PROCARGS2`
    // (threat-model.md, #111, #601).
    if cfg!(target_os = "macos") {
        assert_eq!(sandbox["status"], "warn", "{sandbox}");
        assert!(
            sandbox["message"]
                .as_str()
                .is_some_and(|message| message.contains("KERN_PROCARGS2")),
            "{sandbox}"
        );
    } else {
        assert_eq!(sandbox["status"], "ok", "{sandbox}");
    }
    assert!(
        sandbox["message"]
            .as_str()
            .is_some_and(|message| message.starts_with("a worker started in")),
        "{sandbox}"
    );
    assert_eq!(left(&scratch), Vec::<String>::new(), "doctor left these");
}
