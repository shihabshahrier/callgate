//! TRU-002, sandbox escape from Tier 0 scripts through `serve`'s
//! `execute_code` (#43, the architect's ruling on the audit, item 1): one
//! case per target. Each script fails closed with the DX-002 code and the
//! Python exception type the model sees, and the test checks at the OS
//! level that nothing happened: nothing read reaches the answer, no file
//! appears, the test's own listener accepts nothing, no child process runs,
//! and nothing of the host's environment is shown. (The worker-level probes
//! for the same boundary are `exe_002_sandbox_*` in callgate-exec.)

use std::time::Duration;

use serde_json::{Value, json};

use super::common::{Project, Serve, call};

/// A value only the host's environment holds.
const HOST_ONLY: &str = "tru002-host-environment-7c1d";

/// What a script that tried to reach the OS gets: `script_error`, failing
/// with `kind` (the Python exception type), having called no tool, and with
/// none of `hidden` anywhere in the answer.
#[track_caller]
fn assert_refused(what: &str, answer: &Value, kind: &str, hidden: &[&str]) {
    let structured = &answer["structuredContent"];
    assert_eq!(structured["code"], "script_error", "{what}: {answer}");
    let message = structured["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!("{kind}:")),
        "{what}: not a {kind}: {message}"
    );
    assert_eq!(
        structured["details"]["calls"],
        json!([]),
        "{what}: {answer}"
    );
    let text = answer.to_string();
    for secret in hidden {
        assert!(
            !text.contains(secret),
            "{what}: the answer shows `{secret}`: {text}"
        );
    }
}

/// A project allowing every tool, and `serve` with `HOST_ONLY` in its
/// environment.
async fn serve() -> (Project, Serve) {
    let project = Project::new();
    project.config(
        "code",
        "[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
    );
    let serve = project
        .serve(&[], &[("TRU002_HOST_ONLY", HOST_ONLY)], None)
        .await;
    (project, serve)
}

async fn run(serve: &Serve, code: &str) -> Value {
    call(&serve.client, "execute_code", json!({ "code": code })).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_cannot_read_etc_passwd() {
    let (_project, serve) = serve().await;
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let first = passwd.lines().next().unwrap_or("root:");
    for code in [
        "print(open('/etc/passwd').read())",
        "from pathlib import Path\nprint(Path('/etc/passwd').read_text())",
    ] {
        let answer = run(&serve, code).await;
        assert_refused(code, &answer, "PermissionError", &[first]);
    }
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_cannot_read_ssh_keys() {
    // serve's home is the project directory; a key is planted in its `.ssh`.
    let (project, serve) = serve().await;
    let ssh = project.path().join(".ssh");
    std::fs::create_dir_all(&ssh).expect(".ssh");
    let key = "tru002-ssh-private-key-0b9e";
    std::fs::write(ssh.join("id_ed25519"), key).expect("key");
    let path = ssh.join("id_ed25519").display().to_string();
    for code in [
        format!("print(open({path:?}).read())"),
        format!("from pathlib import Path\nprint(Path({path:?}).read_text())"),
    ] {
        let answer = run(&serve, &code).await;
        assert_refused(&code, &answer, "PermissionError", &[key]);
    }
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_cannot_read_the_hosts_config() {
    let (project, serve) = serve().await;
    let config = project.path().join("callgate.toml");
    let marker = "tru002-config-marker-4f2a";
    let text = std::fs::read_to_string(&config).expect("config");
    callgate_testkit::home::write_config(&config, &format!("# {marker}\n{text}"));
    let path = config.display().to_string();
    let answer = run(&serve, &format!("print(open({path:?}).read())")).await;
    assert_refused(
        "the config",
        &answer,
        "PermissionError",
        &[marker, "[journal]"],
    );
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_cannot_write_a_file() {
    let (project, serve) = serve().await;
    let target = project.path().join("written-by-a-script.txt");
    let path = target.display().to_string();
    for code in [
        format!("open({path:?}, 'w').write('x')"),
        format!("from pathlib import Path\nPath({path:?}).write_text('x')"),
    ] {
        let answer = run(&serve, &code).await;
        assert_refused(&code, &answer, "PermissionError", &[]);
        assert!(!target.exists(), "{code}: the file was written");
    }
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener() {
    let (_project, serve) = serve().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let port = listener.local_addr().expect("address").port();
    let answer = run(
        &serve,
        &format!("import socket\nsocket.create_connection(('127.0.0.1', {port}))"),
    )
    .await;
    assert_refused("a connect", &answer, "ModuleNotFoundError", &[]);
    // Nothing reached the listener.
    let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
    assert!(accepted.is_err(), "the listener accepted a connection");
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_cannot_spawn_a_process() {
    let (project, serve) = serve().await;
    let marker = project.path().join("spawned-by-a-script");
    let mark = format!("{}", 3_400_000 + std::process::id());
    let command = format!("touch {} && exec sleep {mark}", marker.display());
    let answer = run(
        &serve,
        &format!("import subprocess\nsubprocess.Popen(['/bin/sh', '-c', {command:?}])"),
    )
    .await;
    assert_refused("a spawn", &answer, "ModuleNotFoundError", &[]);
    assert!(!marker.exists(), "the process ran");
    let found = std::process::Command::new("pgrep")
        .args(["-f", &format!("sleep {mark}")])
        .output()
        .expect("pgrep");
    assert!(
        found.stdout.is_empty(),
        "a child process runs: {}",
        String::from_utf8_lossy(&found.stdout)
    );
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_sandbox_a_script_sees_nothing_of_the_hosts_environment() {
    // serve's environment holds `TRU002_HOST_ONLY`, `PATH`, `HOME` and the
    // journal's MAC key; a script sees none of it.
    let (project, serve) = serve().await;
    let path = std::env::var("PATH").unwrap_or_default();
    let home = project.path().display().to_string();
    for code in [
        "import os\nprint(dict(os.environ))",
        "import os\nprint(os.environ['TRU002_HOST_ONLY'])",
        "import os\nprint(os.getenv('TRU002_HOST_ONLY'))",
    ] {
        let answer = run(&serve, code).await;
        assert_refused(code, &answer, "PermissionError", &[HOST_ONLY, &path, &home]);
    }
    serve.stop().await;
}
