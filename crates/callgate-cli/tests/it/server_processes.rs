//! CON-003 (#138): a downstream stdio server's processes end with callgate.
//! Each server starts in a process group of its own, and the whole group is
//! ended (SIGTERM, then SIGKILL after a short grace) when callgate is done
//! with it: in `doctor`, on a normal exit, a `--timeout` and Ctrl-C (exit
//! 130), and in `serve`, at shutdown.
//!
//! A wrapper server (`sh`, `npx`, `uvx`) is a shell script here that leaves a
//! `sleep <marker>` in the background; the marker is a number no other
//! process uses, so `pgrep -f "sleep <marker>"` finds only what the test
//! started.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::json;

use crate::support::callgate_with_env;

/// A marker for `sleep` that no other process uses.
fn marker(n: u32) -> String {
    format!("{}", 3_100_000 + std::process::id() * 10 + n)
}

/// The pids of processes whose command line holds `pattern`, after they
/// had `within` to go; then any left are killed, so a failure leaves none.
fn left_after(pattern: &str, within: Duration) -> Vec<String> {
    let deadline = Instant::now() + within;
    loop {
        let out = std::process::Command::new("pgrep")
            .args(["-f", pattern])
            .output()
            .expect("pgrep");
        let pids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if pids.is_empty() || Instant::now() > deadline {
            for pid in &pids {
                let _ = std::process::Command::new("kill")
                    .args(["-9", pid])
                    .status();
            }
            return pids;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits until a process whose command line holds `pattern` runs, at most
/// 30 s, and fails the test if none does: a signal sent before then would
/// test nothing (#157: no fixed sleep stands in for a server's start).
fn wait_running(pattern: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let found = std::process::Command::new("pgrep")
            .args(["-f", pattern])
            .status()
            .expect("pgrep");
        if found.success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "no process with `{pattern}` within 30 s"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn executable(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A shell wrapper that leaves `sleep <marker>` behind and then becomes
/// `exec <rest>`.
fn wrapper(path: &Path, marker: &str, rest: &str) {
    executable(
        path,
        &format!("#!/bin/sh\nsleep {marker} < /dev/null > /dev/null 2>&1 &\nexec {rest}\n"),
    );
}

/// A testkit stdio server behind a wrapper: a real MCP server that answers.
fn answering_wrapper(dir: &Path, marker: &str) -> (StdioMock, std::path::PathBuf) {
    let (mock, command) = svc();
    let path = dir.join("wrapper.sh");
    wrapper(&path, marker, &command);
    (mock, path)
}

/// The testkit server `svc`'s scenario: its tool `ping` answers `pong`.
fn svc_scenario() -> Scenario {
    Scenario::from_json(
        &json!({"name": "svc",
                "tools": [{"name": "ping", "description": "Answers pong.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"ping": {"text": "pong"}}})
        .to_string(),
    )
    .expect("svc")
}

/// The testkit server `svc` (its tool `ping` answers `pong`) and its
/// command line, quoted for `sh`.
fn svc() -> (StdioMock, String) {
    let mock = StdioMock::new(&svc_scenario());
    let quoted: Vec<String> = std::iter::once(mock.program().display().to_string())
        .chain(mock.args().iter().cloned())
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect();
    (mock, quoted.join(" "))
}

/// The config, and the lock that pins `svc`'s tool (CON-004). When `svc`
/// runs behind a wrapper, the test kit cannot find its scenario in the
/// config's `args`, so it is given; a server the config runs directly is
/// found as usual.
fn config(dir: &Path, mode: &str, servers: &str) {
    let scenario = svc_scenario();
    let wrapped: &[(&str, &dyn callgate_testkit::home::Listing)] = if servers.contains("--scenario")
    {
        &[]
    } else {
        &[("svc", &scenario)]
    };
    callgate_testkit::home::write_config_with(
        &dir.join("callgate.toml"),
        &format!(
            "version = 1\n\n[expose]\nmode = \"{mode}\"\n\n[journal]\nstore = {:?}\n\n{servers}\n[[rule]]\nid = \"all\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n",
            format!("sqlite:{}", dir.join("journal.db").display())
        ),
        wrapped,
    );
}

#[test]
fn con_003_a_wrapper_servers_children_end_with_doctor() {
    // Normal exit: the wrapper's server answers, doctor passes its check.
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let answering = marker(1);
    let (_mock, path) = answering_wrapper(project.path(), &answering);
    config(
        project.path(),
        "code",
        &format!("[server.svc]\ncommand = {:?}\n", path.display().to_string()),
    );
    let run = callgate_with_env(
        project.path(),
        home.path(),
        &[],
        &["doctor", "--json", "--timeout", "5s"],
    );
    let left_normal = left_after(&format!("sleep {answering}"), Duration::from_secs(3));

    // `--timeout`: the wrapper's server never answers.
    let silent = marker(2);
    let mute = project.path().join("mute.sh");
    wrapper(&mute, &silent, "cat > /dev/null");
    config(
        project.path(),
        "code",
        &format!("[server.svc]\ncommand = {:?}\n", mute.display().to_string()),
    );
    let timed_out = callgate_with_env(
        project.path(),
        home.path(),
        &[],
        &["doctor", "--json", "--timeout", "1s"],
    );
    let left_timeout = left_after(&format!("sleep {silent}"), Duration::from_secs(3));

    assert!(
        run.stdout.contains("\"servers\""),
        "doctor did not run: {}",
        run.stderr
    );
    assert_eq!(timed_out.code, Some(1), "{}", timed_out.stderr);
    assert!(
        left_normal.is_empty(),
        "left after doctor exited: {left_normal:?}"
    );
    assert!(
        left_timeout.is_empty(),
        "left after doctor's --timeout: {left_timeout:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_wrapper_servers_children_end_with_serve() {
    // serve starts the wrapped server for a call, then shuts down when its
    // client closes stdin: nothing of the server is left.
    let project = tempfile::tempdir().expect("project");
    let mark = marker(3);
    let (_mock, path) = answering_wrapper(project.path(), &mark);
    config(
        project.path(),
        "passthrough",
        &format!("[server.svc]\ncommand = {:?}\n", path.display().to_string()),
    );
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.path())
        .env("TMPDIR", project.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    let answer = client
        .call_tool(rmcp::model::CallToolRequestParams::new("svc__ping"))
        .await
        .expect("svc__ping");
    assert_ne!(answer.is_error, Some(true), "{answer:?}");
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("serve exits when its client leaves")
        .expect("wait");
    let left = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    assert!(status.success(), "serve: {status}");
    assert!(left.is_empty(), "left after serve shut down: {left:?}");
}

#[test]
fn con_003_ctrl_c_to_doctor_ends_a_server_that_ignores_it() {
    // A server that ignores SIGINT, SIGTERM and end of input, and never
    // answers. Ctrl-C reaches doctor's process group, as a terminal sends
    // it: doctor exits 130 and ends the server's group (with SIGKILL after
    // the grace, since SIGTERM is ignored).
    use std::os::unix::process::CommandExt as _;
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let mark = marker(4);
    let stubborn = project.path().join("stubborn.sh");
    executable(
        &stubborn,
        &format!(
            "#!/bin/sh\ntrap '' INT TERM\nsleep {mark} < /dev/null > /dev/null 2>&1 &\nwhile :; do sleep 1; done\n"
        ),
    );
    config(
        project.path(),
        "code",
        &format!(
            "[server.svc]\ncommand = {:?}\n",
            stubborn.display().to_string()
        ),
    );
    let mut doctor = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["doctor", "--timeout", "30s"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("doctor");
    let group = doctor.id();
    // The server has started once its `sleep` is there.
    wait_running(&format!("sleep {mark}"));
    let _ = std::process::Command::new("kill")
        .args(["-INT", "--", &format!("-{group}")])
        .status();
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = doctor.try_wait().expect("wait") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = doctor.kill();
            let _ = doctor.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let left_sleep = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    let left_server = left_after(&stubborn.display().to_string(), Duration::from_secs(1));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(130),
        "doctor did not exit 130 on Ctrl-C: {status:?}"
    );
    assert!(
        left_server.is_empty(),
        "the server is still running: {left_server:?}"
    );
    assert!(
        left_sleep.is_empty(),
        "the server's child is still running: {left_sleep:?}"
    );
}

/// The absolute path of `program` on this process's PATH.
fn on_path(program: &str) -> std::path::PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("no `{program}` on PATH ({})", path.to_string_lossy()))
}

/// Sends `signal` (`-TERM`, `-INT`) to the process `pid`.
fn signal(pid: u32, signal: &str) {
    let _ = std::process::Command::new("kill")
        .args([signal, &pid.to_string()])
        .status();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_sigterm_to_serve_stdio_ends_its_servers() {
    // SIGTERM stops `serve --stdio` as its client leaving does, while the
    // client still holds stdin open: serve exits 0, nothing of the server
    // is left, and the journal holds the call.
    //
    // The server's background child ignores SIGTERM (#140's design
    // review), so only serve's own stop, which sends SIGKILL after the
    // grace, ends it: a serve that skipped `service.stop()` on a signal and
    // left the groups to `Drop` would leave it running, since `Drop`'s
    // SIGKILL thread dies with the process. The journal check catches a
    // serve that exits without flushing.
    let project = tempfile::tempdir().expect("project");
    let mark = marker(5);
    let (_mock, command) = svc();
    let path = project.path().join("stubborn.sh");
    executable(
        &path,
        &format!(
            "#!/bin/sh\ntrap '' TERM\nsleep {mark} < /dev/null > /dev/null 2>&1 &\ntrap - TERM\nexec {command}\n"
        ),
    );
    config(
        project.path(),
        "passthrough",
        &format!("[server.svc]\ncommand = {:?}\n", path.display().to_string()),
    );
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.path())
        .env("TMPDIR", project.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    let answer = client
        .call_tool(rmcp::model::CallToolRequestParams::new("svc__ping"))
        .await
        .expect("svc__ping");
    assert_ne!(answer.is_error, Some(true), "{answer:?}");
    signal(child.id().expect("pid"), "-TERM");
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .map(|waited| waited.expect("wait"));
    drop(client);
    let left = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "serve did not stop cleanly on SIGTERM: {status:?}"
    );
    assert!(left.is_empty(), "left after serve's SIGTERM: {left:?}");

    // The call is in the journal: serve flushed it before it exited.
    let home = tempfile::tempdir().expect("home");
    let listed = callgate_with_env(
        project.path(),
        home.path(),
        &[],
        &["runs", "list", "--json"],
    );
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let runs: serde_json::Value = serde_json::from_str(&listed.stdout).expect("runs list --json");
    let ids: Vec<&str> = runs["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert_eq!(
        ids.len(),
        1,
        "the journal does not hold the one call's run: {runs}"
    );
    let shown = callgate_with_env(
        project.path(),
        home.path(),
        &[],
        &["runs", "show", ids[0], "--json"],
    );
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let run: serde_json::Value = serde_json::from_str(&shown.stdout).expect("runs show --json");
    assert_eq!(run["calls"][0]["tool"], "svc.ping", "{run}");
    assert_eq!(
        run["calls"][0]["result"]["status"], "ok",
        "the call's result is not journaled: {run}"
    );
}

#[test]
fn con_003_sigterm_to_doctor_json_is_an_interrupted_error() {
    // SIGTERM to `doctor --json` while a wrapper's server hangs in its
    // start: exit 143, the DX-001 error document with `interrupted`, and
    // nothing of the server left.
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let mark = marker(6);
    let mute = project.path().join("mute.sh");
    // Reads its input and never answers, with its stdout still open.
    wrapper(&mute, &mark, "sh -c 'while read -r line; do :; done'");
    config(
        project.path(),
        "code",
        &format!("[server.svc]\ncommand = {:?}\n", mute.display().to_string()),
    );
    let doctor = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["doctor", "--json", "--timeout", "30s"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("doctor");
    // The server has started once its `sleep` is there.
    wait_running(&format!("sleep {mark}"));
    signal(doctor.id(), "-TERM");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(doctor.wait_with_output());
    });
    let output = rx.recv_timeout(Duration::from_secs(15));
    let left = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    let output = output.expect("doctor exits on SIGTERM").expect("wait");
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert_eq!(output.status.code(), Some(143), "{document}");
    assert_eq!(document["error"]["code"], "interrupted", "{document}");
    assert!(document["error"]["message"].is_string(), "{document}");
    assert!(document.get("checks").is_none(), "{document}");
    assert!(left.is_empty(), "left after doctor's SIGTERM: {left:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_serve_logs_what_its_servers_write_as_they_exit() {
    // Four servers that log their own shutdown: once its input closes, each
    // writes 15 long lines on its stderr (under the 4 KiB cut, the
    // 100-a-second limit and a pipe's 64 KiB buffer) and exits, well within
    // the grace. serve logs every line before it exits. Found on #140:
    // shutdown ended before the servers' stderr was read to its end.
    let project = tempfile::tempdir().expect("project");
    let (_mock, command) = svc();
    let long = "x".repeat(4000);
    let names = ["svc1", "svc2", "svc3", "svc4"];
    let mut servers = String::new();
    for name in names {
        let path = project.path().join(format!("{name}.sh"));
        executable(
            &path,
            &format!(
                "#!/bin/sh\n{command}\ni=1\nwhile [ \"$i\" -le 15 ]; do\n  printf '{name} goodbye {long} %s\\n' \"$i\" >&2\n  i=$((i + 1))\ndone\n"
            ),
        );
        servers.push_str(&format!(
            "[server.{name}]\ncommand = {:?}\n\n",
            path.display().to_string()
        ));
    }
    // Each runs `svc` behind a script: the lock pins its tool under each name.
    let scenario = svc_scenario();
    let listings: Vec<(&str, &dyn callgate_testkit::home::Listing)> =
        names.iter().map(|name| (*name, &scenario as _)).collect();
    callgate_testkit::home::write_config_with(
        &project.path().join("callgate.toml"),
        &format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n{servers}[[rule]]\nid = \"all\"\ntools = [{}]\nverdict = \"allow\"\n",
            format!("sqlite:{}", project.path().join("journal.db").display()),
            names
                .iter()
                .map(|n| format!("\"{n}.ping\""))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        &listings,
    );
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio", "--log-level", "debug"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.path())
        .env("TMPDIR", project.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let mut stderr = child.stderr.take().expect("stderr");
    let logs = tokio::spawn(async move {
        let mut text = String::new();
        let _ = tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut text).await;
        text
    });
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    for name in names {
        let answer = client
            .call_tool(rmcp::model::CallToolRequestParams::new(format!(
                "{name}__ping"
            )))
            .await
            .expect("ping");
        assert_ne!(answer.is_error, Some(true), "{name}: {answer:?}");
    }
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("serve exits when its client leaves")
        .expect("wait");
    let logs = tokio::time::timeout(Duration::from_secs(30), logs)
        .await
        .expect("serve's stderr closes")
        .expect("stderr reader");
    assert!(status.success(), "serve: {status}\n{logs}");
    let missing: Vec<String> = names
        .iter()
        .flat_map(|name| (1..=15).map(move |n| format!("{name} {n}")))
        .filter(|line| {
            let (name, n) = line.split_once(' ').expect("name and number");
            !logs.contains(&format!("{name} goodbye {long} {n}"))
        })
        .collect();
    assert!(
        missing.is_empty(),
        "lines servers wrote as they exited were not logged: {missing:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_serve_exits_when_a_process_outside_the_group_holds_a_servers_stderr() {
    // A server whose child leaves the group and keeps the server's stderr
    // open: the stderr drain never reaches end of file, and serve still
    // exits, after its bounded wait, not never (#140). The testkit's
    // `outside-group` starts `sleep <mark>` in a group of its own with the
    // server's stderr, so the test needs nothing from the machine but
    // `sleep`, found on PATH here and named by its absolute path.
    let project = tempfile::tempdir().expect("project");
    let mark = marker(7);
    let (_mock, command) = svc();
    let helper = callgate_testkit::outside_group::outside_group_path();
    let sleep = on_path("sleep");
    let escape = format!("'{}' '{}' {mark}", helper.display(), sleep.display());
    let path = project.path().join("escapes.sh");
    executable(&path, &format!("#!/bin/sh\n{escape}\nexec {command}\n"));
    config(
        project.path(),
        "passthrough",
        &format!("[server.svc]\ncommand = {:?}\n", path.display().to_string()),
    );
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio", "--log-level", "debug"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.path())
        .env("TMPDIR", project.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    let answer = client
        .call_tool(rmcp::model::CallToolRequestParams::new("svc__ping"))
        .await
        .expect("svc__ping");
    assert_ne!(answer.is_error, Some(true), "{answer:?}");
    let started = Instant::now();
    drop(client);
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await;
    let took = started.elapsed();
    // The escaped process is outside what callgate can end; clean it up.
    let escaped = left_after(&format!("sleep {mark}"), Duration::ZERO);
    assert!(
        !escaped.is_empty(),
        "the process outside the group was not running when serve exited: the server \
         started `{escape}`"
    );
    let status = status
        .expect("serve exits though a process outside the group holds the stderr pipe")
        .expect("wait");
    assert!(status.success(), "serve: {status}");
    assert!(
        took < Duration::from_secs(10),
        "serve took {took:?} to exit"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_sigterm_answers_a_call_in_flight() {
    // #140's design review, G2: on SIGTERM, serve stops taking calls but
    // lets the ones in flight finish (rmcp's 2 s drain) before it stops
    // the servers. A 1 s call, SIGTERM 0.3 s into it: the client gets its
    // answer, and serve exits 0. Dropping the session at once would leave
    // the call unanswered.
    let project = tempfile::tempdir().expect("project");
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc",
            "tools": [{"name": "ping", "description": "Answers.",
                       "inputSchema": {"type": "object"}}],
            "responses": {"ping": {"sequence": [
                {"text": "pong"},
                {"delayed": {"delay_ms": 1000, "then": {"text": "rested"}}}
            ]}}})
            .to_string(),
        )
        .expect("svc"),
    );
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    config(
        project.path(),
        "passthrough",
        &format!(
            "[server.svc]\ncommand = {:?}\nargs = [{}]\n",
            mock.program().display().to_string(),
            args.join(", ")
        ),
    );
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.path())
        .env("TMPDIR", project.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = rmcp::serve_client_with_lifecycle(
        (),
        transport,
        callgate_testkit::Revision::V2026_07_28.lifecycle(),
    )
    .await
    .expect("handshake");
    let warm = client
        .call_tool(rmcp::model::CallToolRequestParams::new("svc__ping"))
        .await
        .expect("warm call");
    assert_ne!(warm.is_error, Some(true), "{warm:?}");
    let peer = client.peer().clone();
    let in_flight = tokio::spawn(async move {
        peer.call_tool(rmcp::model::CallToolRequestParams::new("svc__ping"))
            .await
    });
    // The call is in flight once the server has it (#157: not after a
    // fixed time).
    let deadline = Instant::now() + Duration::from_secs(30);
    while mock
        .requests()
        .iter()
        .filter(|request| request.method == "tools/call")
        .count()
        < 2
    {
        assert!(
            Instant::now() < deadline,
            "the second call did not reach the server within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let began = Instant::now();
    signal(child.id().expect("pid"), "-TERM");
    let answer = tokio::time::timeout(Duration::from_secs(15), in_flight)
        .await
        .expect("the in-flight call settles")
        .expect("join");
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .map(|waited| waited.expect("wait"));
    let took = began.elapsed();
    let shown = format!("{answer:?}");
    assert!(
        shown.contains("rested"),
        "the in-flight call got no answer: {shown}"
    );
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "serve did not exit 0 after SIGTERM: {status:?} ({took:?})"
    );
    drop(client);
}

#[test]
fn con_003_ctrl_c_to_tools_list_ends_a_server_that_ignores_it() {
    // As for doctor: `callgate tools list` starts the servers, so Ctrl-C to
    // its process group (a terminal's) makes it end a server that ignores
    // SIGINT, SIGTERM and end of input, and exit 130; with `--json`, SIGTERM
    // makes it exit 143 with the `interrupted` error document.
    use std::os::unix::process::CommandExt as _;
    for (json, signal_name, status) in [(false, "-INT", 130), (true, "-TERM", 143)] {
        let project = tempfile::tempdir().expect("project");
        let home = tempfile::tempdir().expect("home");
        let mark = marker(if json { 9 } else { 8 });
        let stubborn = project.path().join("stubborn.sh");
        executable(
            &stubborn,
            &format!(
                "#!/bin/sh\ntrap '' INT TERM\nsleep {mark} < /dev/null > /dev/null 2>&1 &\nwhile :; do sleep 1; done\n"
            ),
        );
        config(
            project.path(),
            "code",
            &format!(
                "[server.svc]\ncommand = {:?}\n",
                stubborn.display().to_string()
            ),
        );
        let mut args = vec!["tools", "list"];
        if json {
            args.push("--json");
        }
        let tools = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(&args)
            .current_dir(project.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("TMPDIR", home.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("tools");
        let group = tools.id();
        // The server has started once its `sleep` is there; without it, the
        // test would prove nothing.
        let deadline = Instant::now() + Duration::from_secs(10);
        let started = loop {
            let found = std::process::Command::new("pgrep")
                .args(["-f", &format!("sleep {mark}")])
                .status()
                .expect("pgrep");
            if found.success() {
                break true;
            }
            if Instant::now() > deadline {
                break false;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        if !started {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", "--", &format!("-{group}")])
                .status();
            panic!("the server did not start within 10 s");
        }
        let _ = std::process::Command::new("kill")
            .args([signal_name, "--", &format!("-{group}")])
            .status();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(tools.wait_with_output());
        });
        let output = rx.recv_timeout(Duration::from_secs(15));
        let left_sleep = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
        let left_server = left_after(&stubborn.display().to_string(), Duration::from_secs(1));
        let output = output.expect("tools exits on the signal").expect("wait");
        assert_eq!(output.status.code(), Some(status), "tools {signal_name}");
        if json {
            let document: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("one JSON document");
            assert_eq!(document["error"]["code"], "interrupted", "{document}");
            assert!(document.get("tools").is_none(), "{document}");
        }
        assert!(
            left_server.is_empty(),
            "the server is still running: {left_server:?}"
        );
        assert!(
            left_sleep.is_empty(),
            "the server's child is still running: {left_sleep:?}"
        );
    }
}

#[test]
fn con_003_a_signal_while_tools_stops_its_servers_prints_no_second_document() {
    // `tools list --json` has its result and is stopping a server that
    // ignores SIGTERM (so the stop takes the grace); the result is printed
    // once the servers are stopped (#161 review). SIGTERM then: the server's
    // group is still ended, the exit is 143, and stdout holds the one
    // document, with no `interrupted` document instead of it or after it.
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let mark = marker(10);
    let (mock, command) = svc();
    let lingering = project.path().join("lingering.sh");
    executable(
        &lingering,
        &format!(
            "#!/bin/sh\ntrap '' TERM\nsleep {mark} < /dev/null > /dev/null 2>&1 &\n{command}\nwhile :; do sleep 1; done\n"
        ),
    );
    config(
        project.path(),
        "code",
        &format!(
            "[server.svc]\ncommand = {:?}\n",
            lingering.display().to_string()
        ),
    );
    let mut tools = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["tools", "list", "--json"])
        .current_dir(project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("tools");
    let mut stdout = tools.stdout.take().expect("stdout");
    // The stop has begun once it closed the server's input and the mock
    // ended (not after a fixed time, #157). The script lingers, so the stop
    // now waits out the grace.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let pids = mock.pids();
        let running = pids.iter().any(|pid| {
            std::process::Command::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .is_ok_and(|status| status.success())
        });
        if !pids.is_empty() && !running {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the stop did not begin within 30 s"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    signal(tools.id(), "-TERM");
    let mut all = String::new();
    std::io::Read::read_to_string(&mut stdout, &mut all).expect("stdout");
    let status = tools.wait().expect("wait");
    let left = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    let mut lines = all.lines();
    let first = lines.next().unwrap_or_default();
    let rest: Vec<&str> = lines.collect();
    let document: serde_json::Value = serde_json::from_str(first).expect("one JSON document");
    assert_eq!(document["tools"][0]["name"], "svc.ping", "{document}");
    assert!(
        rest.is_empty(),
        "a second document after the first: {rest:?}"
    );
    assert_eq!(status.code(), Some(143), "{status:?}");
    assert!(left.is_empty(), "left after tools' SIGTERM: {left:?}");
}

#[test]
fn con_003_a_member_the_count_cannot_see_still_gets_the_final_sigkill() {
    // #152 (the architect's ruling, "hidden member"): the stop counts a
    // group's live members, and the count only shortens a wait; the final
    // SIGKILL is always sent. With the count forced to 0 by the test hook
    // `CALLGATE_TEST_GROUP_MEMBERS=0` (builds with test hooks), a member that
    // ignores SIGTERM, which the count no longer sees, is still ended.
    let project = tempfile::tempdir().expect("project");
    let home = tempfile::tempdir().expect("home");
    let mark = marker(11);
    let (_mock, command) = svc();
    let hidden = project.path().join("hidden.sh");
    executable(
        &hidden,
        &format!(
            "#!/bin/sh\n(trap '' TERM; exec sleep {mark} < /dev/null > /dev/null 2>&1) &\nexec {command}\n"
        ),
    );
    config(
        project.path(),
        "code",
        &format!(
            "[server.svc]\ncommand = {:?}\n",
            hidden.display().to_string()
        ),
    );
    let run = callgate_with_env(
        project.path(),
        home.path(),
        &[("CALLGATE_TEST_GROUP_MEMBERS", "0")],
        &["tools", "list", "--json"],
    );
    let left = left_after(&format!("sleep {mark}"), Duration::from_secs(3));
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(
        left.is_empty(),
        "a member the count did not see outlived the stop: {left:?}"
    );
}
