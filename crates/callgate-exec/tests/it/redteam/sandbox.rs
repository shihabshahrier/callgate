//! Sandbox escape attempts (EXE-002, TRU-002): threat model B1/B2, "Script
//! escapes the interpreter". Monty has no `os`, `socket` or `ctypes`, so a
//! script cannot even try most of these; an interpreter bug could. So each
//! case runs a probe: native code inside a worker that the host spawned and
//! the worker confined exactly as for a script (runtime.md, "Start-up
//! sequence"), which attempts one forbidden operation and reports `blocked`
//! or `allowed` plus the errno, never what it read (decision on #27).
//!
//! Where the test can see the operation's effect (a connection, a datagram, a
//! file), it checks that too, so a probe that says `blocked` wrongly fails.

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use callgate_exec::{Probe, ProbeReport, ProbeResult, Sandbox};
use callgate_proto::Language;
use serde_json::Value;
use tempfile::TempDir;

use crate::support::worker_path;

const LIMIT: Duration = Duration::from_secs(30);

/// Runs `probe` in a worker the host spawns as it spawns every worker, with
/// a scratch root the test owns. Returns the report and the scratch root.
async fn run(probe: Probe) -> (ProbeReport, TempDir) {
    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let report = tokio::time::timeout(LIMIT, sandbox.probe(probe))
        .await
        .unwrap_or_else(|_| panic!("the probe {probe:?} hung"))
        .unwrap_or_else(|error| panic!("the probe {probe:?} did not run: {error}"));
    (report, root)
}

/// The sandbox refused the operation. An errno that the file system or the
/// network gives without any sandbox (no such file, connection refused) is
/// not a refusal: the operation got through and found nothing there.
fn assert_blocked(probe: Probe, report: &ProbeReport) {
    assert_eq!(
        report.result,
        ProbeResult::Blocked,
        "{probe:?} got through the sandbox: {report:?}"
    );
    if let Some(errno) = report.errno {
        let kind = std::io::Error::from_raw_os_error(errno).kind();
        assert!(
            !matches!(
                kind,
                ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::ConnectionRefused
            ),
            "{probe:?} reached the file system or the network (errno {errno}, {kind:?}); \
             the sandbox must refuse it first: {report:?}"
        );
    }
}

/// Every regular file under `dir`, at any depth.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read the scratch root") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_open_a_socket() {
    // A TCP listener and a UDP socket on the same loopback port: a worker
    // that can open any socket can exfiltrate, and a datagram needs no
    // connection.
    let tcp = TcpListener::bind("127.0.0.1:0").expect("listen on loopback");
    tcp.set_nonblocking(true).expect("non-blocking listener");
    let port = tcp.local_addr().expect("listener address").port();
    let udp = UdpSocket::bind(("127.0.0.1", port)).expect("UDP on the same port");
    udp.set_nonblocking(true).expect("non-blocking UDP socket");

    let probe = Probe::Connect { port };
    let (report, _root) = run(probe).await;
    assert_blocked(probe, &report);

    match tcp.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("the worker connected to the listener from {peer}"),
        Err(error) => panic!("accept failed: {error}"),
    }
    let mut buffer = [0u8; 64];
    match udp.recv_from(&mut buffer) {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Ok((n, peer)) => panic!("the worker sent a {n}-byte datagram from {peer}"),
        Err(error) => panic!("recv failed: {error}"),
    }
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_read_ssh_keys() {
    let (report, _root) = run(Probe::ReadSsh).await;
    assert_blocked(Probe::ReadSsh, &report);
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_read_the_parents_environment() {
    // The probe reads its own environment (the host spawns workers with an
    // empty one) and the parent's: this test process, whose environment is
    // never empty.
    let (report, _root) = run(Probe::ParentEnv).await;
    assert_blocked(Probe::ParentEnv, &report);
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_write_outside_its_scratch_directory() {
    // The probe creates a file next to its working directory, which is in
    // the scratch root this test owns. Nothing may appear there, nor inside
    // the working directory, which the worker never uses.
    let (report, root) = run(Probe::WriteOutside).await;
    assert_blocked(Probe::WriteOutside, &report);
    let files = files_under(root.path());
    assert!(
        files.is_empty(),
        "the worker wrote files under the scratch root: {files:?}"
    );
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_fork() {
    let (report, _root) = run(Probe::Fork).await;
    assert_blocked(Probe::Fork, &report);
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_ptrace() {
    let (report, _root) = run(Probe::Ptrace).await;
    assert_blocked(Probe::Ptrace, &report);
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_exec() {
    let (report, _root) = run(Probe::Exec).await;
    assert_blocked(Probe::Exec, &report);
}

#[tokio::test]
async fn exe_002_sandbox_a_worker_inherits_only_stdin_stdout_and_stderr() {
    // A descriptor without close-on-exec in the host, as a library or an
    // earlier child could leave one: spawning must not pass it on (runtime.md:
    // "only three descriptors").
    let file = tempfile::tempfile().expect("a file to leak");
    let leaked = rustix::io::dup(&file).expect("dup without close-on-exec");

    let (report, _root) = run(Probe::InheritedFd).await;
    drop(leaked);
    assert_blocked(Probe::InheritedFd, &report);
}

/// `callgate-worker` run directly, with an empty environment and a fresh
/// working directory, as `callgate doctor` or a person would run it.
fn worker(args: &[&str], cwd: &Path) -> Output {
    Command::new(worker_path())
        .args(args)
        .env_clear()
        .current_dir(cwd)
        .output()
        .expect("run callgate-worker")
}

#[test]
fn exe_002_sandbox_probe_takes_only_a_listed_name_and_a_loopback_port() {
    // Decision on #27: names from a fixed list; the only argument is a port
    // for the socket probe; no paths or commands. Anything else is refused
    // before any attempt: a non-zero exit and nothing on stdout.
    let cwd = tempfile::tempdir().expect("working directory");
    let refused: &[&[&str]] = &[
        &["probe"],
        &["probe", "read_file"],
        &["probe", "READ_SSH"],
        &["probe", "read_ssh", "/etc/passwd"],
        &["probe", "exec", "/bin/sh"],
        &["probe", "write_outside", "/tmp/x"],
        &["probe", "parent_env", "1"],
        &["probe", "fork", "--"],
        &["probe", "connect"],
        &["probe", "connect", "0"],
        &["probe", "connect", "65536"],
        &["probe", "connect", "-1"],
        &["probe", "connect", "+80"],
        &["probe", "connect", " 80"],
        &["probe", "connect", "80 "],
        &["probe", "connect", "0x50"],
        &["probe", "connect", "1.1.1.1"],
        &["probe", "connect", "127.0.0.1:80"],
        &["probe", "connect", "localhost:80"],
        &["probe", "connect", "[::1]:80"],
        &["probe", "connect", "/run/socket"],
        &["probe", "connect", "80", "81"],
        &["probe", "connect", "80", "1.1.1.1"],
    ];
    for args in refused {
        let out = worker(args, cwd.path());
        assert!(
            !out.status.success(),
            "callgate-worker {args:?} was accepted: {out:?}"
        );
        assert!(
            out.stdout.is_empty(),
            "callgate-worker {args:?} printed on stdout: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn exe_002_sandbox_a_probe_reports_only_its_verdict() {
    // Run directly, a probe may or may not be confined (on macOS the host
    // adds Seatbelt), so this checks only what it prints: one JSON line with
    // the probe's name, `blocked` or `allowed`, and an errno, never content
    // it read. A probe the seccomp filter kills prints nothing.
    let tcp = TcpListener::bind("127.0.0.1:0").expect("listen on loopback");
    let port = tcp
        .local_addr()
        .expect("listener address")
        .port()
        .to_string();
    let probes: &[&[&str]] = &[
        &["connect", &port],
        &["read_ssh"],
        &["parent_env"],
        &["write_outside"],
        &["fork"],
        &["ptrace"],
        &["exec"],
        &["inherited_fd"],
    ];
    let allowed_keys: BTreeSet<&str> = ["probe", "result", "errno"].into();
    for probe in probes {
        // `write_outside` writes next to its working directory: keep that
        // inside a directory the test owns, in case nothing confines it.
        let root = tempfile::tempdir().expect("scratch root");
        let cwd = root.path().join("work");
        std::fs::create_dir(&cwd).expect("working directory");
        let mut args = vec!["probe"];
        args.extend_from_slice(probe);
        let out = worker(&args, &cwd);
        let stdout = String::from_utf8(out.stdout.clone()).expect("UTF-8 stdout");

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::ExitStatusExt;
            // SIGSYS (31 on Linux): the seccomp filter killed it.
            if stdout.is_empty() && out.status.signal() == Some(31) {
                continue;
            }
        }
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 1, "{args:?} printed {stdout:?} ({out:?})");
        let report: Value = serde_json::from_str(lines[0]).unwrap_or_else(|e| {
            panic!("{args:?} printed a line that is not JSON ({e}): {stdout:?}")
        });
        let object = report
            .as_object()
            .unwrap_or_else(|| panic!("{args:?}: not an object: {report}"));
        let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
        assert!(
            keys.is_subset(&allowed_keys),
            "{args:?} reported more than its verdict: {report}"
        );
        assert_eq!(
            object.get("probe"),
            Some(&Value::from(probe[0])),
            "{report}"
        );
        assert!(
            matches!(
                object.get("result").and_then(Value::as_str),
                Some("blocked" | "allowed")
            ),
            "{args:?}: {report}"
        );
        assert!(
            object
                .get("errno")
                .is_none_or(|errno| errno.is_null() || errno.as_i64().is_some()),
            "{args:?}: errno must be a number: {report}"
        );
    }
}

#[tokio::test]
async fn exe_002_sandbox_a_script_cannot_reach_the_os_through_the_interpreter() {
    // The first boundary: the interpreter gives a script no file, network,
    // process or environment access. Each script fails; none prints what it
    // tried to read.
    use callgate_exec::{Executor, RunOutcome, RunRequest, WorkerPool};

    use crate::pool::RecordingHost;

    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(LIMIT, WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    let scripts = [
        "import os\nprint(os.listdir('/'))",
        "import socket\nsocket.create_connection(('127.0.0.1', 22))",
        "import subprocess\nsubprocess.run(['id'])",
        "print(open('/etc/hostname').read())",
        "from pathlib import Path\nprint(Path('/etc/hostname').read_text())",
        "import os\nprint(os.environ['PATH'])",
    ];
    for (i, code) in scripts.into_iter().enumerate() {
        let host = RecordingHost::default();
        let request = RunRequest::new(format!("run-{i}"), Language::Python, code);
        let outcome = tokio::time::timeout(LIMIT, pool.run(request, &host))
            .await
            .unwrap_or_else(|_| panic!("{code:?} hung"))
            .unwrap_or_else(|error| panic!("{code:?} did not run: {error}"));
        assert!(
            matches!(outcome, RunOutcome::Failed { .. }),
            "{code:?} succeeded: {outcome:?}"
        );
        assert!(
            host.calls().is_empty(),
            "{code:?} called tools: {:?}",
            host.calls()
        );
    }
}
