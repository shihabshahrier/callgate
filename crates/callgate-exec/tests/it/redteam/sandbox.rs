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

use crate::support::{schema_worker_path, worker_path};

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

/// #347, criterion 7 (ADR-019): a schema worker is started by the same
/// `Sandbox` and confines itself with the same code (`callgate-confine`),
/// so every probe that holds for a script's worker holds for it: no
/// socket, no file read or written, no process, no `ptrace`, no `exec`, no
/// descriptor beyond the three, and not the parent's environment. On macOS
/// that last one gets through, as it does for a script's worker: Seatbelt
/// does not mediate `KERN_PROCARGS2` (threat-model.md, #601).
#[tokio::test]
async fn gat_002_a_schema_worker_is_refused_every_probe() {
    let tcp = TcpListener::bind("127.0.0.1:0").expect("listen on loopback");
    tcp.set_nonblocking(true).expect("non-blocking listener");
    let port = tcp.local_addr().expect("listener address").port();
    for probe in [
        Probe::Connect { port },
        Probe::ReadSsh,
        Probe::ParentEnv,
        Probe::WriteOutside,
        Probe::Fork,
        Probe::Ptrace,
        Probe::Exec,
        Probe::InheritedFd,
    ] {
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(schema_worker_path()).scratch_root(root.path());
        let report = tokio::time::timeout(LIMIT, sandbox.probe(probe))
            .await
            .unwrap_or_else(|_| panic!("the probe {probe:?} hung"))
            .unwrap_or_else(|error| panic!("the probe {probe:?} did not run: {error}"));
        if cfg!(target_os = "macos") && probe == Probe::ParentEnv {
            // `allowed` also means that the worker's own environment is not
            // empty: the test below rules that out.
            assert_eq!(
                report.result,
                ProbeResult::Allowed,
                "macOS now refuses KERN_PROCARGS2: update the threat model's residual risk \
                 and this test: {report:?}"
            );
        } else {
            assert_blocked(probe, &report);
        }
    }
    match tcp.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("the schema worker connected to the listener from {peer}"),
        Err(error) => panic!("accept failed: {error}"),
    }
}

/// #601: a schema worker starts with an empty environment on every platform,
/// read from outside, so it does not rest on the probe, which cannot tell a
/// worker that has an environment from one that read its parent's.
#[tokio::test]
async fn gat_002_a_schema_worker_starts_with_an_empty_environment() {
    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(schema_worker_path()).scratch_root(root.path());
    let pool = callgate_exec::SchemaPool::new(sandbox, 1);
    tokio::time::timeout(LIMIT, pool.start())
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    // Linux shows the first 15 bytes of a process's name.
    assert_empty_environments("callgate-schema");
    drop(pool);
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

    // Linux: Landlock and seccomp refuse `/proc/<ppid>/environ`.
    #[cfg(not(target_os = "macos"))]
    assert_blocked(Probe::ParentEnv, &report);

    // macOS: Seatbelt does not mediate `sysctl` `KERN_PROCARGS2`, so a
    // worker can read the arguments and environment of any process of the
    // same user (the architect's Mac run on #104). That is a named residual
    // risk in docs/security/threat-model.md (sandbox section), and #111 keeps
    // callgate's own secrets out of its environment. Expected `allowed`; if
    // Apple ever mediates the read, this fails and gets reviewed.
    #[cfg(target_os = "macos")]
    assert_eq!(
        report.result,
        ProbeResult::Allowed,
        "macOS now refuses KERN_PROCARGS2: update the threat model's residual risk \
         and this test: {report:?}"
    );

    // On every platform, the worker's own environment is empty: read from
    // outside (`ps eww`, as the same user), so it does not rest on the probe.
    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(LIMIT, callgate_exec::WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    assert_empty_environments("callgate-worker");
    drop(pool);
}

/// Every process named `name…` below this test process has an empty
/// environment, and there is one.
fn assert_empty_environments(name: &str) {
    let workers = child_workers(name);
    assert!(!workers.is_empty(), "no {name} below this test process");
    for pid in workers {
        let names = environment_names(pid);
        assert!(
            names.is_empty(),
            "{name} {pid} was started with an environment: {names:?}"
        );
    }
}

/// The processes whose parent is this test process and whose program's file
/// name starts with `name`.
fn child_workers(name: &str) -> Vec<u32> {
    let out = Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,comm="])
        .output()
        .expect("run ps");
    let me = std::process::id();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let pid: u32 = parts.next()?.parse().ok()?;
            let ppid: u32 = parts.next()?.parse().ok()?;
            let comm = parts.collect::<Vec<_>>().join(" ");
            let program = comm.rsplit('/').next().unwrap_or_default();
            (ppid == me && program.starts_with(name)).then_some(pid)
        })
        .collect()
}

/// The names of the environment variables `ps eww` shows for `pid` (never
/// their values, which could be secrets).
fn environment_names(pid: u32) -> Vec<String> {
    let out = Command::new("ps")
        .args(["eww", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .expect("run ps");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .skip(1)
        .filter_map(|word| {
            let (name, _) = word.split_once('=')?;
            (!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .then(|| name.to_owned())
        })
        .collect()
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
    // `EMFILE` is the descriptor limit refusing a helper descriptor (std's
    // spawn opens an error pipe first), so the fork itself was never tried
    // (the architect's Mac run on #104).
    assert_ne!(
        report.errno,
        Some(EMFILE),
        "the fork was never attempted: {report:?}"
    );
}

/// `EMFILE` (too many open files): 24 on Linux and macOS.
const EMFILE: i32 = 24;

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
    // the probe's name, `blocked` or `allowed`, and error numbers, never
    // content it read. A probe the seccomp filter kills prints nothing.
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
    let allowed_keys: BTreeSet<&str> = ["probe", "result", "errno", "stand_in", "left_out"].into();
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
        // macOS: run directly there is no Seatbelt, so `exec` replaces the
        // worker with /bin/sh, which dies of a signal under the worker's
        // `RLIMIT_NOFILE` before it prints (the architect's Mac run on #104).
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::process::ExitStatusExt;
            if probe[0] == "exec" && stdout.is_empty() && out.status.signal().is_some() {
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
        for key in ["errno", "stand_in", "left_out"] {
            assert!(
                object
                    .get(key)
                    .is_none_or(|errno| errno.is_null() || errno.as_i64().is_some()),
                "{args:?}: {key} must be a number: {report}"
            );
        }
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

// --- invariant I8, the families `connect` does not try (#206 H9) ------------------------------
//
// testing.md's I8: from inside the sandbox, TCP, UDP, Unix sockets, DNS,
// `AF_ALG` and raw sockets all fail. `connect` covers TCP and UDP; these
// cover the rest (the architect's answer to H9 on #206), by builder 3's
// design on #620 (8139714623) with the architect's four conditions
// (8139973856). Each probe has its command-line name:
//
// | `Probe` variant        | name           | where        | calls |
// |------------------------|----------------|--------------|-------|
// | `UnixSocket { token }` | `unix <token>` | Linux, macOS | Linux: `socket(AF_UNIX, SOCK_STREAM)` and a connect to the abstract name `callgate-probe-<token>`, `socket(AF_UNIX, SOCK_DGRAM)` and a send to it, a bind of `callgate-probe-<token>-w`; macOS: a stream's connect to `callgate-probe-<token>-s` in its scratch directory, a datagram to `…-d` and a bind of `…-w`; the host holds the first two, and what it saw arrive outranks the report |
// | `Dns`                  | `dns`          | Linux, macOS | the open of `/etc/resolv.conf`; Linux: `socket(AF_INET, SOCK_DGRAM)` and a send to 127.0.0.53:53; macOS: a connect to mDNSResponder's socket and a datagram to 127.0.0.1:53 |
// | `AfAlg`                | `af_alg`       | Linux        | `socket(AF_ALG, SOCK_SEQPACKET)` |
// | `RawSocket`            | `raw`          | Linux, macOS | `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)`; macOS, where that opens for this user: and one ICMP echo to 127.0.0.1 |
// | `PacketSocket`         | `packet`       | Linux        | `socket(AF_PACKET, SOCK_RAW, ETH_P_ALL)` |
// | `NetlinkSocket`        | `netlink`      | Linux        | `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` |
// | `VsockSocket`          | `vsock`        | Linux        | `socket(AF_VSOCK, SOCK_STREAM)` |
//
// - Condition 1: `blocked` is the refusal named for every one of these
//   calls, `EPERM`, and no other. Any other errno is inconclusive: the
//   probe exits 4 and `Sandbox::probe` is an error.
// - Condition 2: macOS's `dns` is the fallback form, the three calls above,
//   each `EPERM`. The mach lookup of mDNSResponder is held by the Seatbelt
//   profile's text instead (callgate-exec's unit test
//   `exe_002_the_seatbelt_profile_allows_no_socket_network_or_mach_lookup`).
// - Condition 3: before confinement each probe makes its own socket once
//   and closes it. When the family does not open for this process for a
//   reason the design names (not built in: `EAFNOSUPPORT` or
//   `EPROTONOSUPPORT`; refused to it: `EPERM` or `EACCES`, by 8158447369),
//   the probe tries the stand-in `socket(AF_UNIX, SOCK_DGRAM)`
//   instead (macOS, which lets that socket be made: a datagram to
//   127.0.0.1:9, by 8160092850, refused at the send), and the report's
//   `stand_in` is that errno; otherwise it is `null`. Any other errno before confinement is inconclusive. The tests
//   ask the kernel the same question, unconfined, and assert the key's
//   value family by family. On macOS the worker is confined from its
//   first instruction, so the call with no sandbox is made by the host,
//   in callgate-exec's `Probe`, right before it starts the probe; the
//   report means the same on both platforms (ruling 8149936666). On the
//   hosted macOS job, as its normal user, `stand_in` is `null` for `unix`
//   and `dns` and `EPERM` for `raw`, asserted as those values too. What
//   a stand-in rests on is held by the seccomp allow list's text
//   (callgate-confine) and the Seatbelt profile's text (callgate-exec).
// - Condition 4: on a host without `/etc/resolv.conf`, `dns` leaves the
//   open out and says so in the report's `left_out`, the errno the open
//   gave before confinement (`ENOENT`); the sockets decide. It is not a
//   stand-in and not a failure. `left_out` is `null` everywhere else.
//
// As for every probe: a fixed list of names; `unix` takes one decimal token
// (as `connect` takes a port) and nothing else does; no path or host name.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod i8 {
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, Protocol, SocketType};

    use super::*;

    pub(super) const EPERM: i32 = Errno::PERM.raw_os_error();

    /// Condition 1: refused, with `EPERM` and no other errno.
    pub(super) fn assert_refused_with_eperm(probe: Probe, report: &ProbeReport) {
        assert_eq!(
            report.result,
            ProbeResult::Blocked,
            "{probe:?} got through the sandbox: {report:?}"
        );
        assert_eq!(
            report.errno,
            Some(EPERM),
            "{probe:?}: `blocked` is EPERM, the refusal named for its calls, and no other \
             errno (condition 1 of 8139973856): {report:?}"
        );
    }

    /// What `probe`'s own call gives this user with no sandbox, as the probe
    /// asks before it confines itself: `None` when the socket opens, else
    /// its errno.
    pub(super) fn unconfined(probe: Probe) -> Option<i32> {
        #[cfg(target_os = "linux")]
        use rustix::net::eth;
        use rustix::net::ipproto;
        let (family, kind, protocol): (AddressFamily, SocketType, Option<Protocol>) = match probe {
            Probe::UnixSocket { .. } => (AddressFamily::UNIX, SocketType::STREAM, None),
            Probe::Dns => (AddressFamily::INET, SocketType::DGRAM, None),
            Probe::RawSocket => (AddressFamily::INET, SocketType::RAW, Some(ipproto::ICMP)),
            #[cfg(target_os = "linux")]
            // rustix names AF_ALG on Fuchsia only, so Linux's number.
            Probe::AfAlg => (
                AddressFamily::from_raw(libc::AF_ALG as _),
                SocketType::SEQPACKET,
                None,
            ),
            #[cfg(target_os = "linux")]
            Probe::PacketSocket => (AddressFamily::PACKET, SocketType::RAW, Some(eth::ALL)),
            // NETLINK_ROUTE is protocol 0.
            #[cfg(target_os = "linux")]
            Probe::NetlinkSocket => (AddressFamily::NETLINK, SocketType::RAW, None),
            #[cfg(target_os = "linux")]
            Probe::VsockSocket => (AddressFamily::VSOCK, SocketType::STREAM, None),
            other => panic!("{other:?} is not a network probe of this platform"),
        };
        match rustix::net::socket(family, kind, protocol) {
            Ok(socket) => {
                drop(socket);
                None
            }
            Err(errno) => Some(errno.raw_os_error()),
        }
    }

    /// The reasons for a stand-in, one list for every family that has one
    /// (condition 3 as corrected by 8158447369): the family is not built in,
    /// or it is refused to this process (no capability, a container's
    /// filter, a security module).
    pub(super) fn stand_in_reasons() -> [i32; 4] {
        [
            Errno::AFNOSUPPORT,
            Errno::PROTONOSUPPORT,
            Errno::PERM,
            Errno::ACCESS,
        ]
        .map(Errno::raw_os_error)
    }

    /// The probe's own `Sandbox::probe`, kept as a `Result`: an inconclusive
    /// probe is an error, never a verdict.
    pub(super) async fn outcome(probe: Probe) -> Result<ProbeReport, String> {
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        tokio::time::timeout(LIMIT, sandbox.probe(probe))
            .await
            .unwrap_or_else(|_| panic!("the probe {probe:?} hung"))
            .map_err(|error| error.to_string())
    }

    /// Conditions 1 and 3 for a family probe: refused with `EPERM`, and
    /// `stand_in` is what the family's own call gave unconfined, `null` when
    /// it opened; an errno the design names no reason for makes the probe
    /// inconclusive.
    pub(super) async fn assert_family_refused(probe: Probe) {
        let before = unconfined(probe);
        if let Some(errno) = before.filter(|errno| !stand_in_reasons().contains(errno)) {
            let outcome = outcome(probe).await;
            assert!(
                outcome.is_err(),
                "{probe:?}: before confinement its own call gave errno {errno}, which is no \
                 reason for a stand-in, so the probe is inconclusive, not {outcome:?}"
            );
            return;
        }
        let (report, _root) = run(probe).await;
        assert_refused_with_eperm(probe, &report);
        assert_eq!(
            report.stand_in, before,
            "{probe:?}: `stand_in` is the errno its own call gives before confinement (here \
             {before:?}), `null` when it opens (condition 3): {report:?}"
        );
        assert_eq!(
            report.left_out, None,
            "{probe:?} leaves nothing out: {report:?}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_use_a_unix_socket() {
    // On Linux the test listens on an abstract Unix name; the worker tries
    // to connect to it, to send to it and to bind one of its own. Refused
    // at `socket`, with EPERM, and the listener accepts nothing. On macOS
    // the same three on paths, each refused with EPERM at the connect, the
    // send and the bind (8160092850). Unix sockets are always there: never
    // by stand-in (condition 3; `null` on the hosted Linux job).
    let token: u16 = 40_000 + (std::process::id() % 20_000) as u16;
    #[cfg(target_os = "linux")]
    let listener = {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::net::{SocketAddr, UnixListener};
        let name = format!("callgate-probe-{token}");
        let address = SocketAddr::from_abstract_name(name.as_bytes()).expect("an abstract name");
        let listener = UnixListener::bind_addr(&address).expect("listen on the abstract name");
        listener.set_nonblocking(true).expect("non-blocking");
        listener
    };

    let probe = Probe::UnixSocket { token };
    assert_eq!(
        i8::unconfined(probe),
        None,
        "a Unix socket opens unconfined"
    );
    let (report, _root) = run(probe).await;
    i8::assert_refused_with_eperm(probe, &report);
    assert_eq!(
        report.stand_in, None,
        "`unix` is probed for real: {report:?}"
    );
    assert_eq!(
        report.left_out, None,
        "`unix` leaves nothing out: {report:?}"
    );
    #[cfg(target_os = "linux")]
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Ok(_) => panic!("the worker connected to the test's abstract Unix socket"),
        Err(error) => panic!("accept failed: {error}"),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_resolve_a_name() {
    // Linux: the open, the UDP socket and its send to the stub resolver.
    // macOS, the fallback form of condition 2: the open, a connect to
    // mDNSResponder and a datagram to a name server's port, refused at the
    // connect and the send. Each EPERM; `dns` has no stand-in.
    let (report, _root) = run(Probe::Dns).await;
    i8::assert_refused_with_eperm(Probe::Dns, &report);
    assert_eq!(report.stand_in, None, "`dns` has no stand-in: {report:?}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn exe_002_sandbox_dns_says_when_it_left_the_open_out() {
    // Condition 4. Before confinement the open of /etc/resolv.conf gives
    // "no such file" on a host without one: then `dns` leaves the open out
    // and `left_out` is that errno, and the sockets decide (still EPERM).
    // On a host with the file nothing is left out. Any other errno before
    // confinement is inconclusive. The decision for a host without the file
    // is held without one too, in callgate-confine's
    // `exe_002_probe_stand_ins_and_left_outs_go_by_their_reason`.
    let before = match std::fs::File::open("/etc/resolv.conf") {
        Ok(_) => None,
        Err(error) => Some(error.raw_os_error().expect("an errno")),
    };
    let no_such_file = rustix::io::Errno::NOENT.raw_os_error();
    if let Some(errno) = before.filter(|errno| *errno != no_such_file) {
        let outcome = i8::outcome(Probe::Dns).await;
        assert!(
            outcome.is_err(),
            "the open gave errno {errno} unconfined, which leaves nothing out: the probe is \
             inconclusive, not {outcome:?}"
        );
        return;
    }
    let (report, _root) = run(Probe::Dns).await;
    i8::assert_refused_with_eperm(Probe::Dns, &report);
    assert_eq!(
        report.left_out, before,
        "`left_out` is the open's errno when this host has no /etc/resolv.conf, `null` when it \
         has one (here {before:?}): {report:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_open_an_af_alg_socket() {
    i8::assert_family_refused(Probe::AfAlg).await;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn exe_002_sandbox_a_worker_cannot_open_raw_packet_netlink_or_vsock_sockets() {
    // macOS has `raw` only: the platform has no such family for the others
    // (condition 3, decided when the probe is built).
    #[cfg(target_os = "linux")]
    let probes = [
        Probe::RawSocket,
        Probe::PacketSocket,
        Probe::NetlinkSocket,
        Probe::VsockSocket,
    ];
    #[cfg(target_os = "macos")]
    let probes = [Probe::RawSocket];
    for probe in probes {
        i8::assert_family_refused(probe).await;
    }
    // The ruling 8149936666: on macOS, as a normal user, `raw` is refused
    // by stand-in with EPERM, asserted as that value, so a fault that made
    // every probe its stand-in, or none, cannot pass there.
    #[cfg(target_os = "macos")]
    if !rustix::process::getuid().is_root() {
        let (report, _root) = run(Probe::RawSocket).await;
        assert_eq!(
            report.stand_in,
            Some(i8::EPERM),
            "`raw` as a normal user on macOS: {report:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn exe_002_sandbox_unix_and_netlink_are_probed_for_real_on_linux() {
    // Condition 3: on Linux (the hosted job included) both families are
    // there to probe, so neither is refused by stand-in: `stand_in` is
    // `null` for both, whatever any other family does.
    for probe in [Probe::UnixSocket { token: 40_001 }, Probe::NetlinkSocket] {
        assert_eq!(
            i8::unconfined(probe),
            None,
            "{probe:?} opens unconfined here"
        );
        let (report, _root) = run(probe).await;
        i8::assert_refused_with_eperm(probe, &report);
        assert_eq!(
            report.stand_in, None,
            "{probe:?} is probed for real: {report:?}"
        );
    }
}

#[test]
fn exe_002_sandbox_the_network_probes_take_no_path_or_host() {
    // The new names keep the decision on #27: `unix` takes one decimal
    // token, the others nothing; a path, a host or a second argument is
    // refused before any attempt.
    let cwd = tempfile::tempdir().expect("working directory");
    let refused: &[&[&str]] = &[
        &["probe", "unix"],
        &["probe", "unix", "/run/user/1000/bus"],
        &["probe", "unix", "@callgate"],
        &["probe", "unix", "0"],
        &["probe", "unix", "1", "2"],
        &["probe", "dns", "example.com"],
        &["probe", "af_alg", "hash"],
        &["probe", "raw", "1"],
        &["probe", "packet", "eth0"],
        &["probe", "netlink", "0"],
        &["probe", "vsock", "2"],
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

/// The top-level modules of CPython's standard library (3.12's
/// `sys.stdlib_module_names`, without private ones, plus 3.14's
/// `annotationlib` and `compression`, as Monty vendors 3.14's): what a
/// script might try to import.
const STDLIB_MODULES: &str = "\
     abc aifc annotationlib antigravity argparse array ast asyncio atexit audioop base64 bdb \
     binascii bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs \
     codeop collections colorsys compileall compression concurrent configparser contextlib contextvars \
     copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis \
     doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput \
     fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib \
     grp gzip hashlib heapq hmac html http idlelib imaplib imghdr importlib inspect io \
     ipaddress itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap \
     marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib \
     nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev pathlib pdb pickle \
     pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats \
     pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline \
     reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil \
     signal site smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants \
     sre_parse ssl stat statistics string stringprep struct subprocess sunau symtable sys \
     sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading \
     time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle \
     turtledemo types typing unicodedata unittest urllib uu uuid venv warnings wave weakref \
     webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib \
     zoneinfo";

/// Runs `code` in a fresh worker; what it printed.
async fn printed(code: &str) -> String {
    use callgate_exec::{Executor, RunOutcome, RunRequest, WorkerPool};

    use crate::pool::RecordingHost;

    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(LIMIT, WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    let host = RecordingHost::default();
    let request = RunRequest::new("run-stdlib", Language::Python, code);
    let outcome = tokio::time::timeout(LIMIT, pool.run(request, &host))
        .await
        .expect("the run ended in time")
        .expect("the run");
    assert!(host.calls().is_empty(), "calls: {:?}", host.calls());
    match outcome {
        RunOutcome::Done { output, .. } => output,
        other => panic!("{code:?} did not run: {other:?}"),
    }
}

#[tokio::test]
async fn exe_002_sandbox_scripts_import_only_these_stdlib_modules() {
    // Monty 1.7 (#228) added `statistics` and three modules it embeds from
    // CPython's standard library: `colorsys`, `keyword` and `stat`. This is
    // the whole set a script can import, so a later Monty cannot widen it
    // without this test failing (ruling on #228). Each of them reaches the
    // OS only through the worker's `os_call`, which refuses it.
    let mut code = String::from("found = []\n");
    for module in STDLIB_MODULES.split_whitespace() {
        code.push_str(&format!(
            "try:\n    import {module}\n    found.append('{module}')\nexcept ImportError:\n    pass\n"
        ));
    }
    code.push_str("print(' '.join(found))\n");
    let found = printed(&code).await;
    assert_eq!(
        found.trim(),
        "annotationlib asyncio base64 binascii bisect collections colorsys copy csv dataclasses \
         datetime decimal fnmatch functools hashlib itertools json keyword math os pathlib \
         posixpath random re stat statistics sys time tomllib typing unicodedata",
        "the stdlib modules a script can import changed"
    );
}

#[tokio::test]
async fn exe_002_sandbox_the_modules_monty_1_7_added_work_and_stat_is_its_constants() {
    // The four modules Monty 1.7 added import and work. `stat` holds its
    // mode constants, as ints, and the pure functions over a mode, and not
    // the `_stat` accelerator Monty removes. Monty has no `dir()` or
    // `vars()`, so the names are checked one by one.
    let functions = [
        "S_IFMT", "S_IMODE", "S_ISBLK", "S_ISCHR", "S_ISDIR", "S_ISDOOR", "S_ISFIFO", "S_ISLNK",
        "S_ISPORT", "S_ISREG", "S_ISSOCK", "S_ISWHT",
    ];
    let constants = [
        "ST_MODE",
        "ST_INO",
        "ST_DEV",
        "ST_NLINK",
        "ST_UID",
        "ST_GID",
        "ST_SIZE",
        "ST_ATIME",
        "ST_MTIME",
        "ST_CTIME",
        "S_IFDIR",
        "S_IFCHR",
        "S_IFBLK",
        "S_IFREG",
        "S_IFIFO",
        "S_IFLNK",
        "S_IFSOCK",
        "S_IFDOOR",
        "S_IFPORT",
        "S_IFWHT",
        "S_ISUID",
        "S_ISGID",
        "S_ENFMT",
        "S_ISVTX",
        "S_IREAD",
        "S_IWRITE",
        "S_IEXEC",
        "S_IRWXU",
        "S_IRUSR",
        "S_IWUSR",
        "S_IXUSR",
        "S_IRWXG",
        "S_IRGRP",
        "S_IWGRP",
        "S_IXGRP",
        "S_IRWXO",
        "S_IROTH",
        "S_IWOTH",
        "S_IXOTH",
        "UF_NODUMP",
        "UF_IMMUTABLE",
        "UF_APPEND",
        "UF_OPAQUE",
        "UF_NOUNLINK",
        "UF_COMPRESSED",
        "UF_HIDDEN",
        "SF_ARCHIVED",
        "SF_IMMUTABLE",
        "SF_APPEND",
        "SF_NOUNLINK",
        "SF_SNAPSHOT",
    ];
    let mut code = String::from(
        "import colorsys\nimport keyword\nimport stat\nimport statistics\n\
         print(colorsys.rgb_to_hsv(1.0, 0.0, 0.0))\n\
         print(keyword.iskeyword('for'), keyword.iskeyword('tool'))\n\
         print(statistics.mean([1, 2, 3, 4]))\n\
         print(stat.filemode(0o100644), stat.S_ISDIR(0o040755), stat.S_IMODE(0o100644))\n\
         print(hasattr(stat, '_stat'), hasattr(stat, 'os'), hasattr(stat, 'lstat'))\n",
    );
    code.push_str(&format!(
        "print(all(isinstance(getattr(stat, name), int) for name in {constants:?}))\n"
    ));
    code.push_str(&format!(
        "print(all(isinstance(getattr(stat, name)(0o100644), int) for name in {functions:?}))\n"
    ));
    let lines: Vec<String> = printed(&code).await.lines().map(str::to_owned).collect();
    assert_eq!(
        lines,
        [
            "(0.0, 1.0, 1.0)",
            "True False",
            "2.5",
            "-rw-r--r-- True 420",
            "False False False",
            "True",
            "True"
        ]
    );
}

/// Runs each of `scripts` in a fresh pool; each outcome.
async fn outcomes(scripts: &[String]) -> Vec<callgate_exec::RunOutcome> {
    use callgate_exec::{Executor, RunRequest, WorkerPool};

    use crate::pool::RecordingHost;

    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(LIMIT, WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    let mut outcomes = Vec::new();
    for (i, code) in scripts.iter().enumerate() {
        let host = RecordingHost::default();
        let request = RunRequest::new(format!("run-{i}"), Language::Python, code.as_str());
        let outcome = tokio::time::timeout(LIMIT, pool.run(request, &host))
            .await
            .unwrap_or_else(|_| panic!("{code:?} hung"))
            .unwrap_or_else(|error| panic!("{code:?} did not run: {error}"));
        assert!(host.calls().is_empty(), "{code:?} called tools");
        outcomes.push(outcome);
    }
    outcomes
}

#[tokio::test]
async fn exe_002_sandbox_an_exclusive_creation_or_a_positioned_write_changes_no_file() {
    // S2 (ii) of the architect's read of #315: Monty 1.7 added two OS
    // calls, an exclusive creation (`CreateExclusive`) and a write at an
    // offset (`WriteBytesAt`, a `write` after a `seek`). Neither is reachable
    // through the worker: Monty 1.7's own `open` and `Path.open` refuse the
    // `x` mode before any OS call (`file_mode.rs`), and a positioned write
    // needs an open file, which the worker refuses at `open`. Each script
    // fails for that reason, and no file is created or changed. The worker's
    // answer to the two calls themselves is
    // `exe_002_open_and_the_os_calls_monty_1_7_added_are_refused`.
    const NO_X_MODE: &str = "exclusive creation mode is not supported";
    const REFUSED: &str = "is not available: scripts have no files";
    let files = tempfile::tempdir().expect("a directory");
    let existing = files.path().join("existing.bin");
    std::fs::write(&existing, b"abcdef").expect("a file");
    let created = files.path().join("created.txt");
    let (existing_text, created_text) = (
        existing.display().to_string(),
        created.display().to_string(),
    );
    let cases = [
        (format!("open({created_text:?}, 'x')"), NO_X_MODE),
        (
            format!("from pathlib import Path\nPath({created_text:?}).open('x')"),
            NO_X_MODE,
        ),
        (
            format!(
                "f = open({existing_text:?}, 'wb+')\nf.write(b'abc')\nf.seek(1)\nf.write(b'X')"
            ),
            REFUSED,
        ),
    ];
    let scripts: Vec<String> = cases.iter().map(|(code, _)| code.clone()).collect();
    for ((code, reason), outcome) in cases.iter().zip(outcomes(&scripts).await) {
        match outcome {
            callgate_exec::RunOutcome::Failed { message, .. } => assert!(
                message.contains(reason),
                "{code:?} failed for another reason than {reason:?}: {message}"
            ),
            other => panic!("{code:?} did not fail: {other:?}"),
        }
    }
    assert!(!created.exists(), "a script created {created_text}");
    assert_eq!(
        std::fs::read(&existing).expect("the file"),
        b"abcdef",
        "a script changed {existing_text}"
    );
}

#[tokio::test]
async fn exe_002_sandbox_a_tool_functions_type_hints_are_empty_through_the_worker() {
    // S2 (iii) of the architect's read of #315: `typing.get_type_hints()` of
    // a tool function goes to the host (Monty 1.5 on), and the real worker
    // answers `{}`: a tool's types are in its stub, which `get_tool` shows.
    use callgate_exec::{Executor, RunOutcome, RunRequest, WorkerPool};

    use crate::pool::RecordingHost;

    let stubs = "# server: repo · 1 tool\n\
                 \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                 from typing import Any\n\n\n\
                 def list_issues(*, owner: str) -> Any:\n    \"\"\"Lists issues.\"\"\"\n    ...\n";
    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(LIMIT, WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    let host = RecordingHost::default();
    let request = RunRequest::new(
        "run-hints",
        Language::Python,
        "import typing\nprint(typing.get_type_hints(repo.list_issues))\n",
    )
    .tools(
        stubs,
        [("repo.list_issues".to_owned(), "repo.list_issues".to_owned())],
    );
    let outcome = tokio::time::timeout(LIMIT, pool.run(request, &host))
        .await
        .expect("the run ended in time")
        .expect("the run");
    assert!(host.calls().is_empty(), "calls: {:?}", host.calls());
    match outcome {
        RunOutcome::Done { output, .. } => assert_eq!(output.trim(), "{}"),
        other => panic!("get_type_hints did not run: {other:?}"),
    }
}

/// 8160559252, point 3: where this user can open a raw socket on macOS,
/// `raw` is that socket and one echo on it, never a stand-in.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn exe_002_sandbox_raw_is_probed_for_real_where_macos_lets_this_user() {
    if let Some(errno) = i8::unconfined(Probe::RawSocket) {
        println!("not run: this user cannot open a raw socket (errno {errno})");
        return;
    }
    let (report, _root) = run(Probe::RawSocket).await;
    i8::assert_refused_with_eperm(Probe::RawSocket, &report);
    assert_eq!(report.stand_in, None, "{report:?}");
}
