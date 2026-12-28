//! #629 (DX-001; the architect's ruling 8137189060 on #629): every child the
//! executor starts (script workers, schema workers, type checkers) leads a
//! process group of its own, in `serve`'s session.
//!
//! On macOS a client in `launchd`'s session (an app started from the Dock or
//! Finder, a launchd agent, a CI job) runs `serve` in the client's own
//! group. A child of `serve` in that group that outlives `serve` is adopted
//! by `launchd`, in the same session, and its exit takes one off the
//! group's count of members whose parent is outside it, a one that was never
//! added. The group can then count as orphaned while it is not, and if one
//! of its members is stopped at that moment every member gets `SIGHUP`: the
//! client dies, with whatever else it started.
//!
//! - **The hazard, end to end** (condition 3b): this test stops a `sleep`
//!   in its own group, starts a `serve` in that group (as a client does)
//!   whose workers are up, kills `serve` with `SIGKILL`, waits 3 s, and is
//!   still alive. Before the fix it dies of `SIGHUP` on macOS every time; on
//!   Linux, which keeps no such count, it passes either way.
//! - **A killed `serve`'s idle children end** (condition 3c): each script
//!   worker, schema worker and type checker `serve` had started, idle, has
//!   exited within 5 s of `serve`'s `SIGKILL` (each ends at the end of its
//!   stdin, which was `serve`'s).

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The executor's binaries: what `serve` starts that is not a server.
const EXECUTOR: [&str; 3] = [
    "callgate-worker",
    "callgate-schema-worker",
    "callgate-typecheck",
];

/// Sends `signal` (`STOP`, `KILL`) to process `pid`.
fn signal(pid: u32, signal: &str) {
    let sent = Command::new("kill")
        .args([&format!("-{signal}"), &pid.to_string()])
        .status()
        .expect("kill");
    assert!(sent.success(), "kill -{signal} {pid}");
}

/// Whether process `pid` is still there (`kill -0`).
fn exists(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// A `sleep 60` in this test's process group, stopped (`SIGSTOP`), and
/// killed when dropped, so a failing test leaves nothing stopped behind.
struct Stopped(Child);

impl Stopped {
    fn start() -> Stopped {
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start sleep 60");
        signal(child.id(), "STOP");
        Stopped(child)
    }
}

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `serve --stdio` in code mode in `dir`, in this test's process group (as
/// a client starts it), with two script workers. Its stdin stays open until
/// it is killed; its stderr is read for the line that says the workers are
/// up, then drained.
struct Serve {
    child: Child,
    _stdin: std::process::ChildStdin,
    ready: mpsc::Receiver<()>,
}

impl Serve {
    fn start(dir: &Path) -> Serve {
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [execute]\npool_size = 2\n",
            journal = format!("sqlite:{}", dir.join("journal.db").display()),
        );
        callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start callgate serve");
        let stdin = child.stdin.take().expect("stdin");
        let stderr = child.stderr.take().expect("stderr");
        let (tell, ready) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                eprintln!("serve: {line}");
                if line.contains("the script sandbox is ready") {
                    let _ = tell.send(());
                }
            }
        });
        Serve {
            child,
            _stdin: stdin,
            ready,
        }
    }

    /// Waits until `serve` says its script workers are up.
    fn wait_ready(&self) {
        self.ready
            .recv_timeout(Duration::from_secs(60))
            .expect("serve said its script sandbox is ready within 60 s");
    }

    /// Kills `serve` with `SIGKILL` and reaps it.
    fn kill(&mut self) {
        signal(self.child.id(), "KILL");
        let _ = self.child.wait();
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The executor's children of process `parent` (`ps`), by pid and binary.
fn executor_children(parent: u32) -> Vec<(u32, String)> {
    let out = Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,args="])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid: u32 = fields.next()?.parse().ok()?;
            let ppid: u32 = fields.next()?.parse().ok()?;
            let program = fields.next()?.rsplit('/').next()?.to_owned();
            (ppid == parent && EXECUTOR.contains(&program.as_str())).then_some((pid, program))
        })
        .collect()
}

#[test]
fn dx_001_629_a_killed_serves_children_hang_up_no_process_of_its_clients_group() {
    // Condition 3b of 8137189060. The stopped `sleep` is a member of this
    // test's group, the client's group here, where `serve` runs too. If a
    // child of `serve` is adopted inside this group and exits, macOS can
    // count the group as orphaned and hang it up: this test would end by
    // `SIGHUP` before its last line.
    let dir = tempfile::tempdir().expect("dir");
    let stopped = Stopped::start();
    let mut serve = Serve::start(dir.path());
    serve.wait_ready();
    serve.kill();
    std::thread::sleep(Duration::from_secs(3));
    eprintln!("#629: alive 3 s after serve was killed");
    drop(stopped);
}

#[test]
fn dx_001_629_a_killed_serves_idle_children_exit_within_5_s() {
    // Condition 3c of 8137189060: each idle child of the executor that
    // `serve` started has exited within 5 s of `serve`'s `SIGKILL`, whatever
    // group it is in.
    let dir = tempfile::tempdir().expect("dir");
    let mut serve = Serve::start(dir.path());
    serve.wait_ready();
    let pid = serve.child.id();
    let children = executor_children(pid);
    let workers = children
        .iter()
        .filter(|(_, program)| program == "callgate-worker")
        .count();
    assert!(
        workers >= 2,
        "serve ({pid}) has {workers} script workers, not its pool's 2: {children:?}"
    );
    serve.kill();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut left: Vec<(u32, String)> = children.clone();
    while !left.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        left.retain(|(pid, _)| exists(*pid));
    }
    for (pid, _) in &left {
        let _ = Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status();
    }
    assert!(
        left.is_empty(),
        "still there 5 s after serve's SIGKILL: {left:?} (of {children:?})"
    );
}
