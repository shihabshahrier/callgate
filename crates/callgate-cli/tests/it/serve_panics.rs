//! #385 (DX-001): `serve` ends when its main thread panics, instead of
//! hanging with its client waiting on a stream that never closes.
//!
//! A panic on the main thread unwinds it, and the unwinding drops tokio's
//! runtime, which waits for its threads: the blocking thread that reads
//! stdin while the client keeps it open, or, when tokio cannot start a
//! worker thread, workers of a runtime that never finished building. The
//! criteria (the architect's, on #385): `serve` ends with a non-zero exit
//! within 2 s of the panic; its stderr has one line that names the cause and
//! holds no secret; a stdio client sees its stream close.

#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// A passthrough config with its journal in `dir`.
fn config(dir: &Path) {
    let text = format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &text);
}

/// What `serve` did: its exit status and when it ended, each stderr line
/// with when it came, and whether its stdout closed (the client's stream).
struct Ended {
    status: std::process::ExitStatus,
    at: Instant,
    lines: Vec<(Instant, String)>,
    stdout_closed: bool,
}

impl Ended {
    fn stderr(&self) -> String {
        self.lines
            .iter()
            .map(|(_, line)| format!("{line}\n"))
            .collect()
    }

    /// The one stderr line that holds `marker`, and when it came.
    fn the_line(&self, marker: &str) -> Instant {
        let found: Vec<&(Instant, String)> = self
            .lines
            .iter()
            .filter(|(_, line)| line.contains(marker))
            .collect();
        assert_eq!(found.len(), 1, "{}", self.stderr());
        found[0].0
    }
}

/// `command` run with its stdin held open, as a client's, until it ends or
/// `limit` passes.
async fn run(mut command: Command, limit: Duration) -> Ended {
    use tokio::io::AsyncBufReadExt;

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    // The client's side of the stream stays open: nothing here closes it.
    let _stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let reading = tokio::spawn(async move {
        let mut lines = Vec::new();
        let mut reader = tokio::io::BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            lines.push((Instant::now(), line));
        }
        lines
    });
    let status = tokio::time::timeout(limit, child.wait())
        .await
        .unwrap_or_else(|_| panic!("serve did not end within {limit:?} of its start"))
        .expect("wait");
    let at = Instant::now();
    let mut out = Vec::new();
    let stdout_closed = tokio::time::timeout(Duration::from_secs(5), stdout.read_to_end(&mut out))
        .await
        .is_ok();
    let lines = tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    Ended {
        status,
        at,
        lines,
        stdout_closed,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_serve_ends_within_2_s_of_a_panic_on_its_main_thread() {
    // The panic comes once `serve` has started and reads its client's
    // stdin (`CALLGATE_TEST_PANIC=serving`, test-hooks builds), so the
    // unwinding would wait for that read. With nothing else to wait for,
    // the whole run takes a start and the panic: 30 s is far past it, and
    // the end is held to 2 s from the panic below.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("CALLGATE_TEST_PANIC", "serving");
    let ended = run(command, Duration::from_secs(30)).await;
    assert!(
        !ended.status.success(),
        "{}: {}",
        ended.status,
        ended.stderr()
    );
    assert!(ended.stdout_closed, "the client's stream did not close");
    // One line names the cause, and the end comes within 2 s of it.
    let panicked = ended.the_line("CALLGATE_TEST_PANIC serving");
    let after = ended.at.saturating_duration_since(panicked);
    assert!(
        after < Duration::from_secs(2),
        "serve ended {after:?} after its panic"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_serve_ends_when_tokio_cannot_start_its_workers() {
    // The case #385 was found with: under `ulimit -v 400000`, tokio cannot
    // map a worker's stack, and `main` panics while the runtime builds
    // ("OS can't spawn worker thread"). 1,024 workers' stacks alone are
    // 2 GiB, five times the limit, so the runtime never builds. With 64,
    // whether the workers' malloc arenas filled the space first depended on
    // the layout: in 1 run of 20 they fit, and `serve` failed later instead,
    // at the journal's thread. The panic comes before anything else of the
    // start, so the whole run is held to 10 s.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            "ulimit -v 400000 && exec \"$0\" serve --stdio",
            env!("CARGO_BIN_EXE_callgate"),
        ])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("TOKIO_WORKER_THREADS", "1024");
    let ended = run(command, Duration::from_secs(10)).await;
    assert!(
        !ended.status.success(),
        "{}: {}",
        ended.status,
        ended.stderr()
    );
    assert!(ended.stdout_closed, "the client's stream did not close");
    let panicked = ended.the_line("can't spawn worker thread");
    let after = ended.at.saturating_duration_since(panicked);
    assert!(
        after < Duration::from_secs(2),
        "serve ended {after:?} after its panic"
    );
}
