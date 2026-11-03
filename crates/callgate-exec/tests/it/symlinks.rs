//! A worker reached through symlinks (#144, EXE-002). Seatbelt matches
//! canonical paths, so a profile that names the worker or its scratch
//! directory by a path through a symlink refuses the worker's own exec
//! (`sandbox-exec` exits 71). Such paths are common: `$TMPDIR` under
//! `/var/folders` (a link into `/private/var`), a Homebrew-style `bin/` of
//! links, a `CALLGATE_WORKER` under a linked directory. Each case here must
//! start, run a script and refuse every probe; on Linux the same tests run
//! against Landlock. A path that cannot be resolved fails with an error
//! that names it.

use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

use callgate_exec::{Executor, Probe, ProbeResult, RunOutcome, RunRequest, Sandbox, WorkerPool};
use callgate_proto::Language;
use tempfile::TempDir;

use crate::pool::RecordingHost;
use crate::support::worker_path;

const LIMIT: Duration = Duration::from_secs(30);

/// Which of the worker's paths goes through a symlink.
#[derive(Debug, Clone, Copy)]
enum Linked {
    /// `CALLGATE_WORKER` under a linked directory.
    WorkerDirectory,
    /// The worker binary is itself a link (a Homebrew-style `bin/`).
    WorkerFile,
    /// The scratch root is a linked directory (`$TMPDIR` on macOS).
    ScratchRoot,
    /// All of them.
    Everything,
}

const ALL: [Linked; 4] = [
    Linked::WorkerDirectory,
    Linked::WorkerFile,
    Linked::ScratchRoot,
    Linked::Everything,
];

/// A worker and a scratch root named as `linked` says, in a fresh directory.
struct Paths {
    _dir: TempDir,
    worker: PathBuf,
    scratch: PathBuf,
}

fn paths(linked: Linked) -> Paths {
    let dir = tempfile::tempdir().expect("dir");
    let real = worker_path()
        .canonicalize()
        .expect("the worker's canonical path");
    let name = real.file_name().expect("the worker's file name");
    let worker = match linked {
        Linked::WorkerDirectory | Linked::Everything => {
            let link = dir.path().join("linked-bin");
            symlink(real.parent().expect("the worker's directory"), &link).expect("link");
            link.join(name)
        }
        Linked::WorkerFile => {
            let bin = dir.path().join("bin");
            std::fs::create_dir(&bin).expect("bin");
            let link = bin.join(name);
            symlink(&real, &link).expect("link");
            link
        }
        Linked::ScratchRoot => real.clone(),
    };
    let real_scratch = dir.path().join("real-scratch");
    std::fs::create_dir(&real_scratch).expect("scratch");
    let scratch = match linked {
        Linked::ScratchRoot | Linked::Everything => {
            let link = dir.path().join("linked-scratch");
            symlink(&real_scratch, &link).expect("link");
            link
        }
        Linked::WorkerDirectory | Linked::WorkerFile => real_scratch,
    };
    Paths {
        _dir: dir,
        worker,
        scratch,
    }
}

#[tokio::test]
async fn exe_002_a_worker_reached_through_symlinks_runs_a_script() {
    let mut failed = Vec::new();
    for linked in ALL {
        let paths = paths(linked);
        let sandbox = Sandbox::new(&paths.worker).scratch_root(&paths.scratch);
        let pool = match tokio::time::timeout(LIMIT, WorkerPool::start(sandbox, 1)).await {
            Ok(Ok(pool)) => pool,
            Ok(Err(error)) => {
                failed.push(format!("{linked:?}: the pool did not start: {error}"));
                continue;
            }
            Err(_) => {
                failed.push(format!("{linked:?}: the pool did not start in {LIMIT:?}"));
                continue;
            }
        };
        let host = RecordingHost::default();
        let request = RunRequest::new("run-1", Language::Python, "print(6 * 7)");
        match tokio::time::timeout(LIMIT, pool.run(request, &host)).await {
            Ok(Ok(RunOutcome::Done { output, .. })) if output == "42\n" => {}
            other => failed.push(format!("{linked:?}: the script did not run: {other:?}")),
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[tokio::test]
async fn exe_002_a_worker_reached_through_symlinks_refuses_every_probe() {
    // Every probe the sandbox red-team tests refuse, with the same one
    // exception: `ParentEnv` on macOS (see `expected`).
    // A listener and a UDP socket on one loopback port, for the connect
    // probe, as in the sandbox red-team tests.
    let tcp = TcpListener::bind("127.0.0.1:0").expect("listen on loopback");
    let port = tcp.local_addr().expect("listener address").port();
    let _udp = UdpSocket::bind(("127.0.0.1", port)).expect("UDP on the same port");
    let probes = [
        Probe::Connect { port },
        Probe::ReadSsh,
        Probe::ParentEnv,
        Probe::WriteOutside,
        Probe::Fork,
        Probe::Ptrace,
        Probe::Exec,
        Probe::InheritedFd,
    ];
    let mut failed = Vec::new();
    for linked in ALL {
        let paths = paths(linked);
        let sandbox = Sandbox::new(&paths.worker).scratch_root(&paths.scratch);
        for probe in probes {
            let expected = expected(probe);
            match tokio::time::timeout(LIMIT, sandbox.probe(probe)).await {
                Ok(Ok(report)) if report.result == expected => {}
                Ok(Ok(report)) => failed.push(format!(
                    "{linked:?} {probe:?}: expected {expected:?}, got {report:?}"
                )),
                Ok(Err(error)) => failed.push(format!("{linked:?} {probe:?} did not run: {error}")),
                Err(_) => failed.push(format!("{linked:?} {probe:?} hung")),
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// What the sandbox does with `probe`: refuses it, except `ParentEnv` on
/// macOS. Seatbelt does not mediate `sysctl` `KERN_PROCARGS2`, so a worker
/// can read the environment of any process of the same user: the residual
/// risk in docs/security/threat-model.md, which `redteam/sandbox.rs` expects
/// as `Allowed` too. If Apple ever mediates the read, this fails and gets
/// reviewed with that test.
fn expected(probe: Probe) -> ProbeResult {
    if cfg!(target_os = "macos") && probe == Probe::ParentEnv {
        ProbeResult::Allowed
    } else {
        ProbeResult::Blocked
    }
}

/// A link in `dir` named `name` to a path that does not exist.
fn dangling(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    symlink(dir.join("not-there").join(name), &link).expect("link");
    link
}

#[tokio::test]
async fn exe_002_a_worker_path_that_cannot_be_resolved_is_named() {
    // #144, criterion 1: a path the profile needs that cannot be
    // canonicalized fails with an error naming it.
    let dir = tempfile::tempdir().expect("dir");
    let scratch = dir.path().join("scratch");
    std::fs::create_dir(&scratch).expect("scratch");
    let worker = dangling(dir.path(), "callgate-worker");
    let error = tokio::time::timeout(
        LIMIT,
        Sandbox::new(&worker)
            .scratch_root(&scratch)
            .probe(Probe::ReadSsh),
    )
    .await
    .expect("in time")
    .expect_err("a worker path that leads nowhere ran a probe");
    assert!(
        error.to_string().contains(&worker.display().to_string()),
        "the error does not name the worker path {}: {error}",
        worker.display()
    );
    let error = match tokio::time::timeout(
        LIMIT,
        WorkerPool::start(Sandbox::new(&worker).scratch_root(&scratch), 1),
    )
    .await
    {
        Ok(Err(error)) => error,
        Ok(Ok(_)) => panic!("a pool started with a worker path that leads nowhere"),
        Err(_) => panic!("the pool neither started nor failed in {LIMIT:?}"),
    };
    assert!(
        error.to_string().contains(&worker.display().to_string()),
        "the pool's error does not name the worker path {}: {error}",
        worker.display()
    );

    let real = worker_path()
        .canonicalize()
        .expect("the worker's canonical path");
    let root = dangling(dir.path(), "scratch-root");
    let error = tokio::time::timeout(
        LIMIT,
        Sandbox::new(&real)
            .scratch_root(&root)
            .probe(Probe::ReadSsh),
    )
    .await
    .expect("in time")
    .expect_err("a scratch root that leads nowhere ran a probe");
    assert!(
        error.to_string().contains(&root.display().to_string()),
        "the error does not name the scratch root {}: {error}",
        root.display()
    );
}
