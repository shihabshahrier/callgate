//! EXE-003 (#422): where workers' working directories are made, and that
//! they do not outlive the process that made them.
//!
//! Each process that starts workers keeps one home directory under the
//! scratch root, `callgate-serve-*`, owner-only, with a `lock` file it holds
//! locked for as long as it lives; its workers' directories,
//! `callgate-worker-*`, are made inside it. [`callgate_exec::release_scratch`]
//! removes the process's homes when it stops in order. The first worker a
//! process starts under a root sweeps that root first: a home whose lock no
//! process holds (its process died, a `SIGKILL` say) is removed, with the
//! empty workers' directories in it.
//!
//! The scratch root is the system's temporary directory by default, shared
//! with other users, so the sweep removes only what this user owns, by a
//! name callgate makes, never through a symbolic link, never a home a live
//! process holds, and only empty workers' directories. Anything else it
//! leaves alone, and nothing it meets makes a worker fail to start.
//!
//! These tests need a process each, as nextest runs them: `release_scratch`
//! is the process's, so under plain `cargo test`, where they share one
//! process, it removes another test's home and that test fails.

use std::fs::File;
use std::path::{Path, PathBuf};

use callgate_exec::{Probe, Sandbox, WorkerPool};

use crate::support::worker_path;

/// The names under `root`, sorted.
fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .expect("list the root")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// A home as a process that died would leave it: `callgate-serve-<name>`
/// with its `lock` and two empty workers' directories. With `locked`, the
/// lock is held, as a live process holds it, for as long as the returned
/// file lives.
fn home(root: &Path, name: &str, locked: bool) -> (PathBuf, Option<File>) {
    let dir = root.join(format!("callgate-serve-{name}"));
    std::fs::create_dir(&dir).expect("a home");
    for worker in ["callgate-worker-a1", "callgate-worker-b2"] {
        std::fs::create_dir(dir.join(worker)).expect("a worker's directory");
    }
    let lock = File::create(dir.join("lock")).expect("its lock");
    let held = if locked {
        lock.try_lock().expect("hold the lock");
        Some(lock)
    } else {
        None
    };
    (dir, held)
}

/// Starts one worker under `root` (a probe, which starts it exactly as for a
/// script), so the root is swept and this process's home is made.
async fn start_one(root: &Path) {
    let sandbox = Sandbox::new(worker_path()).scratch_root(root);
    sandbox
        .probe(Probe::Fork)
        .await
        .expect("a worker started and reported");
}

#[tokio::test]
async fn exe_003_a_home_whose_process_died_is_removed_by_the_next_one() {
    let root = tempfile::tempdir().expect("a root");
    let (stale, _) = home(root.path(), "dead", false);
    start_one(root.path()).await;
    assert!(
        !stale.exists(),
        "a home no process holds was left: {:?}",
        names(root.path())
    );
    callgate_exec::release_scratch();
    assert_eq!(
        names(root.path()),
        Vec::<String>::new(),
        "a stop in order left something"
    );
}

#[tokio::test]
async fn exe_003_a_home_a_live_process_holds_is_left_alone() {
    let root = tempfile::tempdir().expect("a root");
    let (live, _held) = home(root.path(), "live", true);
    start_one(root.path()).await;
    assert!(live.join("lock").exists(), "a live home was swept");
    assert!(
        live.join("callgate-worker-a1").exists(),
        "a live home's worker directory went"
    );
}

#[tokio::test]
async fn exe_003_planted_entries_are_left_alone_and_fail_nothing() {
    let root = tempfile::tempdir().expect("a root");
    let elsewhere = tempfile::tempdir().expect("somewhere else");
    // A link named as a home, to a directory that looks like a stale home.
    let (target, _) = home(elsewhere.path(), "target", false);
    std::os::unix::fs::symlink(&target, root.path().join("callgate-serve-link"))
        .expect("plant a link");
    // A link and a directory with a file in it, named as workers'.
    std::os::unix::fs::symlink(elsewhere.path(), root.path().join("callgate-worker-x"))
        .expect("plant a link");
    std::fs::create_dir(root.path().join("callgate-worker-y")).expect("plant a directory");
    std::fs::write(root.path().join("callgate-worker-y").join("keep"), "x").expect("a file");
    // A stale home holding a file of its own, and a worker's directory with
    // a file in it.
    let (full, _) = home(root.path(), "full", false);
    std::fs::write(full.join("keep"), "x").expect("a file in a home");
    std::fs::write(full.join("callgate-worker-b2").join("keep"), "x").expect("a file");

    start_one(root.path()).await;

    assert!(
        root.path().join("callgate-serve-link").is_symlink(),
        "the link went"
    );
    assert!(target.join("lock").exists(), "the sweep followed a link");
    assert!(
        target.join("callgate-worker-a1").exists(),
        "the sweep followed a link"
    );
    assert!(
        root.path().join("callgate-worker-x").is_symlink(),
        "a planted link went"
    );
    assert!(
        root.path().join("callgate-worker-y").join("keep").exists(),
        "a planted file went"
    );
    assert!(full.join("keep").exists(), "a file in a home went");
    assert!(
        full.join("callgate-worker-b2").join("keep").exists(),
        "a worker's file went"
    );
}

#[tokio::test]
async fn exe_003_another_users_home_is_left_alone() {
    let root = tempfile::tempdir().expect("a root");
    let (stale, _) = home(root.path(), "theirs", false);
    // The sweep as another user sees it: the home is not theirs.
    let other = rustix::process::geteuid().as_raw() + 1;
    callgate_exec::sweep_scratch_as(root.path(), other);
    assert!(stale.join("lock").exists(), "another user's home was swept");
    assert!(
        stale.join("callgate-worker-a1").exists(),
        "another user's home was swept"
    );
}

#[tokio::test]
async fn exe_003_a_probe_leaves_no_directory_refused_or_failed() {
    let root = tempfile::tempdir().expect("a root");
    // A probe the sandbox refuses (it runs and reports).
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    sandbox.probe(Probe::ReadSsh).await.expect("a report");
    // A probe whose worker cannot start.
    let broken = Sandbox::new(root.path().join("no-such-worker")).scratch_root(root.path());
    assert!(
        broken.probe(Probe::ReadSsh).await.is_err(),
        "a missing worker started"
    );
    callgate_exec::release_scratch();
    assert_eq!(
        names(root.path()),
        Vec::<String>::new(),
        "a probe left something"
    );
}

#[tokio::test]
async fn exe_003_a_home_and_its_workers_directories_are_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().expect("a root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = WorkerPool::start(sandbox, 1)
        .await
        .expect("the pool started");
    let mode = |path: &Path| {
        std::fs::symlink_metadata(path)
            .expect("its metadata")
            .permissions()
            .mode()
            & 0o7777
    };
    let homes = names(root.path());
    assert_eq!(homes.len(), 1, "{homes:?}");
    let home = root.path().join(&homes[0]);
    assert_eq!(mode(&home), 0o700, "the home {}", home.display());
    let workers: Vec<String> = names(&home)
        .into_iter()
        .filter(|name| name.starts_with("callgate-worker-"))
        .collect();
    assert!(
        !workers.is_empty(),
        "no worker's directory in {:?}",
        names(&home)
    );
    for worker in workers {
        assert_eq!(mode(&home.join(&worker)), 0o700, "{worker}");
    }
    drop(pool);
}
