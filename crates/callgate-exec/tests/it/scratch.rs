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

/// A dead home `callgate-serve-<name>` under `root` (as [`home`] makes it,
/// its lock not held) whose `lock` is replaced by what `plant` makes at the
/// path it is given.
fn home_with_lock(root: &Path, name: &str, plant: impl FnOnce(&Path)) -> PathBuf {
    let (dir, _) = home(root, name, false);
    std::fs::remove_file(dir.join("lock")).expect("remove its lock");
    plant(&dir.join("lock"));
    dir
}

/// Sweeps `root` by starting one worker there, as the next process after a
/// kill does, within a bound: nothing the sweep meets may make it wait. A
/// dead home of its own, `callgate-serve-control`, shows the sweep ran: it
/// is removed.
async fn sweep_by_a_start(root: &Path) {
    let (control, _) = home(root, "control", false);
    tokio::time::timeout(std::time::Duration::from_secs(60), start_one(root))
        .await
        .expect("the start waited on something the sweep met");
    assert!(
        !control.exists(),
        "the sweep did not run: a dead home was left: {:?}",
        names(root)
    );
}

/// The planted home is as it was planted: its two empty workers'
/// directories and its `lock`, and nothing was removed.
fn left_whole(home: &Path) {
    assert_eq!(
        names(home),
        ["callgate-worker-a1", "callgate-worker-b2", "lock"],
        "the sweep removed something from a home whose lock is not a regular file of this user's"
    );
}

/// #426, the architect's list after `de9e736e`: a dead home whose `lock` is
/// a symbolic link, here to a regular file of this user's that no process
/// holds, is not this user's lock. The sweep does not follow the link: the
/// home, its workers' directories and the link stay, and the link's target
/// is whole.
#[tokio::test]
async fn exe_003_a_home_whose_lock_is_a_link_is_left_alone() {
    let root = tempfile::tempdir().expect("a root");
    let elsewhere = tempfile::tempdir().expect("somewhere else");
    let target = elsewhere.path().join("lock");
    std::fs::write(&target, "kept").expect("the link's target");
    let linked = home_with_lock(root.path(), "linked", |lock| {
        std::os::unix::fs::symlink(&target, lock).expect("plant a link as the lock");
    });

    sweep_by_a_start(root.path()).await;

    left_whole(&linked);
    assert_eq!(
        std::fs::read_link(linked.join("lock")).expect("the lock is still a link"),
        target,
        "the link changed"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("the link's target"),
        "kept",
        "the link's target changed"
    );
}

/// #426: a dead home whose `lock` is a FIFO. The sweep's open does not wait
/// on it (the start is bounded), and a FIFO is not a lock: the home, its
/// workers' directories and the FIFO stay.
#[tokio::test]
async fn exe_003_a_home_whose_lock_is_a_fifo_is_left_alone() {
    use std::os::unix::fs::FileTypeExt as _;
    let root = tempfile::tempdir().expect("a root");
    let fifo = home_with_lock(root.path(), "fifo", |lock| {
        let made = std::process::Command::new("mkfifo")
            .arg(lock)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo {}: {made}", lock.display());
    });

    sweep_by_a_start(root.path()).await;

    left_whole(&fifo);
    assert!(
        std::fs::symlink_metadata(fifo.join("lock"))
            .expect("the FIFO")
            .file_type()
            .is_fifo(),
        "the FIFO is no longer one"
    );
}

/// #426: a dead home whose `lock` is a directory of this user's, empty. It
/// is not a lock: the home, its workers' directories and that directory
/// stay.
#[tokio::test]
async fn exe_003_a_home_whose_lock_is_a_directory_is_left_alone() {
    let root = tempfile::tempdir().expect("a root");
    let dir = home_with_lock(root.path(), "dir", |lock| {
        std::fs::create_dir(lock).expect("plant a directory as the lock");
    });

    sweep_by_a_start(root.path()).await;

    left_whole(&dir);
    assert!(
        std::fs::symlink_metadata(dir.join("lock"))
            .expect("the directory")
            .is_dir(),
        "the directory is no longer one"
    );
}

/// #426: inside a dead home (its lock a regular file no process holds), a
/// `callgate-worker-*` that is a symbolic link out of the home, to an empty
/// directory of this user's named as a worker's. The sweep reaches the home
/// (its real, empty worker's directory goes) but does not follow or remove
/// the link: the link stays and its target is whole, so the home is not
/// empty and is kept, with its lock.
#[tokio::test]
async fn exe_003_a_workers_link_out_of_a_dead_home_is_left_and_the_home_kept() {
    let root = tempfile::tempdir().expect("a root");
    let elsewhere = tempfile::tempdir().expect("somewhere else");
    let target = elsewhere.path().join("callgate-worker-target");
    std::fs::create_dir(&target).expect("the link's target");
    let (dead, _) = home(root.path(), "dead", false);
    std::fs::remove_dir(dead.join("callgate-worker-b2")).expect("one real worker's directory");
    std::os::unix::fs::symlink(&target, dead.join("callgate-worker-out"))
        .expect("plant a worker's link out of the home");

    sweep_by_a_start(root.path()).await;

    assert_eq!(
        names(&dead),
        ["callgate-worker-out", "lock"],
        "the home should keep its lock and the link, and lose only its empty worker's directory"
    );
    assert_eq!(
        std::fs::read_link(dead.join("callgate-worker-out")).expect("the link"),
        target,
        "the link changed"
    );
    assert!(
        std::fs::symlink_metadata(&target)
            .expect("the link's target")
            .is_dir(),
        "the link's target went"
    );
    assert_eq!(
        names(elsewhere.path()),
        ["callgate-worker-target"],
        "something outside the root changed"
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

/// How long a worker or a pool may take to start, or a replacement to end.
const START_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// After `release_scratch`, which `main` calls as the process ends, a worker
/// that asks for a directory under a root gets none: its start fails, and
/// nothing is made under the root, not even a home. A start that comes then
/// (a type checker still being started, the pool replacing a killed worker)
/// would otherwise make a home that nothing removes (#633).
#[tokio::test]
async fn exe_003_no_worker_gets_a_directory_after_the_release() {
    let root = tempfile::tempdir().expect("a root");
    callgate_exec::release_scratch();
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let started = tokio::time::timeout(START_LIMIT, sandbox.probe(Probe::Fork))
        .await
        .expect("the start ended in time");
    assert!(
        started.is_err(),
        "a worker started after the release: {started:?}"
    );
    assert_eq!(
        names(root.path()),
        Vec::<String>::new(),
        "a start after the release made something"
    );
}

/// A worker's directory that is there at the release and cannot be removed
/// (here, not empty) keeps its home and the home's lock: only a directory
/// that is already gone counts as removed (#633).
#[tokio::test]
async fn exe_003_a_workers_directory_that_cannot_be_removed_keeps_its_home() {
    let root = tempfile::tempdir().expect("a root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(START_LIMIT, WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    let homes = names(root.path());
    assert_eq!(homes.len(), 1, "{homes:?}");
    let home = root.path().join(&homes[0]);
    let workers: Vec<String> = names(&home)
        .into_iter()
        .filter(|name| name.starts_with("callgate-worker-"))
        .collect();
    assert_eq!(workers.len(), 1, "{:?}", names(&home));
    let kept = home.join(&workers[0]).join("kept");
    File::create(&kept).expect("a file in the worker's directory");
    callgate_exec::release_scratch();
    assert!(kept.exists(), "a file in a worker's directory was removed");
    assert!(
        home.join("lock").exists(),
        "the home's lock went while a worker's directory stayed: {:?}",
        names(&home)
    );
    drop(pool);
}

/// The pool's replacement of a killed worker is a start in the background,
/// like the type checker's (#633). After the release, a run that passes its
/// limit has its worker killed; the replacement's start then fails, and the
/// root stays empty, with no idle worker in the pool.
#[tokio::test]
async fn exe_003_a_pools_replacement_after_the_release_makes_nothing() {
    use callgate_exec::{DEFAULT_LIMITS, Executor as _, RunOutcome, RunRequest};
    use callgate_proto::{Language, Limits};

    let root = tempfile::tempdir().expect("a root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(START_LIMIT, WorkerPool::start(sandbox, 1))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    callgate_exec::release_scratch();
    assert_eq!(
        names(root.path()),
        Vec::<String>::new(),
        "the release left something"
    );
    let host = crate::pool::RecordingHost::default();
    let limits = Limits {
        duration_ms: 200,
        ..DEFAULT_LIMITS
    };
    let request =
        RunRequest::new("run-1", Language::Python, "while True:\n    pass\n").limits(limits);
    let outcome = tokio::time::timeout(START_LIMIT, pool.run(request, &host))
        .await
        .expect("the run ended in time")
        .expect("it ran");
    assert!(matches!(&outcome, RunOutcome::Failed { .. }), "{outcome:?}");
    let until = std::time::Instant::now() + START_LIMIT;
    let metrics = loop {
        let metrics = pool.metrics();
        if metrics.starting == 0 || std::time::Instant::now() > until {
            break metrics;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(
        (
            metrics.killed_limit,
            metrics.starting,
            metrics.idle,
            metrics.start_failures
        ),
        (1, 0, 0, 1),
        "{metrics:?}"
    );
    assert_eq!(
        names(root.path()),
        Vec::<String>::new(),
        "the replacement made something after the release"
    );
}
