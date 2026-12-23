//! Where workers' working directories are made (EXE-003, #422).
//!
//! A worker never uses its working directory (`sandbox.rs`), but the host
//! makes one for each, under the scratch root: the system's temporary
//! directory by default, shared with other users. A process that is killed
//! removes nothing, so each process keeps its workers' directories in one
//! home of its own and lets the next process clean up after it:
//!
//! - **A home per process and root:** `callgate-serve-*`, owner-only, made
//!   with the first worker the process starts under the root, holding a
//!   `lock` file the process keeps locked for as long as it lives. Its
//!   workers' directories, `callgate-worker-*`, are made inside it and
//!   removed when the worker stops; the home is removed with the last of
//!   them, and made again with the next worker.
//! - **A stop in order** ([`release_scratch`]) removes the process's homes,
//!   for the workers a stop does not wait for.
//! - **A sweep** of the root runs once per process, before it first makes a
//!   home there: a home whose lock no process holds (its process died) is
//!   removed, with the empty workers' directories in it.
//!
//! The sweep removes only what this user owns, by a name callgate makes,
//! never through a symbolic link, never a home whose lock a live process
//! holds, and only empty directories: anything else is left alone, and
//! nothing it meets makes a worker fail to start (threat-model.md).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use tempfile::TempDir;

/// A process's home under a scratch root.
const HOME_PREFIX: &str = "callgate-serve-";
/// A worker's directory, inside a home.
const WORKER_PREFIX: &str = "callgate-worker-";
/// The file a home's process keeps locked.
const LOCK: &str = "lock";
/// How many fresh homes a start tries when another process's sweep took
/// the one just made.
const HOME_TRIES: usize = 8;

/// A home this process made, with its lock held.
struct Home {
    dir: PathBuf,
    _lock: File,
    /// Its workers' directories that are not yet dropped.
    workers: usize,
}

/// This process's homes, and the roots it has swept.
#[derive(Default)]
struct Homes {
    /// By canonical scratch root.
    homes: HashMap<PathBuf, Home>,
    swept: HashSet<PathBuf>,
}

fn homes() -> MutexGuard<'static, Homes> {
    static HOMES: OnceLock<Mutex<Homes>> = OnceLock::new();
    HOMES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A worker's working directory, in this process's home under a root.
/// Dropping it removes the directory, and the home with the last of them.
pub(crate) struct WorkerDir {
    dir: Option<TempDir>,
    root: PathBuf,
    home: PathBuf,
}

impl WorkerDir {
    pub(crate) fn path(&self) -> &Path {
        self.dir.as_ref().map_or(&self.home, TempDir::path)
    }
}

impl Drop for WorkerDir {
    fn drop(&mut self) {
        drop(self.dir.take());
        let mut homes = homes();
        let Some(home) = homes.homes.get_mut(&self.root) else {
            return;
        };
        if home.dir != self.home {
            return;
        }
        home.workers = home.workers.saturating_sub(1);
        if home.workers == 0
            && let Some(home) = homes.homes.remove(&self.root)
        {
            remove_home(&home.dir, euid());
        }
    }
}

/// A fresh working directory for a worker, owner-only, in this process's
/// home under `root` (a canonical path), made first when there is none,
/// after a sweep of `root` the first time.
pub(crate) fn worker_dir(root: &Path) -> io::Result<WorkerDir> {
    let home = {
        let mut homes = homes();
        let Homes { homes, swept } = &mut *homes;
        if !homes.contains_key(root) {
            if swept.insert(root.to_path_buf()) {
                sweep(root, euid(), homes);
            }
            homes.insert(root.to_path_buf(), make_home(root)?);
        }
        let home = homes
            .get_mut(root)
            .ok_or_else(|| io::Error::other("no home"))?;
        home.workers += 1;
        home.dir.clone()
    };
    // Counted first: when the directory cannot be made, the drop uncounts it.
    let mut made = WorkerDir {
        dir: None,
        root: root.to_path_buf(),
        home,
    };
    made.dir = Some(
        tempfile::Builder::new()
            .prefix(WORKER_PREFIX)
            .permissions(owner_only())
            .tempdir_in(&made.home)?,
    );
    Ok(made)
}

/// Removes this process's homes, and the workers' directories left in
/// them: what a stop in order calls once its workers are stopped. A worker
/// still running keeps running; its directory, which it never uses, is
/// removed when empty.
pub fn release_scratch() {
    let released = std::mem::take(&mut homes().homes);
    let euid = euid();
    for home in released.into_values() {
        remove_home(&home.dir, euid);
    }
}

/// The sweep of `root` as the user `euid` runs it, for tests that check
/// it leaves another user's home alone (EXE-003).
#[doc(hidden)]
pub fn sweep_scratch_as(root: &Path, euid: u32) {
    let homes = homes();
    sweep(root, euid, &homes.homes);
}

/// A new home under `root`, its lock held. Another process's sweep can
/// meet the home before it is locked: it removes the home while it is empty
/// and has no lock yet, or locks and removes it once the lock is there. In
/// both cases that home is left to it and another is made: the lock taken
/// counts only when it is still the home's `lock`, and once it is, no sweep
/// can take it.
fn make_home(root: &Path) -> io::Result<Home> {
    for _ in 0..HOME_TRIES {
        let dir = tempfile::Builder::new()
            .prefix(HOME_PREFIX)
            .permissions(owner_only())
            .tempdir_in(root)?
            .keep();
        let lock = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(LOCK))
        {
            Ok(lock) => lock,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if lock.try_lock().is_ok() && same_file(&lock, &dir.join(LOCK)) {
            return Ok(Home {
                dir,
                _lock: lock,
                workers: 0,
            });
        }
    }
    Err(io::Error::other(format!(
        "no home under {} could be locked in {HOME_TRIES} tries",
        root.display()
    )))
}

/// Removes the homes under `root` that `euid` owns and no process holds,
/// except this process's own (`ours`). Errors leave a home alone.
fn sweep(root: &Path, euid: u32, ours: &HashMap<PathBuf, Home>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|name| name.starts_with(HOME_PREFIX))
        {
            continue;
        }
        let dir = entry.path();
        if !owned_dir(&dir, euid) || ours.values().any(|home| home.dir == dir) {
            continue;
        }
        match open_lock(&dir) {
            Ok(lock) => {
                if owned_file(&lock, euid) && lock.try_lock().is_ok() {
                    remove_home(&dir, euid);
                }
            }
            // A home with no lock: one being made, whose maker makes another
            // (`make_home`), or one whose maker died before its lock was
            // there. Only an empty one is removed.
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let _ = fs::remove_dir(&dir);
            }
            Err(_) => {}
        }
    }
}

/// Removes `dir`'s empty workers' directories that `euid` owns, then, when
/// nothing but its lock is left, the lock and `dir`. Anything else stays.
fn remove_home(dir: &Path, euid: u32) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut others = false;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            others = true;
            continue;
        };
        if name == LOCK {
            continue;
        }
        let path = entry.path();
        // `remove_dir` removes only an empty directory, and never follows a
        // link: a link is not a directory to `owned_dir`.
        if !(name.starts_with(WORKER_PREFIX)
            && owned_dir(&path, euid)
            && fs::remove_dir(&path).is_ok())
        {
            others = true;
        }
    }
    if !others {
        let _ = fs::remove_file(dir.join(LOCK));
        let _ = fs::remove_dir(dir);
    }
}

/// Whether `path` is a directory `euid` owns, its link not followed.
fn owned_dir(path: &Path, euid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && meta.uid() == euid)
}

/// Whether `lock` is a file `euid` owns.
fn owned_file(lock: &File, euid: u32) -> bool {
    lock.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.uid() == euid)
}

/// A home's lock, opened without following a link, and without waiting on
/// a FIFO planted in its place.
fn open_lock(dir: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(LOCK))
}

/// A directory's mode: tempfile otherwise makes it with the process's umask
/// (0775 under umask 002).
fn owner_only() -> fs::Permissions {
    fs::Permissions::from_mode(0o700)
}

/// Whether `file` is the file at `path`, its link not followed.
fn same_file(file: &File, path: &Path) -> bool {
    match (file.metadata(), fs::symlink_metadata(path)) {
        (Ok(open), Ok(named)) => open.dev() == named.dev() && open.ino() == named.ino(),
        _ => false,
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}
