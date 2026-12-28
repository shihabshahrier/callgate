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
//! - **A backstop** ([`release_scratch`]), which `callgate`'s `main` calls
//!   when it returns, removes the process's homes when something still
//!   holds a worker's directory then. It closes the registry too: a start
//!   that comes later (a type checker still being started, the pool
//!   replacing a killed worker) gets no directory, and so makes no home
//!   that nothing would remove (#633).
//! - **A sweep** of the root runs once per process, before it first makes a
//!   home there: a home whose lock no process holds (its process died) is
//!   removed, with the empty workers' directories in it. It holds no lock of
//!   this module's while it lists the root, which can take tens of
//!   milliseconds in a root of 100,000 entries.
//!
//! The sweep removes only what this user owns, by a name callgate makes,
//! never through a symbolic link, never a home whose lock a live process
//! holds, and only empty directories: anything else is left alone, and
//! nothing it meets makes a worker fail to start (threat-model.md). It
//! reaches what it removes through descriptors, never by a path: the root
//! is opened once; each home is opened from it without following a link
//! and checked with `fstat`; the home's lock and workers' directories are
//! opened, checked and removed from the home's descriptor; and the home
//! itself is removed by its name in the root with `AT_REMOVEDIR`, which
//! removes only an empty directory. So the claims hold in any root, not
//! only in a sticky one where nobody else can rename this user's entries.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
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
    /// Set by [`release_scratch`]: no worker's directory is made after it.
    closed: bool,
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
            remove_own_home(&home.dir, euid());
        }
    }
}

/// Why no worker's directory was made.
#[derive(Debug)]
pub(crate) enum NoDir {
    /// After [`release_scratch`]: the process is ending (#633). A start
    /// that meets it is not a failure of what it started.
    Released,
    /// The file system refused.
    Io(io::Error),
}

impl From<io::Error> for NoDir {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A fresh working directory for a worker, owner-only, in this process's
/// home under `root` (a canonical path), made first when there is none,
/// after a sweep of `root` the first time. After [`release_scratch`] it is
/// [`NoDir::Released`], and nothing is made, not even the sweep (#633).
///
/// The sweep runs with no lock held, so another pool's first worker, or a
/// worker's directory being dropped, does not wait for it. A home this
/// process makes or holds meanwhile is safe from it as from another
/// process's sweep: `flock` locks belong to the open file, so the sweep's
/// own `try_lock` fails on a home whose lock this process holds.
///
/// The worker's directory is made under the registry's lock, as its home
/// is, and [`release_scratch`] takes the homes and closes the registry in
/// one hold of that lock. So every start is whole before the release takes
/// its home, with its directory there to be listed and removed, or it
/// meets the closed registry and makes nothing (#633).
pub(crate) fn worker_dir(root: &Path) -> Result<WorkerDir, NoDir> {
    let first = {
        let mut homes = homes();
        if homes.closed {
            return Err(NoDir::Released);
        }
        homes.swept.insert(root.to_path_buf())
    };
    if first {
        sweep(root, euid());
    }
    let mut homes = homes();
    if homes.closed {
        return Err(NoDir::Released);
    }
    let Homes { homes, .. } = &mut *homes;
    if !homes.contains_key(root) {
        homes.insert(root.to_path_buf(), make_home(root)?);
    }
    let home = homes
        .get_mut(root)
        .ok_or_else(|| io::Error::other("no home"))?;
    #[cfg(test)]
    tests::at(tests::Place::Counted);
    let made = tempfile::Builder::new()
        .prefix(WORKER_PREFIX)
        .permissions(owner_only())
        .tempdir_in(&home.dir);
    match made {
        Ok(dir) => {
            home.workers += 1;
            Ok(WorkerDir {
                dir: Some(dir),
                root: root.to_path_buf(),
                home: home.dir.clone(),
            })
        }
        // A home made for this directory alone goes with it.
        Err(err) => {
            if home.workers == 0
                && let Some(home) = homes.remove(root)
            {
                remove_own_home(&home.dir, euid());
            }
            Err(err.into())
        }
    }
}

/// Removes this process's homes, and the workers' directories left in
/// them: what a stop in order calls once its workers are stopped. A worker
/// still running keeps running; its directory, which it never uses, is
/// removed when empty. From then on no worker's directory is made in this
/// process: a start that asks for one gets [`NoDir::Released`] (#633).
pub fn release_scratch() {
    // The take and the close are one hold of the registry's lock (#633).
    let released = {
        let mut homes = homes();
        homes.closed = true;
        std::mem::take(&mut homes.homes)
    };
    let euid = euid();
    for home in released.into_values() {
        remove_own_home(&home.dir, euid);
    }
}

/// The sweep of `root` as the user `euid` runs it, for tests that check
/// it leaves another user's home alone (EXE-003).
#[doc(hidden)]
pub fn sweep_scratch_as(root: &Path, euid: u32) {
    sweep(root, euid);
}

/// A new home under `root`, its lock held. Another process's sweep can
/// meet the home before it is locked: it removes the home while it is empty
/// and has no lock yet, or locks and removes it once the lock is there. In
/// both cases that home is left to it and another is made: the lock taken
/// counts only when it is still the home's `lock`, and once it is, no sweep
/// can take it. The lock is made and checked from the home's descriptor.
fn make_home(root: &Path) -> io::Result<Home> {
    let euid = euid();
    let root_fd = open_dir(root)?;
    for _ in 0..HOME_TRIES {
        let dir = tempfile::Builder::new()
            .prefix(HOME_PREFIX)
            .permissions(owner_only())
            .tempdir_in(root)?
            .keep();
        let Some(home) = dir
            .file_name()
            .and_then(|name| open_owned_dir(root_fd.as_fd(), name, euid))
        else {
            continue;
        };
        let lock = match rustix::fs::openat(
            &home,
            LOCK,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(lock) => File::from(lock),
            // The home was removed: creating in a removed directory fails so.
            Err(rustix::io::Errno::NOENT) => continue,
            Err(err) => return Err(err.into()),
        };
        if lock.try_lock().is_ok() && is_lock_of(&lock, home.as_fd()) {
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

/// Removes the homes under `root` that `euid` owns and no process holds.
/// This process's own homes are among those held. Errors leave a home
/// alone.
fn sweep(root: &Path, euid: u32) {
    let Ok(root_fd) = open_dir(root) else {
        return;
    };
    let Ok(entries) = Dir::read_from(&root_fd) else {
        return;
    };
    // The homes' names first, then each home: nothing is removed from the
    // root while it is listed.
    let names: Vec<Vec<u8>> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_bytes().to_vec())
        .filter(|name| name.starts_with(HOME_PREFIX.as_bytes()))
        .collect();
    for name in names {
        let name = OsStr::from_bytes(&name);
        let Some(home) = open_owned_dir(root_fd.as_fd(), name, euid) else {
            continue;
        };
        match open_lock(home.as_fd(), euid) {
            Ok(lock) => {
                if lock.try_lock().is_ok() {
                    remove_home(root_fd.as_fd(), name, home.as_fd(), euid);
                }
            }
            // A home with no lock: one being made, whose maker makes another
            // (`make_home`), or one whose maker died before its lock was
            // there. Only an empty one is removed.
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let _ = rustix::fs::unlinkat(&root_fd, name, AtFlags::REMOVEDIR);
            }
            Err(_) => {}
        }
    }
}

/// Removes this process's own home `dir` as the sweep would, through
/// descriptors.
fn remove_own_home(dir: &Path, euid: u32) {
    let (Some(root), Some(name)) = (dir.parent(), dir.file_name()) else {
        return;
    };
    let Ok(root) = open_dir(root) else {
        return;
    };
    if let Some(home) = open_owned_dir(root.as_fd(), name, euid) {
        remove_home(root.as_fd(), name, home.as_fd(), euid);
    }
}

/// Removes, from the home's descriptor `home`, its empty workers'
/// directories that `euid` owns; then, when nothing but its lock is left,
/// the lock, and the home by its `name` in `root`, which removes it only
/// when it is empty. Anything else stays. A worker's directory listed and
/// then gone ("no such file" from the look or from the removal) counts as
/// removed: a `WorkerDir` dropped on another thread meanwhile removes its
/// own directory, and then finds the home already taken from the registry
/// (#633). Any other error keeps the home and its lock.
fn remove_home(root: BorrowedFd<'_>, name: &OsStr, home: BorrowedFd<'_>, euid: u32) {
    let Ok(entries) = Dir::read_from(home) else {
        return;
    };
    let mut others = false;
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name().to_bytes().to_vec()),
            Err(_) => others = true,
        }
    }
    #[cfg(test)]
    tests::at(tests::Place::Listed);
    for entry in names {
        if entry == b"." || entry == b".." || entry == LOCK.as_bytes() {
            continue;
        }
        let entry = OsStr::from_bytes(&entry);
        // `AT_REMOVEDIR` removes only an empty directory, and a link is not
        // a directory to `statat` with `AT_SYMLINK_NOFOLLOW`.
        let removed = entry.as_bytes().starts_with(WORKER_PREFIX.as_bytes())
            && match rustix::fs::statat(home, entry, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => {
                    #[cfg(test)]
                    tests::at(tests::Place::Looked);
                    is_owned(&stat, FileType::Directory, euid)
                        && matches!(
                            rustix::fs::unlinkat(home, entry, AtFlags::REMOVEDIR),
                            Ok(()) | Err(rustix::io::Errno::NOENT)
                        )
                }
                Err(errno) => errno == rustix::io::Errno::NOENT,
            };
        if !removed {
            others = true;
        }
    }
    if !others {
        let _ = rustix::fs::unlinkat(home, LOCK, AtFlags::empty());
        let _ = rustix::fs::unlinkat(root, name, AtFlags::REMOVEDIR);
    }
}

/// A directory, opened to be listed and to open what is in it.
fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    Ok(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// `name` in the directory `dir`, opened without following a link, when it
/// is a directory `euid` owns.
fn open_owned_dir(dir: BorrowedFd<'_>, name: &OsStr, euid: u32) -> Option<OwnedFd> {
    let home = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let stat = rustix::fs::fstat(&home).ok()?;
    is_owned(&stat, FileType::Directory, euid).then_some(home)
}

/// A home's lock, opened from the home's descriptor without following a
/// link and without waiting on a FIFO planted in its place, when it is a
/// regular file `euid` owns.
fn open_lock(home: BorrowedFd<'_>, euid: u32) -> io::Result<File> {
    let lock = rustix::fs::openat(
        home,
        LOCK,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let stat = rustix::fs::fstat(&lock)?;
    if !is_owned(&stat, FileType::RegularFile, euid) {
        return Err(io::Error::other("not a lock of this user's"));
    }
    Ok(File::from(lock))
}

/// Whether `stat` is of a `kind` that `euid` owns.
fn is_owned(stat: &rustix::fs::Stat, kind: FileType, euid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == kind && stat.st_uid == euid
}

/// Whether `lock` is still the file named `lock` in the home `home`.
fn is_lock_of(lock: &File, home: BorrowedFd<'_>) -> bool {
    match (
        rustix::fs::fstat(lock),
        rustix::fs::statat(home, LOCK, AtFlags::SYMLINK_NOFOLLOW),
    ) {
        (Ok(open), Ok(named)) => open.st_dev == named.st_dev && open.st_ino == named.st_ino,
        _ => false,
    }
}

/// A directory's mode: tempfile otherwise makes it with the process's umask
/// (0775 under umask 002).
fn owner_only() -> fs::Permissions {
    fs::Permissions::from_mode(0o700)
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;
    use std::sync::mpsc;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use super::{WorkerDir, release_scratch, worker_dir};

    /// The places where another thread's work can land in a race of #633.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) enum Place {
        /// In a home's removal, between its list of the home and its
        /// removals.
        Listed,
        /// In a home's removal, between its look at a worker's directory
        /// (`statat`) and its removal of it (`unlinkat`).
        Looked,
        /// In `worker_dir`, once the home is counted for the worker, before
        /// the worker's directory is made.
        Counted,
    }

    /// A place, and what a thread runs when it reaches it.
    type Hook = (Place, Box<dyn FnOnce()>);

    thread_local! {
        /// What this thread runs when it reaches the place, once.
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Runs this thread's hook when it is for `place`.
    pub(super) fn at(place: Place) {
        let hook = HOOK.with(|hook| {
            let mut hook = hook.borrow_mut();
            if hook.as_ref().is_some_and(|(at, _)| *at == place) {
                hook.take()
            } else {
                None
            }
        });
        if let Some((_, hook)) = hook {
            hook();
        }
    }

    /// Sets this thread's hook for `place`.
    fn hook(place: Place, run: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some((place, Box::new(run))));
    }

    /// Waits until `dir` is gone, up to 10 s, and says so.
    fn gone(dir: &Path) {
        let until = Instant::now() + Duration::from_secs(10);
        while dir.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!dir.exists(), "the drop did not remove {}", dir.display());
    }

    /// The release of the process's homes, with a worker's directory held
    /// and dropped on another thread when the release reaches `place`.
    /// What is left under the root at the end.
    fn dropped_at(place: Place) -> Vec<String> {
        let scratch = tempfile::tempdir().expect("a root");
        let root = std::fs::canonicalize(scratch.path()).expect("its canonical path");
        let held = worker_dir(&root).expect("a worker's directory");
        let dir = held.path().to_path_buf();
        assert!(dir.is_dir(), "{}", dir.display());
        let (send, receive) = mpsc::channel::<WorkerDir>();
        let dropper = std::thread::spawn(move || drop(receive.recv().expect("the held directory")));
        hook(place, move || {
            send.send(held).expect("hand the directory over");
            gone(&dir);
        });
        release_scratch();
        dropper.join().expect("the drop ended");
        names(&root)
    }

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

    /// The race of #633, without load: `release_scratch` lists the home;
    /// then, before it removes what it listed, another thread drops a
    /// worker's directory, which removes the directory and finds the home
    /// already taken from the registry. The release meets the directory
    /// gone, and that counts as removed: the home and its lock go. (Before,
    /// it counted as something it could not remove, so the home and its
    /// lock stayed, and nothing removed them after.) Like the scratch
    /// tests of `tests/it`, this needs a process of its own, as nextest
    /// runs it: `release_scratch` is the process's.
    #[test]
    fn exe_003_a_workers_directory_dropped_while_the_release_lists_its_home_leaves_no_home() {
        assert_eq!(
            dropped_at(Place::Listed),
            Vec::<String>::new(),
            "a release that met a worker's directory already gone kept the home"
        );
    }

    /// The same race, landing between the release's look at the worker's
    /// directory and its removal: the look finds the directory, and the
    /// removal finds it gone. That counts as removed too (the reviewer's
    /// finding 1 on `c223f82b`, 8133641235).
    #[test]
    fn exe_003_a_workers_directory_dropped_between_the_releases_look_and_removal_leaves_no_home() {
        assert_eq!(
            dropped_at(Place::Looked),
            Vec::<String>::new(),
            "a release whose removal met a worker's directory already gone kept the home"
        );
    }

    /// A start under way when the release runs (the reviewer's finding 2 on
    /// `c223f82b`, 8133641235; the window of the design note, 8133406364):
    /// its home is counted, and its directory not yet made, when the
    /// release starts on another thread. That release must not list the
    /// home before the directory is made and then remove the home's lock
    /// while the directory keeps the home: the home would stay, without its
    /// lock, after the start dropped its directory. Here the start waits up
    /// to 2 s for the release to list the home, then makes its directory;
    /// the release removes what it listed once the start has its
    /// directory. At the end the root must be empty.
    #[test]
    fn exe_003_a_start_that_makes_its_directory_while_the_release_runs_leaves_no_home() {
        let scratch = tempfile::tempdir().expect("a root");
        let root = std::fs::canonicalize(scratch.path()).expect("its canonical path");
        let (listed, has_listed) = mpsc::channel::<()>();
        let (go, may_go) = mpsc::channel::<()>();
        let (send_releaser, releaser) = mpsc::channel::<JoinHandle<()>>();
        hook(Place::Counted, move || {
            let release = std::thread::spawn(move || {
                hook(Place::Listed, move || {
                    let _ = listed.send(());
                    let _ = may_go.recv_timeout(Duration::from_secs(10));
                });
                release_scratch();
            });
            let _ = has_listed.recv_timeout(Duration::from_secs(2));
            send_releaser.send(release).expect("hand the release over");
        });
        let started = worker_dir(&root);
        assert!(started.is_ok(), "the start made no directory");
        let _ = go.send(());
        releaser
            .recv()
            .expect("the release was started")
            .join()
            .expect("the release ended");
        drop(started);
        assert_eq!(
            names(&root),
            Vec::<String>::new(),
            "a start that made its directory while the release ran left the home"
        );
    }
}
