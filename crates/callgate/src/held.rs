//! Lock files that prove a stored run's process gone (#589, APP-006).
//!
//! A process that stores or claims runs (`serve`, or a program that embeds
//! the library as it does) takes an exclusive lock on a file of its own,
//! `held/<id>.lock` beside the journal, before it stores or claims
//! anything. It keeps the lock until it exits: the handle is never closed.
//! The operating system ends the lock with the process, however the process
//! ends. A row names the process that holds it: `holder` for its
//! `live_until_ms`, `claimer` for a claim's lease. Another process that
//! finds such a hold tries a shared lock on the holder's file, which it
//! opens without creating it:
//!
//! - the lock is got: the holder is gone;
//! - the lock is refused: the holder is alive;
//! - anything else proves nothing, and the row's time bounds stand.
//!
//! A process makes its file, and trusts another's, only where its own
//! check says the journal's file system is local: a type on a list of
//! those that one kernel mounts. A share that other machines reach may keep
//! its locks per machine, so it proves nothing. The locks used belong to
//! the open file: `flock` on Linux and macOS, `LockFileEx` on Windows. A
//! second open and close of the file in the same process does not end
//! them, as it would end a POSIX record lock.
//!
//! A live process is never read as gone, with one exception: its file
//! replaced under it, as by restoring the journal's directory while its
//! `serve` runs. The directory is trusted as the store is.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

/// The most lock files of other processes one start looks at to remove
/// (criterion 6).
const SWEEP_MOST: usize = 64;

/// The most names a process draws for its own file before it starts with
/// none.
const OWN_TRIES: usize = 8;

/// Whether `id` is a name `Suspensions` draws: `srv_` and 26 Crockford
/// digits. A bare `srv_`, drawn with no randomness, never gets a file and
/// proves nothing (point 3 of the architect's amendments, 8112903064).
pub(crate) fn drawn(id: &str) -> bool {
    id.strip_prefix("srv_").is_some_and(|digits| {
        digits.len() == 26
            && digits
                .bytes()
                .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
    })
}

/// What a try of another process's lock proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    /// Nothing holds its lock: the process is gone.
    Gone,
    /// Its lock is held: the process may be alive.
    Alive,
    /// No file, or no lock to try: nothing is proved.
    Nothing,
}

/// The lock files beside one journal, on a file system this process found
/// local.
#[derive(Debug)]
pub(crate) struct Held {
    dir: PathBuf,
}

impl Held {
    /// `held/` beside the journal at `journal`, created owner-only when it
    /// is missing. `None` when the journal's file system is not known to be
    /// local, or the directory cannot be made.
    pub(crate) fn beside(journal: &Path) -> Option<Held> {
        let parent = journal.parent()?;
        if !local(parent) {
            return None;
        }
        let dir = parent.join("held");
        #[cfg(unix)]
        let builder = {
            let mut builder = std::fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = std::fs::DirBuilder::new();
        match builder.create(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
        std::fs::symlink_metadata(&dir)
            .is_ok_and(|meta| meta.is_dir())
            .then_some(Held { dir })
    }

    /// `held/` beside the journal at `journal` as it is, for a reader that
    /// writes nothing (`runs`, `doctor`): `None` when it is not there, or
    /// its file system is not known to be local.
    pub(crate) fn existing_beside(journal: &Path) -> Option<Held> {
        let parent = journal.parent()?;
        let dir = parent.join("held");
        (local(parent) && std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()))
            .then_some(Held { dir })
    }

    /// A file of this process's own: created new under a name `draw` gives,
    /// locked, then checked to be the file at that name, and drawn again
    /// under another name when it is not (a start's sweep may remove a
    /// file between its creation and its lock). A file this process made
    /// and could not lock is removed, so no file names a process that holds
    /// no lock on it (finding 2 of the reviewer's read 8116573322). Its
    /// handle is leaked, so the lock holds until the process exits. The
    /// name, or `None` when no file could be made.
    pub(crate) fn own(
        &self,
        first: &str,
        mut draw: impl FnMut() -> Option<String>,
    ) -> Option<String> {
        let mut id = first.to_owned();
        for _ in 0..OWN_TRIES {
            if !drawn(&id) {
                return None;
            }
            let path = self.file(&id);
            if let Ok(file) = create_new(&path) {
                hold_if_asked("own_file_made");
                let locked = !test_held("no-lock") && file.try_lock().is_ok();
                let here = is_at(&file, &path);
                if locked && here {
                    reopen_if_asked(&path);
                    // Never closed: the operating system ends the lock
                    // with the process (point 4 of the amendments).
                    std::mem::forget(file);
                    return Some(id);
                }
                // Windows refuses the delete while this handle is open (it
                // is not shared for deletion), so there the file is let go
                // and closed first; elsewhere it is removed while open, so
                // `here` is about the very path removed.
                #[cfg(windows)]
                {
                    if locked {
                        let _ = file.unlock();
                    }
                    drop(file);
                    if here {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                #[cfg(not(windows))]
                {
                    if here {
                        let _ = std::fs::remove_file(&path);
                    }
                    if locked {
                        let _ = file.unlock();
                    }
                }
            }
            id = draw()?;
        }
        None
    }

    /// What a try of process `id`'s lock proves. The shared lock got is
    /// unlocked at once, not only closed: a child forked meanwhile would
    /// keep a lock that a close leaves (finding 1 of the reviewer's read
    /// 8116573322).
    pub(crate) fn prove(&self, id: &str) -> Proof {
        let Some(file) = self.existing(id, false) else {
            return Proof::Nothing;
        };
        match file.try_lock_shared() {
            Ok(()) => {
                let _ = file.unlock();
                Proof::Gone
            }
            Err(std::fs::TryLockError::WouldBlock) => Proof::Alive,
            Err(std::fs::TryLockError::Error(_)) => Proof::Nothing,
        }
    }

    /// Up to [`SWEEP_MOST`] files of processes other than `own`, opened and
    /// not locked: what a start's sweep looks at. It locks a file only to
    /// remove it, once the store says no row names its process with a hold
    /// in force ([`remove`](Self::remove)), so a sweep never makes a proof
    /// read `Alive` (part A of the architect's read 8116596634).
    pub(crate) fn unheld(&self, own: Option<&str>) -> Vec<(String, File)> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let id = name.strip_suffix(".lock")?;
                (drawn(id) && Some(id) != own).then(|| id.to_owned())
            })
            .take(SWEEP_MOST)
            .filter_map(|id| {
                let file = self.existing(&id, true)?;
                Some((id, file))
            })
            .collect()
    }

    /// Removes process `id`'s file, `file`, if its shared lock is got: the
    /// process is gone. The lock is held while the file is removed, then
    /// unlocked. A shared lock shows the owner gone as an exclusive one
    /// does, and a proof's shared try never collides with it. A process
    /// between creating its file and locking it loses its own try then,
    /// and draws another name.
    pub(crate) fn remove(&self, id: &str, file: File) {
        if file.try_lock_shared().is_ok() {
            let _ = std::fs::remove_file(self.file(id));
            let _ = file.unlock();
        }
    }

    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.lock"))
    }

    /// Process `id`'s file, opened without creating it, for reading, and
    /// for writing too when `write`, when it is a regular file.
    fn existing(&self, id: &str, write: bool) -> Option<File> {
        if !drawn(id) {
            return None;
        }
        let path = self.file(id);
        if !std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
            return None;
        }
        OpenOptions::new().read(true).write(write).open(path).ok()
    }
}

/// `path`, created new, owner-only. On Windows it is not shared for
/// deletion, so no sweep removes it while this process lives.
fn create_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0x1 | 0x2);
    options.open(path)
}

/// Whether `file` is the file at `path`.
#[cfg(unix)]
fn is_at(file: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (file.metadata(), std::fs::symlink_metadata(path)) {
        (Ok(open), Ok(named)) => open.dev() == named.dev() && open.ino() == named.ino(),
        _ => false,
    }
}

/// Whether `file` is the file at `path`: on Windows no other process can
/// remove or replace it while it is open unshared for deletion.
#[cfg(not(unix))]
fn is_at(_file: &File, path: &Path) -> bool {
    path.is_file()
}

/// Whether `dir` is on a file system that one kernel mounts, whose locks
/// every process using it sees (point 6 of the amendments): a list of
/// types known to be local, so a type not on it proves nothing.
fn local(dir: &Path) -> bool {
    if test_held("not-local") {
        return false;
    }
    local_type(dir)
}

/// Linux: ext2/3/4, XFS, Btrfs, F2FS, tmpfs, ZFS, and overlayfs, whose
/// upper layer a lock file is created in and never copied up from.
#[cfg(target_os = "linux")]
fn local_type(dir: &Path) -> bool {
    const LOCAL: [i128; 7] = [
        0xEF53,      // ext2, ext3, ext4
        0x5846_5342, // xfs
        0x9123_683E, // btrfs
        0xF2F5_2010, // f2fs
        0x0102_1994, // tmpfs
        0x2FC1_2FC1, // zfs
        0x794C_7630, // overlayfs
    ];
    rustix::fs::statfs(dir).is_ok_and(|stat| {
        let kind = i128::from(stat.f_type) & 0xFFFF_FFFF;
        LOCAL.contains(&kind)
    })
}

/// macOS: APFS and HFS+.
#[cfg(target_os = "macos")]
fn local_type(dir: &Path) -> bool {
    rustix::fs::statfs(dir).is_ok_and(|stat| {
        let name: Vec<u8> = stat
            .f_fstypename
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c.to_ne_bytes()[0])
            .collect();
        matches!(name.as_slice(), b"apfs" | b"hfs")
    })
}

/// Windows: a fixed drive or a RAM disk, reached by a drive letter, not by
/// a UNC path.
#[cfg(windows)]
fn local_type(dir: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};
    let Ok(dir) = std::path::absolute(dir) else {
        return false;
    };
    let on_a_drive = matches!(
        dir.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    );
    if !on_a_drive {
        return false;
    }
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut root = [0u16; 261];
    // SAFETY: `wide` ends with a 0; `root` holds `root.len()` u16s, the
    // length passed.
    #[allow(unsafe_code)]
    let found = unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), 261) };
    if found == 0 {
        return false;
    }
    // SAFETY: `root` was filled by GetVolumePathNameW and ends with a 0.
    #[allow(unsafe_code)]
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    // DRIVE_FIXED (3) and DRIVE_RAMDISK (6).
    matches!(kind, 3 | 6)
}

/// Anywhere else nothing is proved.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn local_type(_dir: &Path) -> bool {
    false
}

/// `CALLGATE_TEST_HELD=<value>` (test-hooks builds only, #589's tests):
/// `not-local`, the journal's file system read as not local;
/// `no-random`, a process named the bare `srv_`; `reopen`, a process
/// opens and closes its own file once more after it took its lock;
/// `no-lock`, a process's lock on its own file refused.
#[cfg(feature = "test-hooks")]
pub(crate) fn test_held(value: &str) -> bool {
    std::env::var("CALLGATE_TEST_HELD").as_deref() == Ok(value)
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) fn test_held(_value: &str) -> bool {
    false
}

fn reopen_if_asked(path: &Path) {
    if test_held("reopen") {
        drop(File::open(path));
    }
}

/// The test stage `own_file_made` (test-hooks builds only): a process's
/// own file created and not yet locked, held as `hold_if_asked` holds its
/// stages, but blocking, since a process makes its file before it serves.
#[cfg(feature = "test-hooks")]
fn hold_if_asked(stage: &str) {
    let Ok(named) = std::env::var("CALLGATE_TEST_STORE") else {
        return;
    };
    let Some((stages, dir)) = callgate_journal::hold::named_hold(&named) else {
        return;
    };
    if !stages.split(',').any(|named| named == stage) {
        return;
    }
    let dir = Path::new(dir);
    if std::fs::write(dir.join(format!("{stage}-held")), b"").is_err() {
        return;
    }
    let release = dir.join(format!("{stage}-release"));
    for _ in 0..6_000 {
        if release.exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[cfg(not(feature = "test-hooks"))]
fn hold_if_asked(_stage: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(n: usize) -> String {
        format!("srv_{n:0>26}")
    }

    #[test]
    fn app_006_589_only_a_drawn_name_is_a_process_name() {
        assert!(drawn(&name(7)));
        for bad in [
            "srv_".to_owned(),
            format!("../held/{}", name(7)),
            format!("{}/..", name(7)),
            "srv_0000000000000000000000000I".to_owned(),
            format!("{}0", name(7)),
        ] {
            assert!(!drawn(&bad), "{bad}");
        }
    }

    #[test]
    fn app_006_589_a_try_proves_gone_alive_or_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let held = Held::beside(&dir.path().join("journal.db")).expect("a local held/");
        let own = held.own(&name(1), || None).expect("an own file");
        // Held by a live process: this one, through another open file.
        assert_eq!(held.prove(&own), Proof::Alive);
        // Its file there and its lock free: gone.
        std::fs::write(
            dir.path().join("held").join(format!("{}.lock", name(2))),
            b"",
        )
        .expect("a left-over file");
        assert_eq!(held.prove(&name(2)), Proof::Gone);
        // No file, or a name that is not a process's: nothing.
        assert_eq!(held.prove(&name(3)), Proof::Nothing);
        assert_eq!(held.prove(&format!("../held/{}", name(2))), Proof::Nothing);
        // A try creates nothing.
        assert!(
            !dir.path()
                .join("held")
                .join(format!("{}.lock", name(3)))
                .exists()
        );
    }

    #[test]
    fn app_006_589_a_lock_a_sweep_lets_go_is_let_go_for_a_child_too() {
        // Finding 1 of the reviewer's read 8116573322, with the tester's
        // read of `b9534267` (8117154220) and 8117120286: a dead process's
        // file in a sweep's hand, a copy of the sweep's handle kept as a
        // child forked meanwhile keeps it (`try_clone`). The sweep lets the
        // file go through its own function (`remove`); then, the copy still
        // open, an exclusive try on another handle of the file succeeds.
        // Only an unlock gives that: it ends a lock for every copy, and a
        // close leaves it with the copy.
        let dir = tempfile::tempdir().expect("dir");
        let held = Held::beside(&dir.path().join("journal.db")).expect("a local held/");
        let path = dir.path().join("held").join(format!("{}.lock", name(1)));
        std::fs::write(&path, b"").expect("a dead process's file");
        let other = File::open(&path).expect("another handle");
        let (id, file) = held.unheld(None).pop().expect("the file in hand");
        let child = file.try_clone().expect("a child's copy");
        held.remove(&id, file);
        assert!(
            other.try_lock().is_ok(),
            "the sweep let the file go, and its lock stayed with the child's copy"
        );
        drop(child);
    }

    #[test]
    fn app_006_589_a_proof_of_a_file_a_sweep_has_in_hand_says_gone() {
        // Part A of the architect's read 8116596634: a sweep never makes a
        // proof read `Alive`, also while it has the file in hand.
        let dir = tempfile::tempdir().expect("dir");
        let held = Held::beside(&dir.path().join("journal.db")).expect("a local held/");
        std::fs::write(
            dir.path().join("held").join(format!("{}.lock", name(1))),
            b"",
        )
        .expect("a dead process's file");
        let in_hand = held.unheld(None);
        assert_eq!(in_hand.len(), 1);
        assert_eq!(held.prove(&name(1)), Proof::Gone);
        drop(in_hand);
    }

    #[test]
    fn app_006_589_a_sweep_takes_at_most_64_files_and_never_a_held_one() {
        let dir = tempfile::tempdir().expect("dir");
        let held = Held::beside(&dir.path().join("journal.db")).expect("a local held/");
        let own = held.own(&name(0), || None).expect("an own file");
        let other = Held::beside(&dir.path().join("journal.db")).expect("held/ again");
        let live = other
            .own(&name(71), || None)
            .expect("a live process's file");
        for n in 1..=70 {
            std::fs::write(
                dir.path().join("held").join(format!("{}.lock", name(n))),
                b"",
            )
            .expect("a left-over file");
        }
        let in_hand = held.unheld(Some(&own));
        assert_eq!(in_hand.len(), 64, "a sweep looks at 64 files");
        assert!(
            in_hand.iter().all(|(id, _)| *id != own),
            "its own file was taken"
        );
        for (id, file) in in_hand {
            held.remove(&id, file);
        }
        // A second pass reaches every file left, the live one among them
        // (the tester's ask in 8118553606).
        for (id, file) in held.unheld(Some(&own)) {
            held.remove(&id, file);
        }
        let left = std::fs::read_dir(dir.path().join("held"))
            .expect("held/")
            .count();
        // 72 files: its own, a live process's, and 70 left over. Each
        // left-over one went; its own and the live one stayed.
        assert_eq!(left, 2, "left: {left}");
        assert!(dir.path().join("held").join(format!("{own}.lock")).exists());
        assert!(
            dir.path()
                .join("held")
                .join(format!("{live}.lock"))
                .exists()
        );
    }
}
