//! `callgate.lock` as `serve` and `callgate tools` hold it (CON-004;
//! interface.md, "Pinning"; rulings on #224). The lock is read at start: a
//! lock that does not parse stops the command, naming the file and the
//! place. After that, each request that reads the tools compares the file's
//! (inode, size, modification time) with what was read, and reads it again
//! when they changed. A lock that no longer reads, or is gone, leaves the
//! pins read before in force and is logged at `error`: no tool leaves
//! quarantine, and none enters it, through an unreadable lock. Nothing here
//! writes the lock: only `callgate tools accept` and `callgate init` do.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use callgate_catalog::lock::{Lock, file_hash};

use callgate_journal::PendingTools;

/// What a file's metadata says about its content: when it differs, the file
/// was replaced or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    inode: u64,
    size: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    fn of(metadata: &std::fs::Metadata) -> Stamp {
        #[cfg(unix)]
        let inode = std::os::unix::fs::MetadataExt::ino(metadata);
        #[cfg(not(unix))]
        let inode = 0;
        Stamp {
            inode,
            size: metadata.len(),
            modified: metadata.modified().ok(),
        }
    }
}

/// A lock as read: what it pins, its file's hash (`None` when there is no
/// file), and the stamp it was read at.
struct Read {
    lock: Arc<Lock>,
    hash: Option<String>,
    stamp: Option<Stamp>,
}

/// The bytes of the lock file at `path`, or `None` when there is none. It
/// is read as the config is ([`crate::config::read_file`]): a regular file
/// only, so a pipe or a device can neither hang a command nor feed it
/// without end, and no more than `bound` bytes ([`crate::config::Loaded::lock_bound`],
/// #243 review).
pub(crate) fn lock_bytes(path: &Path, bound: usize) -> Result<Option<Vec<u8>>, String> {
    let shown = path.display();
    let bytes = match crate::config::read_file(path, bound) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read {shown}: {error}")),
    };
    if bytes.len() > bound {
        return Err(format!(
            "{shown} is larger than the {bound} bytes the config's listing caps allow a lock \
             (`listing_mb` in [limits], for each server)"
        ));
    }
    Ok(Some(bytes))
}

/// The lock at `path`: an empty one when there is no file. A file that
/// cannot be read or parsed is an error naming it and, for a parse error,
/// the place.
fn read(path: &Path, bound: usize) -> Result<Read, String> {
    let shown = path.display();
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Read {
                lock: Arc::new(Lock::new()),
                hash: None,
                stamp: None,
            });
        }
        Err(error) => return Err(format!("cannot read {shown}: {error}")),
    };
    let Some(bytes) = lock_bytes(path, bound)? else {
        return Ok(Read {
            lock: Arc::new(Lock::new()),
            hash: None,
            stamp: None,
        });
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{shown} is not UTF-8 text"))?;
    let lock = Lock::parse(text).map_err(|error| format!("{shown}: {error}"))?;
    Ok(Read {
        lock: Arc::new(lock),
        hash: Some(file_hash(&bytes)),
        stamp: Some(Stamp::of(&metadata)),
    })
}

/// The lock at `path`, read strictly: no file is a lock that pins nothing
/// (for `callgate doctor`, which reports, and pins nothing itself).
pub(crate) fn read_lock(path: &Path, bound: usize) -> Result<Arc<Lock>, String> {
    read(path, bound).map(|read| read.lock)
}

/// The lock's stamp now: `None` when there is no file, `Err` when its
/// metadata cannot be read.
fn stamp(path: &Path) -> Result<Option<Stamp>, ()> {
    match std::fs::metadata(path) {
        Ok(metadata) => Ok(Some(Stamp::of(&metadata))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// The lock a command holds, and the store its listings record pending
/// tools in.
pub(crate) struct Pins {
    path: PathBuf,
    /// The most bytes the lock may hold ([`crate::config::Loaded::lock_bound`]).
    bound: usize,
    state: Mutex<State>,
    pending: Arc<PendingTools>,
}

struct State {
    read: Read,
    /// The stamp of the last file that could not be read, so its error is
    /// logged once.
    refused: Option<Option<Stamp>>,
}

impl std::fmt::Debug for Pins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pins")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Pins {
    /// Reads the lock at `path` (no file: a lock that pins nothing). Listings
    /// record their pending tools in `pending`.
    pub(crate) fn load(
        path: PathBuf,
        bound: usize,
        pending: Arc<PendingTools>,
    ) -> Result<Pins, String> {
        let read = read(&path, bound)?;
        Ok(Pins {
            path,
            bound,
            state: Mutex::new(State {
                read,
                refused: None,
            }),
            pending,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reads the lock again if its file changed since it was read; whether
    /// the pins changed (module docs).
    pub(crate) fn refresh(&self) -> bool {
        let now = stamp(&self.path);
        if now == Ok(self.state().read.stamp) {
            return false;
        }
        let attempt = now.ok();
        // Read and parsed without the mutex, which every call's lookup
        // takes: then swapped in.
        let failure = match now {
            Ok(None) => Err(format!(
                "{} is gone; the pins read before stay in force until it is back",
                self.path.display()
            )),
            Ok(Some(_)) => read(&self.path, self.bound),
            Err(()) => Err(format!("cannot read {}", self.path.display())),
        };
        let mut state = self.state();
        if failure
            .as_ref()
            .is_ok_and(|read| read.stamp == state.read.stamp)
        {
            // Another refresh swapped this file in meanwhile.
            return false;
        }
        match failure {
            Ok(read) => {
                let changed = read.hash != state.read.hash;
                state.read = read;
                state.refused = None;
                changed
            }
            Err(error) => {
                if state.refused != attempt {
                    tracing::error!(
                        lock = %self.path.display(),
                        error = %error,
                        "the tool lock does not read; the pins read before stay in force",
                    );
                    state.refused = attempt;
                }
                false
            }
        }
    }

    /// The pins in force.
    pub(crate) fn lock(&self) -> Arc<Lock> {
        self.state().read.lock.clone()
    }

    /// The hash of the lock file in force, as stub headers carry it; `None`
    /// when there is no lock file.
    pub(crate) fn hash(&self) -> Option<String> {
        self.state().read.hash.clone()
    }

    /// Where pending tools are recorded.
    pub(crate) fn pending(&self) -> &PendingTools {
        &self.pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lock's bound in these tests.
    const BOUND: usize = 1 << 20;

    fn pins(dir: &Path) -> Pins {
        Pins::load(
            dir.join("callgate.lock"),
            BOUND,
            Arc::new(PendingTools::memory()),
        )
        .expect("loads")
    }

    #[test]
    fn con_004_no_lock_file_pins_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let pins = pins(dir.path());
        assert_eq!(*pins.lock(), Lock::new());
        assert_eq!(pins.hash(), None);
        assert!(!pins.refresh());
    }

    #[test]
    fn con_004_a_malformed_lock_at_start_names_the_file_and_line() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("callgate.lock"), "{\n oops").expect("write");
        let error = Pins::load(
            dir.path().join("callgate.lock"),
            BOUND,
            Arc::new(PendingTools::memory()),
        )
        .expect_err("refused");
        assert!(error.contains("callgate.lock: line 2"), "{error}");
    }

    #[test]
    fn con_004_a_changed_lock_is_read_again_and_a_broken_one_kept_out() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("callgate.lock");
        let pins = pins(dir.path());
        let mut lock = Lock::new();
        let tool: rmcp::model::Tool =
            serde_json::from_value(serde_json::json!({"name": "t", "inputSchema": {}}))
                .expect("tool");
        lock.insert("svc.t", callgate_catalog::lock::definition(&tool));
        std::fs::write(&path, lock.text()).expect("write");
        assert!(pins.refresh(), "a new lock file is read");
        assert_eq!(*pins.lock(), lock);
        let hash = pins.hash().expect("a hash");
        assert!(!pins.refresh(), "nothing changed");

        std::fs::write(&path, "{ not json").expect("write");
        assert!(!pins.refresh(), "a broken lock changes no pin");
        assert_eq!(*pins.lock(), lock);
        assert_eq!(pins.hash().as_deref(), Some(hash.as_str()));
        std::fs::remove_file(&path).expect("remove");
        assert!(!pins.refresh(), "a removed lock changes no pin");
        assert_eq!(*pins.lock(), lock);

        std::fs::write(&path, Lock::new().text()).expect("write");
        assert!(pins.refresh(), "a lock that reads again is in force");
        assert_eq!(*pins.lock(), Lock::new());
    }

    /// #243 review, finding 2: a lock that is a pipe, a device or too
    /// large is refused at start, naming the file, and at reload the pins
    /// read before stay in force. None is read without end or waited on.
    #[test]
    fn con_004_a_pipe_a_device_or_an_oversized_lock_is_refused() {
        type Make = fn(&Path);
        let kinds: [(&str, Make); 3] = [
            ("a pipe", |path| {
                let made = std::process::Command::new("mkfifo")
                    .arg(path)
                    .status()
                    .expect("mkfifo");
                assert!(made.success(), "mkfifo");
            }),
            ("a device", |path| {
                std::os::unix::fs::symlink("/dev/zero", path).expect("symlink");
            }),
            ("too large", |path| {
                std::fs::write(path, vec![b' '; BOUND + 1]).expect("write");
            }),
        ];
        let tool: rmcp::model::Tool =
            serde_json::from_value(serde_json::json!({"name": "t", "inputSchema": {}}))
                .expect("tool");
        for (kind, make) in kinds {
            // At start.
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("callgate.lock");
            make(&path);
            let error =
                Pins::load(path.clone(), BOUND, Arc::new(PendingTools::memory())).expect_err(kind);
            assert!(error.contains("callgate.lock"), "{kind}: {error}");
            assert!(
                error.contains("not a regular file") || error.contains("larger than"),
                "{kind}: {error}"
            );
            // At reload: the pins read before stay.
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("callgate.lock");
            let mut lock = Lock::new();
            lock.insert("svc.t", callgate_catalog::lock::definition(&tool));
            std::fs::write(&path, lock.text()).expect("write");
            let pins = pins(dir.path());
            assert_eq!(*pins.lock(), lock);
            std::fs::remove_file(&path).expect("remove");
            make(&path);
            assert!(!pins.refresh(), "{kind}: the pins changed");
            assert_eq!(*pins.lock(), lock, "{kind}: the pins read before are gone");
        }
    }
}
