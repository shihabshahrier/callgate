//! The default journal's file name, and the move of a journal from before
//! its rename (ruling (a) on #309, #297).
//!
//! The default journal is `callgate/callgate-journal.db` in the user data
//! directory. It was `callgate/journal.db`, whose name's skeleton
//! (`journaldb`, 9 letters and digits) made the gate refuse every call that
//! mentioned a journal DB, and `callgate check` warn on every default
//! config. A journal the config names keeps its name.
//!
//! - **Commands that write the journal** (`serve`, `callgate tools`, which
//!   records pending tools, and the terminal's `approvals approve` and
//!   `deny`) call [`migrate`] first. When the journal is the default one and
//!   only the old file exists, it is moved to the new name with its SQLite
//!   side files, under the lock `<journal>.lock`, and logged as
//!   `store_migrated` (ruling (b) on #309: the log line is the note).
//! - **Commands that only read it** (`runs`, `tools diff` and `accept`,
//!   `approvals list`) call [`for_reading`]: they read the old file where it
//!   is, never move it (ruling Q6 on #280), and say that `serve` will.
//! - Either way, when the journal or a side file exists under both names,
//!   the command refuses, naming both: neither is merged nor picked.

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// The default journal's file name, in `callgate/` in the user data
/// directory.
pub const DEFAULT_NAME: &str = "callgate-journal.db";

/// The default journal's file name before the rename.
pub const OLD_NAME: &str = "journal.db";

/// SQLite's side files, by what is added to the journal's name.
pub const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// What [`migrate`] moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migration {
    /// The journal before the rename.
    pub from: PathBuf,
    /// The journal now.
    pub to: PathBuf,
    /// The files moved, by their old names: side files first, the journal
    /// last.
    pub moved: Vec<String>,
}

/// The journal a command that only reads opens, instead of `path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The file to read: `path`, or the default journal's old name when
    /// only that exists.
    pub path: PathBuf,
    /// When it is the old name: a note that `serve` will move it.
    pub note: Option<String>,
}

/// The journal a command that only reads opens, instead of `path` (ruling
/// Q6 on #280, on #309): when `path` is the default journal and only the
/// old one exists, the old one, with a note; nothing is moved. An error,
/// naming both, when a file exists under both names or a move stopped
/// halfway.
pub fn for_reading(path: &Path) -> Result<Reading, String> {
    match crate::config::default_journal_path() {
        Some(default) if default == path => reading_from(&path.with_file_name(OLD_NAME), path),
        _ => Ok(Reading {
            path: path.to_owned(),
            note: None,
        }),
    }
}

/// [`for_reading`]'s choice between `old` and `new`.
pub(crate) fn reading_from(old: &Path, new: &Path) -> Result<Reading, String> {
    let as_is = Reading {
        path: new.to_owned(),
        note: None,
    };
    if !exists(old)? {
        return Ok(as_is);
    }
    if exists(new)? {
        return Err(both(old, new));
    }
    for side in SIDE_FILES {
        let (from, to) = (with_suffix(old, side), with_suffix(new, side));
        if exists(&to)? {
            // A side file moved by a start that stopped before it moved
            // the journal: the old journal alone is not the whole journal.
            if exists(&from)? {
                return Err(both(&from, &to));
            }
            return Err(format!(
                "a move of the default journal from {} to {} stopped halfway ({} is moved,                  {} is not); `callgate serve` finishes it",
                old.display(),
                new.display(),
                to.display(),
                old.display()
            ));
        }
    }
    Ok(Reading {
        path: old.to_owned(),
        note: Some(format!(
            "the default journal is still at {}, its name before it was renamed; `callgate \
             serve` moves it to {}",
            old.display(),
            new.display()
        )),
    })
}

/// Moves the journal from before the rename to `path` when `path` is the
/// default journal and only the old one exists. `Ok(None)` when there was
/// nothing to move; an error, naming both, when both exist.
pub fn migrate(path: &Path) -> Result<Option<Migration>, String> {
    match crate::config::default_journal_path() {
        Some(default) if default == path => {
            logged(migrate_from(&path.with_file_name(OLD_NAME), path)?)
        }
        _ => Ok(None),
    }
}

/// [`migrate`], as `serve`'s start runs it, inside its journal step's
/// limit (R2 of the architect's read of #562): the lock is tried, and while
/// another process holds it, the wait is a sleep on the runtime. So the
/// step's limit can end the wait, and no thread is left blocked on a lock
/// that is never let go.
pub(crate) async fn migrate_waiting(path: &Path) -> Result<Option<Migration>, String> {
    match crate::config::default_journal_path() {
        Some(default) if default == path => {
            let old = path.with_file_name(OLD_NAME);
            if !exists(&old)? {
                return Ok(None);
            }
            let (lock, lock_path) = lock_file(path)?;
            loop {
                match lock.try_lock() {
                    Ok(()) => break,
                    Err(std::fs::TryLockError::WouldBlock) => {
                        tokio::time::sleep(LOCK_RETRY).await;
                    }
                    Err(std::fs::TryLockError::Error(error)) => {
                        return Err(format!("cannot lock {}: {error}", lock_path.display()));
                    }
                }
            }
            let moved = move_files(&old, path);
            let _ = lock.unlock();
            logged(moved?)
        }
        _ => Ok(None),
    }
}

/// How often [`migrate_waiting`] tries a lock another process holds.
const LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(50);

/// `moved`, logged when the journal was moved.
fn logged(moved: Option<Migration>) -> Result<Option<Migration>, String> {
    if let Some(migration) = &moved {
        tracing::info!(
            from = %migration.from.display(),
            to = %migration.to.display(),
            moved = ?migration.moved,
            "store_migrated: the default journal has its new name"
        );
    }
    Ok(moved)
}

/// The lock `<new>.lock`, opened (made when missing, readable only by this
/// user), and its path.
fn lock_file(new: &Path) -> Result<(std::fs::File, PathBuf), String> {
    let lock_path = with_suffix(new, ".lock");
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let lock = options
        .open(&lock_path)
        .map_err(|error| format!("cannot open {}: {error}", lock_path.display()))?;
    Ok((lock, lock_path))
}

/// Moves the journal `old`, with its side files, to `new`, under the lock
/// `<new>.lock`, so two openers at once move it once.
pub(crate) fn migrate_from(old: &Path, new: &Path) -> Result<Option<Migration>, String> {
    // The journal moves last, so once it is gone its side files are moved
    // too, and nothing is left to do.
    if !exists(old)? {
        return Ok(None);
    }
    let (lock, lock_path) = lock_file(new)?;
    lock.lock()
        .map_err(|error| format!("cannot lock {}: {error}", lock_path.display()))?;
    let moved = move_files(old, new);
    let _ = lock.unlock();
    moved
}

/// [`migrate_from`]'s work, under its lock.
fn move_files(old: &Path, new: &Path) -> Result<Option<Migration>, String> {
    // Another opener may have moved it while this one waited for the lock.
    if !exists(old)? {
        return Ok(None);
    }
    if exists(new)? {
        return Err(both(old, new));
    }
    let mut moves = Vec::new();
    for side in SIDE_FILES {
        let (from, to) = (with_suffix(old, side), with_suffix(new, side));
        if exists(&from)? {
            if exists(&to)? {
                return Err(both(&from, &to));
            }
            moves.push((from, to));
        }
        // A side file under the new name only was moved by a start that
        // stopped before it moved the journal: this one finishes the move.
    }
    // Side files first, the journal last: a stop in between leaves the
    // journal under its old name, and the next start moves it.
    moves.push((old.to_owned(), new.to_owned()));
    let mut moved = Vec::new();
    for (from, to) in moves {
        std::fs::rename(&from, &to).map_err(|error| {
            format!(
                "cannot move the journal's file {} to {}: {error}",
                from.display(),
                to.display()
            )
        })?;
        moved.push(
            from.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
    }
    Ok(Some(Migration {
        from: old.to_owned(),
        to: new.to_owned(),
        moved,
    }))
}

/// The refusal when a file exists under both names.
fn both(old: &Path, new: &Path) -> String {
    format!(
        "both {} and {} exist: callgate's default journal is now named {DEFAULT_NAME}, and \
         callgate moves one from before the rename only when the new one does not exist. Keep \
         one of them (move the other away) and start again",
        old.display(),
        new.display()
    )
}

/// Whether anything is at `path`, a symlink included.
fn exists(path: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot read {}: {error}", path.display())),
    }
}

/// `path` with `suffix` added to its file name: `journal.db-wal`.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callgate_journal::{
        Journal, JournalConfig, JournalReader, RunEnd, RunFinished, RunRecord, SqliteStore,
    };

    fn touch(path: &Path) {
        std::fs::write(path, b"").expect("write");
    }

    /// Ruling (a) on #309: a store from before the rename moves with its
    /// side files, and its runs are intact. The runs are only in the WAL (the
    /// files are copied while the store is open, as a stop leaves them), so
    /// a journal moved without its `-wal` would lose them.
    #[tokio::test]
    async fn gat_002_a_journal_from_before_the_rename_moves_with_its_side_files_and_runs() {
        let source = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(source.path().join(OLD_NAME))
            .await
            .expect("store");
        let journal = Journal::new(std::sync::Arc::new(store), JournalConfig::default());
        for id in ["run_OLD1", "run_OLD2"] {
            journal
                .run_started(RunRecord::without_script(id).mode("direct"))
                .await;
            journal
                .run_finished(RunFinished::new(id, RunEnd::Done))
                .await;
        }
        journal.flush().await.expect("flush");

        let data = tempfile::tempdir().expect("dir");
        let dir = data.path().join("callgate");
        std::fs::create_dir(&dir).expect("dir");
        for side in ["", "-wal", "-shm"] {
            std::fs::copy(
                with_suffix(&source.path().join(OLD_NAME), side),
                with_suffix(&dir.join(OLD_NAME), side),
            )
            .unwrap_or_else(|error| panic!("copy {OLD_NAME}{side}: {error}"));
        }
        drop(journal);
        // An empty rollback journal, which SQLite reads as none. Private,
        // as every store file must be (#299, ruling B).
        let rollback = dir.join(format!("{OLD_NAME}-journal"));
        touch(&rollback);
        #[cfg(unix)]
        std::fs::set_permissions(
            &rollback,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("chmod");

        let (old, new) = (dir.join(OLD_NAME), dir.join(DEFAULT_NAME));
        let migration = migrate_from(&old, &new)
            .expect("migrated")
            .expect("something moved");
        assert_eq!(
            migration.moved,
            [
                "journal.db-wal",
                "journal.db-shm",
                "journal.db-journal",
                "journal.db"
            ]
        );
        for side in ["", "-wal", "-shm", "-journal"] {
            assert!(
                !exists(&with_suffix(&old, side)).expect("read"),
                "{side} left"
            );
            assert!(
                exists(&with_suffix(&new, side)).expect("read"),
                "{side} not moved"
            );
        }

        let reader = JournalReader::open(&new).await.expect("reader");
        for id in ["run_OLD1", "run_OLD2"] {
            let entries = reader.entries(id).await.expect("entries");
            assert_eq!(entries.entries.len(), 2, "{id} is not intact");
        }
        assert_eq!(migrate_from(&old, &new).expect("again"), None);
    }

    /// Ruling (a) on #309: when the journal, or one of its side files,
    /// exists under both names, nothing is moved and the error names both.
    #[test]
    fn gat_002_a_journal_under_both_names_is_refused_naming_both() {
        let dir = tempfile::tempdir().expect("dir");
        let (old, new) = (dir.path().join(OLD_NAME), dir.path().join(DEFAULT_NAME));
        touch(&old);
        touch(&new);
        let error = migrate_from(&old, &new).expect_err("refused");
        for path in [&old, &new] {
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert!(path.exists());
        }

        std::fs::remove_file(&new).expect("remove");
        let (old_wal, new_wal) = (with_suffix(&old, "-wal"), with_suffix(&new, "-wal"));
        touch(&old_wal);
        touch(&new_wal);
        let error = migrate_from(&old, &new).expect_err("refused");
        for path in [&old_wal, &new_wal] {
            assert!(error.contains(&path.display().to_string()), "{error}");
        }
        assert!(old.exists() && old_wal.exists() && !new.exists());
    }

    /// A start that stopped after moving a side file and before moving the
    /// journal is finished by the next one.
    #[test]
    fn gat_002_a_move_that_stopped_halfway_is_finished() {
        let dir = tempfile::tempdir().expect("dir");
        let (old, new) = (dir.path().join(OLD_NAME), dir.path().join(DEFAULT_NAME));
        touch(&old);
        touch(&with_suffix(&new, "-wal"));
        let migration = migrate_from(&old, &new).expect("moved").expect("moved");
        assert_eq!(migration.moved, ["journal.db"]);
        assert!(!old.exists() && new.exists());
    }

    /// Only the default journal is moved: a configured `journal.db` keeps
    /// its name, and nothing beside it is touched.
    #[test]
    fn gat_002_a_configured_journal_keeps_its_name() {
        let dir = tempfile::tempdir().expect("dir");
        let old = dir.path().join(OLD_NAME);
        touch(&old);
        for path in [old.clone(), dir.path().join(DEFAULT_NAME)] {
            assert_eq!(migrate(&path).expect("nothing to do"), None);
        }
        assert!(old.exists() && !dir.path().join(DEFAULT_NAME).exists());
        assert!(!with_suffix(&dir.path().join(DEFAULT_NAME), ".lock").exists());
    }

    #[test]
    fn gat_002_the_default_journal_has_its_new_name() {
        if let Some(path) = crate::config::default_journal_path() {
            assert_eq!(path.file_name(), Some(DEFAULT_NAME.as_ref()));
            assert_eq!(
                path.parent().and_then(Path::file_name),
                Some("callgate".as_ref())
            );
        }
    }

    /// Ruling Q6 on #280 (on #309): a command that only reads reads the
    /// old default journal where it is, with a note, and moves nothing.
    #[test]
    fn gat_002_a_reading_command_reads_the_old_journal_where_it_is() {
        let dir = tempfile::tempdir().expect("dir");
        let (old, new) = (dir.path().join(OLD_NAME), dir.path().join(DEFAULT_NAME));
        assert_eq!(
            reading_from(&old, &new).expect("nothing there"),
            Reading {
                path: new.clone(),
                note: None
            }
        );
        touch(&old);
        touch(&with_suffix(&old, "-wal"));
        let reading = reading_from(&old, &new).expect("the old journal");
        assert_eq!(reading.path, old);
        let note = reading.note.expect("a note");
        for path in [&old, &new] {
            assert!(note.contains(&path.display().to_string()), "{note}");
        }
        assert!(old.exists() && with_suffix(&old, "-wal").exists());
        assert!(!new.exists() && !with_suffix(&new, ".lock").exists());

        let elsewhere = dir.path().join("mine.db");
        assert_eq!(
            for_reading(&elsewhere).expect("as configured"),
            Reading {
                path: elsewhere,
                note: None
            }
        );
    }

    /// A command that only reads refuses, as a writer does, when a file is
    /// under both names, and when a move stopped halfway (the old journal
    /// without its moved WAL is not the whole journal).
    #[test]
    fn gat_002_a_reading_command_refuses_both_names_and_a_halfway_move() {
        let dir = tempfile::tempdir().expect("dir");
        let (old, new) = (dir.path().join(OLD_NAME), dir.path().join(DEFAULT_NAME));
        touch(&old);
        touch(&new);
        let error = reading_from(&old, &new).expect_err("both");
        assert!(
            error.contains(&old.display().to_string())
                && error.contains(&new.display().to_string())
        );

        std::fs::remove_file(&new).expect("remove");
        touch(&with_suffix(&new, "-wal"));
        let error = reading_from(&old, &new).expect_err("halfway");
        assert!(error.contains("stopped halfway"), "{error}");

        touch(&with_suffix(&old, "-wal"));
        let error = reading_from(&old, &new).expect_err("both WALs");
        assert!(
            error.contains(&with_suffix(&old, "-wal").display().to_string()),
            "{error}"
        );
        assert!(old.exists() && !new.exists());
    }
}
