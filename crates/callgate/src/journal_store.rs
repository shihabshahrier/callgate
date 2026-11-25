//! The default journal's file name, and the move of a journal from before
//! its rename (ruling (a) on #309, #297).
//!
//! The default journal is `callgate/callgate-journal.db` in the user data
//! directory. It was `callgate/journal.db`, whose name's skeleton
//! (`journaldb`, 9 letters and digits) made the gate refuse every call that
//! mentioned a journal DB, and `callgate check` warn on every default
//! config. A journal the config names keeps its name.
//!
//! Every opener of the journal (`serve`, the pending tools, the terminal's
//! approvals, `callgate runs`) calls [`migrate`] first. When the journal is
//! the default one and only the old file exists, it is moved to the new
//! name with its SQLite side files, under the lock `<journal>.lock`. When
//! both exist, the opener refuses to start, naming both: neither is merged
//! nor picked.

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

/// Moves the journal from before the rename to `path` when `path` is the
/// default journal and only the old one exists. `Ok(None)` when there was
/// nothing to move; an error, naming both, when both exist.
pub fn migrate(path: &Path) -> Result<Option<Migration>, String> {
    match crate::config::default_journal_path() {
        Some(default) if default == path => {
            let moved = migrate_from(&path.with_file_name(OLD_NAME), path)?;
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
        _ => Ok(None),
    }
}

/// Moves the journal `old`, with its side files, to `new`, under the lock
/// `<new>.lock`, so two openers at once move it once.
pub(crate) fn migrate_from(old: &Path, new: &Path) -> Result<Option<Migration>, String> {
    // The journal moves last, so once it is gone its side files are moved
    // too, and nothing is left to do.
    if !exists(old)? {
        return Ok(None);
    }
    let lock_path = with_suffix(new, ".lock");
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let lock = options
        .open(&lock_path)
        .map_err(|error| format!("cannot open {}: {error}", lock_path.display()))?;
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
        // An empty rollback journal, which SQLite reads as none.
        touch(&dir.join(format!("{OLD_NAME}-journal")));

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
}
