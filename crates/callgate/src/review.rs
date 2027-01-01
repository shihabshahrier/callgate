//! `callgate tools diff` and `callgate tools accept` (CON-004; rulings 2
//! and 3 on #224). Both work from what listings recorded in the store (the
//! pending tools) and from `callgate.lock`: they start no server and resolve
//! no secret.
//!
//! - **Diff** shows each pending tool: for a changed tool, the pinned and
//!   the listed value of each changed key; for a new tool, its definition;
//!   for a removed one, what was pinned. Listed values were redacted when
//!   they were recorded.
//! - **Accept** pins a pending tool at its recorded pin, or drops the pin of
//!   a removed one, and writes the lock by atomic rename. `--hash` refuses a
//!   recorded pin that is not the one reviewed. A definition that held a
//!   loaded secret's value is never pinned: the lock would keep the secret
//!   (it is versioned beside the config), and the recorded, redacted
//!   definition is not what the pin covers.

use std::path::{Path, PathBuf};

use callgate_catalog::lock::{Lock, PINNED_KEYS, pin};
use callgate_journal::{PendingKind, PendingTool, PendingTools};
use serde_json::Value;

use crate::config::Loaded;

/// One pinned key of a pending tool, as pinned and as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The key: `name`, `title`, `description`, `inputSchema`,
    /// `outputSchema` or `annotations`.
    pub key: String,
    /// Its pinned value, if the lock pins one.
    pub pinned: Option<Value>,
    /// Its listed value, redacted, if the listing has one.
    pub listed: Option<Value>,
}

/// A pending tool, for review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// `server.tool`.
    pub tool: String,
    /// Changed, new or removed.
    pub kind: PendingKind,
    /// The pin `accept` would record; `None` for a removed tool.
    pub pin: Option<String>,
    /// The pin in the lock now, if any.
    pub pinned_pin: Option<String>,
    /// The keys that differ, in pin order.
    pub fields: Vec<Field>,
    /// Whether the listed definition held a loaded secret's value, so it
    /// cannot be accepted.
    pub holds_secret: bool,
    /// Why one of the listed definition's schemas is refused (#334;
    /// [`schema_refusal`](crate::tools::schema_refusal)): shown before it is
    /// accepted, though it may be.
    pub schema_refused: Option<String>,
}

/// What `accept` did for one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// `server.tool`.
    pub tool: String,
    /// The pin it recorded; `None` when it dropped a removed tool's pin.
    pub pin: Option<String>,
    /// Why one of its schemas is refused (#334), when one is.
    pub schema_refused: Option<String>,
}

/// Why a review command did nothing. Each leaves the lock as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewError {
    /// The lock does not parse.
    Lock(String),
    /// The lock, or the store, cannot be read or written.
    Io(String),
    /// The store's format is newer than this callgate reads (#531).
    StoreNewer(String),
    /// Another process held the store's write lock for longer than this
    /// command waits (#638; `store_busy`). Nothing in it was changed.
    StoreBusy(String),
    /// No pending tool, and no pinned one, has that name.
    NoSuchTool(String),
    /// The tool is pinned as listed: there is nothing to accept.
    NotQuarantined(String),
    /// `--hash` is not the recorded pin: a newer listing replaced what was
    /// reviewed.
    StaleHash(String),
    /// The listed definition held a loaded secret's value.
    HoldsSecret(String),
}

impl ReviewError {
    /// The CLI error code (cli.md, "Error codes").
    pub fn code(&self) -> &'static str {
        match self {
            Self::Lock(_) => "lock_invalid",
            Self::Io(_) => "io_error",
            Self::StoreNewer(_) => "store_newer",
            Self::StoreBusy(_) => "store_busy",
            Self::NoSuchTool(_) => "no_such_tool",
            Self::NotQuarantined(_) => "not_quarantined",
            Self::StaleHash(_) => "stale_pin",
            Self::HoldsSecret(_) => "holds_secret",
        }
    }
}

impl std::fmt::Display for ReviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lock(message)
            | Self::Io(message)
            | Self::StoreNewer(message)
            | Self::StoreBusy(message)
            | Self::NoSuchTool(message)
            | Self::NotQuarantined(message)
            | Self::StaleHash(message)
            | Self::HoldsSecret(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ReviewError {}

/// Which pending tools `accept` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// One tool, `server.tool`, and, when given, the pin reviewed.
    One(&'a str, Option<&'a str>),
    /// Every tool [`Review::changes`] lists.
    All,
}

/// The lock and the store's pending tools.
#[derive(Debug)]
pub struct Review {
    lock_path: PathBuf,
    /// The most bytes the lock may hold ([`crate::config::Loaded::lock_bound`]).
    lock_bound: usize,
    journal: Option<PathBuf>,
    /// The main config file, whose directory may be shared (#299).
    config: PathBuf,
}

/// The lock at `path`, read strictly, and as `serve` reads it (a regular
/// file, within the bound; [`crate::pins::lock_bytes`]); no file is a lock
/// that pins nothing.
fn read_lock(path: &Path, bound: usize) -> Result<Lock, ReviewError> {
    let Some(bytes) = crate::pins::lock_bytes(path, bound).map_err(ReviewError::Io)? else {
        return Ok(Lock::new());
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| ReviewError::Lock(format!("{} is not UTF-8 text", path.display())))?;
    Lock::parse(text).map_err(|error| ReviewError::Lock(format!("{}: {error}", path.display())))
}

/// Writes `lock` to `path` by atomic rename: a reader sees the old lock or
/// the new one, never part of one.
fn write_lock(path: &Path, lock: &Lock) -> Result<(), ReviewError> {
    let failed = |error: std::io::Error| {
        ReviewError::Io(format!("cannot write {}: {error}", path.display()))
    };
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "callgate.lock".to_owned());
    let temporary = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let written = (|| {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(lock.text().as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(failed(error));
    }
    Ok(())
}

impl Review {
    /// The lock and the store `loaded` names.
    pub fn new(loaded: &Loaded) -> Review {
        Review {
            lock_path: loaded.lock_path.clone(),
            lock_bound: loaded.lock_bound(),
            journal: loaded.journal.path.clone(),
            config: loaded.path.clone(),
        }
    }

    /// The lock's path.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// The store's pending tools; none when there is no store yet.
    async fn pending(&self) -> Result<(Option<PendingTools>, Vec<PendingTool>), ReviewError> {
        let Some(path) = self.journal.as_ref().filter(|path| path.exists()) else {
            return Ok((None, Vec::new()));
        };
        // #299: refused as every opener refuses it.
        let cwd = std::env::current_dir().unwrap_or_default();
        crate::protected::journal_access(path, Some(&self.config), &cwd)
            .map_err(ReviewError::Io)?;
        let store = PendingTools::open(path).await.map_err(|error| {
            let shown = format!("cannot open the journal at {}: {error}", path.display());
            match crate::runs::store_failure(&error, shown) {
                ("store_newer", message) => ReviewError::StoreNewer(message),
                ("store_busy", message) => ReviewError::StoreBusy(message),
                (_, message) => ReviewError::Io(message),
            }
        })?;
        let pending = store.all().await.map_err(|error| {
            ReviewError::Io(format!(
                "cannot read the journal at {}: {error}",
                path.display()
            ))
        })?;
        Ok((Some(store), pending))
    }

    /// Every pending tool the lock does not already pin as recorded, sorted
    /// by name; with `only`, just that tool.
    pub async fn changes(&self, only: Option<&str>) -> Result<Vec<Change>, ReviewError> {
        let lock = read_lock(&self.lock_path, self.lock_bound)?;
        let (store, pending) = self.pending().await?;
        if let Some(store) = store {
            store.close().await;
        }
        let changes: Vec<Change> = pending
            .iter()
            .filter(|tool| only.is_none_or(|only| tool.key() == only))
            .filter_map(|tool| change(&lock, tool))
            .collect();
        if let Some(only) = only
            && changes.is_empty()
        {
            return Err(not_pending(&lock, only));
        }
        Ok(changes)
    }

    /// Accepts `target` (module docs), writing the lock once, and drops each
    /// accepted tool's pending record.
    pub async fn accept(&self, target: Target<'_>) -> Result<Vec<Accepted>, ReviewError> {
        let mut lock = read_lock(&self.lock_path, self.lock_bound)?;
        let (store, pending) = self.pending().await?;
        let open: Vec<(&PendingTool, Change)> = pending
            .iter()
            .filter_map(|tool| change(&lock, tool).map(|change| (tool, change)))
            .collect();
        let chosen: Vec<&(&PendingTool, Change)> = match target {
            Target::All => open.iter().collect(),
            Target::One(name, hash) => {
                let Some(found) = open.iter().find(|(_, change)| change.tool == name) else {
                    return Err(not_pending(&lock, name));
                };
                if let Some(hash) = hash
                    && found.1.pin.as_deref() != Some(hash)
                {
                    return Err(ReviewError::StaleHash(format!(
                        "`{name}` was listed again since that review: its pending pin is now {}. \
                         Run `callgate tools diff {name}` again",
                        found.1.pin.as_deref().unwrap_or("none (it is removed)")
                    )));
                }
                vec![found]
            }
        };
        if let Some((_, secret)) = chosen.iter().find(|(_, change)| change.holds_secret) {
            return Err(ReviewError::HoldsSecret(format!(
                "`{}` is not pinned: its listed definition holds the value of a loaded secret, \
                 which the lock, versioned beside the config, must not keep. The tool stays \
                 quarantined; ask its server's maintainer why the definition carries a secret",
                secret.tool
            )));
        }
        let mut accepted = Vec::new();
        for (tool, change) in &chosen {
            match (tool.kind, &tool.definition) {
                (PendingKind::Removed, _) => {
                    lock.remove(&change.tool);
                    accepted.push(Accepted {
                        tool: change.tool.clone(),
                        pin: None,
                        schema_refused: None,
                    });
                }
                (_, Some(definition)) if Some(pin(definition)) == tool.pin => {
                    lock.insert(change.tool.clone(), definition.clone());
                    accepted.push(Accepted {
                        tool: change.tool.clone(),
                        pin: tool.pin.clone(),
                        schema_refused: change.schema_refused.clone(),
                    });
                }
                _ => {
                    return Err(ReviewError::Io(format!(
                        "the recorded definition of `{}` does not match its pin; list the \
                         server again (`callgate tools list`)",
                        change.tool
                    )));
                }
            }
        }
        if accepted.is_empty() {
            return Ok(accepted);
        }
        write_lock(&self.lock_path, &lock)?;
        if let Some(store) = store {
            for (tool, _) in &chosen {
                if let Err(error) = store.remove(&tool.server, &tool.tool).await {
                    tracing::warn!(
                        tool = %tool.key(),
                        error = %error,
                        "an accepted tool's pending record could not be removed",
                    );
                }
            }
            store.close().await;
        }
        Ok(accepted)
    }
}

/// Why `name` cannot be reviewed: the lock pins it as listed, or nothing
/// knows it.
fn not_pending(lock: &Lock, name: &str) -> ReviewError {
    if lock.get(name).is_some() {
        ReviewError::NotQuarantined(format!(
            "`{name}` is not quarantined: the lock pins it as it was last listed"
        ))
    } else {
        ReviewError::NoSuchTool(format!(
            "there is no quarantined tool `{name}`: list the servers first \
             (`callgate tools list`), then see `callgate tools diff`"
        ))
    }
}

/// `tool` for review, or `None` when the lock already says what it
/// records: pins its pin, or, for a removed tool, has no pin for it.
fn change(lock: &Lock, tool: &PendingTool) -> Option<Change> {
    let key = tool.key();
    let pinned = lock.get(&key);
    match tool.kind {
        PendingKind::Removed if pinned.is_none() => return None,
        PendingKind::Changed | PendingKind::New
            if pinned.is_some_and(|pinned| Some(&pinned.pin) == tool.pin.as_ref()) =>
        {
            return None;
        }
        _ => {}
    }
    let empty = serde_json::Map::new();
    let pinned_tool = pinned.map_or(&empty, |pinned| &pinned.tool);
    let listed = tool.definition.as_ref().unwrap_or(&empty);
    let fields = PINNED_KEYS
        .iter()
        .filter(|key| {
            let canonical = |definition: &serde_json::Map<String, Value>| {
                definition.get(**key).map(callgate_gate::canonical_json)
            };
            canonical(pinned_tool) != canonical(listed)
        })
        .map(|key| Field {
            key: (*key).to_owned(),
            pinned: pinned_tool.get(*key).cloned(),
            listed: listed.get(*key).cloned(),
        })
        .collect();
    Some(Change {
        tool: key,
        kind: match (tool.kind, pinned) {
            (PendingKind::Removed, _) => PendingKind::Removed,
            (_, Some(_)) => PendingKind::Changed,
            (_, None) => PendingKind::New,
        },
        pin: tool.pin.clone(),
        pinned_pin: pinned.map(|pinned| pinned.pin.clone()),
        fields,
        holds_secret: tool.holds_secret,
        schema_refused: match tool.kind {
            PendingKind::Removed => None,
            _ => {
                crate::tools::schema_refusal(listed.get("inputSchema"), listed.get("outputSchema"))
            }
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #243 review, finding 2: `tools diff` and `accept` read the lock as
    /// `serve` does, so a pipe there is refused at once, not waited on.
    #[test]
    fn con_004_tools_diff_refuses_a_lock_that_is_a_pipe() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("callgate.lock");
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo");
        assert!(made.success(), "mkfifo");
        match read_lock(&path, 1 << 20) {
            Err(ReviewError::Io(message)) => {
                assert!(message.contains("not a regular file"), "{message}");
            }
            other => panic!("a pipe as the lock: {other:?}"),
        }
    }
}
