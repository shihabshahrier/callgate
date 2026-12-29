//! Where journal entries are kept (docs/architecture/data.md, "Storage").

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use callgate_gate::canonical_json;
use sqlx::Row;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

use crate::approvals::{MemoryApprovals, UnreadableRequest};
use crate::chain::{is_grant_id, misplaced, stands_for_a_start};
use crate::checkpoint::{Checkpointer, Shared, WalCounts};
use crate::results::SealedResult;
use crate::{ChainError, ChainFault, Entry, EntryKind, verify_chain};

/// A store of journal entries, kept per run in index order. Append-only: an
/// entry, once stored, is never changed or removed.
#[async_trait]
pub trait Store: Send + Sync {
    /// Stores `entries` (all of one run, in order), all or none.
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError>;
    /// Every entry of `run_id`, in index order. A stored entry that does
    /// not decode fails the read as [`StoreError::undecodable`] (#498).
    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError>;
    /// Every entry of `run_id` that decodes, in index order, and how many
    /// stored entries of it did not (#498): what a reader goes on that must
    /// tell a chain it cannot trust from one it cannot read, and whether the
    /// entries that do decode hold the run's end. A store that holds its
    /// entries decoded has none that do not.
    async fn entries_decoded(&self, run_id: &str) -> Result<DecodedEntries, StoreError> {
        let entries = self.entries(run_id).await?;
        let head = entries.last().map(|last| (last.index, last.hash.clone()));
        Ok(DecodedEntries {
            entries,
            undecodable: 0,
            head,
        })
    }
    /// Stores `entries` and the sealed `results` (all of one run), all or
    /// none (JRN-004). A store that keeps no recorded results refuses any.
    async fn append_with_results(
        &self,
        entries: &[Entry],
        results: &[SealedResult],
    ) -> Result<(), StoreError> {
        if results.is_empty() {
            return self.append(entries).await;
        }
        Err(StoreError::new("this store keeps no recorded results"))
    }
    /// [`append_with_results`](Self::append_with_results), only while the
    /// claim `held` holds the entries' run's suspended row, checked in the
    /// write's own transaction (#435, part 3): `false`, and nothing stored,
    /// when another claim took the row, or it is gone. A store that keeps
    /// no suspended runs refuses any.
    async fn append_held(
        &self,
        run_id: &str,
        entries: &[Entry],
        results: &[SealedResult],
        held: &crate::Held,
    ) -> Result<bool, StoreError> {
        let _ = (run_id, entries, results, held);
        Err(StoreError::new("this store keeps no suspended runs"))
    }
    /// The sealed result of call `sequence` of `run_id`, if one is stored.
    async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let _ = (run_id, sequence);
        Ok(None)
    }
    /// Releases what the store holds open; nothing is stored after it.
    async fn close(&self) {}
    /// The tasks the store keeps until it is closed, as
    /// [`Journal::tasks`](crate::Journal::tasks) gives them.
    fn tasks(&self) -> Vec<(&'static str, crate::TaskEnd)> {
        Vec::new()
    }
}

/// What [`Store::entries_decoded`] read of a run (#498).
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedEntries {
    /// The entries that decode, in index order.
    pub entries: Vec<Entry>,
    /// How many stored entries of the run did not decode.
    pub undecodable: usize,
    /// The index and hash of the run's last stored entry, whether it
    /// decodes or not: where the next entry goes, so a run whose chain
    /// holds an entry that does not decode can still be ended (#498).
    pub head: Option<(u64, String)>,
}

/// One counter a call is checked against (GAT-007): its key, the calls it
/// allows, and the length of its window in milliseconds for a rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterCharge {
    /// The counter's key (a budget's id and its scope's key).
    pub counter: String,
    /// The calls it allows, in all or per window.
    pub limit: u64,
    /// The window's length, for a rate; `None` counts forever.
    pub window_ms: Option<i64>,
}

/// A counter's state when a call was checked: the calls it had counted
/// before the call, and when its current window ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterState {
    /// Calls counted before this one, in the current window.
    pub count: u64,
    /// When the current window ends, in milliseconds since the Unix epoch;
    /// `None` without a window, or when no window has started.
    pub window_end_ms: Option<i64>,
}

/// Budget counters (GAT-007, ruling 5 on #211): for each, `(window_start,
/// count)`. A fixed window starts at the first counted call; once `now`
/// reaches `window_start + window`, the counter is empty again, and the
/// next counted call starts a new window. When `now` is before
/// `window_start` (a clock that ran ahead was corrected), the window
/// restarts at `now` with its count kept (ruling b on #260).
#[async_trait]
pub trait Counters: Send + Sync {
    /// Reads every counter in `charges` at `now_ms` and, when none is spent
    /// (its count has reached its limit) and `take` is set, adds one to
    /// each, all in one transaction, so concurrent callers, in this process
    /// or another on the same store, take exactly the limit. Returns each
    /// counter's state before the call, in order.
    async fn charge(
        &self,
        charges: &[CounterCharge],
        take: bool,
        now_ms: i64,
    ) -> Result<Vec<CounterState>, StoreError>;
}

/// A counter's stored row: `(window_start_ms, count)`.
type CounterRow = (Option<i64>, u64);

/// The arithmetic of [`Counters::charge`], shared by every backend: the
/// states before the call, and the rows to write (`None` when nothing is
/// taken and no window restarted).
fn charge_rows(
    charges: &[CounterCharge],
    rows: &[Option<CounterRow>],
    take: bool,
    now_ms: i64,
) -> (Vec<CounterState>, Option<Vec<CounterRow>>) {
    let mut states = Vec::with_capacity(charges.len());
    let mut current = Vec::with_capacity(charges.len());
    // A window moved back by a corrected clock is stored even when nothing
    // is taken, so the lock lasts at most one interval (ruling b on #260).
    let mut restarted = false;
    for (charge, row) in charges.iter().zip(rows) {
        let (start, count) = match (charge.window_ms, row) {
            // The clock is before the window's start: it ran ahead and was
            // corrected. The window restarts now, with its count kept, so no
            // slot comes back early in real time.
            (Some(_), Some((Some(start), count))) if now_ms < *start => {
                restarted = true;
                (Some(now_ms), *count)
            }
            // A window that has ended counts nothing.
            (Some(window), Some((Some(start), count))) if now_ms < start.saturating_add(window) => {
                (Some(*start), *count)
            }
            (Some(_), _) | (None, None) => (None, 0),
            (None, Some((_, count))) => (None, *count),
        };
        states.push(CounterState {
            count,
            window_end_ms: start
                .zip(charge.window_ms)
                .map(|(s, w)| s.saturating_add(w)),
        });
        current.push((start, count));
    }
    let spent = charges
        .iter()
        .zip(&states)
        .any(|(charge, state)| state.count >= charge.limit);
    if !take || spent {
        return (states, restarted.then_some(current));
    }
    let rows = charges
        .iter()
        .zip(&current)
        .zip(&mut states)
        .map(|((charge, (start, count)), state)| {
            let start = charge.window_ms.map(|_| start.unwrap_or(now_ms));
            state.window_end_ms = start
                .zip(charge.window_ms)
                .map(|(s, w)| s.saturating_add(w));
            (start, count + 1)
        })
        .collect();
    (states, Some(rows))
}

/// A pause of `serve`'s type checks, as the newest `unavailable` record
/// shows it ([`JournalReader::latest_type_check_pause`]). A record from
/// before the pause was recorded has none of its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PauseSeen {
    /// The run whose script was refused a check.
    pub run_id: String,
    /// Failures in a row when it was refused.
    pub failures: Option<u64>,
    /// Why checks were paused: `start_failed`, `budget` or `crash`.
    pub reason: Option<String>,
    /// When the pause was to end, by the host's clock.
    pub until_ms: Option<u64>,
    /// Whether a script run started after the record was checked.
    pub checked_since: bool,
}

/// A store failed to read or write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    message: String,
    kind: StoreErrorKind,
}

/// What a [`StoreError`] says beside its message.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StoreErrorKind {
    /// The store failed.
    Failed,
    /// A row was read and does not decode, and why, as opposed to a store
    /// that could not be read (N2 of the re-check of #368).
    Undecodable(ChainFault),
    /// Refused because an entry's index is stored already
    /// ([`index_taken`](StoreError::index_taken)).
    IndexTaken,
    /// An approval request's row cannot be read (#588): what its columns
    /// say.
    Unreadable(Box<UnreadableRequest>),
    /// An approval request's row was not written, since it would not read
    /// back (#588).
    Unstorable,
    /// The store's format is newer than this build reads
    /// ([`newer`](StoreError::newer)).
    Newer,
    /// A write waited for the write lock for as long as the store waits
    /// ([`busy`](StoreError::busy)).
    Busy,
}

/// Why the store at `path` may not be opened (#299, as ruled): one of its
/// files (`journal.db`, `-wal`, `-shm`, a rollback `-journal`) is wider
/// than 600, as one an
/// earlier callgate wrote. The store holds the journal, the approvals, the
/// sealed results and the observed types, so its files are the user's
/// alone, as the `file` secrets backend's file is, wherever they sit. A
/// file is never tightened silently, which would hide that it was
/// readable. Every opener refuses it, the read-only ones too. (The host
/// checks the directory, where it is callgate's own.) Unix only.
pub fn store_privacy(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            let file = Path::new(&name);
            if let Ok(metadata) = std::fs::metadata(file) {
                let found = metadata.permissions().mode() & 0o777;
                if found & 0o077 != 0 {
                    return Some(format!(
                        "the journal file {} is readable by other users (mode {found:03o}); \
                         run `chmod 600 {}`",
                        file.display(),
                        file.display()
                    ));
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// [`store_privacy`] as an error.
pub(crate) fn private_store(path: &Path) -> Result<(), StoreError> {
    store_privacy(path).map_or(Ok(()), |problem| Err(StoreError::new(problem)))
}

/// Creates the store file `path`, empty and mode 600, when it does not
/// exist yet, so whichever process opens the store first leaves it the
/// user's alone: SQLite then gives its `-wal` and `-shm` files the
/// database file's mode (#299). An existing file is left as it is.
pub(crate) fn create_private(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(StoreError::new(format!(
                    "cannot create the journal {}: {error}",
                    path.display()
                )));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

impl StoreError {
    fn of(message: impl Into<String>, kind: StoreErrorKind) -> Self {
        Self {
            message: message.into(),
            kind,
        }
    }

    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self::of(message, StoreErrorKind::Failed)
    }

    /// A row that was read and does not decode.
    pub fn undecodable(message: impl Into<String>) -> Self {
        Self::undecodable_as(ChainFault::Undecodable, message)
    }

    /// [`undecodable`](Self::undecodable), a journal entry's, for `fault`.
    fn undecodable_as(fault: ChainFault, message: impl Into<String>) -> Self {
        Self::of(message, StoreErrorKind::Undecodable(fault))
    }

    /// Whether a row was read and does not decode: retrying cannot help,
    /// as it can when the store could not be read.
    pub fn is_undecodable(&self) -> bool {
        matches!(self.kind, StoreErrorKind::Undecodable(_))
    }

    /// `approval_unreadable`: the row of approval request `request` was
    /// found and cannot be read (#588). The one error of every function that
    /// needs what such a row held.
    pub fn unreadable_request(request: UnreadableRequest) -> Self {
        Self::of(
            format!("approval_unreadable ({})", request.why.as_str()),
            StoreErrorKind::Unreadable(Box::new(request)),
        )
    }

    /// The approval request whose row cannot be read, by its columns: its
    /// state and expiry, for the callers that end it or wait for it.
    pub fn unreadable(&self) -> Option<&UnreadableRequest> {
        match &self.kind {
            StoreErrorKind::Unreadable(request) => Some(request),
            _ => None,
        }
    }

    /// An approval request's row that would not read back as it is, so
    /// nothing was written (#588). It says nothing of what the row held.
    pub fn unstorable() -> Self {
        Self::of(
            "an approval request that would not read back is not stored",
            StoreErrorKind::Unstorable,
        )
    }

    /// Whether a write was refused since the approval request's row would
    /// not read back ([`unstorable`](Self::unstorable)).
    pub fn is_unstorable(&self) -> bool {
        self.kind == StoreErrorKind::Unstorable
    }

    /// An append refused, all of it, because one of its entries has an
    /// index its run holds already: another writer, such as another
    /// process sharing the store, appended to the run after this one read
    /// the run's head (#393). Reading the head again resolves it. Only a
    /// journal entry's index is such a conflict: a result stored twice is a
    /// plain error.
    pub fn index_taken(message: impl Into<String>) -> Self {
        Self::of(message, StoreErrorKind::IndexTaken)
    }

    /// Whether the store refused an append because an entry's index was
    /// taken ([`index_taken`](Self::index_taken)).
    pub fn is_index_taken(&self) -> bool {
        self.kind == StoreErrorKind::IndexTaken
    }

    /// The store at `path` refused at its open, because it has format
    /// `found` and this build reads none past
    /// [`STORE_FORMAT`](crate::STORE_FORMAT) (#531). Nothing in it was read
    /// or changed.
    pub(crate) fn newer(path: &Path, found: i64) -> Self {
        Self::of(
            format!(
                "the store {} has format {found}, and this callgate reads formats up to {}: use \
                 the callgate that wrote it, or a newer one",
                path.display(),
                crate::STORE_FORMAT
            ),
            StoreErrorKind::Newer,
        )
    }

    /// Whether the store's format is newer than this build reads: the
    /// CLI's `store_newer`.
    pub fn is_newer(&self) -> bool {
        self.kind == StoreErrorKind::Newer
    }

    /// A store whose write lock another writer held for longer than this one
    /// waits (#638). Nothing of the transaction that met it was written.
    pub(crate) fn busy(message: impl Into<String>) -> Self {
        Self::of(message, StoreErrorKind::Busy)
    }

    /// Whether the store was busy ([`busy`](Self::busy)): the CLI's
    /// `store_busy`. The same write can be made again.
    pub fn is_busy(&self) -> bool {
        self.kind == StoreErrorKind::Busy
    }
}

/// The first of `entries` whose index its run holds already in `runs`, or
/// that comes twice in `entries`.
fn taken_index<'e>(runs: &HashMap<String, Vec<Entry>>, entries: &'e [Entry]) -> Option<&'e Entry> {
    entries.iter().enumerate().find_map(|(at, entry)| {
        let stored = runs
            .get(&entry.run_id)
            .is_some_and(|run| run.iter().any(|e| e.index == entry.index));
        let twice = entries[..at]
            .iter()
            .any(|e| e.run_id == entry.run_id && e.index == entry.index);
        (stored || twice).then_some(entry)
    })
}

/// [`StoreError::index_taken`] for `entry`.
fn index_taken(entry: &Entry) -> StoreError {
    StoreError::index_taken(format!(
        "entry {} of run {} is stored already",
        entry.index, entry.run_id
    ))
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "journal store: {}", self.message)
    }
}

impl std::error::Error for StoreError {}

/// Entries, approval requests, recorded results, observed types and
/// suspended runs, in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryStore {
    runs: Mutex<HashMap<String, Vec<Entry>>>,
    counters: Mutex<HashMap<String, CounterRow>>,
    conversations: Mutex<HashMap<String, crate::conversations::ConversationRow>>,
    approvals: Mutex<MemoryApprovals>,
    results: Mutex<HashMap<(String, u64), Vec<u8>>>,
    observed: Mutex<crate::observed::MemoryObserved>,
    suspended: Mutex<crate::suspended::MemorySuspended>,
    grants: Mutex<crate::grants::MemoryGrants>,
    suspended_scripts: Mutex<crate::suspended::MemoryScripts>,
    suspended_joins: Mutex<Vec<crate::suspended::SuspendedJoin>>,
    suspended_refusals: Mutex<HashMap<String, u64>>,
}

#[async_trait]
impl Counters for MemoryStore {
    async fn charge(
        &self,
        charges: &[CounterCharge],
        take: bool,
        now_ms: i64,
    ) -> Result<Vec<CounterState>, StoreError> {
        let mut counters = self.counters.lock().unwrap_or_else(|p| p.into_inner());
        let rows: Vec<_> = charges
            .iter()
            .map(|c| counters.get(&c.counter).copied())
            .collect();
        let (states, write) = charge_rows(charges, &rows, take, now_ms);
        for (charge, row) in charges.iter().zip(write.into_iter().flatten()) {
            counters.insert(charge.counter.clone(), row);
        }
        Ok(states)
    }
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn approvals(&self) -> std::sync::MutexGuard<'_, MemoryApprovals> {
        self.approvals.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn conversations(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, crate::conversations::ConversationRow>> {
        self.conversations.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn grants(&self) -> std::sync::MutexGuard<'_, crate::grants::MemoryGrants> {
        self.grants.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn observed_rows(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::observed::MemoryObserved> {
        self.observed.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn suspended_rows(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::suspended::MemorySuspended> {
        self.suspended.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn suspended_scripts(
        &self,
    ) -> std::sync::MutexGuard<'_, crate::suspended::MemoryScripts> {
        self.suspended_scripts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn suspended_joins(
        &self,
    ) -> std::sync::MutexGuard<'_, Vec<crate::suspended::SuspendedJoin>> {
        self.suspended_joins
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn suspended_refusals(&self) -> std::sync::MutexGuard<'_, HashMap<String, u64>> {
        self.suspended_refusals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        self.append_now(entries, &[])
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        let runs = self.runs.lock().unwrap_or_else(|p| p.into_inner());
        Ok(runs.get(run_id).cloned().unwrap_or_default())
    }

    async fn append_with_results(
        &self,
        entries: &[Entry],
        results: &[SealedResult],
    ) -> Result<(), StoreError> {
        self.append_now(entries, results)
    }

    async fn append_held(
        &self,
        run_id: &str,
        entries: &[Entry],
        results: &[SealedResult],
        held: &crate::Held,
    ) -> Result<bool, StoreError> {
        // The row's lock is kept over the append, as SQLite's transaction
        // keeps the write lock.
        let rows = self.suspended_rows();
        if !rows
            .get(run_id)
            .is_some_and(|row| crate::suspended::holds(row, held))
        {
            return Ok(false);
        }
        self.append_now(entries, results).map(|()| true)
    }

    async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let stored = self.results.lock().unwrap_or_else(|p| p.into_inner());
        Ok(stored.get(&(run_id.to_owned(), sequence)).cloned())
    }
}

impl MemoryStore {
    /// Stores `entries` and `results`, all or none.
    fn append_now(&self, entries: &[Entry], results: &[SealedResult]) -> Result<(), StoreError> {
        // Each entry's text is one the SQLite store would take.
        for entry in entries {
            entry_text(entry)?;
        }
        // All or none, as SQLite's transaction makes it: the entries'
        // indexes (#393) and the results are checked before anything is
        // stored, under both locks.
        let mut runs = self.runs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = taken_index(&runs, entries) {
            return Err(index_taken(entry));
        }
        let mut stored = self.results.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(taken) = results
            .iter()
            .find(|row| stored.contains_key(&(row.run_id.clone(), row.sequence)))
        {
            return Err(StoreError::new(format!(
                "a result of call #{} of run {} is stored already",
                taken.sequence, taken.run_id
            )));
        }
        for row in results {
            stored.insert((row.run_id.clone(), row.sequence), row.sealed.clone());
        }
        for entry in entries {
            runs.entry(entry.run_id.clone())
                .or_default()
                .push(entry.clone());
        }
        Ok(())
    }
}

/// Entries in a SQLite database (WAL, full sync): the default store for
/// laptops and single nodes. Triggers refuse any update or delete, so the
/// table stays append-only even for other clients of the file.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    /// This process's write turn: one write transaction at a time (#373).
    writes: WriteTurn,
    /// The WAL's checkpoint task, when `serve` opened the store (#378;
    /// [`SqliteStore::open_serving`]).
    checkpoints: Option<Arc<Checkpointer>>,
}

/// How long a write waits for the database's write lock: in SQLite's busy
/// handler, and for this process's write turn (S3 of the design review of
/// #376). It is sqlx's default, stated.
pub(crate) const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// In tests, the most a write refused for want of the write turn may take:
/// the busy time the tests open with (250 ms), with room for a loaded
/// runner. A test's `is_err()` and its check of what the store holds are
/// what catch a write that does not take the turn; this bound only
/// catches one that waits with no end (the architect on #368, the read of
/// `f5072f43`; the tester's review of `eca1cae3` on #291). Every test of a
/// refused write uses it, #368's of the suspended runs' writes among them.
#[cfg(test)]
pub(crate) const REFUSED_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// One process's turn to write a store's database (#373): its connections,
/// and its pending tools' too, take turns here, so a second writer waits
/// for a wake-up instead of in SQLite's busy handler, which sleeps a
/// millisecond or more each try. Another process on the file still meets
/// the busy handler.
#[derive(Debug, Clone)]
pub(crate) struct WriteTurn {
    lock: Arc<tokio::sync::Mutex<()>>,
    /// The store's busy timeout: no writer waits longer than it for the
    /// turn (S3 of the design review of #376).
    busy: std::time::Duration,
    /// What the WAL's checkpoint task shares, when `serve` opened the store:
    /// each turn that ends tells it (#378).
    checkpoints: Option<Arc<Shared>>,
}

/// One holder's write turn: given back when dropped. Its end is counted
/// toward the checkpoint task's triggers and reads the WAL's bound (#378),
/// whatever was written under it.
pub(crate) struct Turn<'a> {
    _held: tokio::sync::MutexGuard<'a, ()>,
    ended: Option<&'a WriteTurn>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Some(turn) = self.ended
            && let Some(shared) = &turn.checkpoints
        {
            shared.turn_ended(turn);
        }
    }
}

impl WriteTurn {
    fn new(busy: std::time::Duration, checkpoints: Option<Arc<Shared>>) -> Self {
        Self {
            lock: Arc::default(),
            busy,
            checkpoints,
        }
    }

    /// The turn, held for one write transaction. A writer that has waited
    /// the busy timeout for it fails as a busy store fails: while another
    /// process holds the write lock, this process's writers fail each
    /// within the timeout of the turn and the timeout of the lock, never
    /// one timeout after another in a queue.
    pub(crate) async fn take(&self) -> Result<Turn<'_>, StoreError> {
        let held = self.held().await?;
        Ok(Turn {
            _held: held,
            ended: Some(self),
        })
    }

    /// The turn for the checkpoint task's own writes and the writers' Case
    /// 2 job's, which do not count toward the task's triggers or read the
    /// bound: a restart write would otherwise arm the next checkpoint, and
    /// that one the next restart write, for ever.
    pub(crate) async fn take_unsignalled(&self) -> Result<Turn<'_>, StoreError> {
        let held = self.held().await?;
        Ok(Turn {
            _held: held,
            ended: None,
        })
    }

    async fn held(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, StoreError> {
        tokio::time::timeout(self.busy, self.lock.lock())
            .await
            .map_err(|_| {
                StoreError::busy(format!(
                    "database is locked: this process's earlier write waited for the write \
                     lock and this one waited {} ms for its turn",
                    self.busy.as_millis()
                ))
            })
    }
}

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS journal_entries (
        run_id    TEXT    NOT NULL,
        idx       INTEGER NOT NULL,
        kind      TEXT    NOT NULL,
        data      TEXT    NOT NULL,
        prev_hash TEXT,
        hash      TEXT    NOT NULL,
        PRIMARY KEY (run_id, idx)
    )",
    "CREATE TRIGGER IF NOT EXISTS journal_entries_no_update
        BEFORE UPDATE ON journal_entries
        BEGIN SELECT RAISE(ABORT, 'journal entries are append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS journal_entries_no_delete
        BEFORE DELETE ON journal_entries
        BEGIN SELECT RAISE(ABORT, 'journal entries are append-only'); END",
    // Budget counters (GAT-007): one row per counter, kept across restarts.
    "CREATE TABLE IF NOT EXISTS budget_counters (
        counter         TEXT    NOT NULL PRIMARY KEY,
        window_start_ms INTEGER,
        count           INTEGER NOT NULL
    )",
];

/// Every schema statement [`SqliteStore::open`] runs, in order: the
/// journal's, the approvals', the recorded results' and the suspended runs'
/// (APP-006). [`journal_tables`] reads the same list, so a table `serve`
/// makes always counts as the journal's.
fn schema() -> impl Iterator<Item = &'static str> {
    SCHEMA
        .iter()
        .chain(crate::approvals::SCHEMA)
        .chain(crate::results::SCHEMA)
        .chain(crate::suspended::SCHEMA)
        .chain(crate::conversations::SCHEMA)
        .chain(crate::observed::SCHEMA)
        .chain(crate::grants::SCHEMA)
        .chain(crate::checkpoint::SCHEMA)
        .copied()
}

/// The tables [`SqliteStore::open`] creates, by name, as its schema
/// statements name them.
fn journal_tables() -> impl Iterator<Item = &'static str> {
    schema()
        .filter_map(|statement| statement.strip_prefix("CREATE TABLE IF NOT EXISTS "))
        .filter_map(|rest| rest.split_whitespace().next())
}

/// How durable a stored entry is once the store acknowledges it
/// (`[journal] durability`; data.md, "Journal").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Durability {
    /// WAL with `synchronous = NORMAL`: an acknowledged entry survives any
    /// crash of callgate itself, `SIGKILL` included, but a power loss or OS
    /// crash can lose the most recent ones.
    #[default]
    Process,
    /// WAL with `synchronous = FULL`, and `fullfsync` on macOS: an
    /// acknowledged entry is on stable storage, at the cost of a disk sync
    /// per write.
    Fsync,
}

impl Durability {
    /// Every value, as `[journal] durability` names them.
    pub const ALL: &[Durability] = &[Durability::Process, Durability::Fsync];

    /// `process` or `fsync`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Fsync => "fsync",
        }
    }

    /// The value `name` names, if any.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|d| d.as_str() == name)
    }
}

impl SqliteStore {
    /// Opens (or creates) the database at `path`, with the default
    /// durability ([`Durability::Process`]).
    pub async fn open(path: impl AsRef<Path>) -> Result<SqliteStore, StoreError> {
        Self::open_with(path, Durability::default()).await
    }

    /// Opens (or creates) the database at `path`, its writes as durable as
    /// `durability`.
    pub async fn open_with(
        path: impl AsRef<Path>,
        durability: Durability,
    ) -> Result<SqliteStore, StoreError> {
        Self::open_busy(path, durability, BUSY_TIMEOUT).await
    }

    /// Opens (or creates) the database at `path` as `serve` does (#378):
    /// every connection with `wal_autocheckpoint = 0` and
    /// `journal_size_limit` at [`WAL_FILE_LIMIT`](crate::WAL_FILE_LIMIT), and the
    /// WAL's checkpoint task started on a connection of its own, so no
    /// commit runs a checkpoint ([`crate::checkpoint`]). [`Store::close`]
    /// stops the task. Other commands open with
    /// [`open_with`](Self::open_with), which keeps SQLite's own
    /// autocheckpoint.
    pub async fn open_serving(
        path: impl AsRef<Path>,
        durability: Durability,
    ) -> Result<SqliteStore, StoreError> {
        Self::open_as(path.as_ref(), durability, BUSY_TIMEOUT, true).await
    }

    /// [`open_with`](Self::open_with), a write waiting at most `busy` for
    /// the write lock, and at most `busy` for this process's turn.
    pub(crate) async fn open_busy(
        path: impl AsRef<Path>,
        durability: Durability,
        busy: std::time::Duration,
    ) -> Result<SqliteStore, StoreError> {
        Self::open_as(path.as_ref(), durability, busy, false).await
    }

    async fn open_as(
        path: &Path,
        durability: Durability,
        busy: std::time::Duration,
        serving: bool,
    ) -> Result<SqliteStore, StoreError> {
        private_store(path)?;
        create_private(path)?;
        // Before `journal_mode` and the schema: a newer store is refused as
        // it is (#531).
        crate::format::check(path, busy).await?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(busy);
        let options = match durability {
            // Each commit is written to the WAL before it is acknowledged,
            // so it outlives the process; the WAL is synced at checkpoints.
            Durability::Process => options.synchronous(SqliteSynchronous::Normal),
            // Each commit is synced before it is acknowledged; macOS needs
            // F_FULLFSYNC for that to reach the platter.
            Durability::Fsync => {
                let options = options.synchronous(SqliteSynchronous::Full);
                if cfg!(target_os = "macos") {
                    options
                        .pragma("fullfsync", "ON")
                        .pragma("checkpoint_fullfsync", "ON")
                } else {
                    options
                }
            }
        };
        let options = if serving {
            serving_options(options)
        } else {
            options
        };
        // All four connections are opened at once and kept, so the store's
        // descriptors do not grow with load (a count that grows is a leak).
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .min_connections(4)
            .connect_with(options.clone())
            .await
            .map_err(sql)?;
        let schema = crate::format::Schema {
            create: &schema().collect::<Vec<_>>(),
            added: &[
                ("conversations", crate::conversations::ADDED),
                ("suspended", crate::suspended::ADDED),
                ("approval_spends", crate::approvals::ADDED),
                ("approvals", crate::approvals::APPROVALS_ADDED),
                ("wal_restart", crate::checkpoint::ADDED),
            ],
        };
        crate::format::prepare(&pool, path, &schema).await?;
        let shared = if serving {
            Some(Arc::new(Shared::open(wal_path(path), &options).await?))
        } else {
            None
        };
        let writes = WriteTurn::new(busy, shared.clone());
        let checkpoints = match shared {
            // The task's connection is a fifth, with the same settings: a
            // long checkpoint never holds a connection a write needs.
            Some(shared) => Some(Arc::new(
                Checkpointer::start(&options, shared, writes.clone()).await?,
            )),
            None => None,
        };
        Ok(SqliteStore {
            pool,
            writes,
            checkpoints,
        })
    }

    /// Dates the WAL's Case 2 checkpoints and Case 1 warnings in
    /// `wal_restart` with the host's clock (#266, #378), in a store `serve`
    /// opened: `serve` gives the clock it dates everything with. Without
    /// one they are counted and not dated. A clock already given stays.
    pub fn date_wal_events(&self, clock: Arc<dyn callgate_proto::clock::Clock>) {
        if let Some(shared) = self.writes.checkpoints.as_deref() {
            shared.set_clock(clock);
        }
    }

    /// `wal_restart`'s row: the store's totals of restarts, closes at R,
    /// Case 2 checkpoints and Case 1 warnings, and when Case 2 and Case 1
    /// last happened (#378).
    pub async fn wal_counts(&self) -> Result<WalCounts, StoreError> {
        crate::checkpoint::wal_counts(&self.pool).await
    }

    pub(crate) fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// This process's turn to write, held for one write transaction
    /// ([`WriteTurn`], #373). Every method that writes takes it (the
    /// journal's appends, the conversations, approvals, grants, stored runs,
    /// counters and observed types), and so do the pending tools that
    /// `serve` opens on the same file ([`crate::PendingTools::taking_turns`]).
    /// `Err` when the busy timeout passed first.
    pub(crate) async fn write_turn(&self) -> Result<Turn<'_>, StoreError> {
        self.writes.take().await
    }

    /// The `busy_timeout`, in ms, of the bound's connection and of the
    /// checkpoint task's (the task's as read when it last opened one), in a
    /// store `serve` opened; `None` for one that is not open or not read.
    #[cfg(test)]
    pub(crate) async fn checkpoint_busy_timeouts(&self) -> (Option<i64>, Option<i64>) {
        match self.writes.checkpoints.as_deref() {
            Some(shared) => shared.busy_timeouts().await,
            None => (None, None),
        }
    }

    /// This process's write turn, for another pool on the same file.
    pub(crate) fn turn(&self) -> WriteTurn {
        self.writes.clone()
    }
}

/// `options` as `serve` opens the store (#378): no connection checkpoints in
/// its own commit, and the first commit after a restart cuts `-wal` back to
/// [`WAL_FILE_LIMIT`](crate::WAL_FILE_LIMIT).
pub(crate) fn serving_options(options: SqliteConnectOptions) -> SqliteConnectOptions {
    options.pragma("wal_autocheckpoint", "0").pragma(
        "journal_size_limit",
        crate::checkpoint::wal_bounds().file_limit.to_string(),
    )
}

/// `<path>-wal`, where SQLite keeps the WAL of the database at `path`:
/// beside the file `path` resolves to, since SQLite follows symbolic links
/// to the database (#378, review change 10). `path` as given when it does
/// not resolve (no such file yet).
pub fn wal_path(path: &Path) -> PathBuf {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut wal = resolved.into_os_string();
    wal.push("-wal");
    PathBuf::from(wal)
}

pub(crate) fn sql(error: sqlx::Error) -> StoreError {
    // SQLITE_READONLY_DIRECTORY and SQLITE_READONLY_CANTINIT: a read-only
    // open of a journal in WAL mode needs its shared-memory file (`-shm`),
    // which SQLite creates next to the journal (#131).
    if let sqlx::Error::Database(db) = &error
        && matches!(db.code().as_deref(), Some("1544" | "1288"))
    {
        return StoreError::new(format!(
            "{error}: reading a journal in WAL mode needs write access to its directory, \
             where SQLite keeps the shared-memory file (`<journal>-shm`) it reads through"
        ));
    }
    if crate::checkpoint::is_busy(&error) {
        return StoreError::busy(error.to_string());
    }
    StoreError::new(error.to_string())
}

/// What the next entry's `prev_hash` is after a stored entry whose `hash`
/// does not decode (#498, the head rule of the architect's answer on
/// #530): a fixed word that no hash is, since a hash is hex. It claims
/// nothing: the chain is untrusted already, and the marker only lets the
/// run's end be written past that entry. A chain that holds it never
/// verifies.
pub const UNDECODABLE_HASH: &str = "undecodable";

/// Column `name` of `row`. A value SQLite returns that does not decode as
/// `T` (a BLOB in a `TEXT` column, text in an `INTEGER` one: SQLite keeps
/// either) is [`StoreError::undecodable`], as a row that does not make an
/// entry is; an error from SQLite itself is a store failure (#498,
/// condition 2 of the architect's read of #530).
fn column<'r, T>(row: &'r sqlx::sqlite::SqliteRow, name: &str) -> Result<T, StoreError>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(name).map_err(|error| match error {
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => {
            StoreError::undecodable(error.to_string())
        }
        error => sql(error),
    })
}

/// `row` of `journal_entries` as an [`Entry`]. A row whose `kind` this
/// build does not know, or whose column does not decode ([`column`]), is
/// [`StoreError::undecodable`] (#498).
fn entry(row: &sqlx::sqlite::SqliteRow) -> Result<Entry, StoreError> {
    let kind: String = column(row, "kind")?;
    entry_of(
        row,
        EntryKind::from_str(&kind)
            .map_err(|error| StoreError::undecodable_as(ChainFault::UnknownKind, error))?,
    )
}

/// An entry's stored text, read (#425). The text comes from a file others
/// may have written, so this is its only parser, and it is fuzzed (TRU-003;
/// the `journal_entry` target).
#[derive(Debug, Clone, PartialEq)]
pub struct EntryText(serde_json::Value);

impl callgate_proto::UntrustedParser for EntryText {}

impl EntryText {
    /// What an entry's stored `text` holds: only the text `append`
    /// writes for a value is read as that value. The entry's hash covers the
    /// value, so a repeated key, another order or another form of a number
    /// would verify, and a reader that takes the first of two keys would find
    /// something else in it.
    ///
    /// How deep `text` nests is bounded by serde_json's 128 levels. The
    /// front end, the worker and the approval row refuse arguments that would
    /// pass it, and [`entry_text`] refuses to write an entry this would not
    /// read.
    pub fn parse(text: &str) -> Result<EntryText, ChainFault> {
        let data = serde_json::from_str(text).map_err(|_| ChainFault::Undecodable)?;
        if canonical_json(&data) == text {
            Ok(EntryText(data))
        } else {
            Err(ChainFault::WrongText)
        }
    }

    /// The value the text holds.
    pub fn into_data(self) -> serde_json::Value {
        self.0
    }
}

/// The text `entry`'s data is stored as: the one its hash covers, once
/// [`EntryText::parse`] is seen to read it back (ruling 8111787331 on #587). A
/// value it would not read back is refused here, before anything it is
/// stored with is: one nested too deep, or with an object that holds the
/// key serde_json writes its own numbers under. So a run fails as for any
/// append its store refuses, rather than ending later as one whose chain
/// cannot be trusted. The journal appends each run's entries on their own,
/// so of a batch that holds several runs' records only that run is told.
fn entry_text(entry: &Entry) -> Result<String, StoreError> {
    let text = canonical_json(&entry.data);
    match EntryText::parse(&text) {
        Ok(_) => Ok(text),
        // Nothing stored fails to decode, so it is not `undecodable`.
        Err(_) => Err(StoreError::new(format!(
            "the data of entry {} would not be read back, so it is not stored",
            entry.index
        ))),
    }
}

/// `row`, whose kind is `kind`, as an [`Entry`]. A negative index, or
/// `data` that [`EntryText::parse`] does not read, is [`StoreError::undecodable`]
/// (#498, #425), which says where the entry is and nothing it holds.
fn entry_of(row: &sqlx::sqlite::SqliteRow, kind: EntryKind) -> Result<Entry, StoreError> {
    let index: i64 = column(row, "idx")?;
    let index =
        u64::try_from(index).map_err(|_| StoreError::undecodable("negative entry index"))?;
    let text: String = column(row, "data")?;
    let data = EntryText::parse(&text)
        .map_err(|fault| {
            let what = match fault {
                ChainFault::WrongText => "is not the text callgate writes for it",
                _ => "is not JSON",
            };
            StoreError::undecodable_as(fault, format!("the data of entry {index} {what}"))
        })?
        .into_data();
    Ok(Entry {
        run_id: column(row, "run_id")?,
        index,
        kind,
        data,
        prev_hash: column(row, "prev_hash")?,
        hash: column(row, "hash")?,
    })
}

/// `rows`, those of chain `id` in index order, as the entries `runs show`
/// shows, with the first place where they are no intact chain and every
/// entry left out (#425). An error is a store that cannot be read.
fn checked(id: &str, rows: &[sqlx::sqlite::SqliteRow]) -> Result<CheckedEntries, StoreError> {
    let mut found = CheckedEntries::default();
    // The first entry with a fault of its own, and the entries before it:
    // what is wrong past it is not the first thing wrong.
    let mut first: Option<(usize, ChainError)> = None;
    for (position, row) in rows.iter().enumerate() {
        let before = found.entries.len();
        let wrong = match entry(row) {
            Ok(entry) => {
                let why = misplaced(id, entry.index, entry.kind);
                // The chain links and hashes as it should, so only this
                // says that the run's start is missing.
                if why.is_none() || stands_for_a_start(id, &entry) {
                    found.entries.push(entry);
                }
                why.map(|why| (ChainFault::WrongKind, why.to_owned()))
            }
            Err(error) => {
                let StoreErrorKind::Undecodable(fault) = error.kind else {
                    return Err(error);
                };
                Some((fault, error.message))
            }
        };
        let Some((fault, reason)) = wrong else {
            continue;
        };
        let wrong = ChainError {
            position,
            fault,
            reason,
        };
        if found.entries.len() == before {
            found.unknown += usize::from(fault == ChainFault::UnknownKind);
            found.left_out.push(wrong.clone());
        }
        first.get_or_insert((before, wrong));
    }
    let before = first.as_ref().map_or(found.entries.len(), |(at, _)| *at);
    found.broken = verify_chain(&found.entries[..before])
        .err()
        .or(first.map(|(_, wrong)| wrong));
    Ok(found)
}

/// An `approval` record in the order it was stored
/// ([`JournalReader::approvals_after`]).
#[derive(Debug, Clone, PartialEq)]
pub struct StoredApproval {
    /// Its place in the store, to read on from.
    pub row: i64,
    /// The record; `None` for one that is left out.
    pub entry: Option<Entry>,
    /// Its run's `run_started`, when it was asked for and can be read.
    pub start: Option<serde_json::Value>,
}

/// What a journal's store of suspended runs holds (APP-006), by its tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredRuns {
    /// No `suspended` table: a journal from before APP-006.
    None,
    /// `suspended` alone: each stored run waits for one request.
    Single,
    /// `suspended` and `suspended_requests`: a stored run may wait for
    /// several (K4 of the review of #285).
    Several,
}

/// A SQLite journal opened read-only (`callgate runs`, JRN-002). It never
/// creates the database, writes to it or checkpoints it, and reads while
/// `callgate serve` appends (WAL): each query sees the entries committed
/// when it began.
#[derive(Debug, Clone)]
pub struct JournalReader {
    pool: SqlitePool,
    /// The claimers of stored runs proved gone (#589), as a JSON array: a
    /// claim of theirs reads as past its lease, `interrupted`.
    gone: String,
}

/// The condition that leaves out a stored run whose chain has its end: a
/// claimer that stopped between journaling the run's `run_finished` and
/// keeping its answer on the row leaves the row open, and `runs list`
/// shows the end (item 4 of the architect's read of #396 at `0507dcb3`).
/// Both `doctor` counts read it so, as `runs list` does.
macro_rules! run_not_ended {
    () => {
        "
             AND NOT EXISTS (
                 SELECT 1 FROM journal_entries AS e
                 WHERE e.run_id = s.run_id AND e.kind = 'run_finished')"
    };
}

/// The count of runs suspended for approval that no claim holds (never
/// claimed, or given back by their claimer: `taken = 1` with a lease of 0)
/// and that keep no answer, that a resume could still continue at `?1`, as
/// [`JournalReader::suspended_runs`] reads it, from a store with only the
/// `suspended` table (`single`) or with `suspended_requests` too
/// (`several`), with the conditions `and` after. A run whose chain has its
/// end is not one ([`run_not_ended!`]).
macro_rules! suspended_count {
    (single $(, $and:expr)?) => {
        concat!(
            "SELECT COUNT(*) FROM suspended AS s
             LEFT JOIN approvals AS a ON a.approval_id = s.approval_id
             WHERE (s.taken = 0 OR s.lease_until_ms = 0) AND s.answer IS NULL
               AND (a.approval_id IS NULL
                    OR (a.state NOT IN ('denied', 'expired', 'closed')
                        AND typeof(a.expires_at_ms) = 'integer' AND a.expires_at_ms > ?1))",
            run_not_ended!()
            $(, $and)?
        )
    };
    (several $(, $and:expr)?) => {
        concat!(
            "SELECT COUNT(*) FROM suspended AS s
             WHERE (s.taken = 0 OR s.lease_until_ms = 0) AND s.answer IS NULL AND EXISTS (
                 SELECT 1 FROM (SELECT approval_id FROM suspended WHERE run_id = s.run_id
                                UNION ALL SELECT approval_id FROM suspended_requests
                                          WHERE run_id = s.run_id) AS r
                 LEFT JOIN approvals AS a ON a.approval_id = r.approval_id
                 WHERE a.approval_id IS NULL
                    OR (a.state NOT IN ('denied', 'expired', 'closed')
                        AND typeof(a.expires_at_ms) = 'integer' AND a.expires_at_ms > ?1))
               AND NOT EXISTS (
                 SELECT 1 FROM (SELECT approval_id FROM suspended WHERE run_id = s.run_id
                                UNION ALL SELECT approval_id FROM suspended_requests
                                          WHERE run_id = s.run_id) AS r
                 JOIN approvals AS a ON a.approval_id = r.approval_id
                 WHERE a.state = 'closed')",
            run_not_ended!()
            $(, $and)?
        )
    };
}

/// The condition that leaves one-call runs (#390) out of a
/// [`suspended_count!`]: a run whose `run_started` names mode `direct` or
/// `passthrough`. Read from the journal's own record of the run's start, as
/// `runs list` reads a run's mode, so the store needs no column of its own.
macro_rules! one_call_runs_left_out {
    () => {
        "
             AND NOT EXISTS (
                 SELECT 1 FROM journal_entries AS j
                 WHERE j.run_id = s.run_id AND j.kind = 'run_started'
                   AND json_extract(j.data, '$.mode') IN ('direct', 'passthrough'))"
    };
}

/// The wall-time limit of a run whose start recorded none: the default
/// `wall_ms`.
pub const DEFAULT_WALL_MS: u64 = 30_000;

/// How long past its wall-time limit a run that has not ended still counts
/// as `running` (decision on #131).
pub const GRACE_MS: u64 = 60_000;

/// One run as `callgate runs list` lists it: only the fields of its start
/// and end it shows, never its script or output (#131), and its status as
/// of the query's time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    /// The run.
    pub run_id: String,
    /// When it started, in milliseconds since 1970.
    pub started_ms: Option<u64>,
    /// When it ended; `None` while it has not.
    pub ended_ms: Option<u64>,
    /// Its MCP client, by the name it gave.
    pub client: Option<String>,
    /// Its conversation.
    pub conversation_id: Option<String>,
    /// `code`, `direct` or `passthrough`.
    pub mode: Option<String>,
    /// `ok`, `error`, `denied`, `waiting`, `running`, `abandoned`,
    /// `expired` or `interrupted` (see [`RunQuery`]).
    pub status: String,
    /// Its call entries, rejected calls included.
    pub calls: u64,
    /// Its decisions that did not allow the call.
    pub denials: u64,
    /// Whether its claimer gave it back (ruling 1 of the architect's read
    /// of #396 at `e838de3c`): it has not ended, its stored row keeps no
    /// answer and no claim holds it, though its last state is the
    /// claimer's `running`. It waits for a resume, so `runs show` gives its
    /// state as `suspended`.
    pub given_back: bool,
}

/// Which runs [`JournalReader::runs`] returns, newest first. A run's status
/// is its end's `state` (`done` is `ok`, `denied` is `denied`, any other is
/// `error`). One with no end and a stored row that keeps no answer is read
/// from its row, as `doctor` reads it (ruling 1 of the architect's read of
/// #396 at `e838de3c`): `interrupted` once its claim's lease has passed,
/// `running` while it holds, and, when no claim holds it (never claimed,
/// or given back by its claimer), `waiting`, `denied` or `expired` as its
/// requests stand, whatever state its last claimer journaled. Otherwise,
/// one with no end is `waiting` while its last `run_state` is
/// `awaiting_call_approval` or `suspended` (APP-006), or
/// `awaiting_plan_approval` with a stored row (#397): it is stored, and a
/// resume continues it. A plan's wait with no stored row (APP-001) is
/// `waiting` until its plan's request expires and [`GRACE_MS`] passes, and
/// `abandoned` after: the request no longer waits, and no process ended
/// the run. Otherwise it is `running` until its start's
/// `wall_ms` ([`DEFAULT_WALL_MS`] if it recorded none) and [`GRACE_MS`]
/// have passed at `now_ms`, counted from its start or its last change of
/// state (a resume), whichever is later, then `abandoned`, which is never
/// written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunQuery {
    /// The time statuses are judged at, in milliseconds since 1970.
    pub now_ms: u64,
    /// Only runs started at or after this.
    pub since_ms: Option<u64>,
    /// Only runs with this status.
    pub status: Option<String>,
    /// Only this run.
    pub run_id: Option<String>,
    /// At most this many.
    pub limit: u32,
}

/// One run's entries, and how many of its entries were of kinds this build
/// does not know (a later phase's), which are left out.
#[derive(Debug, Clone, PartialEq)]
pub struct RunEntries {
    /// The entries of kinds this build knows, in index order.
    pub entries: Vec<Entry>,
    /// Entries of other kinds, left out.
    pub unknown: usize,
}

/// One run's entries as `runs show` shows them, with whether they are an
/// intact chain (#425).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CheckedEntries {
    /// The entries that can be shown, in index order.
    pub entries: Vec<Entry>,
    /// Entries of kinds this build does not know, among those left out.
    pub unknown: usize,
    /// The first place where the run's stored entries are no intact chain;
    /// `None` when they verify.
    pub broken: Option<ChainError>,
    /// The entries left out, by their place, each with why: one that does
    /// not decode, or whose text is not callgate's, has no one reading, and
    /// one whose kind has no place where it is says nothing there. An entry
    /// callgate wrote where its run's start should be, since the store
    /// refused the start, is shown, and is where the chain is `broken`.
    pub left_out: Vec<ChainError>,
}

/// The listing's query: each run's fields read with `json_extract`, so a
/// script or an output is parsed but never returned, then filtered, sorted
/// and limited in SQL; `$entries` is the entries it reads: every run's
/// ([`every_entry`]), or one's ([`one_runs_entries`]).
macro_rules! runs_query {
    ($entries:expr, $requests:expr, $plans:expr, $row:expr) => {
        concat!("WITH scoped AS (
    ", $entries, "
), finals AS (
    -- Each call's last decision: an ask answered, or decided again when its
    -- run resumed, counts once, as it ended (A6 of the review of #280).
    SELECT run_id, json_extract(data, '$.verdict') AS verdict,
           ROW_NUMBER() OVER (
               PARTITION BY run_id, json_extract(data, '$.sequence') ORDER BY idx DESC
           ) AS latest
    FROM scoped WHERE kind = 'decision'
), denied AS (
    SELECT run_id, COUNT(*) AS denials FROM finals
    WHERE latest = 1 AND verdict = 'deny'
    GROUP BY run_id
), runs AS (
    SELECT run_id,
           MAX(CASE WHEN kind = 'run_started' THEN json_extract(data, '$.at_ms') END) AS started_ms,
           MAX(CASE WHEN kind = 'run_started' THEN json_extract(data, '$.wall_ms') END) AS wall_ms,
           MAX(CASE WHEN kind = 'run_started' THEN json_extract(data, '$.client') END) AS client,
           MAX(CASE WHEN kind = 'run_started' THEN json_extract(data, '$.conversation_id') END) AS conversation_id,
           MAX(CASE WHEN kind = 'run_started' THEN json_extract(data, '$.mode') END) AS mode,
           MAX(kind = 'run_finished') AS finished,
           MAX(CASE WHEN kind = 'run_finished' THEN json_extract(data, '$.state') END) AS state,
           MAX(CASE WHEN kind = 'run_finished' THEN json_extract(data, '$.at_ms') END) AS ended_ms,
           MAX(CASE WHEN kind = 'run_finished' THEN json_extract(data, '$.cause') END) AS cause,
           -- Distinct calls: a resumed call that asked has one record.
           COUNT(DISTINCT CASE WHEN kind = 'call' THEN json_extract(data, '$.sequence') END)
               AS calls,
           MAX(CASE WHEN kind = 'run_state' THEN idx END) AS state_idx,
           -- Whether it was ever stored to wait for a call's answer
           -- (APP-006): only such a run can be resumed.
           MAX(kind = 'run_state' AND json_extract(data, '$.state')
               IN ('awaiting_call_approval', 'suspended')) AS stored
    FROM scoped
    GROUP BY run_id
    -- A chain with no start is no run: a grant's revocation (APP-004).
    HAVING MAX(kind = 'run_started')
), stated AS (
    SELECT runs.*,
           COALESCE(denied.denials, 0) AS denials,
           json_extract(last.data, '$.state') AS run_state,
           json_extract(last.data, '$.at_ms') AS state_ms,
           req.request_state, req.request_expires, plan.plan_expires,
           -- The run's own stored row, when it has one that keeps no
           -- answer: whether a claim holds it, and until when (ruling 1
           -- of the architect's read of #396 at `e838de3c`).
           (held.run_id IS NOT NULL AND held.answer IS NULL) AS row_open,
           (held.taken = 1 AND held.lease_until_ms > 0) AS row_claimed,
           held.claimer AS row_claimer,
           held.lease_until_ms AS row_lease
    FROM runs LEFT JOIN journal_entries AS last
        ON last.run_id = runs.run_id AND last.idx = runs.state_idx
        LEFT JOIN denied ON denied.run_id = runs.run_id
        ", $requests, "
        ", $plans, "
        ", $row, "
), listed AS (
    SELECT *, CASE
        WHEN finished THEN CASE
            WHEN cause = 'approval_expired' THEN 'expired'
            WHEN state = 'done' THEN 'ok'
            WHEN state = 'denied' THEN 'denied'
            ELSE 'error'
        END
        -- A run with a stored row that keeps no answer is read from its
        -- row, as `doctor` reads it (ruling 1 of the architect's read of
        -- #396 at `e838de3c`). A claim whose lease has passed stopped
        -- mid-way: `interrupted`, which `doctor` counts. A claim whose
        -- lease is ahead runs. A row no claim holds, never claimed or given
        -- back by its claimer (`taken = 1` with a lease of 0, or a one-call
        -- run's row untaken again), waits for a resume, whatever state its
        -- last claimer journaled, and reads as its requests stand.
        -- A claim whose claimer is proved gone stopped too (#589).
        WHEN row_open AND row_claimed
            AND (row_lease <= ?1 OR row_claimer IN (SELECT value FROM json_each(?10)))
            THEN 'interrupted'
        WHEN row_open AND row_claimed THEN 'running'
        WHEN row_open AND request_state = 'closed' THEN 'closed'
        WHEN row_open AND request_state = 'denied' THEN 'denied'
        WHEN row_open
            AND (request_state = 'expired'
                 OR (request_state = 'pending' AND ?1 >= request_expires)) THEN 'expired'
        WHEN row_open THEN 'waiting'
        -- A stored run whose request was refused ends when `serve` next
        -- sees it; until then it is shown as it will end, derived from the
        -- request in the same file (Q6 on #280). A run stored while it
        -- waits for its plan is one (#397): it has a stored row.
        WHEN (run_state IN ('awaiting_call_approval', 'suspended')
              OR (run_state = 'awaiting_plan_approval' AND request_state IS NOT NULL))
            AND request_state = 'closed' THEN 'closed'
        WHEN (run_state IN ('awaiting_call_approval', 'suspended')
              OR (run_state = 'awaiting_plan_approval' AND request_state IS NOT NULL))
            AND request_state = 'denied' THEN 'denied'
        WHEN (run_state IN ('awaiting_call_approval', 'suspended')
              OR (run_state = 'awaiting_plan_approval' AND request_state IS NOT NULL))
            AND (request_state = 'expired'
                 OR (request_state = 'pending' AND ?1 >= request_expires)) THEN 'expired'
        WHEN run_state IN ('awaiting_call_approval', 'suspended')
            OR (run_state = 'awaiting_plan_approval' AND request_state IS NOT NULL) THEN 'waiting'
        -- A plan's request that waits live, with no stored run, until it
        -- expires (APP-001).
        WHEN run_state = 'awaiting_plan_approval'
            AND ?1 <= COALESCE(plan_expires, state_ms, started_ms) + ?3 THEN 'waiting'
        WHEN run_state = 'awaiting_plan_approval' THEN 'abandoned'
        -- A stored run claimed to go on (its answer came, or a resume),
        -- past the claim's lease: the claimer stopped mid-way, and
        -- `resume_run` continues it (A2 of the review of #280). A run
        -- stored while it waited for its plan has a stored row (#397).
        -- 30000 is `LEASE_GRACE_MS`.
        WHEN run_state = 'running' AND (stored OR request_state IS NOT NULL)
            AND started_ms IS NOT NULL
            AND ?1 > COALESCE(state_ms, started_ms) + COALESCE(wall_ms, ?2) + 30000
            THEN 'interrupted'
        WHEN started_ms IS NOT NULL
            AND ?1 > MAX(started_ms, COALESCE(state_ms, started_ms)) + COALESCE(wall_ms, ?2) + ?3
            THEN 'abandoned'
        ELSE 'running'
    END AS status
    FROM stated
)
SELECT run_id, started_ms, ended_ms, client, conversation_id, mode, status, calls, denials,
       (NOT finished AND row_open AND NOT row_claimed AND run_state = 'running') AS given_back
FROM listed
WHERE (?4 IS NULL OR started_ms >= ?4) AND (?5 IS NULL OR status = ?5)
ORDER BY started_ms DESC, run_id DESC
LIMIT ?6")
    };
}

/// `CALLGATE_TEST_RUNS_SHOW_PAUSE=<dir>` (test-hooks builds only, #148):
/// between [`JournalReader::run`]'s two reads, create `<dir>/paused`, then
/// wait until `<dir>/resume` exists, at most a minute, so a test can end
/// the run there and see that the second read is of the first one's
/// snapshot.
#[cfg(feature = "test-hooks")]
async fn pause_between_reads() {
    let Some(dir) = std::env::var_os("CALLGATE_TEST_RUNS_SHOW_PAUSE") else {
        return;
    };
    let dir = Path::new(&dir);
    if std::fs::write(dir.join("paused"), b"").is_err() {
        return;
    }
    let resume = dir.join("resume");
    for _ in 0..3000 {
        if resume.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Each stored run's requests, from the `suspended`, `suspended_requests`
/// and `approvals` tables, as one state (Q6 on #280; K4 of the review of
/// #285): `closed` when any is, since the run then ends whatever the others
/// say (#462); else `pending` while any is open at `?1`; else `approved` when any
/// approval can still be used at `?1`, since a resume replays the run; else
/// `denied` when any was; else `expired`, an approval past its expiry
/// included (F3 of the re-check of #285). A run with one request reads as
/// that request. A request with no row in `approvals` is open, with no
/// expiry: a resume reads it as unanswered and replays the run, and
/// `doctor` counts the run as waiting for one (#459).
macro_rules! stored_requests {
    () => {
        "LEFT JOIN (SELECT r.run_id,
                CASE
                    WHEN SUM(a.state = 'closed') > 0 THEN 'closed'
                    WHEN SUM(a.approval_id IS NULL
                             OR (a.state NOT IN ('approved', 'denied', 'expired', 'closed')
                                 AND typeof(a.expires_at_ms) = 'integer'
                                 AND a.expires_at_ms > ?1)) > 0 THEN 'pending'
                    WHEN SUM(a.state = 'approved' AND typeof(a.expires_at_ms) = 'integer'
                             AND a.expires_at_ms > ?1) > 0 THEN 'approved'
                    WHEN SUM(a.state = 'denied') > 0 THEN 'denied'
                    ELSE 'expired'
                END AS request_state,
                CASE WHEN SUM(a.approval_id IS NULL) > 0 THEN NULL
                     ELSE MAX(CASE typeof(a.expires_at_ms) WHEN 'integer'
                              THEN a.expires_at_ms ELSE 0 END) END AS request_expires
            FROM (SELECT run_id, approval_id FROM suspended
                  UNION ALL SELECT run_id, approval_id FROM suspended_requests) AS r
            LEFT JOIN approvals AS a ON a.approval_id = r.approval_id
            GROUP BY r.run_id)
         AS req ON req.run_id = runs.run_id"
    };
}

/// The latest expiry of each run's plan requests (APP-001), from the
/// `approvals` table. SQLite fails a whole query that looks into one text
/// that is no JSON, so a row's text is looked into only once it is known to
/// be JSON (#588): a row that cannot be read hides no other.
macro_rules! plan_requests {
    () => {
        "LEFT JOIN (SELECT json_extract(text, '$.run_id') AS run_id,
                       MAX(expires_at_ms) AS plan_expires
                FROM (SELECT CASE WHEN typeof(data) = 'text' AND json_valid(data)
                                  THEN data ELSE '{}' END AS text,
                             CASE typeof(expires_at_ms) WHEN 'integer'
                                  THEN expires_at_ms ELSE 0 END AS expires_at_ms
                      FROM approvals)
                WHERE json_extract(text, '$.kind') = 'plan'
                GROUP BY json_extract(text, '$.run_id'))
         AS plan ON plan.run_id = runs.run_id"
    };
}

/// Each run's own stored row (APP-006), from the `suspended` table: what
/// `runs` reads a claim from, as `doctor` does (ruling 1 of the architect's
/// read of #396 at `e838de3c`).
macro_rules! stored_row {
    () => {
        "LEFT JOIN suspended AS held ON held.run_id = runs.run_id"
    };
}

/// The entries of every run, for [`runs_query`].
macro_rules! every_entry {
    () => {
        "SELECT * FROM journal_entries"
    };
}

/// The entries of run `?7`, for [`runs_query`], without the rows `?8` lists
/// (a JSON array of rowids): entries that are not shown, so nothing is read
/// from them (#425). With `?9`, a start with nothing in it stands in front
/// of them, so a run whose start is gone or not shown is still found.
macro_rules! one_runs_entries {
    () => {
        "SELECT run_id, idx, kind, data FROM journal_entries
         WHERE run_id = ?7 AND rowid NOT IN (SELECT value FROM json_each(?8))
         UNION ALL SELECT ?7, -1, 'run_started', '{}' WHERE ?9"
    };
}

/// [`runs_query`] over every run, with each stored run's requests
/// ([`stored_requests`]) and plans ([`plan_requests`]).
const RUNS_ALL: &str = runs_query!(
    every_entry!(),
    stored_requests!(),
    plan_requests!(),
    stored_row!()
);
/// [`runs_query`] over run `?7` alone.
const RUNS_ONE: &str = runs_query!(
    one_runs_entries!(),
    stored_requests!(),
    plan_requests!(),
    stored_row!()
);
/// [`RUNS_ALL`], for a journal from before a stored run could wait for
/// several requests: each stored run's one request.
const RUNS_ALL_SINGLE: &str = runs_query!(
    every_entry!(),
    "LEFT JOIN (SELECT s.run_id,
                       CASE WHEN a.state = 'approved' AND (typeof(a.expires_at_ms) != 'integer'
                                                           OR a.expires_at_ms <= ?1) THEN 'expired'
                            ELSE a.state END AS request_state,
                       CASE typeof(a.expires_at_ms) WHEN 'integer'
                            THEN a.expires_at_ms ELSE 0 END AS request_expires
                FROM suspended AS s JOIN approvals AS a ON a.approval_id = s.approval_id)
         AS req ON req.run_id = runs.run_id",
    plan_requests!(),
    stored_row!()
);
/// [`RUNS_ONE`], for a journal from before a stored run could wait for
/// several requests.
const RUNS_ONE_SINGLE: &str = runs_query!(
    one_runs_entries!(),
    "LEFT JOIN (SELECT s.run_id,
                       CASE WHEN a.state = 'approved' AND (typeof(a.expires_at_ms) != 'integer'
                                                           OR a.expires_at_ms <= ?1) THEN 'expired'
                            ELSE a.state END AS request_state,
                       CASE typeof(a.expires_at_ms) WHEN 'integer'
                            THEN a.expires_at_ms ELSE 0 END AS request_expires
                FROM suspended AS s JOIN approvals AS a ON a.approval_id = s.approval_id)
         AS req ON req.run_id = runs.run_id",
    plan_requests!(),
    stored_row!()
);
/// [`RUNS_ALL`], for a journal from before the store of suspended runs.
const RUNS_ALL_BEFORE: &str = runs_query!(
    every_entry!(),
    "LEFT JOIN (SELECT NULL AS run_id, NULL AS request_state, NULL AS request_expires)
         AS req ON 0",
    "LEFT JOIN (SELECT NULL AS run_id, NULL AS plan_expires) AS plan ON 0",
    "LEFT JOIN (SELECT NULL AS run_id, NULL AS answer, NULL AS taken, NULL AS lease_until_ms,
                       NULL AS claimer)
         AS held ON 0"
);
/// [`RUNS_ONE`], for a journal from before the store of suspended runs.
const RUNS_ONE_BEFORE: &str = runs_query!(
    one_runs_entries!(),
    "LEFT JOIN (SELECT NULL AS run_id, NULL AS request_state, NULL AS request_expires)
         AS req ON 0",
    "LEFT JOIN (SELECT NULL AS run_id, NULL AS plan_expires) AS plan ON 0",
    "LEFT JOIN (SELECT NULL AS run_id, NULL AS answer, NULL AS taken, NULL AS lease_until_ms,
                       NULL AS claimer)
         AS held ON 0"
);

/// The rows of one run its row in the listing is not read from (#425).
#[derive(Debug, Default)]
struct Hidden {
    /// The rowids of the entries that are not shown.
    rows: Vec<i64>,
    /// Whether no entry that is shown is the run's start.
    no_start: bool,
}

impl Hidden {
    /// What `found`, read from `rows`, leaves out.
    fn of(rows: &[sqlx::sqlite::SqliteRow], found: &CheckedEntries) -> Result<Self, StoreError> {
        let mut hidden = Self {
            rows: Vec::with_capacity(found.left_out.len()),
            no_start: !found
                .entries
                .iter()
                .any(|entry| entry.kind == EntryKind::RunStarted),
        };
        for left_out in &found.left_out {
            let rowid = rows[left_out.position].try_get("rowid").map_err(sql)?;
            hidden.rows.push(rowid);
        }
        Ok(hidden)
    }
}

impl JournalReader {
    /// Opens the journal at `path` read-only. A file that does not exist is
    /// an error, and is not created; so is a store of a newer format
    /// ([`StoreError::is_newer`]).
    pub async fn open(path: impl AsRef<Path>) -> Result<JournalReader, StoreError> {
        private_store(path.as_ref())?;
        let options = SqliteConnectOptions::new()
            .filename(path.as_ref())
            .read_only(true)
            .create_if_missing(false);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(sql)?;
        // The first statement on the store: a newer one is not read, and an
        // unstamped one stays so (#531).
        crate::format::check_open(&pool, path.as_ref()).await?;
        Ok(JournalReader {
            pool,
            gone: "[]".to_owned(),
        })
    }

    /// Whether the journal was ever opened on this database: whether any
    /// table [`SqliteStore::open`] creates is there. A store that only
    /// `callgate tools` has opened holds the pending tools (CON-004), and no
    /// journal until `serve` first opens it: it has no runs, which is no
    /// error (#295). A store with any of the journal's tables is read as a
    /// journal, so one that lost `journal_entries` fails as it always has,
    /// rather than reading as empty (#300).
    async fn has_journal(&self) -> Result<bool, StoreError> {
        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
                .fetch_all(&self.pool)
                .await
                .map_err(sql)?;
        Ok(journal_tables().any(|table| tables.iter().any(|found| found == table)))
    }

    /// The runs `query` selects, newest first ([`RunQuery`]).
    pub async fn runs(&self, query: &RunQuery) -> Result<Vec<RunRow>, StoreError> {
        if !self.has_journal().await? {
            return Ok(Vec::new());
        }
        let stored_runs = self.stored_runs().await?;
        Self::runs_on(
            &self.pool,
            query,
            stored_runs,
            &Hidden::default(),
            &self.gone,
        )
        .await
    }

    /// Run `run_id`'s row, its status judged at `now_ms`, and its entries,
    /// read in one transaction: a run that ends between the two reads
    /// cannot show a status its entries disagree with (#131). `None` when
    /// the journal has no entry of such a run: one whose start is gone is
    /// still a run, and a grant's id is no run's, whatever is stored under
    /// it. The entries come with whether they are an intact chain, and the
    /// row is read from none that is left out (#425).
    pub async fn run(
        &self,
        run_id: &str,
        now_ms: u64,
    ) -> Result<Option<(RunRow, CheckedEntries)>, StoreError> {
        if is_grant_id(run_id) || !self.has_journal().await? {
            return Ok(None);
        }
        let query = RunQuery {
            now_ms,
            since_ms: None,
            status: None,
            run_id: Some(run_id.to_owned()),
            limit: 1,
        };
        let stored_runs = self.stored_runs().await?;
        // A deferred transaction: its first read fixes the snapshot (WAL)
        // that the second reads too.
        let mut transaction = self.pool.begin().await.map_err(sql)?;
        let rows = Self::rows_on(&mut *transaction, run_id).await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let found = checked(run_id, &rows)?;
        let hidden = Hidden::of(&rows, &found)?;
        #[cfg(feature = "test-hooks")]
        pause_between_reads().await;
        let runs =
            Self::runs_on(&mut *transaction, &query, stored_runs, &hidden, &self.gone).await?;
        transaction.commit().await.map_err(sql)?;
        Ok(runs.into_iter().next().map(|row| (row, found)))
    }

    /// Chain `run_id`'s entries, a run's or a grant's, with whether they are
    /// an intact chain.
    pub async fn chain(&self, run_id: &str) -> Result<CheckedEntries, StoreError> {
        if !self.has_journal().await? {
            return Ok(CheckedEntries::default());
        }
        checked(run_id, &Self::rows_on(&self.pool, run_id).await?)
    }

    /// Reads the next `limit` runs whose ids come after `after`, in id
    /// order, and gives `each` one run's entries at a time, with whether they
    /// are an intact chain (`runs stats`, APP-009). The id of the last chain
    /// read, or `None` past the last. One call is one read of the store, so a
    /// caller that reads a page at a time holds no snapshot of a journal
    /// `serve` is writing for longer than a page. A grant's chain is no
    /// run's, and is passed over.
    pub async fn each_run(
        &self,
        after: &str,
        limit: u32,
        mut each: impl FnMut(&str, &CheckedEntries),
    ) -> Result<Option<String>, StoreError> {
        use futures_util::TryStreamExt as _;
        if !self.has_journal().await? {
            return Ok(None);
        }
        let mut rows = sqlx::query(
            "SELECT rowid, run_id, idx, kind, data, prev_hash, hash FROM journal_entries
             WHERE run_id > ?1 AND run_id <= (
                 SELECT MAX(run_id) FROM (SELECT DISTINCT run_id FROM journal_entries
                                          WHERE run_id > ?1 ORDER BY run_id LIMIT ?2))
             ORDER BY run_id, idx",
        )
        .bind(after)
        .bind(i64::from(limit))
        .fetch(&self.pool);
        let mut give = |id: &str, rows: &[sqlx::sqlite::SqliteRow]| {
            if !is_grant_id(id) {
                each(id, &checked(id, rows)?);
            }
            Ok::<(), StoreError>(())
        };
        let mut read: Option<(String, Vec<sqlx::sqlite::SqliteRow>)> = None;
        while let Some(row) = rows.try_next().await.map_err(sql)? {
            let id: String = column(&row, "run_id")?;
            match &mut read {
                Some((run, held)) if *run == id => held.push(row),
                _ => {
                    if let Some((run, held)) = read.replace((id, vec![row])) {
                        give(&run, &held)?;
                    }
                }
            }
        }
        let Some((run, held)) = read else {
            return Ok(None);
        };
        give(&run, &held)?;
        Ok(Some(run))
    }

    /// The next `limit` `approval` records stored after row `after`, in the
    /// order they were stored, whichever runs they are in (`runs stats`,
    /// APP-009). One that does not decode is left out, and so is one that
    /// repeats an earlier record of its run's request. `starts`: each with
    /// its run's start, which a window is judged by.
    pub async fn approvals_after(
        &self,
        after: i64,
        limit: u32,
        starts: bool,
    ) -> Result<Vec<StoredApproval>, StoreError> {
        if !self.has_journal().await? {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT e.rowid, e.run_id, e.idx, e.kind, e.data, e.prev_hash, e.hash,
                    CASE WHEN ?3 THEN (SELECT s.data FROM journal_entries AS s
                        WHERE s.run_id = e.run_id AND s.idx = 0 AND s.kind = 'run_started')
                    END AS start,
                    EXISTS (SELECT 1 FROM journal_entries AS d
                        WHERE d.run_id = e.run_id AND d.idx < e.idx AND d.kind = 'approval'
                          AND CASE WHEN json_valid(d.data) AND json_valid(e.data)
                              THEN json_extract(d.data, '$.approval_id')
                                   = json_extract(e.data, '$.approval_id') END) AS repeated
             FROM journal_entries AS e
             WHERE e.kind = 'approval' AND e.rowid > ?1 ORDER BY e.rowid LIMIT ?2",
        )
        .bind(after)
        .bind(i64::from(limit))
        .bind(starts)
        .fetch_all(&self.pool)
        .await
        .map_err(sql)?;
        rows.iter()
            .map(|row| {
                let shown = match entry(row) {
                    Ok(entry) if !is_grant_id(&entry.run_id) => Some(entry),
                    Ok(_) => None,
                    Err(error) if error.is_undecodable() => None,
                    Err(error) => return Err(error),
                };
                let repeated: bool = column(row, "repeated")?;
                // A start whose text is not callgate's is not read, as
                // `checked` leaves it out.
                let start = row
                    .try_get::<Option<String>, _>("start")
                    .ok()
                    .flatten()
                    .and_then(|text| EntryText::parse(&text).ok());
                Ok(StoredApproval {
                    row: column(row, "rowid")?,
                    entry: shown.filter(|_| !repeated),
                    start: start.map(EntryText::into_data),
                })
            })
            .collect()
    }

    /// The rows of chain `run_id`, in index order.
    async fn rows_on<'c>(
        executor: impl sqlx::SqliteExecutor<'c>,
        run_id: &str,
    ) -> Result<Vec<sqlx::sqlite::SqliteRow>, StoreError> {
        sqlx::query(
            "SELECT rowid, run_id, idx, kind, data, prev_hash, hash FROM journal_entries
             WHERE run_id = ? ORDER BY idx",
        )
        .bind(run_id)
        .fetch_all(executor)
        .await
        .map_err(sql)
    }

    async fn runs_on<'c>(
        executor: impl sqlx::SqliteExecutor<'c>,
        query: &RunQuery,
        stored_runs: StoredRuns,
        hidden: &Hidden,
        gone: &str,
    ) -> Result<Vec<RunRow>, StoreError> {
        let text = match (query.run_id.is_some(), stored_runs) {
            (true, StoredRuns::Several) => RUNS_ONE,
            (false, StoredRuns::Several) => RUNS_ALL,
            (true, StoredRuns::Single) => RUNS_ONE_SINGLE,
            (false, StoredRuns::Single) => RUNS_ALL_SINGLE,
            (true, StoredRuns::None) => RUNS_ONE_BEFORE,
            (false, StoredRuns::None) => RUNS_ALL_BEFORE,
        };
        let int = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        let statement = sqlx::query(text)
            .bind(int(query.now_ms))
            .bind(int(DEFAULT_WALL_MS))
            .bind(int(GRACE_MS))
            .bind(query.since_ms.map(int))
            .bind(query.status.as_deref())
            .bind(i64::from(query.limit))
            // `?7` to `?9`, read only by the queries of one run: its id, the
            // rows left out of it, and whether a start stands in front.
            .bind(query.run_id.as_deref())
            .bind(serde_json::json!(hidden.rows).to_string())
            .bind(hidden.no_start)
            // `?10`, the claimers proved gone (#589).
            .bind(gone);
        let rows = statement.fetch_all(executor).await.map_err(sql)?;
        let count = |row: &sqlx::sqlite::SqliteRow, column: &str| {
            let n: Option<i64> = row.try_get(column).map_err(sql)?;
            u64::try_from(n.unwrap_or(0)).map_err(|_| StoreError::new("negative count"))
        };
        // A value of another type than a writer stores reads as none.
        let ms = |row: &sqlx::sqlite::SqliteRow, column: &str| {
            row.try_get::<Option<i64>, _>(column)
                .ok()
                .flatten()
                .and_then(|n| u64::try_from(n).ok())
        };
        let text = |row: &sqlx::sqlite::SqliteRow, column: &str| {
            row.try_get::<Option<String>, _>(column).ok().flatten()
        };
        rows.iter()
            .map(|row| {
                Ok(RunRow {
                    run_id: row.try_get("run_id").map_err(sql)?,
                    started_ms: ms(row, "started_ms"),
                    ended_ms: ms(row, "ended_ms"),
                    client: text(row, "client"),
                    conversation_id: text(row, "conversation_id"),
                    mode: text(row, "mode"),
                    status: row.try_get("status").map_err(sql)?,
                    calls: count(row, "calls")?,
                    denials: count(row, "denials")?,
                    given_back: row
                        .try_get::<Option<i64>, _>("given_back")
                        .ok()
                        .flatten()
                        .is_some_and(|flag| flag != 0),
                })
            })
            .collect()
    }

    /// The run ids just before and just after `id` in sorted order: what
    /// tells `id`'s prefixes apart from every other run's.
    pub async fn neighbours(
        &self,
        id: &str,
    ) -> Result<(Option<String>, Option<String>), StoreError> {
        if !self.has_journal().await? {
            return Ok((None, None));
        }
        let before: Option<String> =
            sqlx::query_scalar("SELECT MAX(run_id) FROM journal_entries WHERE run_id < ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(sql)?;
        let after: Option<String> =
            sqlx::query_scalar("SELECT MIN(run_id) FROM journal_entries WHERE run_id > ?")
                .bind(id)
                .fetch_one(&self.pool)
                .await
                .map_err(sql)?;
        Ok((before, after))
    }

    /// Every entry of `run_id` of a kind this build knows, in index order,
    /// and how many of other kinds were left out.
    pub async fn entries(&self, run_id: &str) -> Result<RunEntries, StoreError> {
        if !self.has_journal().await? {
            return Ok(RunEntries {
                entries: Vec::new(),
                unknown: 0,
            });
        }
        let rows = Self::rows_on(&self.pool, run_id).await?;
        let mut found = RunEntries {
            entries: Vec::with_capacity(rows.len()),
            unknown: 0,
        };
        for row in &rows {
            let kind: String = column(row, "kind")?;
            match EntryKind::from_str(&kind) {
                Ok(kind) => found.entries.push(entry_of(row, kind)?),
                Err(_) => found.unknown += 1,
            }
        }
        Ok(found)
    }

    /// The sealed row stored for `sequence` of run `run_id` in the
    /// `results` table (JRN-004), if there is one: a call's outcome, or at
    /// [`STUBS_SEQUENCE`](crate::STUBS_SEQUENCE) the run's stubs. Read, never
    /// opened: `callgate replay` opens it with the result key (JRN-005). A
    /// store with no `results` table has none.
    pub async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Ok(sequence) = i64::try_from(sequence) else {
            return Ok(None);
        };
        let table: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'results'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(sql)?;
        if table.is_none() {
            return Ok(None);
        }
        sqlx::query_scalar("SELECT sealed FROM results WHERE run_id = ? AND sequence = ?")
            .bind(run_id)
            .bind(sequence)
            .fetch_optional(&self.pool)
            .await
            .map_err(sql)
    }

    /// The runs whose id starts with `prefix`, sorted, at most `limit`.
    pub async fn ids_with_prefix(
        &self,
        prefix: &str,
        limit: u32,
    ) -> Result<Vec<String>, StoreError> {
        if !self.has_journal().await? {
            return Ok(Vec::new());
        }
        // `substr`, not `LIKE`: `_` is a wildcard there, and in every run id.
        let length = i64::try_from(prefix.chars().count())
            .map_err(|_| StoreError::new("prefix too long"))?;
        sqlx::query_scalar(
            "SELECT DISTINCT run_id FROM journal_entries
             WHERE substr(run_id, 1, ?) = ? ORDER BY run_id LIMIT ?",
        )
        .bind(length)
        .bind(prefix)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(sql)
    }

    /// `wal_restart`'s row, as [`SqliteStore::wal_counts`] reads it; the
    /// default in a store from before #378.
    pub async fn wal_counts(&self) -> Result<WalCounts, StoreError> {
        crate::checkpoint::wal_counts(&self.pool).await
    }

    /// How many stored runs were claimed for a replay that stopped before
    /// it ended (A2 of the review of #280): claimed, with no answer kept,
    /// and past the claim's lease at `now_ms`. `resume_run` continues them.
    /// A claim its claimer ended at once (a lease of 0: a script's claimer
    /// with no worker in time, finding 1 of the architect's read of #396)
    /// did not stop mid-way, so it is not counted: every claim sets a lease
    /// above 0. Nor is a run whose chain has its end ([`run_not_ended!`]):
    /// its claimer stopped after the end, before keeping its answer.
    pub async fn interrupted_runs(&self, now_ms: u64) -> Result<u64, StoreError> {
        if !self.has_suspended_table().await? {
            return Ok(0);
        }
        let count: i64 = sqlx::query_scalar(concat!(
            "SELECT COUNT(*) FROM suspended AS s
             WHERE s.taken = 1 AND s.answer IS NULL AND s.lease_until_ms > 0
               AND (s.lease_until_ms <= ?1
                    OR s.claimer IN (SELECT value FROM json_each(?2)))",
            run_not_ended!()
        ))
        .bind(i64::try_from(now_ms).unwrap_or(i64::MAX))
        .bind(&self.gone)
        .fetch_one(&self.pool)
        .await
        .map_err(sql)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// The claimers of stored runs whose claim may hold: taken, with no
    /// answer and a lease above 0 (#589). The caller proves which are gone
    /// and says so ([`proving_gone`](Self::proving_gone)).
    pub async fn claimers(&self) -> Result<Vec<String>, StoreError> {
        if !self.has_suspended_table().await? {
            return Ok(Vec::new());
        }
        sqlx::query_scalar(
            "SELECT DISTINCT claimer FROM suspended
             WHERE taken = 1 AND answer IS NULL AND lease_until_ms > 0
               AND claimer IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(sql)
    }

    /// This reader, with `gone`, the claimers proved gone (#589): `runs`
    /// and `doctor` read a claim of theirs as past its lease, and write
    /// nothing (criterion 5).
    #[must_use]
    pub fn proving_gone(mut self, gone: &[String]) -> Self {
        self.gone = serde_json::to_string(gone).unwrap_or_else(|_| "[]".to_owned());
        self
    }

    /// Whether the journal has the store of suspended runs: one written
    /// before it has none.
    async fn has_suspended_table(&self) -> Result<bool, StoreError> {
        Ok(self.stored_runs().await? != StoredRuns::None)
    }

    /// What the journal's store of suspended runs holds, by its tables: a
    /// journal written before a stored run could wait for several requests
    /// has no `suspended_requests`, and one written before APP-006 has
    /// neither.
    async fn stored_runs(&self) -> Result<StoredRuns, StoreError> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name IN ('suspended', 'suspended_requests')",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(sql)?;
        let has = |name: &str| tables.iter().any(|table| table == name);
        Ok(match (has("suspended"), has("suspended_requests")) {
            (true, true) => StoredRuns::Several,
            (true, false) => StoredRuns::Single,
            (false, _) => StoredRuns::None,
        })
    }

    /// How many runs are suspended for approval, held by no claim and with
    /// no answer kept, that a `resume_run` could still continue at `now_ms`
    /// (APP-006). A run its claimer gave back (`taken = 1` with a lease of
    /// 0) is one: it waits for a resume as before its claim, as `runs list`
    /// shows it (item 1 of the architect's read of #396 at `e838de3c`). With a
    /// request still open, or an approval still usable, as `standing` reads
    /// them (a request row that cannot be found is replayed as unanswered,
    /// so it counts too). A run whose every request was denied, expired, or
    /// was approved and expired unused (F3 of the re-check of #285) ends
    /// when `serve` next sees it (A3 and A8 of the review of #280), so it is
    /// not one. A journal from before the store of suspended runs has none.
    pub async fn suspended_runs(&self, now_ms: u64) -> Result<u64, StoreError> {
        self.count_suspended(now_ms, false).await
    }

    /// The newest `type_check` record of a script refused while `serve`'s
    /// checks were paused (`unavailable`), with the pause it carries, and
    /// whether a script run started after it was checked: one whose run
    /// has no `type_check` record of an unchecked script, so a partly
    /// checked one counts (D-3) (A-7 of the delta read of #251, the
    /// architect's ruling 8043458653), which a script refused before its
    /// check (by its plan) is too, so the report errs towards ending. A
    /// one-call run is no script run.
    /// `None` when the journal holds no such record.
    pub async fn latest_type_check_pause(&self) -> Result<Option<PauseSeen>, StoreError> {
        // The record's run, its failures, reason and end of the pause, and
        // whether a script run after it was checked.
        type PauseRow = (String, Option<i64>, Option<String>, Option<i64>, i64);
        let row: Option<PauseRow> = sqlx::query_as(
            "SELECT t.run_id,
                        json_extract(t.data, '$.failures'),
                        json_extract(t.data, '$.reason'),
                        json_extract(t.data, '$.until_ms'),
                        EXISTS (SELECT 1 FROM journal_entries AS r
                                WHERE r.kind = 'run_started' AND r.rowid > t.rowid
                                  AND COALESCE(json_extract(r.data, '$.mode'), '')
                                      NOT IN ('direct', 'passthrough')
                                  AND NOT EXISTS (SELECT 1 FROM journal_entries AS u
                                                  WHERE u.run_id = r.run_id
                                                    AND u.kind = 'type_check'
                                                    AND json_extract(u.data, '$.state')
                                                        = 'unchecked'))
                 FROM journal_entries AS t
                 WHERE t.kind = 'type_check'
                   AND json_extract(t.data, '$.cause') = 'unavailable'
                 ORDER BY t.rowid DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(sql)?;
        Ok(
            row.map(|(run_id, failures, reason, until_ms, checked)| PauseSeen {
                run_id,
                failures: failures.and_then(|n| u64::try_from(n).ok()),
                // A closed list: anything else is not shown.
                reason: reason.filter(|reason| {
                    matches!(reason.as_str(), "start_failed" | "budget" | "crash")
                }),
                until_ms: until_ms.and_then(|n| u64::try_from(n).ok()),
                checked_since: checked != 0,
            }),
        )
    }

    /// [`suspended_runs`](Self::suspended_runs), counting only script runs
    /// (#390, the architect's ruling on #396): a one-call run, whose
    /// `run_started` names mode `direct` or `passthrough`, is continued by
    /// making the same call again, which passthrough allows, so it is not
    /// stranded there. A run whose start the journal does not hold is
    /// counted, so the count errs towards a warning.
    pub async fn suspended_script_runs(&self, now_ms: u64) -> Result<u64, StoreError> {
        self.count_suspended(now_ms, true).await
    }

    /// The count of [`suspended_runs`](Self::suspended_runs), of every run
    /// or, when `scripts_only`, of script runs.
    async fn count_suspended(&self, now_ms: u64, scripts_only: bool) -> Result<u64, StoreError> {
        // A run that waits for several requests (K4 of the review of #285)
        // is one while any of them has not expired.
        let text = match (self.stored_runs().await?, scripts_only) {
            (StoredRuns::None, _) => return Ok(0),
            (StoredRuns::Single, false) => suspended_count!(single),
            (StoredRuns::Single, true) => suspended_count!(single, one_call_runs_left_out!()),
            (StoredRuns::Several, false) => suspended_count!(several),
            (StoredRuns::Several, true) => {
                suspended_count!(several, one_call_runs_left_out!())
            }
        };
        let count: i64 = sqlx::query_scalar(text)
            .bind(i64::try_from(now_ms).unwrap_or(i64::MAX))
            .fetch_one(&self.pool)
            .await
            .map_err(sql)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }
    /// The resubmissions that joined stored run `run_id` (#341, criterion
    /// 7), oldest first, at most [`crate::MAX_JOINS_SHOWN`]. A journal from
    /// before them has none.
    pub async fn suspended_joins(
        &self,
        run_id: &str,
    ) -> Result<Vec<crate::SuspendedJoin>, StoreError> {
        let table: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'suspended_joins'",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(sql)?;
        if table.is_none() {
            return Ok(Vec::new());
        }
        crate::suspended::joins_in(&self.pool, run_id).await
    }
}

#[async_trait]
impl Counters for SqliteStore {
    async fn charge(
        &self,
        charges: &[CounterCharge],
        take: bool,
        now_ms: i64,
    ) -> Result<Vec<CounterState>, StoreError> {
        // `BEGIN IMMEDIATE` takes the write lock before the read, so two
        // callers (two processes on one file included) never both read a
        // count and both take the last slot; SQLite's busy timeout makes
        // the second wait. This process's callers take turns first (#373).
        let _turn = self.write_turn().await?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(sql)?;
        let mut rows = Vec::with_capacity(charges.len());
        for charge in charges {
            let row =
                sqlx::query("SELECT window_start_ms, count FROM budget_counters WHERE counter = ?")
                    .bind(&charge.counter)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(sql)?;
            rows.push(match row {
                None => None,
                Some(row) => {
                    let start: Option<i64> = row.try_get("window_start_ms").map_err(sql)?;
                    let count: i64 = row.try_get("count").map_err(sql)?;
                    Some((start, u64::try_from(count).unwrap_or(0)))
                }
            });
        }
        let (states, write) = charge_rows(charges, &rows, take, now_ms);
        if let Some(write) = write {
            for (charge, (start, count)) in charges.iter().zip(write) {
                sqlx::query(
                    "INSERT INTO budget_counters (counter, window_start_ms, count) VALUES (?, ?, ?)
                     ON CONFLICT (counter) DO UPDATE
                     SET window_start_ms = excluded.window_start_ms, count = excluded.count",
                )
                .bind(&charge.counter)
                .bind(start)
                .bind(i64::try_from(count).unwrap_or(i64::MAX))
                .execute(&mut *tx)
                .await
                .map_err(sql)?;
            }
        }
        tx.commit().await.map_err(sql)?;
        Ok(states)
    }
}

/// Inserts `results`, then `entries`, on `connection`: inside the caller's
/// transaction.
async fn append_on(
    connection: &mut sqlx::SqliteConnection,
    entries: &[Entry],
    results: &[SealedResult],
) -> Result<(), StoreError> {
    for row in results {
        let sequence = i64::try_from(row.sequence)
            .map_err(|_| StoreError::new("result sequence out of range"))?;
        sqlx::query("INSERT INTO results (run_id, sequence, sealed) VALUES (?, ?, ?)")
            .bind(&row.run_id)
            .bind(sequence)
            .bind(&row.sealed)
            .execute(&mut *connection)
            .await
            .map_err(sql)?;
    }
    // Every text is checked before anything is written.
    let texts: Vec<String> = entries.iter().map(entry_text).collect::<Result<_, _>>()?;
    for (entry, text) in entries.iter().zip(texts) {
        let index =
            i64::try_from(entry.index).map_err(|_| StoreError::new("entry index out of range"))?;
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
                 VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&entry.run_id)
        .bind(index)
        .bind(entry.kind.as_str())
        // The text the entry's hash covers, and the only text a read takes
        // back (#425). Nothing else writes an entry.
        .bind(text)
        .bind(entry.prev_hash.as_deref())
        .bind(&entry.hash)
        .execute(&mut *connection)
        .await
        .map_err(|error| match &error {
            // The run's `(run_id, idx)` key: another writer stored this
            // index first (#393). The transaction rolls back whole.
            sqlx::Error::Database(db) if db.is_unique_violation() => index_taken(entry),
            _ => sql(error),
        })?;
    }
    Ok(())
}

#[async_trait]
impl Store for SqliteStore {
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        self.append_with_results(entries, &[]).await
    }

    async fn append_with_results(
        &self,
        entries: &[Entry],
        results: &[SealedResult],
    ) -> Result<(), StoreError> {
        let turn = self.write_turn().await?;
        let mut transaction = self.pool.begin().await.map_err(sql)?;
        append_on(&mut transaction, entries, results).await?;
        transaction.commit().await.map_err(sql)?;
        drop(turn);
        Ok(())
    }

    async fn append_held(
        &self,
        run_id: &str,
        entries: &[Entry],
        results: &[SealedResult],
        held: &crate::Held,
    ) -> Result<bool, StoreError> {
        let turn = self.write_turn().await?;
        // The write lock first, so no other claim is made between the check,
        // one read of the row however many records follow, and the append.
        let mut transaction = self.pool.begin_with("BEGIN IMMEDIATE").await.map_err(sql)?;
        if !crate::suspended::still_held_on(&mut transaction, run_id, held).await? {
            transaction.rollback().await.map_err(sql)?;
            return Ok(false);
        }
        append_on(&mut transaction, entries, results).await?;
        transaction.commit().await.map_err(sql)?;
        drop(turn);
        Ok(true)
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        let rows = sqlx::query(
            "SELECT run_id, idx, kind, data, prev_hash, hash FROM journal_entries
             WHERE run_id = ? ORDER BY idx",
        )
        .bind(run_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sql)?;
        rows.iter().map(entry).collect()
    }

    async fn entries_decoded(&self, run_id: &str) -> Result<DecodedEntries, StoreError> {
        let rows = sqlx::query(
            "SELECT run_id, idx, kind, data, prev_hash, hash FROM journal_entries
             WHERE run_id = ? ORDER BY idx",
        )
        .bind(run_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sql)?;
        let mut read = DecodedEntries {
            entries: Vec::with_capacity(rows.len()),
            undecodable: 0,
            head: None,
        };
        for row in &rows {
            // The head is the last row whose index decodes, whatever its
            // other columns hold, so the next entry goes past it: with its
            // hash, or the marker when that does not decode. A row whose
            // index does not decode moves nothing; in the key it equals no
            // integer, so nothing collides with it (the head rule of the
            // architect's answer on #530).
            let index = match column::<i64>(row, "idx") {
                Ok(index) => u64::try_from(index).ok(),
                Err(error) if error.is_undecodable() => None,
                Err(error) => return Err(error),
            };
            if let Some(index) = index {
                let hash = match column::<String>(row, "hash") {
                    Ok(hash) => hash,
                    Err(error) if error.is_undecodable() => UNDECODABLE_HASH.to_owned(),
                    Err(error) => return Err(error),
                };
                read.head = Some((index, hash));
            }
            match entry(row) {
                Ok(entry) => read.entries.push(entry),
                Err(error) if error.is_undecodable() => read.undecodable += 1,
                Err(error) => return Err(error),
            }
        }
        Ok(read)
    }

    async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let Ok(sequence) = i64::try_from(sequence) else {
            return Ok(None);
        };
        sqlx::query_scalar("SELECT sealed FROM results WHERE run_id = ? AND sequence = ?")
            .bind(run_id)
            .bind(sequence)
            .fetch_optional(&self.pool)
            .await
            .map_err(sql)
    }

    /// The supervisor of the WAL's checkpoints, if `serve` opened the store.
    fn tasks(&self) -> Vec<(&'static str, crate::TaskEnd)> {
        self.checkpoints
            .iter()
            .map(|checkpoints| ("journal checkpoints", checkpoints.ended()))
            .collect()
    }

    /// Stops the WAL's checkpoint task, if `serve` opened the store, letting
    /// a checkpoint in flight finish and closing its connection, writes the
    /// WAL counts kept for a later write, once, and closes the bound's
    /// connection; then closes every other. The last one to close
    /// checkpoints the WAL and removes `-wal` and `-shm` (#131).
    async fn close(&self) {
        if let Some(checkpoints) = &self.checkpoints {
            checkpoints.stop().await;
        }
        if let Some(shared) = self.writes.checkpoints.as_deref() {
            shared.flush_pending(&self.writes).await;
            shared.close_bound().await;
        }
        self.pool.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entry `index` of run `run_id`: what it holds does not matter here.
    fn entry_at(run_id: &str, index: u64) -> Entry {
        Entry {
            run_id: run_id.to_owned(),
            index,
            kind: EntryKind::RunState,
            data: serde_json::json!({"index": index}),
            prev_hash: None,
            hash: format!("hash-{index}"),
        }
    }

    #[tokio::test]
    async fn jrn_001_an_append_with_a_taken_index_is_refused_whole_as_index_taken() {
        // #393: both stores refuse, all or none, an append holding an entry
        // whose index its run holds already, or that comes twice in it, as
        // `index_taken`. A result stored twice stays a plain error.
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(&dir.path().join("journal.db"))
            .await
            .expect("store");
        let memory = MemoryStore::new();
        let stores: [(&str, &dyn Store); 2] = [("memory", &memory), ("sqlite", &sqlite)];
        for (name, store) in stores {
            store.append(&[entry_at("run-1", 0)]).await.expect(name);
            let error = store
                .append(&[entry_at("run-1", 1), entry_at("run-1", 0)])
                .await
                .expect_err(name);
            assert!(error.is_index_taken(), "{name}: {error}");
            let stored = store.entries("run-1").await.expect(name);
            assert_eq!(stored.len(), 1, "{name}: none of the append is stored");

            let error = store
                .append(&[entry_at("run-2", 0), entry_at("run-2", 0)])
                .await
                .expect_err(name);
            assert!(error.is_index_taken(), "{name}: {error}");
            assert!(
                store.entries("run-2").await.expect(name).is_empty(),
                "{name}"
            );

            let row = SealedResult {
                run_id: "run-1".to_owned(),
                sequence: 1,
                sealed: vec![1, 2, 3],
            };
            store
                .append_with_results(&[entry_at("run-1", 1)], std::slice::from_ref(&row))
                .await
                .expect(name);
            let error = store
                .append_with_results(&[entry_at("run-1", 2)], &[row])
                .await
                .expect_err(name);
            assert!(!error.is_index_taken(), "{name}: {error}");
            let stored = store.entries("run-1").await.expect(name);
            assert_eq!(stored.len(), 2, "{name}: none of the append is stored");
        }
    }

    /// #299, as ruled: a store whose files are wider than 600 is refused
    /// by every opener, the read-only reader too, naming the fix, and never
    /// tightened; a new store is made private.
    #[cfg(unix)]
    #[tokio::test]
    async fn jrn_001_a_wide_store_file_is_refused_by_every_opener() {
        use std::os::unix::fs::PermissionsExt;
        let set = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod")
        };
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777
        };
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        set(dir.path(), 0o700);
        let store = SqliteStore::open(&path)
            .await
            .expect("a private store opens");
        store.pool.close().await;
        assert_eq!(mode(&path), 0o600);
        assert!(store_privacy(&path).is_none());

        // The directory is the host's to judge (ruling (B) on #299): the
        // store's own files are what this checks.
        set(dir.path(), 0o755);
        assert!(store_privacy(&path).is_none());
        assert!(JournalReader::open(&path).await.is_ok());
        set(dir.path(), 0o700);

        for file in [path.clone(), dir.path().join("journal.db-wal")] {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&file)
                .expect("file");
            set(&file, 0o644);
            let problem = store_privacy(&path).expect("refused");
            assert!(
                problem.contains(&format!("chmod 600 {}", file.display())),
                "{problem}"
            );
            assert!(JournalReader::open(&path).await.is_err());
            // Never tightened silently.
            assert_eq!(mode(&file), 0o644);
            set(&file, 0o600);
        }
        assert!(JournalReader::open(&path).await.is_ok());
    }

    /// D2 of the architect's review of #300: a journal `serve` made, with
    /// a run in it, whose `journal_entries` table is lost (a damaged or
    /// partly restored file). The other tables `serve` makes are still
    /// there, so this is no store that only `callgate tools` opened: the
    /// reader says the journal is broken, not that it has no runs.
    #[tokio::test]
    async fn bench_295_a_journal_that_lost_its_table_is_not_an_empty_one() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
             VALUES ('run_A', 0, 'run_started', '{\"mode\":\"direct\",\"at_ms\":1000}', NULL, 'h')",
        )
        .execute(&store.pool)
        .await
        .expect("insert");
        for statement in [
            "DROP TRIGGER journal_entries_no_update",
            "DROP TRIGGER journal_entries_no_delete",
            "DROP TABLE journal_entries",
        ] {
            sqlx::query(statement)
                .execute(&store.pool)
                .await
                .expect(statement);
        }
        store.pool.close().await;
        let reader = JournalReader::open(&path).await.expect("open");
        let query = RunQuery {
            now_ms: 2000,
            since_ms: None,
            status: None,
            run_id: None,
            limit: 10,
        };
        let runs = reader.runs(&query).await;
        let run = reader.run("run_A", 2000).await;
        assert!(
            runs.is_err() && run.is_err(),
            "a damaged journal read as an empty one: runs() = {:?}; run(run_A) = {:?}",
            runs.map(|r| r.len()),
            run.map(|r| r.is_some()),
        );
    }

    /// #295: `callgate tools` makes the store with the pending tools only;
    /// a reader finds no runs there, rather than failing on the journal's
    /// missing table.
    #[tokio::test]
    async fn bench_295_a_store_with_no_journal_yet_has_no_runs() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let pending = crate::PendingTools::open(&path)
            .await
            .expect("pending tools");
        pending.close().await;
        let reader = JournalReader::open(&path).await.expect("open");
        let query = RunQuery {
            now_ms: 1,
            since_ms: None,
            status: None,
            run_id: None,
            limit: 10,
        };
        assert!(reader.runs(&query).await.expect("runs").is_empty());
        assert!(reader.run("run_x", 1).await.expect("run").is_none());
        assert_eq!(
            reader.neighbours("run_x").await.expect("neighbours"),
            (None, None)
        );
        assert!(
            reader
                .ids_with_prefix("run", 5)
                .await
                .expect("ids")
                .is_empty()
        );
        assert!(
            reader
                .entries("run_x")
                .await
                .expect("entries")
                .entries
                .is_empty()
        );
    }

    /// The merge of #300 into APP-006 (#280): a store `serve` made that kept
    /// only its stored runs (`suspended`) and lost every other table is a
    /// damaged journal too, not one that has none.
    #[tokio::test]
    async fn app_006_a_store_left_with_its_stored_runs_is_not_read_as_empty() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        for statement in [
            "DROP TRIGGER journal_entries_no_update",
            "DROP TRIGGER journal_entries_no_delete",
            "DROP TABLE journal_entries",
            "DROP TABLE budget_counters",
            "DROP TABLE approvals",
            "DROP TABLE approval_spends",
            "DROP TABLE approval_failures",
            "DROP TABLE results",
            "DROP TABLE conversations",
            "DROP TABLE observed_types",
            "DROP TABLE observed_salt",
            "DROP TABLE grants",
            "DROP TABLE wal_restart",
        ] {
            sqlx::query(statement)
                .execute(&store.pool)
                .await
                .expect(statement);
        }
        let left: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&store.pool)
        .await
        .expect("tables");
        assert_eq!(
            left,
            [
                "suspended",
                "suspended_requests",
                "suspended_scripts",
                "suspended_joins",
                "suspended_refusals"
            ]
        );
        store.pool.close().await;
        let reader = JournalReader::open(&path).await.expect("open");
        let query = RunQuery {
            now_ms: 2000,
            since_ms: None,
            status: None,
            run_id: None,
            limit: 10,
        };
        assert!(
            reader.runs(&query).await.is_err(),
            "a store with only `suspended` left read as one with no journal"
        );
    }

    /// #300: the tables `has_journal` looks for are exactly the ones the
    /// journal's store creates.
    #[tokio::test]
    async fn bench_295_the_journal_tables_are_the_ones_the_store_creates() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let made: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' \
             AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .fetch_all(&store.pool)
        .await
        .expect("tables");
        let mut named: Vec<&str> = journal_tables().collect();
        named.sort_unstable();
        assert_eq!(made, named);
    }

    /// #498, criterion 1: an entry the store reads and cannot decode (an
    /// unknown `kind`, `data` that is not JSON) is `undecodable`, which a
    /// retry cannot help; a store that cannot be read (its table is gone) is
    /// a plain failure. The memory store holds its entries decoded already,
    /// so it has no stored row that could fail to decode.
    #[tokio::test]
    async fn jrn_004_an_entry_that_does_not_decode_reads_as_undecodable() {
        for (case, kind, data) in [
            ("an unknown kind", "a_kind_of_a_later_build", "{}"),
            ("data that is not JSON", "run_state", "{not json"),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let store = SqliteStore::open(&dir.path().join("journal.db"))
                .await
                .expect("store");
            sqlx::query(
                "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) \
                 VALUES ('run_A', 0, 'run_started', '{}', NULL, 'h0'), \
                        ('run_A', 1, ?, ?, 'h0', 'h1')",
            )
            .bind(kind)
            .bind(data)
            .execute(&store.pool)
            .await
            .expect("insert");
            let error = Store::entries(&store, "run_A").await.expect_err(case);
            assert!(error.is_undecodable(), "{case}: {error}");
            // The reader `runs show` uses leaves an unknown kind out, as
            // before; `data` that is not JSON is undecodable there too.
            if kind == "run_state" {
                let error = store.entries("run_A").await.expect_err(case);
                assert!(error.is_undecodable(), "{case}, the reader: {error}");
            }
        }
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(&dir.path().join("journal.db"))
            .await
            .expect("store");
        for statement in [
            "DROP TRIGGER journal_entries_no_update",
            "DROP TRIGGER journal_entries_no_delete",
            "DROP TABLE journal_entries",
        ] {
            sqlx::query(statement)
                .execute(&store.pool)
                .await
                .expect(statement);
        }
        let error = Store::entries(&store, "run_A").await.expect_err("no table");
        assert!(!error.is_undecodable(), "a store failure: {error}");
    }

    /// The text SQLite holds for each entry of run `run_id`, in order.
    async fn texts(store: &SqliteStore, run_id: &str) -> Vec<String> {
        sqlx::query_scalar("SELECT data FROM journal_entries WHERE run_id = ? ORDER BY idx")
            .bind(run_id)
            .fetch_all(&store.pool)
            .await
            .expect("the stored text")
    }

    /// A run with one call of `arguments`, given as JSON text, journaled
    /// over a new store: the call's entry has index 1.
    async fn journaled(path: &Path, arguments: &str) -> std::sync::Arc<SqliteStore> {
        let store = std::sync::Arc::new(SqliteStore::open(path).await.expect("store"));
        let journal = crate::Journal::new(store.clone(), crate::JournalConfig::default());
        journal
            .run_started(crate::RunRecord::without_script("run_A").mode("code"))
            .await;
        let arguments = serde_json::from_str(arguments).expect("arguments");
        journal
            .call(crate::CallRecord::new("run_A", 1, "svc.pay", arguments))
            .await;
        journal.flush().await.expect("flush");
        store
    }

    /// #425: an entry's stored text is covered byte for byte. A change to
    /// the text that parses to the same value leaves every hash right, so
    /// `verify_chain` alone passes it; the read refuses it, as an entry the
    /// chain cannot be trusted over, says why in words of its own, and
    /// names the entry's place and nothing it holds. `callgate replay` and
    /// `runs show` read through the second reader.
    #[tokio::test]
    async fn jrn_001_an_entry_whose_text_was_changed_to_the_same_value_is_refused() {
        type Edit = fn(&str) -> String;
        let edits: [(&str, Edit); 7] = [
            ("appended whitespace", |text| format!("{text} ")),
            ("a repeated key before the real one", |text| {
                text.replacen('{', r#"{"tool":"svc.zzz","#, 1)
            }),
            ("a repeated key in the arguments", |text| {
                text.replace(r#""memo":"abc""#, r#""memo":"zzz","memo":"abc""#)
            }),
            ("a reordered object", |text| {
                text.replace(r#""memo":"abc","sum":1"#, r#""sum":1,"memo":"abc""#)
            }),
            ("1.0 for 1", |text| {
                text.replace(r#""sum":1"#, r#""sum":1.0"#)
            }),
            ("1e0 for 1", |text| {
                text.replace(r#""sum":1"#, r#""sum":1e0"#)
            }),
            ("an escaped character", |text| {
                text.replace("abc", "\\u0061bc")
            }),
        ];
        for (case, edit) in edits {
            let dir = tempfile::tempdir().expect("dir");
            let store =
                journaled(&dir.path().join("journal.db"), r#"{"memo":"abc","sum":1}"#).await;
            assert_eq!(
                store
                    .entries_decoded("run_A")
                    .await
                    .expect("read")
                    .undecodable,
                0
            );
            let text = texts(&store, "run_A").await.remove(1);
            let changed = edit(&text);
            assert_ne!(changed, text, "{case}: nothing was changed");
            let value: serde_json::Value = serde_json::from_str(&changed).expect(case);
            assert_eq!(
                callgate_gate::canonical_json(&value),
                text,
                "{case}: not the same value"
            );
            sqlx::query("DROP TRIGGER journal_entries_no_update")
                .execute(&store.pool)
                .await
                .expect("drop the trigger");
            sqlx::query("UPDATE journal_entries SET data = ? WHERE idx = 1")
                .bind(&changed)
                .execute(&store.pool)
                .await
                .expect("change the text");
            let read = store.entries_decoded("run_A").await.expect("read");
            assert_eq!(read.undecodable, 1, "{case}: {read:?}");
            assert_eq!(read.head.map(|(index, _)| index), Some(1), "{case}");
            let reader = JournalReader::open(&dir.path().join("journal.db"))
                .await
                .expect("reader");
            for error in [
                Store::entries(store.as_ref(), "run_A")
                    .await
                    .expect_err(case),
                reader.entries("run_A").await.expect_err(case),
            ] {
                assert!(error.is_undecodable(), "{case}: {error}");
                let said = error.to_string();
                assert!(
                    said.contains("entry 1") && said.contains("not the text callgate writes"),
                    "{case}: {said}"
                );
                for held in ["svc.", "memo", "bc", "sum"] {
                    assert!(!said.contains(held), "{case}: it says {held}: {said}");
                }
            }
        }
    }

    /// #425, its ruling 3 and the condition "one writer of the text": an
    /// entry is stored as the canonical JSON its hash covers, whatever form
    /// its numbers came in and wherever its keys sort. Keys past U+FFFF
    /// sort by UTF-16 unit there, before U+FFFD, and after it by UTF-8
    /// byte. The entry is read back and verifies.
    #[tokio::test]
    async fn jrn_001_an_entry_is_stored_as_the_text_its_hash_covers() {
        let dir = tempfile::tempdir().expect("dir");
        let given = "{\"\u{fffd}\":1,\"\u{1f600}\":2,\"a\":1.50,\"b\":1e3,\
                     \"c\":9007199254740993.0,\"d\":9007199254740993}";
        let store = journaled(&dir.path().join("journal.db"), given).await;
        let stored = texts(&store, "run_A").await;
        assert_eq!(stored.len(), 2, "{stored:?}");
        for text in &stored {
            let value: serde_json::Value = serde_json::from_str(text).expect("JSON");
            assert_eq!(*text, callgate_gate::canonical_json(&value));
        }
        let arguments = "{\"a\":1.5,\"b\":1000,\"c\":9007199254740992,\
                         \"d\":9007199254740993,\"\u{1f600}\":2,\"\u{fffd}\":1}";
        assert!(stored[1].contains(arguments), "{}", stored[1]);
        let entries = Store::entries(store.as_ref(), "run_A").await.expect("read");
        assert_eq!(entries.len(), 2, "{entries:?}");
        crate::verify_chain(&entries).expect("the chain verifies");
    }

    /// Condition 2 of the architect's read of #530 (8084980942), and its
    /// head rule (8085005356): SQLite keeps a BLOB in a `TEXT` column, and
    /// text or a BLOB in an `INTEGER` one. A row SQLite returns that does
    /// not make an entry is undecodable, like an unknown `kind`: a `kind`,
    /// `data` or `hash` that is a BLOB, and an `idx` that is one. Each is
    /// undecodable through `Store::entries`; `entries_decoded` counts it
    /// and still returns. The head: a row whose `idx` decodes is the head
    /// whatever its other columns hold, with the hash marker when its
    /// `hash` does not decode, so the next entry goes past it; a row whose
    /// `idx` does not decode moves nothing (in the key, a BLOB is never
    /// equal to an integer, so nothing collides with it).
    #[tokio::test]
    async fn jrn_004_a_column_of_the_wrong_type_reads_as_undecodable() {
        for (case, row, head) in [
            (
                "a `kind` that is a BLOB",
                "('run_A', 1, X'6162', '{}', 'h0', 'h1')",
                (1, "h1"),
            ),
            (
                "`data` that is a BLOB",
                "('run_A', 1, 'run_state', X'7b7d', 'h0', 'h1')",
                (1, "h1"),
            ),
            (
                "a last `hash` that is a BLOB",
                "('run_A', 1, 'run_state', '{}', 'h0', X'6831')",
                (1, "undecodable"),
            ),
            (
                "an `idx` that is a BLOB",
                "('run_A', X'01', 'run_state', '{}', 'h0', 'h1')",
                (0, "h0"),
            ),
            // Gap 2 of tester 2's read of #530: an index no entry can have.
            (
                "a negative `idx`",
                "('run_A', -1, 'run_state', '{}', 'h0', 'h1')",
                (0, "h0"),
            ),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let store = SqliteStore::open(&dir.path().join("journal.db"))
                .await
                .expect("store");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) \
                 VALUES ('run_A', 0, 'run_started', '{{}}', NULL, 'h0'), {row}"
            )))
            .execute(&store.pool)
            .await
            .expect(case);
            let error = Store::entries(&store, "run_A").await.expect_err(case);
            assert!(error.is_undecodable(), "{case}: {error}");
            let read = store.entries_decoded("run_A").await.expect(case);
            assert_eq!(read.undecodable, 1, "{case}");
            assert_eq!(read.entries.len(), 1, "{case}: {:?}", read.entries);
            assert_eq!(read.entries[0].index, 0, "{case}");
            assert_eq!(read.head, Some((head.0, head.1.to_owned())), "{case}");
        }
    }

    /// #300 (D2): a journal `serve` made, with a run in it, that lost its
    /// `journal_entries` table (a damaged or partly restored file) still
    /// fails to read, as before #295; it does not read as a journal with
    /// no runs.
    #[tokio::test]
    async fn bench_295_a_journal_that_lost_its_table_is_not_read_as_empty() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) \
             VALUES ('run_A', 0, 'run_started', '{\"mode\":\"direct\",\"at_ms\":1000}', NULL, 'h')",
        )
        .execute(&store.pool)
        .await
        .expect("insert");
        for statement in [
            "DROP TRIGGER journal_entries_no_update",
            "DROP TRIGGER journal_entries_no_delete",
            "DROP TABLE journal_entries",
        ] {
            sqlx::query(statement)
                .execute(&store.pool)
                .await
                .expect(statement);
        }
        store.pool.close().await;
        let reader = JournalReader::open(&path).await.expect("open");
        let query = RunQuery {
            now_ms: 2000,
            since_ms: None,
            status: None,
            run_id: None,
            limit: 10,
        };
        assert!(reader.runs(&query).await.is_err(), "runs() read as empty");
        assert!(
            reader.run("run_A", 2000).await.is_err(),
            "run() read as absent"
        );
        assert!(reader.neighbours("run_A").await.is_err());
        assert!(reader.entries("run_A").await.is_err());
        assert!(reader.ids_with_prefix("run", 5).await.is_err());
    }

    fn rate(counter: &str, limit: u64, window_ms: i64) -> CounterCharge {
        CounterCharge {
            counter: counter.into(),
            limit,
            window_ms: Some(window_ms),
        }
    }

    /// GAT-007, ruling 5 on #211: a fixed window from the first counted
    /// call; a spent counter takes nothing, and nor does any other in the
    /// same charge; a check without `take` changes nothing.
    async fn counts_as_ruled(store: &dyn Counters) {
        let a = rate("a", 2, 60_000);
        let total = CounterCharge {
            counter: "total".into(),
            limit: 10,
            window_ms: None,
        };
        let both = [a.clone(), total.clone()];
        let first = store.charge(&both, true, 1_000).await.unwrap();
        assert_eq!(
            first[0],
            CounterState {
                count: 0,
                window_end_ms: Some(61_000)
            }
        );
        assert_eq!(
            first[1],
            CounterState {
                count: 0,
                window_end_ms: None
            }
        );
        // A check alone takes nothing.
        let looked = store.charge(&both, false, 2_000).await.unwrap();
        assert_eq!((looked[0].count, looked[1].count), (1, 1));
        store.charge(&both, true, 30_000).await.unwrap();
        // `a` is spent: nothing is taken, `total` included.
        let refused = store.charge(&both, true, 60_999).await.unwrap();
        assert_eq!(
            refused[0],
            CounterState {
                count: 2,
                window_end_ms: Some(61_000)
            }
        );
        assert_eq!(refused[1].count, 2);
        // At the window's end it is empty, and the next call starts a new one.
        let again = store.charge(&both, true, 61_000).await.unwrap();
        assert_eq!(
            again[0],
            CounterState {
                count: 0,
                window_end_ms: Some(121_000)
            }
        );
        assert_eq!(again[1].count, 2);
        let after = store.charge(&[total], false, 61_001).await.unwrap();
        assert_eq!(after[0].count, 3);
    }

    #[tokio::test]
    async fn gat_007_memory_counters_count_as_ruled() {
        counts_as_ruled(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn gat_007_sqlite_counters_count_as_ruled_and_persist() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        {
            let store = SqliteStore::open(&path).await.expect("open");
            counts_as_ruled(&store).await;
            store.close().await;
        }
        let store = SqliteStore::open(&path).await.expect("reopen");
        let kept = store
            .charge(&[rate("a", 2, 60_000)], false, 61_500)
            .await
            .unwrap();
        assert_eq!(
            kept[0],
            CounterState {
                count: 1,
                window_end_ms: Some(121_000)
            }
        );
    }

    /// GAT-007, ruling (b) on #260: a clock that ran ahead and was corrected
    /// does not lock a counter. When `now` is before the window's start, the
    /// window restarts at `now` with its count kept, and that is stored even
    /// when the call is refused: the lock lasts at most one interval after
    /// the correction, and no slot comes back early in real time.
    async fn survives_a_clock_correction(store: &dyn Counters) {
        const MINUTE: i64 = 60_000;
        let noon = 12 * 60 * MINUTE;
        let at = |now: i64| (store, now);
        async fn charge((store, now): (&dyn Counters, i64)) -> CounterState {
            store
                .charge(&[rate("m", 1, MINUTE)], true, now)
                .await
                .unwrap()[0]
        }
        // 12:00 takes the slot.
        assert_eq!(charge(at(noon)).await.count, 0);
        // 11:00, the clock stepped back: the count is kept, so refused, and
        // the window now ends at 11:01.
        let back = charge(at(noon - 60 * MINUTE)).await;
        assert_eq!(
            back,
            CounterState {
                count: 1,
                window_end_ms: Some(noon - 59 * MINUTE)
            }
        );
        // 12:01: that window has ended.
        assert_eq!(charge(at(noon + MINUTE)).await.count, 0);
        // A year ahead takes the slot there.
        let year = noon + MINUTE + 365 * 24 * 60 * MINUTE;
        assert_eq!(charge(at(year)).await.count, 0);
        // Back to 12:03: refused, once.
        let corrected = charge(at(noon + 3 * MINUTE)).await;
        assert_eq!(
            corrected,
            CounterState {
                count: 1,
                window_end_ms: Some(noon + 4 * MINUTE)
            }
        );
        // 12:04: the lock ended one interval after the correction.
        assert_eq!(charge(at(noon + 4 * MINUTE)).await.count, 0);
    }

    #[tokio::test]
    async fn gat_007_memory_counters_survive_a_clock_correction() {
        survives_a_clock_correction(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn gat_007_sqlite_counters_survive_a_clock_correction() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(&dir.path().join("journal.db"))
            .await
            .expect("open");
        survives_a_clock_correction(&store).await;
    }

    /// `PRAGMA synchronous` on one of the store's connections.
    async fn synchronous(store: &SqliteStore) -> i64 {
        sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&store.pool)
            .await
            .expect("the pragma")
    }

    /// #131: the listing reads only what it shows, never an entry's whole
    /// data (a script, an output).
    #[test]
    fn jrn_002_the_listing_query_returns_no_entry_data() {
        for query in [RUNS_ALL, RUNS_ONE] {
            assert!(!query.contains("THEN data END"), "{query}");
            assert!(query.contains("json_extract(data, '$.at_ms')"));
        }
    }

    /// #131: a run with entries of kinds this build does not know (a later
    /// phase's) shows the known ones, and counts the rest.
    #[tokio::test]
    async fn jrn_002_entries_of_unknown_kinds_are_left_out_and_counted() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        for (idx, kind) in [
            (0, "run_started"),
            (1, "approval_requested"),
            (2, "run_finished"),
        ] {
            sqlx::query(
                "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
                 VALUES ('run_NEW', ?, ?, '{\"at_ms\":1}', NULL, 'h')",
            )
            .bind(idx)
            .bind(kind)
            .execute(&store.pool)
            .await
            .expect("insert");
        }
        let reader = JournalReader::open(&path).await.expect("reader");
        let found = reader.entries("run_NEW").await.expect("entries");
        let kinds: Vec<EntryKind> = found.entries.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [EntryKind::RunStarted, EntryKind::RunFinished]);
        assert_eq!(found.unknown, 1);
    }

    /// #131: a journal in WAL mode in a directory this user cannot write
    /// cannot be read (SQLite needs its `-shm` there); the error says so.
    #[cfg(unix)]
    #[tokio::test]
    async fn jrn_002_a_journal_in_a_read_only_directory_says_what_it_needs() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let jdir = dir.path().join("j");
        std::fs::create_dir(&jdir).expect("mkdir");
        let path = jdir.join("journal.db");
        // Closed, the writer checkpoints and removes `-wal` and `-shm`, so a
        // reader has to create them.
        SqliteStore::open(&path)
            .await
            .expect("store")
            .pool
            .close()
            .await;
        assert!(!jdir.join("journal.db-shm").exists());
        // Root ignores modes, so the case cannot be made.
        std::fs::set_permissions(&jdir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        if std::fs::write(jdir.join("probe"), b"").is_ok() {
            std::fs::set_permissions(&jdir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            return;
        }
        let read = async {
            let reader = JournalReader::open(&path).await?;
            reader.entries("run_X").await.map(drop)
        }
        .await;
        std::fs::set_permissions(&jdir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let error = read.expect_err("a read-only directory");
        assert!(
            error
                .to_string()
                .contains("needs write access to its directory"),
            "{error}"
        );
    }

    /// #131: `Journal::close` stores what is queued and closes the store,
    /// so the WAL files are gone when it returns (dropping the journal
    /// does not promise that on macOS).
    #[tokio::test]
    async fn jrn_002_closing_the_journal_stores_everything_and_removes_its_wal_files() {
        use crate::{Journal, JournalConfig, RunEnd, RunFinished, RunRecord};

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        let journal = Journal::new(std::sync::Arc::new(store), JournalConfig::default());
        journal
            .run_started(RunRecord::new("run_CLOSED", "python").mode("code"))
            .await;
        journal
            .run_finished(RunFinished::new("run_CLOSED", RunEnd::Done))
            .await;
        journal.close().await.expect("close");
        assert!(!dir.path().join("journal.db-wal").exists(), "-wal is left");
        assert!(!dir.path().join("journal.db-shm").exists(), "-shm is left");
        let reader = JournalReader::open(&path).await.expect("reader");
        let found = reader.entries("run_CLOSED").await.expect("entries");
        assert_eq!(found.entries.len(), 2, "a queued record was not stored");
    }

    /// #131: `run` gives the row and the entries of one run, from one read.
    #[tokio::test]
    async fn jrn_002_run_reads_a_runs_row_and_its_entries_together() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        for (index, kind, data) in [
            (0, "run_started", r#"{"at_ms":1000,"mode":"direct"}"#),
            (1, "run_finished", r#"{"at_ms":1500,"state":"done"}"#),
        ] {
            sqlx::query(
                "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
                 VALUES ('run_BOTH', ?, ?, ?, NULL, 'h')",
            )
            .bind(index)
            .bind(kind)
            .bind(data)
            .execute(&store.pool)
            .await
            .expect("insert");
        }
        let reader = JournalReader::open(&path).await.expect("reader");
        let (row, found) = reader
            .run("run_BOTH", 2000)
            .await
            .expect("read")
            .expect("the run");
        assert_eq!(row.run_id, "run_BOTH");
        assert_eq!(row.status, "ok");
        assert_eq!(found.entries.len(), 2);
        assert!(reader.run("run_NONE", 2000).await.expect("read").is_none());
    }

    #[tokio::test]
    async fn jrn_001_durability_sets_how_sqlite_syncs() {
        let dir = tempfile::tempdir().expect("dir");
        // SQLite's values: 1 is NORMAL, 2 is FULL.
        let process = SqliteStore::open(dir.path().join("process.db"))
            .await
            .expect("open");
        assert_eq!(synchronous(&process).await, 1, "the default is `process`");
        let fsync = SqliteStore::open_with(dir.path().join("fsync.db"), Durability::Fsync)
            .await
            .expect("open");
        assert_eq!(synchronous(&fsync).await, 2);
        assert_eq!(Durability::parse("fsync"), Some(Durability::Fsync));
        assert_eq!(Durability::parse("process"), Some(Durability::Process));
        assert_eq!(Durability::parse("full"), None);
    }

    /// S3 of the design review of #376: while another process holds the
    /// database's write lock, this process's writers each fail within the
    /// busy timeout of the turn and that of the lock, as a busy store
    /// fails. Queued for the turn one after another, the twelfth would
    /// fail only after twelve busy timeouts.
    #[tokio::test]
    async fn gat_005_writers_waiting_for_the_turn_fail_within_the_busy_timeout() {
        use sqlx::Connection;

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let busy = std::time::Duration::from_millis(250);
        let store = std::sync::Arc::new(
            SqliteStore::open_busy(&path, Durability::Process, busy)
                .await
                .expect("open"),
        );
        // Another process on the file, holding its write lock.
        let mut other =
            sqlx::SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&path))
                .await
                .expect("another connection");
        sqlx::query("BEGIN IMMEDIATE")
            .execute(&mut other)
            .await
            .expect("the write lock");

        let begun = std::time::Instant::now();
        let writers: Vec<_> = (0..12)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move {
                    crate::Conversations::add_conversation_taint(
                        store.as_ref(),
                        &format!("c{i}"),
                        &["untrusted".to_owned()],
                        0,
                        60_000,
                    )
                    .await
                })
            })
            .collect();
        for writer in writers {
            let written = writer.await.expect("the writer ran");
            // #638: which every caller can tell from a store that failed,
            // whether the wait was for the lock or for this process's turn.
            let error = written.expect_err("a write went through the other's lock");
            assert!(error.is_busy(), "{error}");
        }
        let took = begun.elapsed();
        assert!(
            took < busy * 7,
            "the writers queued one busy timeout after another: {took:?}"
        );

        sqlx::query("ROLLBACK")
            .execute(&mut other)
            .await
            .expect("released");
        crate::Conversations::add_conversation_taint(
            store.as_ref(),
            "after",
            &["untrusted".to_owned()],
            0,
            60_000,
        )
        .await
        .expect("a write once the lock is free");
    }

    /// What of `source` is outside its test module: each function's name and
    /// its code, comments left out. A body ends at the brace that stands
    /// where its `fn` does, as rustfmt sets it; a declaration has none.
    fn functions(source: &str) -> Vec<(String, String)> {
        let code = source
            .split("\n#[cfg(test)]\nmod ")
            .next()
            .unwrap_or_default();
        let lines: Vec<&str> = code
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        let mut found = Vec::new();
        for (at, line) in lines.iter().enumerate() {
            let head = line.trim_start();
            let indent = &line[..line.len() - head.len()];
            let Some((before, after)) = head.split_once("fn ") else {
                continue;
            };
            let qualifiers = [
                "pub",
                "pub(crate)",
                "pub(super)",
                "async",
                "const",
                "unsafe",
            ];
            if !before.split_whitespace().all(|w| qualifiers.contains(&w)) {
                continue;
            }
            let name: String = after
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let opens = lines[at..]
                .iter()
                .find(|line| line.ends_with('{') || line.ends_with('}') || line.ends_with(';'));
            if opens.is_none_or(|line| line.ends_with(';')) {
                continue;
            }
            let end = format!("{indent}}}");
            let mut body = Vec::new();
            for line in &lines[at..] {
                body.push(*line);
                if *line == end || (body.len() == 1 && line.ends_with('}')) {
                    break;
                }
            }
            found.push((name, body.join("\n")));
        }
        found
    }

    /// A function's code on one line, its chained calls joined.
    fn one_line(code: &str) -> String {
        let code = code.split_whitespace().collect::<Vec<_>>().join(" ");
        code.replace(" .", ".")
    }

    /// Whether `code` ([`one_line`]) takes the write turn before `write`, and
    /// holds it: the two spellings in use, and no other. `let _ =` gives the
    /// turn back at once, and nothing else in the crate would show it.
    fn takes_the_turn(code: &str, write: usize) -> bool {
        const TURNS: &[&str] = &[
            "let _turn = self.write_turn().await?;",
            "let turn = self.write_turn().await?;",
        ];
        TURNS
            .iter()
            .filter_map(|turn| code.find(turn))
            .any(|turn| turn < write)
    }

    /// How many ways out of a function after it begins a transaction, each
    /// `return` and the end of the block it began in, may leave it open: they
    /// have no `rollback` or `commit` before them in their own block or in
    /// one around it. The blocks are told by their indent, as rustfmt sets
    /// it.
    fn returns_left_open(body: &str) -> usize {
        let indent = |line: &str| line.len() - line.trim_start().len();
        let lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
        let Some(begin) = lines.iter().position(|line| line.contains(".begin")) else {
            return 0;
        };
        // The statement that begins it, whose calls may be on lines of their
        // own.
        let level = lines[..=begin]
            .iter()
            .rev()
            .find(|line| line.trim_start().starts_with("let "))
            .map_or(0, |line| indent(line));
        let mut open = 0;
        // The indent of each end seen, in the blocks not closed yet.
        let mut ended: Vec<usize> = Vec::new();
        for line in &lines[begin + 1..] {
            if indent(line) < level {
                break;
            }
            ended.retain(|end| *end <= indent(line));
            if line.contains(".rollback()") || line.contains(".commit()") {
                ended.push(indent(line));
            }
            let returns = line.split(|c: char| !c.is_alphanumeric() && c != '_');
            if ended.is_empty() && returns.into_iter().any(|word| word == "return") {
                open += 1;
            }
        }
        open + usize::from(ended.is_empty())
    }

    /// The scan below on shapes no function of the crate has today: each is
    /// one small edit from one that has it right (the tester's 8146029398 on
    /// #663). A turn bound to `_` is given back at once, before the write.
    /// A transaction can be left open by an arm that is no `return`.
    #[test]
    fn jrn_001_618_the_scan_refuses_a_turn_or_an_end_that_is_not_one() {
        let mut wrong = Vec::new();
        for (turn, taken) in [
            ("let _turn = self.write_turn().await?;", true),
            ("let turn = self.write_turn().await?;", true),
            ("let _ = self.write_turn().await?;", false),
            ("self.write_turn().await?;", false),
            ("drop(self.write_turn().await?);", false),
        ] {
            let code = format!("{turn} query.execute(self.pool()).await?;");
            let write = code.find(".execute(").expect("the write");
            if takes_the_turn(&code, write) != taken {
                wrong.push(format!("{turn} should be a turn held: {taken}"));
            }
        }

        let begun = "    async fn f(&self) {
        let _turn = self.write_turn().await?;
        let mut tx = self
            .pool()
            .begin_with(\"BEGIN IMMEDIATE\")
            .await?;
";
        for (what, rest, open) in [
            (
                "a return after its rollback, then a commit",
                "        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        tx.commit().await?;
        Ok(Some(row))
    }",
                0,
            ),
            (
                "a value built by arms once the transaction has ended",
                "        tx.commit().await?;
        match row {
            Some(row) => Ok(row),
            None => return Err(gone()),
        }
    }",
                0,
            ),
            (
                "the empty arm last",
                "        if let Some(row) = row {
            tx.commit().await?;
            Ok(Some(row))
        } else {
            Ok(None)
        }
    }",
                1,
            ),
            (
                "the empty arm first",
                "        if row.is_none() {
            Ok(None)
        } else {
            tx.commit().await?;
            Ok(row)
        }
    }",
                1,
            ),
            (
                "a rollback in one branch, the return in another",
                "        if stale {
            tx.rollback().await?;
        } else if gone {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(row)
    }",
                1,
            ),
            (
                "a return on the line of its else",
                "        let Some(row) = row else { return Ok(None) };
        tx.commit().await?;
        Ok(row)
    }",
                1,
            ),
        ] {
            let counted = returns_left_open(&format!("{begun}{rest}"));
            if counted != open {
                wrong.push(format!("{what}: {counted} left open, not {open}"));
            }
        }
        assert!(wrong.is_empty(), "the scan takes these wrong: {wrong:#?}");
    }

    /// #618: every method that writes the store takes its write turn first,
    /// so that under the turn a busy lock is another process's, as the
    /// checkpoints of Case 2 take it to be. A write takes any connection of
    /// the pool, and so does a read, so the compiler cannot ask for the
    /// turn; this test does.
    ///
    /// **How the lists are made.** From the source of this crate, tests left
    /// out: every function that begins a transaction, takes a connection
    /// from the pool, executes a statement on anything, or holds the text of
    /// a write. A new one is on neither list and fails here. If it writes on
    /// a connection of its own, it takes the turn before the first of these
    /// and goes in `TAKES`; if not, it goes in `OTHERS`, with the reason.
    /// What it cannot see is one case: a write with a `RETURNING`, its text
    /// kept outside the function, run with a `fetch`.
    ///
    /// **The lock is let go before the turn.** A transaction left to its
    /// drop is rolled back a moment later, when the turn may be another
    /// writer's. So in a function of `TAKES` each `return` after the begin
    /// has the transaction's `rollback` or `commit` before it, in its own
    /// block or one around it, and so has the end of the block that began
    /// it. An arm that ends with a value and leaves the transaction open is
    /// refused by that: the end is then inside an arm. The race needs luck
    /// to show, so this asks for the shape. An error returned with `?` is
    /// still left to the drop: it is rare, and it is an error already.
    #[test]
    fn jrn_001_618_every_write_of_the_store_takes_its_turn() {
        const TAKES: &[(&str, &str)] = &[
            ("approvals.rs", "claim_approval"),
            ("approvals.rs", "decide_approval"),
            ("approvals.rs", "end_request"),
            ("approvals.rs", "insert_approval"),
            ("approvals.rs", "note_delivery_failure"),
            ("approvals.rs", "seal_grant_expiry"),
            ("approvals.rs", "spend_approval"),
            ("approvals.rs", "unspend_approval"),
            ("conversations.rs", "change_conversation"),
            ("conversations.rs", "count_plan_answer"),
            ("conversations.rs", "reset_conversation_denials"),
            ("conversations.rs", "touch_conversation"),
            ("grants.rs", "end_run_grants"),
            ("grants.rs", "insert_grant"),
            ("grants.rs", "revoke_grant"),
            ("grants.rs", "sweep_grants"),
            ("observed.rs", "observed_salt"),
            ("observed.rs", "update_observed"),
            ("pending.rs", "remove"),
            ("pending.rs", "replace"),
            ("store.rs", "append_held"),
            ("store.rs", "append_with_results"),
            ("store.rs", "charge"),
            ("suspended.rs", "claim_suspended"),
            ("suspended.rs", "claim_to_end_where"),
            ("suspended.rs", "delete_suspended"),
            ("suspended.rs", "end_lease"),
            ("suspended.rs", "give_back"),
            ("suspended.rs", "not_running"),
            ("suspended.rs", "put_answer"),
            ("suspended.rs", "put_join"),
            ("suspended.rs", "put_refusal"),
            ("suspended.rs", "put_script"),
            ("suspended.rs", "put_suspended"),
            ("suspended.rs", "set_refusal_end"),
            ("suspended.rs", "store_waiting"),
            ("suspended.rs", "take_kept"),
            ("suspended.rs", "widen_claim"),
        ];
        const OTHERS: &[(&str, &str, &str)] = &[
            (
                "approvals.rs",
                "insert_approval_on",
                "on its caller's connection",
            ),
            (
                "approvals.rs",
                "mark_counted_on",
                "on its caller's connection",
            ),
            (
                "checkpoint.rs",
                "write_count",
                "under the turn of the task or of the job",
            ),
            (
                "conversations.rs",
                "change_conversation_in",
                "on its caller's connection",
            ),
            ("format.rs", "check_open", "reads"),
            (
                "format.rs",
                "make",
                "on its caller's connection, before there is a turn",
            ),
            (
                "format.rs",
                "only_read",
                "opens the store, before there is a turn",
            ),
            (
                "format.rs",
                "prepare",
                "opens the store, before there is a turn",
            ),
            ("store.rs", "append_on", "on its caller's connection"),
            ("store.rs", "run", "reads"),
            ("suspended.rs", "put_row_on", "on its caller's connection"),
            (
                "suspended.rs",
                "put_script_on",
                "on its caller's connection",
            ),
        ];
        const WRITES: &[&str] = &[
            "pool().acquire()",
            "pool.acquire()",
            ".begin",
            ".execute(",
            "BEGIN IMMEDIATE",
            "INSERT ",
            "UPDATE ",
            "DELETE FROM",
            "REPLACE INTO",
        ];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut takes, mut others) = (Vec::new(), Vec::new());
        let mut left_open = Vec::new();
        for entry in std::fs::read_dir(&src).expect("src").flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            let source = std::fs::read_to_string(entry.path()).expect("a source file");
            for (name, code) in functions(&source) {
                let line = one_line(&code);
                let Some(write) = WRITES.iter().filter_map(|w| line.find(w)).min() else {
                    continue;
                };
                if takes_the_turn(&line, write) {
                    takes.push(format!("{file} {name}"));
                    let open = returns_left_open(&code);
                    if open > 0 {
                        left_open.push(format!("{file} {name}: {open}"));
                    }
                } else {
                    others.push(format!("{file} {name}"));
                }
            }
        }
        takes.sort();
        others.sort();
        let listed: Vec<String> = TAKES.iter().map(|(f, n)| format!("{f} {n}")).collect();
        let excused: Vec<String> = OTHERS.iter().map(|(f, n, _)| format!("{f} {n}")).collect();
        let unlisted: Vec<_> = others.iter().filter(|w| !excused.contains(w)).collect();
        assert!(
            unlisted.is_empty(),
            "these write the store and do not take its turn first: {unlisted:?}"
        );
        assert_eq!(others, excused, "OTHERS is not what the source has");
        assert_eq!(takes, listed, "TAKES is not what the source has");
        left_open.sort();
        assert!(
            left_open.is_empty(),
            "these return with their transaction open, so its lock outlives the turn (with how \
             many such returns): {left_open:?}"
        );
    }

    /// S4 of the design review of #376: pending tools that `serve` opens on
    /// the store's file take its write turn, so they wait for the store's
    /// writer instead of meeting it in SQLite's busy handler.
    #[tokio::test]
    async fn gat_005_pending_tools_take_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let busy = std::time::Duration::from_millis(250);
        let store = SqliteStore::open_busy(&path, Durability::Process, busy)
            .await
            .expect("open");
        let pending = crate::PendingTools::open(&path)
            .await
            .expect("open")
            .taking_turns(&store);
        {
            let _held = store.write_turn().await.expect("the turn");
            assert!(
                pending.remove("svc", "t").await.is_err(),
                "a pending write went on while the store's writer held the turn"
            );
            assert!(pending.replace("svc", &[]).await.is_err());
        }
        pending.remove("svc", "t").await.expect("the turn is free");
        pending.replace("svc", &[]).await.expect("the turn is free");
    }

    /// #373 x APP-001 (#288): a plan's claim is a write, so it takes the
    /// store's write turn like a spend, and never meets another write of
    /// the same `serve` in SQLite's busy handler.
    #[tokio::test]
    async fn gat_005_a_plans_claim_takes_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let busy = std::time::Duration::from_millis(250);
        let store = SqliteStore::open_busy(&path, Durability::Process, busy)
            .await
            .expect("open");
        {
            let _held = store.write_turn().await.expect("the turn");
            assert!(
                crate::ApprovalStore::claim_approval(&store, "apr-1", 0)
                    .await
                    .is_err(),
                "a plan's claim went on while the store's writer held the turn"
            );
        }
        assert!(
            !crate::ApprovalStore::claim_approval(&store, "apr-1", 0)
                .await
                .expect("the turn is free"),
            "no such request: nothing to claim"
        );
    }

    // --- #378: the checkpoint off the call path --------------------------

    /// The WAL's bound B (data.md, #378): past it, a checkpoint runs under
    /// the write turn (Case 2), or a reader that holds the WAL is warned
    /// about (Case 1).
    const WAL_BOUND: u64 = 64 << 20;

    /// The most a test waits for the checkpoint task to restart the WAL: a
    /// hang bound only, far past the 1 s quiet trigger on a loaded machine.
    const RESTARTED_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

    /// `PRAGMA wal_autocheckpoint` on `connection`.
    async fn autocheckpoint(connection: &mut sqlx::SqliteConnection) -> i64 {
        sqlx::query_scalar("PRAGMA wal_autocheckpoint")
            .fetch_one(connection)
            .await
            .expect("the pragma")
    }

    /// The `-wal` header's first salt (bytes 16 to 19); `None` without a
    /// header. SQLite adds 1 to it at every restart of the WAL, whichever
    /// connection makes it. The checkpoint sequence (bytes 12 to 15) is the
    /// restarting connection's own count, so a restart by another of the
    /// pool's connections can leave it as it was (#472).
    fn wal_first_salt(wal: &Path) -> Option<u32> {
        let bytes = std::fs::read(wal).ok()?;
        let field = bytes.get(16..20)?;
        Some(u32::from_be_bytes(field.try_into().ok()?))
    }

    /// The bytes of pages the WAL holds now: its frames after the 32-byte
    /// header whose salts are the header's. A restart changes the salts,
    /// so the frames of an earlier cycle left in the file do not count.
    fn wal_in_use(wal: &Path) -> u64 {
        let Ok(bytes) = std::fs::read(wal) else {
            return 0;
        };
        let Some(header) = bytes.get(..32) else {
            return 0;
        };
        let page = u64::from(u32::from_be_bytes(
            header[8..12].try_into().expect("four bytes"),
        ));
        let salts = &header[16..24];
        let frame = usize::try_from(24 + page).expect("a frame's size");
        let mut frames = 0;
        let mut at = 32;
        while bytes.get(at + 8..at + 16) == Some(salts) && at + frame <= bytes.len() {
            frames += 1;
            at += frame;
        }
        frames * page
    }

    /// A connection of the test's own on `path`, outside the store.
    async fn connection(path: &Path) -> sqlx::SqliteConnection {
        let options = SqliteConnectOptions::new().filename(path);
        <sqlx::SqliteConnection as sqlx::Connection>::connect_with(&options)
            .await
            .expect("a connection of the test's")
    }

    /// One recorded result of `bytes` bytes, as the journal writer stores a
    /// sealed one.
    async fn append_bytes(store: &SqliteStore, sequence: u64, bytes: usize) {
        store
            .append_with_results(
                &[],
                &[crate::SealedResult {
                    run_id: "run-378".to_owned(),
                    sequence,
                    sealed: vec![0x5a; bytes],
                }],
            )
            .await
            .expect("append");
    }

    /// #378, review of #417 (the tester's proposal, accepted): the
    /// checkpoint task's connection and the bound's have no busy handler
    /// (`busy_timeout = 0`), whatever the store's own, so nothing they do
    /// sleeps waiting for a lock. Read on each connection, under both
    /// durabilities.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_the_task_and_the_bound_connections_have_no_busy_handler() {
        for durability in [Durability::Process, Durability::Fsync] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = SqliteStore::open_serving(&path, durability)
                .await
                .expect("open as serve does");
            let mut pooled = store.pool().acquire().await.expect("a connection");
            let busy: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
                .fetch_one(&mut *pooled)
                .await
                .expect("the pool's busy_timeout");
            drop(pooled);
            assert!(
                busy > 0,
                "{}: the pool's own busy handler",
                durability.as_str()
            );
            assert_eq!(
                store.checkpoint_busy_timeouts().await,
                (Some(0), Some(0)),
                "{}: the bound's and the task's busy_timeout",
                durability.as_str()
            );
            crate::Store::close(&store).await;
        }
    }

    /// #378, after the measurements of #417: a count kept for a later count
    /// write (a short close's, E2 of the third read) is written once as the
    /// store closes, so it reaches `doctor`'s totals though no later count
    /// write came; a second close writes it no second time.
    #[tokio::test]
    async fn jrn_001_counts_kept_for_a_later_write_are_written_once_as_the_store_closes() {
        for durability in [Durability::Process, Durability::Fsync] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = SqliteStore::open_serving(&path, durability)
                .await
                .expect("open as serve does");
            store
                .writes
                .checkpoints
                .as_ref()
                .expect("serve's checkpoints")
                .keep_short_close();
            crate::Store::close(&store).await;
            for opening in ["the first", "the second"] {
                let store = SqliteStore::open_serving(&path, durability)
                    .await
                    .expect("open again");
                let counts = store.wal_counts().await.expect("the counts");
                assert_eq!(
                    (counts.closes, counts.short_closes),
                    (1, 1),
                    "{}: after {opening} close, the short close kept for a later write",
                    durability.as_str()
                );
                crate::Store::close(&store).await;
            }
        }
    }

    /// #378, criterion 7: no write `serve` makes runs a checkpoint of its
    /// own. Every connection of the store `serve` opens reports
    /// `wal_autocheckpoint = 0`: all four of the pool's at once, and one the
    /// pool opens again after one is gone, so the setting is in the
    /// connections' options, not run once on each. Another command's store
    /// (`callgate approvals` opens it with `open`) keeps SQLite's default,
    /// so a WAL left with no `serve` running is still checkpointed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_serves_store_connections_never_checkpoint_in_a_commit() {
        for durability in [Durability::Process, Durability::Fsync] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = SqliteStore::open_serving(&path, durability)
                .await
                .expect("open as serve does");
            let mut held = Vec::new();
            for _ in 0..4 {
                held.push(store.pool().acquire().await.expect("a connection"));
            }
            for (n, connection) in held.iter_mut().enumerate() {
                assert_eq!(
                    autocheckpoint(connection).await,
                    0,
                    "{}: connection {n} of serve's store",
                    durability.as_str()
                );
            }
            // One goes; the pool opens another in its place.
            drop(held.pop().expect("four").detach());
            let mut reopened = store.pool().acquire().await.expect("a reopened connection");
            assert_eq!(
                autocheckpoint(&mut reopened).await,
                0,
                "{}: a connection serve's store opened again",
                durability.as_str()
            );
            drop((held, reopened));
            crate::Store::close(&store).await;

            let other = SqliteStore::open_with(&path, durability)
                .await
                .expect("open as another command does");
            let mut connection = other.pool().acquire().await.expect("a connection");
            assert_eq!(
                autocheckpoint(&mut connection).await,
                1000,
                "{}: another command's store keeps SQLite's default",
                durability.as_str()
            );
            drop(connection);
            crate::Store::close(&other).await;
        }
    }

    /// #378, criterion 12: a WAL that reached B is back under the bound on
    /// its file once it restarts. `serve`'s connections set
    /// `journal_size_limit` (data.md states the value), and the restart
    /// truncates the `-wal` file to it. A reader's snapshot keeps the WAL
    /// from restarting until it is past B; then the reader lets go, one more
    /// write comes, and the WAL restarts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_the_wal_file_is_back_under_its_limit_after_a_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let wal = dir.path().join("journal.db-wal");
        let store = SqliteStore::open_serving(&path, Durability::Process)
            .await
            .expect("open as serve does");
        let limit: i64 = sqlx::query_scalar("PRAGMA journal_size_limit")
            .fetch_one(store.pool())
            .await
            .expect("the pragma");
        let limit = u64::try_from(limit)
            .unwrap_or_else(|_| panic!("serve's store sets no journal_size_limit: {limit}"));

        append_bytes(&store, 1, 1 << 10).await;
        let mut reader = connection(&path).await;
        sqlx::query("BEGIN")
            .execute(&mut reader)
            .await
            .expect("begin");
        let _: i64 = sqlx::query_scalar("SELECT count(*) FROM results")
            .fetch_one(&mut reader)
            .await
            .expect("a snapshot");
        let mut sequence = 2;
        while wal_in_use(&wal) <= WAL_BOUND {
            append_bytes(&store, sequence, 1 << 20).await;
            sequence += 1;
            assert!(sequence < 1_000, "the WAL never passed B");
        }
        let before = wal_first_salt(&wal).expect("a WAL header");
        sqlx::query("COMMIT")
            .execute(&mut reader)
            .await
            .expect("the reader lets go");
        sqlx::Connection::close(reader).await.expect("close");
        append_bytes(&store, sequence, 1 << 10).await;

        let deadline = std::time::Instant::now() + RESTARTED_WITHIN;
        while wal_first_salt(&wal) == Some(before) {
            assert!(
                std::time::Instant::now() < deadline,
                "the WAL did not restart within {RESTARTED_WITHIN:?} of the reader letting go"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // SQLite writes the restarted header first and cuts the file to
        // `journal_size_limit` at the end of that commit, so a read between
        // the two still sees the old size: the cut is waited for, at most
        // 2 s, and the bound is asserted on the file as it is then.
        let cut_by = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut size = std::fs::metadata(&wal).expect("the -wal file").len();
        while size > limit && std::time::Instant::now() < cut_by {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            size = std::fs::metadata(&wal).expect("the -wal file").len();
        }
        assert!(
            size <= limit,
            "the -wal file is {size} bytes after the restart, past journal_size_limit {limit}"
        );
        crate::Store::close(&store).await;
    }

    /// #378, criterion 17: the restart write's one-row table
    /// (`wal_restart`) comes with the store's migration. A store made
    /// before it (today's tables, that one dropped) has it once opened,
    /// with at most its one row, and opening again adds nothing.
    #[tokio::test]
    async fn jrn_001_a_store_from_before_gets_the_wal_restart_table() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        {
            let store = SqliteStore::open(&path).await.expect("open");
            sqlx::query("DROP TABLE IF EXISTS wal_restart")
                .execute(store.pool())
                .await
                .expect("a store from before #378");
            crate::Store::close(&store).await;
        }
        for opening in ["opened", "opened again"] {
            let store = SqliteStore::open(&path).await.expect("open");
            let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM wal_restart")
                .fetch_one(store.pool())
                .await
                .unwrap_or_else(|e| panic!("{opening}: the wal_restart table: {e}"));
            assert!(rows <= 1, "{opening}: wal_restart holds {rows} rows");
            crate::Store::close(&store).await;
        }
        let serving = SqliteStore::open_serving(&path, Durability::Process)
            .await
            .expect("serve opens it");
        crate::Store::close(&serving).await;
    }
}
