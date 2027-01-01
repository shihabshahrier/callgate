//! Suspended runs (APP-006; data.md, "Storage"; rulings 3, 4 and 8 on
//! #218). A code-mode run that asks a person is stored before its request
//! goes out: one row of the store's `suspended` table, holding what a
//! replay needs to start the same run, sealed under the result key with the
//! run and its user as associated data, so a row moved to another run or
//! user does not open.
//!
//! A row is claimed once ([`SuspendedStore::take_suspended`]): by the live
//! run when its answer comes within the short wait, or by the one resume
//! that replays it, on any replica. A claimed row stays, and gets the run's
//! final answer, sealed the same way ([`SuspendedStore::put_answer`]), so
//! every later `resume_run` of the run, on any replica, gets that answer
//! and starts nothing (ruling 8). The run's next ask stores a new row in
//! its place.
//!
//! A stored run's script key (#341) is a row of `suspended_scripts`: its
//! conversation, as the store keys it, and a keyed MAC of its script,
//! never the script. A resubmission of the same script in
//! the same conversation finds the waiting run by it
//! ([`SuspendedStore::waiting_scripts`]), and `resume_run` with no run id
//! lists the conversation's runs by it
//! ([`SuspendedStore::conversation_runs`]). Both are in the run's sealed
//! state too, which the caller checks before it acts on a row. A
//! resubmission that joins a run is a row of `suspended_joins`, not an
//! entry of the run's chain, which has one writer.

use std::collections::HashMap;

use async_trait::async_trait;
use chacha20poly1305::XNonce;
use chacha20poly1305::aead::{Aead, Payload};
use sqlx::Row as _;

use crate::results::{NONCE_BYTES, ResultError, ResultKey};
use crate::store::{MemoryStore, SqliteStore, StoreError, sql};

/// The domain tag of a suspended run's state, the first part of its
/// associated data (a call's result row has its own).
const STATE_TAG: &[u8] = b"callgate.suspended.v1";

/// The domain tag of a suspended run's final answer.
const ANSWER_TAG: &[u8] = b"callgate.suspended.answer.v1";

/// The most bytes a suspended run's sealed state may hold: its code, stubs
/// and names are each bounded well below this.
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;

/// The `suspended` table: one row per run that asked a person;
/// `suspended_requests`: the other requests of a run whose batch asked
/// about several calls, one row each (EXE-006, K4 of the review of #285);
/// `suspended_scripts`: a stored run's conversation and script MAC,
/// `suspended_joins`: the resubmissions that joined it (#341), and
/// `suspended_refusals`: when each refusal kept for a resubmission ends, in
/// clear, so a sweep reads only those that are due (S1 of the tester's read
/// of #368); the sealed answer decides. Each is a table of its own, so a
/// store made before it gets it.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS suspended (
        run_id      TEXT    NOT NULL PRIMARY KEY,
        user        TEXT    NOT NULL,
        approval_id TEXT    NOT NULL,
        sequence    INTEGER NOT NULL,
        taken       INTEGER NOT NULL,
        sealed      BLOB    NOT NULL,
        answer      BLOB,
        wall_ms     INTEGER NOT NULL DEFAULT 0,
        claimer     TEXT,
        lease_until_ms INTEGER NOT NULL DEFAULT 0,
        live_until_ms  INTEGER NOT NULL DEFAULT 0,
        holder      TEXT,
        holder_live_ms INTEGER
    )",
    "CREATE TABLE IF NOT EXISTS suspended_requests (
        run_id      TEXT    NOT NULL,
        approval_id TEXT    NOT NULL,
        sequence    INTEGER NOT NULL,
        PRIMARY KEY (run_id, approval_id)
    )",
    "CREATE TABLE IF NOT EXISTS suspended_scripts (
        run_id       TEXT NOT NULL PRIMARY KEY,
        user         TEXT NOT NULL,
        conversation TEXT NOT NULL,
        script_mac   TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS suspended_scripts_by_script
        ON suspended_scripts (user, conversation, script_mac)",
    "CREATE TABLE IF NOT EXISTS suspended_joins (
        run_id       TEXT    NOT NULL,
        at_ms        INTEGER NOT NULL,
        conversation TEXT    NOT NULL,
        count        INTEGER NOT NULL DEFAULT 1
    )",
    "CREATE INDEX IF NOT EXISTS suspended_joins_by_run ON suspended_joins (run_id)",
    "CREATE TABLE IF NOT EXISTS suspended_refusals (
        run_id   TEXT    NOT NULL PRIMARY KEY,
        until_ms INTEGER NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS suspended_refusals_by_end ON suspended_refusals (until_ms)",
];

/// The columns added to `suspended` since it was made, each with the
/// statement that adds it to a table made before them: a row from then is
/// run by no process (N2 of the re-check of #291).
pub(crate) const ADDED: &[(&str, &str)] = &[
    (
        "live_until_ms",
        "ALTER TABLE suspended ADD COLUMN live_until_ms INTEGER NOT NULL DEFAULT 0",
    ),
    // A row from before it names no holder: nothing proves its process
    // gone, and its time bounds hold (#589, criterion 3).
    ("holder", "ALTER TABLE suspended ADD COLUMN holder TEXT"),
    // The `live_until_ms` a `holder` was put with: a holder counts only
    // while the two agree, so a row an older build wrote says nothing
    // through `holder` (8117179510).
    (
        "holder_live_ms",
        "ALTER TABLE suspended ADD COLUMN holder_live_ms INTEGER",
    ),
];

/// The most waiting runs a resubmission chooses among (#341): two runs of
/// one script wait in one conversation only when both started before
/// either was stored.
pub const MAX_JOIN_CANDIDATES: u32 = 16;

/// The most joins of one run that `runs show` reads (#341, criterion 7).
pub const MAX_JOINS_SHOWN: u32 = 100;

/// A stored run's script key (#341): what a resubmission of the same
/// script in the same conversation finds it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedScript {
    /// The run.
    pub run_id: String,
    /// The user it acts for.
    pub user: String,
    /// Its own conversation, as the store keys it (GAT-005): the client's
    /// id, `mac:<hex>` when redaction changes it, or a minted id.
    pub conversation: String,
    /// The script's keyed MAC, lowercase hex: the key never reaches the
    /// store.
    pub script_mac: String,
}

/// A resubmission that joined a stored run (#341, criterion 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedJoin {
    /// The run it joined.
    pub run_id: String,
    /// When, in milliseconds since 1970.
    pub at_ms: u64,
    /// The conversation it came from, as the store keys it.
    pub conversation: String,
    /// How many joins it stands for: 1, or more on a run's last row once
    /// it has [`MAX_JOINS_SHOWN`] (F7 of the review of #368).
    pub count: u64,
}

/// A stored run of a conversation, as `resume_run` with no run id lists it
/// (#341, criterion 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationRun {
    /// The run.
    pub run_id: String,
    /// Whether it ended and its final answer is kept; else it waits.
    pub finished: bool,
}

/// What a claim's lease adds to the row's `wall_ms` (A2 of the review of
/// #280): past it, the claimer's replay is over, since a script's run
/// starts within its pre-run window and its wall-time kill ends it, and a
/// one-call run's send is bounded by its call's wall time, so the run may
/// be claimed again.
pub const LEASE_GRACE_MS: u64 = 30_000;

/// Keeps a run's end in its row only under the claim that took it: the
/// row taken, by the same claimer, with the same lease ([`Held`]).
const KEEP_UNDER_CLAIM: &str = "UPDATE suspended SET answer = ?1
     WHERE run_id = ?2 AND taken = 1 AND claimer = ?3 AND lease_until_ms = ?4";

/// A one-call run's claim given back by its claimer, by compare-and-set on
/// it, while the row keeps no answer (N4 of the architect's review of
/// #396): the row untaken, as if never claimed. A script's claimer gives
/// its row back with [`END_LEASE`] instead.
const GIVE_BACK: &str = "UPDATE suspended SET taken = 0, claimer = NULL, lease_until_ms = 0,
         live_until_ms = 0
     WHERE run_id = ?1 AND taken = 1 AND claimer = ?2 AND lease_until_ms = ?3
       AND answer IS NULL";

/// A script's claim ended at once by its claimer, by compare-and-set on
/// it, while the row keeps no answer: the row stays taken, so the next
/// claimer and the sweep read it as claimed before (finding 1 of the
/// architect's read of #396 at `178378a6`). `taken = 1` with
/// `lease_until_ms = 0` means "given back by its claimer" and nothing
/// else: no other statement writes that pair, since every claim sets a
/// lease above 0. `doctor` does not count such a row as interrupted.
const END_LEASE: &str = "UPDATE suspended SET lease_until_ms = 0
     WHERE run_id = ?1 AND taken = 1 AND claimer = ?2 AND lease_until_ms = ?3
       AND answer IS NULL";

/// A script's row stored before the pre-run window gets it at its first
/// claim, by compare-and-set on that claim, while the row keeps no answer:
/// its `wall_ms` and the claim's lease in one statement (finding 4 of the
/// architect's read of #396 at `178378a6`).
const WIDEN_CLAIM: &str = "UPDATE suspended SET wall_ms = ?4, lease_until_ms = ?5
     WHERE run_id = ?1 AND taken = 1 AND claimer = ?2 AND lease_until_ms = ?3
       AND answer IS NULL";

/// Who claims a stored run, and until when (A2 of the review of #280).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claim {
    /// The claiming process, as it names itself.
    pub claimer: String,
    /// Now, by `serve`'s clock, in milliseconds since 1970.
    pub now_ms: u64,
    /// The holds of the row that this claimer proved gone (#589).
    pub proven: Proven,
    /// For the live run's own claim of the row it stored, the
    /// `live_until_ms` it stored the row with: a claim takes a row whose
    /// live hold is in force only with that hold proved gone, or as that
    /// run's own claim (point 3 of the architect's read 8117966185).
    pub own_live: Option<u64>,
}

/// The holds of a stored row whose process its claimer proved gone, by an
/// operating-system lock that ended with that process (#589). A claim
/// takes a row past such a hold only while the row still holds it as it
/// was read, compared in the claim's own statement: a row that another
/// claim took meanwhile is not taken (point 1 of the architect's
/// amendments, 8112903064). Each hold not proven is taken as before, once
/// its time passed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proven {
    /// A claim whose process is gone: its claimer and lease, as read.
    pub claim: Option<Held>,
    /// The process that stored the row, gone: its name and the row's
    /// `live_until_ms`, as read.
    pub holder: Option<(String, u64)>,
}

impl Proven {
    /// Whether `row`'s claim, if it holds one, is free for `claim`: none
    /// holds it, its lease passed, or it is the claim proved gone.
    fn lease_free(&self, row: &SuspendedRow, now_ms: u64) -> bool {
        !row.taken
            || row.lease_until_ms <= now_ms
            || self.claim.as_ref().is_some_and(|gone| {
                row.claimer.as_deref() == Some(gone.claimer.as_str())
                    && row.lease_until_ms == gone.lease_until_ms
            })
    }

    /// Whether `row`'s live hold lets `claim` take it: none is in force,
    /// its holder is proved gone as read, or `claim` is the live run's own
    /// (8117966185, point 3).
    fn live_free(&self, row: &SuspendedRow, claim: &Claim) -> bool {
        row.live_until_ms <= claim.now_ms
            || self.holder.as_ref().is_some_and(|(holder, live)| {
                row.holder.as_deref() == Some(holder.as_str()) && row.live_until_ms == *live
            })
            || claim.own_live == Some(row.live_until_ms)
    }

    /// Whether `row` still holds the `live_until_ms` proved gone, when one
    /// was: true when none was.
    fn holder_as_read(&self, row: &SuspendedRow) -> bool {
        self.holder.as_ref().is_none_or(|(holder, live)| {
            row.holder.as_deref() == Some(holder.as_str()) && row.live_until_ms == *live
        })
    }
}

/// One row of the `suspended` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedRow {
    /// The run.
    pub run_id: String,
    /// The user it acts for: only that user's resume opens it.
    pub user: String,
    /// The request it waits for.
    pub approval_id: String,
    /// The sequence of the call that asked.
    pub sequence: u64,
    /// Whether it was claimed, by the live run or a resume.
    pub taken: bool,
    /// What a claim's lease is measured by: for a script's run, its
    /// wall-time limit plus the 60 s before the run starts (L of the
    /// architect's review of #396 at `721a8899`); for a one-call run, its
    /// call's wall time.
    pub wall_ms: u64,
    /// Who claimed it last, when it is claimed.
    pub claimer: Option<String>,
    /// Until when the last claim holds, in milliseconds since 1970: its
    /// time, plus `wall_ms`, plus [`LEASE_GRACE_MS`]. 0 when no claim
    /// holds it: never claimed, given back untaken
    /// ([`SuspendedStore::give_back`]), or given back by its claimer with
    /// the row still taken ([`SuspendedStore::end_lease`], the given-back
    /// pair `taken = 1`, lease 0). A row claimed with no answer kept and
    /// past its lease is claimed again, at once when its lease is 0.
    pub lease_until_ms: u64,
    /// Until when the process that stored it may still be running its run,
    /// in milliseconds since 1970: the run's wall-time deadline plus
    /// [`LEASE_GRACE_MS`] for its own end, set when it is stored, and 0
    /// once the run suspended or ended, or a claimer gave the row back. No sweep ends a
    /// run before it (N2 of the re-check of #291), so a process that died
    /// running one frees it by then.
    pub live_until_ms: u64,
    /// The process that stored it, for `live_until_ms`: one whose lock file
    /// shows when it is gone (#589). The store keeps it bound to the
    /// `live_until_ms` it was put with, and reads it only while that is the
    /// row's: a writer that sets `live_until_ms` and not this, an older
    /// `serve` on the same store, leaves a row that names no holder (finding
    /// 3 of the reviewer's read 8116573322, ruled in 8117179510). `None`
    /// when that process had no lock file, or the row is from an earlier
    /// version: then only time ends the hold.
    pub holder: Option<String>,
    /// Its state, sealed by [`ResultKey::seal_state`].
    pub sealed: Vec<u8>,
    /// The run's final answer, once it ended, sealed by
    /// [`ResultKey::seal_answer`].
    pub answer: Option<Vec<u8>>,
    /// The other requests it waits for, by sequence, after its own: a
    /// batch's other asking calls (EXE-006, K4 of the review of #285).
    /// Empty for a run that asked about one call.
    pub also: Vec<AlsoWaits>,
}

impl SuspendedRow {
    /// The claim this row was taken under, as a claim returned it: what
    /// a write of its end compares (B of the architect's review of #396).
    pub fn held(&self) -> Held {
        Held {
            claimer: self.claimer.clone().unwrap_or_default(),
            lease_until_ms: self.lease_until_ms,
        }
    }

    /// The row as a live run that just stored it writes its records under
    /// it (#544).
    pub fn untaken(&self) -> OwnRow {
        OwnRow::Untaken {
            approval_id: self.approval_id.clone(),
            mark: self.mark().to_vec(),
            live_until_ms: self.live_until_ms,
        }
    }

    /// What tells this row from every other its run was stored in, for
    /// [`SuspendedStore::not_running`]: the nonce its sealed state begins
    /// with, drawn anew each time the run is stored. No clock is in it.
    pub fn mark(&self) -> &[u8] {
        &self.sealed[..self.sealed.len().min(MARK_BYTES)]
    }
}

/// The length of a [`SuspendedRow::mark`]: a sealed row's nonce.
const MARK_BYTES: usize = crate::results::NONCE_BYTES;

/// The claim a stored run's end is kept under (rule 3 of B of the
/// architect's review of #396): who claimed the row, and until when, as
/// the claim set them. Every claim of a row sets a later lease than the
/// one before it, so the two name one claim, even of two claimers in one
/// process: a row is claimed again only once that lease passed, or once
/// its claimer gave it back. A one-call run's claimer gives it back
/// untaken ([`SuspendedStore::give_back`]) past its time to send, or once
/// callgate stops before its call is sent; a script's claimer ends its
/// lease with the row still taken ([`SuspendedStore::end_lease`]) when no
/// worker was free by its start-by instant. Each does so only after its
/// claim's own time, so the next claim starts later and, for the same
/// wall-time limit, sets a later lease (N4 of that review, and its review
/// at `34b9457c`; finding 1 of the read at `178378a6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The claiming process, as it names itself.
    pub claimer: String,
    /// The lease its claim set.
    pub lease_until_ms: u64,
}

/// What makes a stored run's row its writer's own (#544): each record of
/// the run is stored only while the row is still this
/// ([`Store::append_held`](crate::Store::append_held)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnRow {
    /// A claimer's: taken under its claim.
    Held(Held),
    /// A live run's that stored its row and has not claimed it: untaken, as
    /// the run stored it. Any claim of it, by this process or another, and
    /// any later store of the run, makes it another's, also once that claim
    /// gave it back: a claim is a handover. So does the end of its live
    /// hold, which the run asks for once it writes nothing more.
    Untaken {
        /// The request it was stored waiting for.
        approval_id: String,
        /// The row's [`SuspendedRow::mark`].
        mark: Vec<u8>,
        /// The [`SuspendedRow::live_until_ms`] it was stored with, above 0.
        /// A give-back ends it, and nothing but a store of the run sets it.
        live_until_ms: u64,
    },
}

impl OwnRow {
    /// Whether `row` is still the writer's own.
    pub(crate) fn is(&self, row: &SuspendedRow) -> bool {
        match self {
            Self::Held(held) => holds(row, held),
            Self::Untaken {
                approval_id,
                mark,
                live_until_ms,
            } => {
                !row.taken
                    && row.approval_id == *approval_id
                    && row.mark() == mark
                    && *live_until_ms > 0
                    && row.live_until_ms == *live_until_ms
            }
        }
    }
}

/// One more request a stored run waits for: another asking call of its
/// batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlsoWaits {
    /// The request.
    pub approval_id: String,
    /// The sequence of the call that asked.
    pub sequence: u64,
}

/// Where suspended runs are kept.
#[async_trait]
pub trait SuspendedStore: Send + Sync {
    /// Stores `row` for its run, unclaimed: the run's first row, or in
    /// place of the one it is stored in, only under the storer's own claim
    /// (#435, part 1). The claim is `row`'s, as its claim left it: `taken`,
    /// its `claimer` and `lease_until_ms`. `false`, and nothing stored,
    /// when a row of the run is there that this claim does not hold, or
    /// that holds an answer; or when `row` names a claim and the run has no
    /// row, which whoever ended the run removed.
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<bool, StoreError>;

    /// Run `run_id`'s row, claimed or not, without claiming it.
    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError>;

    /// Every row with no answer that no claim holds at `now_ms`, whose run
    /// id sorts after `after` (`""` for the first), at most `limit`, by run
    /// id: not claimed yet, or claimed under a lease that passed, the
    /// condition a claim ([`take_suspended`]) finds a row free by. These are
    /// the runs that wait for a request, or whose claimer stopped, a page at
    /// a time, for a sweep of those whose request refused their call (A8 of
    /// the review of #280; N3 of the re-check of #291; ruling 1 on the
    /// tester's H tests of #419). A row with an answer is an ended run:
    /// never swept (F1 of the re-check of #291 at `fc0021d5`; M2 of the
    /// re-check of #368).
    ///
    /// [`take_suspended`]: SuspendedStore::take_suspended
    async fn unclaimed(
        &self,
        now_ms: u64,
        after: &str,
        limit: u32,
    ) -> Result<Vec<SuspendedRow>, StoreError>;

    /// Claims run `run_id`'s row for request `approval_id` with `claim`,
    /// by compare-and-set: the row as stored, `None` when it waits for
    /// another request, is not stored, is claimed under a lease that holds
    /// at `claim.now_ms`, or has its answer, claimed or not: a row with an
    /// answer is an ended run, never claimed (F1 of the re-check of #291 at
    /// `fc0021d5`). A claim whose lease passed with no answer kept (the
    /// claimer stopped mid-way) is taken again: never two replays at once
    /// (A2 of the review of #280).
    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        Ok(self
            .claim_suspended(run_id, approval_id, claim)
            .await?
            .map(|(row, _)| row))
    }

    /// [`take_suspended`](Self::take_suspended), with whether the row was
    /// taken when this claim took it, as the claim itself read it: `true`
    /// for a row claimed before (its lease passed, or its claimer gave it
    /// back with a lease of 0), which its next claimer and the sweep read
    /// as claimed before, since that claimer may have taken the plan or
    /// the request's answer already (item 3 of the architect's read of #396
    /// at `e838de3c`). Read in the same step as the claim: a row claimed
    /// and given back between an earlier read and this claim still reads
    /// as claimed before.
    async fn claim_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<(SuspendedRow, bool)>, StoreError>;

    /// Claims run `run_id`'s row with `claim` to end it, reading none of its
    /// columns, so a row that does not decode can be claimed too: `true` for
    /// the one caller that claimed it. A row that keeps an answer, is
    /// claimed under a lease that holds, or is not stored is not claimed
    /// (M2 of the re-check of #368 at `4cf7ae16`). Its lease is
    /// [`LEASE_GRACE_MS`] from `claim.now_ms`, in every store: an end takes
    /// no run time, so the run's wall-time limit (which a row that does not
    /// decode may not even hold) is not added. A live run ends its own row
    /// this way, so its `live_until_ms` is not compared.
    async fn claim_to_end(&self, run_id: &str, claim: &Claim) -> Result<bool, StoreError>;

    /// Whether a row with no answer names process `id` with a hold in force
    /// at `now_ms` (#589): as the process that stored it, before its
    /// `live_until_ms`, or as its claimer, before its lease. A row with an
    /// answer holds nothing (finding 7 of the reviewer's read 8113777294,
    /// ruled in 8113791937). A start's sweep keeps such a
    /// process's lock file, whatever its lock says, so the row's hold can
    /// still be proved gone (point 7 of the architect's amendments). A
    /// store that cannot tell says yes, and the file is kept.
    async fn names_in_force(&self, id: &str, now_ms: u64) -> Result<bool, StoreError> {
        let _ = (id, now_ms);
        Ok(true)
    }

    /// [`claim_to_end`](Self::claim_to_end) for a caller that is not the
    /// run, such as a resubmission that found a row that does not decode:
    /// also not a row whose `live_until_ms` is after `claim.now_ms`, since
    /// the process that stored it may still run it (item 6 of the review of
    /// #466).
    async fn claim_to_end_unless_live(
        &self,
        run_id: &str,
        claim: &Claim,
    ) -> Result<bool, StoreError>;

    /// Gives run `run_id`'s row back, untaken, from the claim `held`, by
    /// compare-and-set: only while the row is taken under that claim and
    /// keeps no answer. `true` when it was given back. A claimer that
    /// stops with nothing journaled for its call and nothing kept (its time
    /// to send ran out) gives its row back, so the next claimer need not
    /// wait out its lease (N4 of the architect's review of #396).
    ///
    /// Its live hold ends with it (`live_until_ms` 0): the row is the next
    /// claimer's, never again the live run's that stored it, which writes
    /// nothing under it any more ([`OwnRow::Untaken`], #544).
    async fn give_back(&self, run_id: &str, held: &Held) -> Result<bool, StoreError>;

    /// Ends the claim `held` on run `run_id`'s row at once, by
    /// compare-and-set, while that claim holds it and it keeps no answer:
    /// the row stays taken, with a lease of 0, so it is claimed again at
    /// once and read as claimed before. `true` when it was ended. A
    /// script's claimer that did not start its run gives its row back this
    /// way (L of the architect's review of #396 at `721a8899`): it may have
    /// taken something once already (the plan, or the request's answer), so
    /// the next claimer and the sweep must not read the row as never
    /// claimed (finding 1 of the read at `178378a6`).
    async fn end_lease(&self, run_id: &str, held: &Held) -> Result<bool, StoreError>;

    /// Sets run `run_id`'s row's `wall_ms` to `wall_ms` and the claim
    /// `held`'s lease to `lease_until_ms`, in one statement, by
    /// compare-and-set on that claim, while the row keeps no answer. `true`
    /// when they were set. Only a script's claimer whose row was stored
    /// before the pre-run window does this, once, right after its claim
    /// (finding 4 of the architect's read of #396 at `178378a6`): a format
    /// update, not a renewal.
    async fn widen_claim(
        &self,
        run_id: &str,
        held: &Held,
        wall_ms: u64,
        lease_until_ms: u64,
    ) -> Result<bool, StoreError>;

    /// Keeps run `run_id`'s final answer, `sealed`, in its row: what every
    /// later `resume_run` of the run gets. Kept by compare-and-set on the
    /// claim `held` (rule 3 of B of the architect's review of #396): only
    /// while the row is taken under that claim, so a claimer whose row
    /// another claim took keeps nothing. `true` when it was kept. A
    /// refusal's end kept for it goes ([`put_refusal`](Self::put_refusal)).
    async fn put_answer(
        &self,
        run_id: &str,
        sealed: &[u8],
        held: &Held,
    ) -> Result<bool, StoreError>;

    /// Keeps run `run_id`'s refusal, `sealed`, in its row until `until_ms`,
    /// for the first caller answered with it to take ([`take_kept`]), and
    /// that end in clear, in one transaction (point 3 of the re-check of
    /// #368, and S1 of the tester's read). As [`put_answer`](Self::put_answer),
    /// only under the claim `held`: `true` when both were kept, and neither
    /// is otherwise.
    ///
    /// [`take_kept`]: SuspendedStore::take_kept
    async fn put_refusal(
        &self,
        run_id: &str,
        sealed: &[u8],
        until_ms: u64,
        held: &Held,
    ) -> Result<bool, StoreError>;

    /// The runs whose kept refusal ends at or before `now_ms` by its end in
    /// clear, earliest end first, at most `limit` (S1 of the tester's read
    /// of #368): however many other kept answers the store holds, a sweep
    /// reads only these. The clear end is a hint; the sealed answer decides.
    async fn refusals_due(&self, now_ms: u64, limit: u32) -> Result<Vec<String>, StoreError>;

    /// Sets run `run_id`'s refusal end in clear to `until_ms`, or removes
    /// it (`None`): a sweep puts back the sealed end over one that was
    /// changed, and drops one whose run keeps no refusal.
    async fn set_refusal_end(&self, run_id: &str, until_ms: Option<u64>) -> Result<(), StoreError>;

    /// Removes run `run_id`'s row, for a claimer that ended its run or found
    /// it ended with nothing to keep (A8 of the review of #280), by
    /// compare-and-set on its claim `held`, while the row keeps no answer:
    /// `true` when it was removed. A claimer whose row another claim took
    /// removes nothing, and neither does any claimer once an answer is kept
    /// (#435; [`take_kept`](Self::take_kept) removes such a row). Its script
    /// key goes with it; its joins stay, for `runs show`.
    async fn delete_suspended(&self, run_id: &str, held: &Held) -> Result<bool, StoreError>;

    /// Marks run `run_id`'s row as run by no process: its run suspended or
    /// ended, so a sweep may end it at once ([`SuspendedRow::live_until_ms`]).
    /// Only the row as the caller stored it: waiting on `approval_id`, with
    /// the sealed state whose [`SuspendedRow::mark`] is `mark`. One stored
    /// again since is a newer claimer's, whose run may still run, also when
    /// it waits on the same request (#435, criterion 12), and its state was
    /// sealed anew.
    async fn not_running(
        &self,
        run_id: &str,
        approval_id: &str,
        mark: &[u8],
    ) -> Result<(), StoreError>;

    /// Keeps `script`, the script key of its run's row (#341), in place of
    /// an earlier one of the run.
    async fn put_script(&self, script: &SuspendedScript) -> Result<(), StoreError>;

    /// Stores a run that waits, all or none (N1 of the re-check of #368):
    /// `row` (with its other requests), its script key `script` when it has
    /// one, and its new requests `approvals`. No request is then stored
    /// whose run is not, and no stored run lacks its requests or its key.
    /// `false`, and nothing stored, as for [`put_suspended`](Self::put_suspended).
    async fn store_waiting(
        &self,
        row: &SuspendedRow,
        script: Option<&SuspendedScript>,
        approvals: &[crate::approvals::ApprovalRow],
    ) -> Result<bool, StoreError>;

    /// The runs of `user` whose script key is `conversation` and
    /// `script_mac`, that are stored and wait (no final answer kept), by
    /// run id, at most [`MAX_JOIN_CANDIDATES`] (#341, criterion 1).
    async fn waiting_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError>;

    /// The runs of `user` whose script key is `conversation` and
    /// `script_mac` and that keep a refusal no caller took yet (point 3 of
    /// the re-check of #368), newest run id first, at most
    /// [`MAX_JOIN_CANDIDATES`]. Only runs with an end in
    /// `suspended_refusals` (M1 of the re-check at `4cf7ae16`): a run's own
    /// final answer is kept for good, so runs of the script that finished
    /// would otherwise fill the limit and hide the refusal.
    async fn refused_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError>;

    /// Removes run `run_id`'s row and its script key, if the row still
    /// keeps `answer`, by compare-and-set: `true` for the one caller that
    /// removed it (point 3 of the re-check of #368).
    async fn take_kept(&self, run_id: &str, answer: &[u8]) -> Result<bool, StoreError>;

    /// The stored runs of `user` in `conversation`, at most `limit`: those
    /// that wait, oldest run id first, then those whose final answer is
    /// kept, newest run id first (#341, criterion 6).
    async fn conversation_runs(
        &self,
        user: &str,
        conversation: &str,
        limit: u32,
    ) -> Result<Vec<ConversationRun>, StoreError>;

    /// Records `join`, a resubmission that joined its run (#341).
    async fn put_join(&self, join: &SuspendedJoin) -> Result<(), StoreError>;

    /// The joins of run `run_id`, oldest first, at most
    /// [`MAX_JOINS_SHOWN`].
    async fn joins(&self, run_id: &str) -> Result<Vec<SuspendedJoin>, StoreError>;
}

impl ResultKey {
    /// `state`, what run `run_id` of `user` needs to resume, sealed: a fresh
    /// nonce, then the ciphertext and its tag.
    pub fn seal_state(
        &self,
        run_id: &str,
        user: &str,
        state: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        self.seal_tagged(STATE_TAG, run_id, user, state)
    }

    /// The state `row` holds, if it is the one sealed for run `run_id` of
    /// `user` under this key.
    pub fn open_state(&self, run_id: &str, user: &str, row: &[u8]) -> Result<Vec<u8>, ResultError> {
        self.open_tagged(STATE_TAG, run_id, user, row)
    }

    /// `answer`, the final answer of run `run_id` of `user`, sealed as a
    /// state is, under its own domain tag.
    pub fn seal_answer(
        &self,
        run_id: &str,
        user: &str,
        answer: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        self.seal_tagged(ANSWER_TAG, run_id, user, answer)
    }

    /// The answer `sealed` holds, if it is the one sealed for run `run_id`
    /// of `user` under this key.
    pub fn open_answer(
        &self,
        run_id: &str,
        user: &str,
        sealed: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        self.open_tagged(ANSWER_TAG, run_id, user, sealed)
    }

    fn seal_tagged(
        &self,
        tag: &[u8],
        run_id: &str,
        user: &str,
        state: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        let too_large = || ResultError::TooLarge {
            run_id: run_id.to_owned(),
            sequence: 0,
            bytes: state.len(),
        };
        if state.len() > MAX_STATE_BYTES {
            return Err(too_large());
        }
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|e| ResultError::Randomness(e.to_string()))?;
        let aad = state_data(tag, run_id, user);
        let sealed = self
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: state,
                    aad: &aad,
                },
            )
            .map_err(|_| too_large())?;
        let mut row = Vec::with_capacity(NONCE_BYTES + sealed.len());
        row.extend_from_slice(&nonce);
        row.extend_from_slice(&sealed);
        Ok(row)
    }

    fn open_tagged(
        &self,
        tag: &[u8],
        run_id: &str,
        user: &str,
        row: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        let does_not_open = || ResultError::DoesNotOpen {
            run_id: run_id.to_owned(),
            sequence: 0,
        };
        let (nonce, sealed) = row
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or_else(does_not_open)?;
        let aad = state_data(tag, run_id, user);
        self.cipher()
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| does_not_open())
    }
}

/// The associated data of a state or an answer: its domain tag, then the
/// run id and the user, each after its length, so no two (run, user) give
/// the same bytes.
fn state_data(tag: &[u8], run_id: &str, user: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(tag.len() + 1 + 16 + run_id.len() + user.len());
    aad.extend_from_slice(tag);
    aad.push(0);
    for part in [run_id, user] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part.as_bytes());
    }
    aad
}

/// The suspended rows of a [`MemoryStore`], by run.
pub(crate) type MemorySuspended = HashMap<String, SuspendedRow>;

/// The script keys of a [`MemoryStore`]'s suspended rows, by run.
pub(crate) type MemoryScripts = HashMap<String, SuspendedScript>;

#[async_trait]
impl SuspendedStore for MemoryStore {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<bool, StoreError> {
        let mut rows = self.suspended_rows();
        if !may_store(rows.get(&row.run_id), row) {
            return Ok(false);
        }
        rows.insert(row.run_id.clone(), unclaimed_row(row));
        Ok(true)
    }

    async fn give_back(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        Ok(match self.suspended_rows().get_mut(run_id) {
            Some(row) if holds(row, held) && row.answer.is_none() => {
                row.taken = false;
                row.claimer = None;
                row.lease_until_ms = 0;
                row.live_until_ms = 0;
                true
            }
            _ => false,
        })
    }

    async fn end_lease(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        Ok(match self.suspended_rows().get_mut(run_id) {
            Some(row) if holds(row, held) && row.answer.is_none() => {
                row.lease_until_ms = 0;
                true
            }
            _ => false,
        })
    }

    async fn widen_claim(
        &self,
        run_id: &str,
        held: &Held,
        wall_ms: u64,
        lease_until_ms: u64,
    ) -> Result<bool, StoreError> {
        Ok(match self.suspended_rows().get_mut(run_id) {
            Some(row) if holds(row, held) && row.answer.is_none() => {
                row.wall_ms = wall_ms;
                row.lease_until_ms = lease_until_ms;
                true
            }
            _ => false,
        })
    }

    async fn put_answer(
        &self,
        run_id: &str,
        sealed: &[u8],
        held: &Held,
    ) -> Result<bool, StoreError> {
        let kept = match self.suspended_rows().get_mut(run_id) {
            Some(row) if holds(row, held) => {
                row.answer = Some(sealed.to_vec());
                true
            }
            _ => false,
        };
        if kept {
            self.suspended_refusals().remove(run_id);
        }
        Ok(kept)
    }

    async fn put_refusal(
        &self,
        run_id: &str,
        sealed: &[u8],
        until_ms: u64,
        held: &Held,
    ) -> Result<bool, StoreError> {
        let kept = match self.suspended_rows().get_mut(run_id) {
            Some(row) if holds(row, held) => {
                row.answer = Some(sealed.to_vec());
                true
            }
            _ => false,
        };
        if kept {
            self.suspended_refusals()
                .insert(run_id.to_owned(), until_ms);
        }
        Ok(kept)
    }

    async fn refusals_due(&self, now_ms: u64, limit: u32) -> Result<Vec<String>, StoreError> {
        let mut due: Vec<(u64, String)> = self
            .suspended_refusals()
            .iter()
            .filter(|(_, until)| **until <= now_ms)
            .map(|(run_id, until)| (*until, run_id.clone()))
            .collect();
        due.sort();
        due.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(due.into_iter().map(|(_, run_id)| run_id).collect())
    }

    async fn set_refusal_end(&self, run_id: &str, until_ms: Option<u64>) -> Result<(), StoreError> {
        let mut refusals = self.suspended_refusals();
        match until_ms {
            Some(until) => refusals.insert(run_id.to_owned(), until),
            None => refusals.remove(run_id),
        };
        Ok(())
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        Ok(self.suspended_rows().get(run_id).cloned())
    }

    async fn delete_suspended(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        let mut rows = self.suspended_rows();
        if !rows
            .get(run_id)
            .is_some_and(|row| holds(row, held) && row.answer.is_none())
        {
            return Ok(false);
        }
        rows.remove(run_id);
        self.suspended_scripts().remove(run_id);
        self.suspended_refusals().remove(run_id);
        Ok(true)
    }

    async fn put_script(&self, script: &SuspendedScript) -> Result<(), StoreError> {
        self.suspended_scripts()
            .insert(script.run_id.clone(), script.clone());
        Ok(())
    }

    async fn store_waiting(
        &self,
        row: &SuspendedRow,
        script: Option<&SuspendedScript>,
        approvals: &[crate::approvals::ApprovalRow],
    ) -> Result<bool, StoreError> {
        // Under one hold of every table it writes, checked before any
        // write, so it stores all or nothing.
        let mut rows = self.suspended_rows();
        let mut scripts = self.suspended_scripts();
        let mut requests = self.approvals();
        if let Some(stored) = approvals
            .iter()
            .find(|approval| requests.rows.contains_key(&approval.approval_id))
        {
            return Err(StoreError::new(format!(
                "approval `{}` is stored already",
                stored.approval_id
            )));
        }
        if !may_store(rows.get(&row.run_id), row) {
            return Ok(false);
        }
        if !approvals.iter().all(|approval| approval.storable()) {
            return Err(StoreError::unstorable());
        }
        rows.insert(row.run_id.clone(), unclaimed_row(row));
        if let Some(script) = script {
            scripts.insert(script.run_id.clone(), script.clone());
        }
        for approval in approvals {
            requests
                .rows
                .insert(approval.approval_id.clone(), approval.clone());
        }
        Ok(true)
    }

    async fn waiting_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        let rows = self.suspended_rows();
        let mut runs: Vec<String> = self
            .suspended_scripts()
            .values()
            .filter(|s| s.user == user && s.conversation == conversation)
            .filter(|s| s.script_mac == script_mac)
            .filter(|s| {
                rows.get(&s.run_id)
                    .is_some_and(|row| row.user == user && row.answer.is_none())
            })
            .map(|s| s.run_id.clone())
            .collect();
        runs.sort();
        runs.truncate(usize::try_from(MAX_JOIN_CANDIDATES).unwrap_or(usize::MAX));
        Ok(runs)
    }

    async fn refused_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        let rows = self.suspended_rows();
        let refusals = self.suspended_refusals();
        let mut runs: Vec<String> = self
            .suspended_scripts()
            .values()
            .filter(|s| s.user == user && s.conversation == conversation)
            .filter(|s| s.script_mac == script_mac)
            .filter(|s| refusals.contains_key(&s.run_id))
            .filter(|s| {
                rows.get(&s.run_id)
                    .is_some_and(|row| row.user == user && row.answer.is_some())
            })
            .map(|s| s.run_id.clone())
            .collect();
        runs.sort_by(|a, b| b.cmp(a));
        runs.truncate(usize::try_from(MAX_JOIN_CANDIDATES).unwrap_or(usize::MAX));
        Ok(runs)
    }

    async fn take_kept(&self, run_id: &str, answer: &[u8]) -> Result<bool, StoreError> {
        let mut rows = self.suspended_rows();
        let mut scripts = self.suspended_scripts();
        if rows.get(run_id).and_then(|row| row.answer.as_deref()) != Some(answer) {
            return Ok(false);
        }
        rows.remove(run_id);
        scripts.remove(run_id);
        self.suspended_refusals().remove(run_id);
        Ok(true)
    }

    async fn conversation_runs(
        &self,
        user: &str,
        conversation: &str,
        limit: u32,
    ) -> Result<Vec<ConversationRun>, StoreError> {
        let rows = self.suspended_rows();
        let mut waiting = Vec::new();
        let mut finished = Vec::new();
        for script in self.suspended_scripts().values() {
            if script.user != user || script.conversation != conversation {
                continue;
            }
            match rows.get(&script.run_id) {
                Some(row) if row.user == user && row.answer.is_none() => {
                    waiting.push(script.run_id.clone());
                }
                Some(row) if row.user == user => finished.push(script.run_id.clone()),
                _ => {}
            }
        }
        waiting.sort();
        finished.sort_by(|a, b| b.cmp(a));
        let listed = waiting
            .into_iter()
            .map(|run_id| ConversationRun {
                run_id,
                finished: false,
            })
            .chain(finished.into_iter().map(|run_id| ConversationRun {
                run_id,
                finished: true,
            }))
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect();
        Ok(listed)
    }

    async fn put_join(&self, join: &SuspendedJoin) -> Result<(), StoreError> {
        let mut joins = self.suspended_joins();
        let kept = joins
            .iter()
            .filter(|kept| kept.run_id == join.run_id)
            .count();
        if kept < usize::try_from(MAX_JOINS_SHOWN).unwrap_or(usize::MAX) {
            joins.push(SuspendedJoin {
                count: 1,
                ..join.clone()
            });
        } else if let Some(last) = joins
            .iter_mut()
            .rev()
            .find(|kept| kept.run_id == join.run_id)
        {
            last.count += 1;
        }
        Ok(())
    }

    async fn joins(&self, run_id: &str) -> Result<Vec<SuspendedJoin>, StoreError> {
        let mut joins: Vec<SuspendedJoin> = self
            .suspended_joins()
            .iter()
            .filter(|join| join.run_id == run_id)
            .cloned()
            .collect();
        // Oldest first, then as recorded, as the table's `rowid` orders them.
        joins.sort_by_key(|join| join.at_ms);
        joins.truncate(usize::try_from(MAX_JOINS_SHOWN).unwrap_or(usize::MAX));
        Ok(joins)
    }

    async fn not_running(
        &self,
        run_id: &str,
        approval_id: &str,
        mark: &[u8],
    ) -> Result<(), StoreError> {
        if let Some(row) = self
            .suspended_rows()
            .get_mut(run_id)
            .filter(|row| row.approval_id == approval_id && row.mark() == mark)
        {
            row.live_until_ms = 0;
        }
        Ok(())
    }

    async fn unclaimed(
        &self,
        now_ms: u64,
        after: &str,
        limit: u32,
    ) -> Result<Vec<SuspendedRow>, StoreError> {
        let mut rows: Vec<SuspendedRow> = self
            .suspended_rows()
            .values()
            .filter(|row| {
                (!row.taken || row.lease_until_ms <= now_ms)
                    && row.answer.is_none()
                    && row.run_id.as_str() > after
            })
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.run_id.cmp(&b.run_id));
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(rows)
    }

    async fn claim_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<(SuspendedRow, bool)>, StoreError> {
        let mut rows = self.suspended_rows();
        Ok(rows.get_mut(run_id).and_then(|row| {
            // A row that keeps its answer ended: never claimed again (M2).
            let free = row.answer.is_none()
                && claim.proven.lease_free(row, claim.now_ms)
                && claim.proven.live_free(row, claim);
            (free && row.approval_id == approval_id).then(|| {
                // Whether it was claimed before, under the same lock.
                let again = row.taken;
                row.taken = true;
                row.claimer = Some(claim.claimer.clone());
                row.lease_until_ms = lease_until(claim.now_ms, row.wall_ms);
                (row.clone(), again)
            })
        }))
    }

    async fn claim_to_end(&self, run_id: &str, claim: &Claim) -> Result<bool, StoreError> {
        self.claim_to_end_where(run_id, claim, false)
    }

    async fn names_in_force(&self, id: &str, now_ms: u64) -> Result<bool, StoreError> {
        Ok(self.suspended_rows().values().any(|row| {
            row.answer.is_none()
                && ((row.holder.as_deref() == Some(id) && now_ms < row.live_until_ms)
                    || (row.claimer.as_deref() == Some(id) && now_ms < row.lease_until_ms))
        }))
    }

    async fn claim_to_end_unless_live(
        &self,
        run_id: &str,
        claim: &Claim,
    ) -> Result<bool, StoreError> {
        self.claim_to_end_where(run_id, claim, true)
    }
}

impl MemoryStore {
    /// [`SuspendedStore::claim_to_end`], and with `unless_live` also not a
    /// row whose run may still run.
    fn claim_to_end_where(
        &self,
        run_id: &str,
        claim: &Claim,
        unless_live: bool,
    ) -> Result<bool, StoreError> {
        let mut rows = self.suspended_rows();
        Ok(rows.get_mut(run_id).is_some_and(|row| {
            let free = row.answer.is_none()
                && claim.proven.lease_free(row, claim.now_ms)
                && claim.proven.holder_as_read(row)
                && (!unless_live
                    || row.live_until_ms <= claim.now_ms
                    || claim.proven.holder.is_some());
            if free {
                row.taken = true;
                row.claimer = Some(claim.claimer.clone());
                row.lease_until_ms = claim.now_ms.saturating_add(LEASE_GRACE_MS);
            }
            free
        }))
    }
}

/// Whether run `run_id`'s row is still `own`, one read of it on the
/// caller's transaction, which holds the write lock.
pub(crate) async fn still_own_on(
    connection: &mut sqlx::SqliteConnection,
    run_id: &str,
    own: &OwnRow,
) -> Result<bool, StoreError> {
    let query = match own {
        OwnRow::Held(held) => sqlx::query_scalar(
            "SELECT 1 FROM suspended
             WHERE run_id = ?1 AND taken = 1 AND claimer = ?2 AND lease_until_ms = ?3",
        )
        .bind(run_id)
        .bind(&held.claimer)
        .bind(int(held.lease_until_ms)),
        OwnRow::Untaken {
            approval_id,
            mark,
            live_until_ms,
        } => sqlx::query_scalar(
            "SELECT 1 FROM suspended
             WHERE run_id = ?1 AND taken = 0 AND approval_id = ?2
               AND substr(sealed, 1, ?4) = ?3 AND live_until_ms = ?5 AND ?5 > 0",
        )
        .bind(run_id)
        .bind(approval_id)
        .bind(mark)
        .bind(i64::try_from(MARK_BYTES).unwrap_or(i64::MAX))
        .bind(int(*live_until_ms)),
    };
    let found: Option<i64> = query.fetch_optional(&mut *connection).await.map_err(sql)?;
    Ok(found.is_some())
}

/// Whether `row` is taken under the claim `held`.
pub(crate) fn holds(row: &SuspendedRow, held: &Held) -> bool {
    row.taken
        && row.claimer.as_deref() == Some(held.claimer.as_str())
        && row.lease_until_ms == held.lease_until_ms
}

/// Whether `row` may be stored for its run, whose row is `stored` now
/// ([`SuspendedStore::put_suspended`]).
fn may_store(stored: Option<&SuspendedRow>, row: &SuspendedRow) -> bool {
    match stored {
        None => !row.taken,
        Some(stored) => row.taken && stored.answer.is_none() && holds(stored, &row.held()),
    }
}

/// `row` as it is stored: claimed by nobody, with no answer.
fn unclaimed_row(row: &SuspendedRow) -> SuspendedRow {
    SuspendedRow {
        taken: false,
        answer: None,
        claimer: None,
        lease_until_ms: 0,
        ..row.clone()
    }
}

/// When a claim made at `now_ms` of a row whose lease is measured by
/// `wall_ms` stops holding.
fn lease_until(now_ms: u64, wall_ms: u64) -> u64 {
    now_ms
        .saturating_add(wall_ms)
        .saturating_add(LEASE_GRACE_MS)
}

/// A claim's [`Proven`] holds as its statement's parameters: the claimer
/// proved gone and its lease, then the holder proved gone and its
/// `live_until_ms`, each `NULL` when not proved.
fn proven_params(proven: &Proven) -> (Option<String>, Option<i64>, Option<String>, Option<i64>) {
    let (claimer, lease) = proven
        .claim
        .as_ref()
        .map(|held| (held.claimer.clone(), int(held.lease_until_ms)))
        .unzip();
    let (holder, live) = proven
        .holder
        .as_ref()
        .map(|(holder, live)| (holder.clone(), int(*live)))
        .unzip();
    (claimer, lease, holder, live)
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn sequence_of(sequence: u64) -> Result<i64, StoreError> {
    i64::try_from(sequence).map_err(|_| StoreError::new("a sequence past what SQLite holds"))
}

/// Warns, once per process, of a stored row that does not decode.
fn undecodable_once(error: &StoreError) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(error = %error, "a stored run's row does not decode; sweeps leave it out");
    }
}

/// A column of a row read that does not decode.
fn bad(error: sqlx::Error) -> StoreError {
    StoreError::undecodable(error.to_string())
}

fn row_of(row: &sqlx::sqlite::SqliteRow) -> Result<SuspendedRow, StoreError> {
    let sequence: i64 = row.try_get("sequence").map_err(bad)?;
    let taken: i64 = row.try_get("taken").map_err(bad)?;
    let wall_ms: i64 = row.try_get("wall_ms").map_err(bad)?;
    let lease: i64 = row.try_get("lease_until_ms").map_err(bad)?;
    let live: i64 = row.try_get("live_until_ms").map_err(bad)?;
    // A value that is not an integer is no binding; a column missing from
    // the read is an error, never a row with no holder (8117966185, 4).
    let bound: Option<i64> = match row.try_get::<Option<i64>, _>("holder_live_ms") {
        Ok(bound) => bound,
        Err(error @ sqlx::Error::ColumnNotFound(_)) => return Err(bad(error)),
        Err(_) => None,
    };
    Ok(SuspendedRow {
        run_id: row.try_get("run_id").map_err(bad)?,
        user: row.try_get("user").map_err(bad)?,
        approval_id: row.try_get("approval_id").map_err(bad)?,
        sequence: u64::try_from(sequence)
            .map_err(|_| StoreError::undecodable("a negative sequence"))?,
        taken: taken != 0,
        wall_ms: u64::try_from(wall_ms).unwrap_or(0),
        claimer: row.try_get("claimer").map_err(bad)?,
        lease_until_ms: u64::try_from(lease).unwrap_or(0),
        live_until_ms: u64::try_from(live).unwrap_or(0),
        // Only while bound to the row's own deadline (8117179510).
        holder: row
            .try_get::<Option<String>, _>("holder")
            .map_err(bad)?
            .filter(|_| bound == Some(live)),
        sealed: row.try_get("sealed").map_err(bad)?,
        answer: row.try_get("answer").map_err(bad)?,
        also: Vec::new(),
    })
}

/// Run `run_id`'s other requests, by sequence.
async fn also_of<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    run_id: &str,
) -> Result<Vec<AlsoWaits>, StoreError> {
    let rows = sqlx::query(
        "SELECT approval_id, sequence FROM suspended_requests
         WHERE run_id = ?1 ORDER BY sequence",
    )
    .bind(run_id)
    .fetch_all(executor)
    .await
    .map_err(sql)?;
    // A request row that does not decode makes its run's row undecodable,
    // as a column of the row itself does (the re-check of #368 at
    // `4cf7ae16`): every caller then skips or ends such a run, and none
    // fails whole on it.
    rows.iter()
        .map(|row| {
            let sequence: i64 = row.try_get("sequence").map_err(bad)?;
            Ok(AlsoWaits {
                approval_id: row.try_get("approval_id").map_err(bad)?,
                sequence: u64::try_from(sequence)
                    .map_err(|_| StoreError::undecodable("a negative sequence"))?,
            })
        })
        .collect()
}

impl SqliteStore {
    /// [`SuspendedStore::claim_to_end`], and with `unless_live` also not a
    /// row whose run may still run. A `live_until_ms` that is not an
    /// integer says nothing of a run that may run, and is not live: the row
    /// it is on does not decode, and nothing else ends such a row (item 6
    /// of the architect's delta read of #466).
    async fn claim_to_end_where(
        &self,
        run_id: &str,
        claim: &Claim,
        unless_live: bool,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let claimed = sqlx::query(
            "UPDATE suspended SET taken = 1, claimer = ?2,
                 lease_until_ms = ?3 + ?4
             WHERE run_id = ?1 AND answer IS NULL
                 AND (taken = 0 OR lease_until_ms <= ?3
                      OR (claimer = ?6 AND lease_until_ms = ?7))
                 AND (?8 IS NULL OR (holder = ?8 AND holder_live_ms = live_until_ms AND live_until_ms = ?9))
                 AND (?5 = 0 OR typeof(live_until_ms) != 'integer'
                      OR live_until_ms <= ?3 OR ?8 IS NOT NULL)",
        )
        .bind(run_id)
        .bind(&claim.claimer)
        .bind(int(claim.now_ms))
        .bind(int(LEASE_GRACE_MS))
        .bind(i64::from(unless_live));
        let (claimer, lease, holder, live) = proven_params(&claim.proven);
        let claimed = claimed
            .bind(claimer)
            .bind(lease)
            .bind(holder)
            .bind(live)
            .execute(self.pool())
            .await
            .map_err(sql)?
            .rows_affected();
        Ok(claimed == 1)
    }

    /// `row`, its other requests read in.
    async fn with_also(&self, mut row: SuspendedRow) -> Result<SuspendedRow, StoreError> {
        row.also = also_of(self.pool(), &row.run_id).await?;
        Ok(row)
    }
}

#[async_trait]
impl SuspendedStore for SqliteStore {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        // The row and its other requests together, in place of the run's
        // earlier ones.
        let mut transaction = self.pool().begin().await.map_err(sql)?;
        if !put_row_on(&mut transaction, row).await? {
            // Ended here, not left to the drop: the write lock is let go
            // before this returns, as in `claim_suspended`.
            transaction.rollback().await.map_err(sql)?;
            return Ok(false);
        }
        transaction.commit().await.map_err(sql)?;
        Ok(true)
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        let row = sqlx::query(
            "SELECT run_id, user, approval_id, sequence, taken, sealed, answer, wall_ms,
                    claimer, lease_until_ms, live_until_ms, holder, holder_live_ms
             FROM suspended WHERE run_id = ?1",
        )
        .bind(run_id)
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        match row.as_ref().map(row_of).transpose()? {
            Some(row) => Ok(Some(self.with_also(row).await?)),
            None => Ok(None),
        }
    }

    async fn unclaimed(
        &self,
        now_ms: u64,
        after: &str,
        limit: u32,
    ) -> Result<Vec<SuspendedRow>, StoreError> {
        // Free as `take_suspended` finds a row free: not claimed, or past
        // its claim's lease, and with no answer.
        let rows = sqlx::query(
            "SELECT run_id, user, approval_id, sequence, taken, sealed, answer, wall_ms,
                    claimer, lease_until_ms, live_until_ms, holder, holder_live_ms
             FROM suspended
             WHERE answer IS NULL AND (taken = 0 OR lease_until_ms <= ?3) AND run_id > ?2
             ORDER BY run_id LIMIT ?1",
        )
        .bind(i64::from(limit))
        .bind(after)
        .bind(int(now_ms))
        .fetch_all(self.pool())
        .await
        .map_err(sql)?;
        let mut unclaimed = Vec::with_capacity(rows.len());
        for row in &rows {
            // A row that does not decode fails no sweep (N2 of the re-check
            // of #368): it is skipped, and said once.
            match row_of(row) {
                Ok(decoded) => match self.with_also(decoded).await {
                    Ok(decoded) => unclaimed.push(decoded),
                    // Its request list does not decode: skipped as well.
                    Err(error) if error.is_undecodable() => undecodable_once(&error),
                    Err(error) => return Err(error),
                },
                Err(error) => undecodable_once(&error),
            }
        }
        Ok(unclaimed)
    }

    async fn claim_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<(SuspendedRow, bool)>, StoreError> {
        let _turn = self.write_turn().await?;
        // One transaction that takes the write lock before it reads
        // (`BEGIN IMMEDIATE`): whether the row was taken, then the claim,
        // with no other writer between the two in any process (item 3 of
        // the architect's read of #396 at `e838de3c`). Only one claim finds
        // the row free, unclaimed or past its lease, and never one that
        // keeps its answer (M2 of the re-check of #368 at `4cf7ae16`; F1 of
        // the re-check of #291).
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let was_taken = sqlx::query_scalar::<_, i64>(
            "SELECT taken FROM suspended
             WHERE run_id = ?1 AND approval_id = ?2 AND answer IS NULL
                 AND (taken = 0 OR lease_until_ms <= ?3
                      OR (claimer = ?4 AND lease_until_ms = ?5))
                 AND (typeof(live_until_ms) != 'integer' OR live_until_ms <= ?3
                      OR (holder = ?6 AND holder_live_ms = live_until_ms AND live_until_ms = ?7)
                      OR live_until_ms = ?8)",
        )
        .bind(run_id)
        .bind(approval_id)
        .bind(int(claim.now_ms));
        let (claimer, lease, holder, live) = proven_params(&claim.proven);
        let was_taken = was_taken
            .bind(claimer)
            .bind(lease)
            .bind(holder)
            .bind(live)
            .bind(claim.own_live.map(int))
            .fetch_optional(&mut *transaction)
            .await
            .map_err(sql)?;
        let Some(was_taken) = was_taken else {
            // Ended at once, not left to the drop: the write lock is let go
            // here, before this returns (item 5 of the architect's read of
            // #396 at `0507dcb3`).
            transaction.rollback().await.map_err(sql)?;
            return Ok(None);
        };
        let row = sqlx::query(
            "UPDATE suspended SET taken = 1, claimer = ?3,
                 lease_until_ms = ?4 + wall_ms + ?5
             WHERE run_id = ?1 AND approval_id = ?2 AND answer IS NULL
                 AND (taken = 0 OR lease_until_ms <= ?4
                      OR (claimer = ?6 AND lease_until_ms = ?7))
                 AND (typeof(live_until_ms) != 'integer' OR live_until_ms <= ?4
                      OR (holder = ?8 AND holder_live_ms = live_until_ms AND live_until_ms = ?9)
                      OR live_until_ms = ?10)
             RETURNING run_id, user, approval_id, sequence, taken, sealed, answer, wall_ms,
                 claimer, lease_until_ms, live_until_ms, holder, holder_live_ms",
        )
        .bind(run_id)
        .bind(approval_id)
        .bind(&claim.claimer)
        .bind(int(claim.now_ms))
        .bind(int(LEASE_GRACE_MS));
        let (claimer, lease, holder, live) = proven_params(&claim.proven);
        let row = row
            .bind(claimer)
            .bind(lease)
            .bind(holder)
            .bind(live)
            .bind(claim.own_live.map(int))
            .fetch_optional(&mut *transaction)
            .await
            .map_err(sql)?;
        transaction.commit().await.map_err(sql)?;
        match row.as_ref().map(row_of).transpose()? {
            Some(row) => Ok(Some((self.with_also(row).await?, was_taken != 0))),
            None => Ok(None),
        }
    }

    async fn claim_to_end(&self, run_id: &str, claim: &Claim) -> Result<bool, StoreError> {
        self.claim_to_end_where(run_id, claim, false).await
    }

    async fn names_in_force(&self, id: &str, now_ms: u64) -> Result<bool, StoreError> {
        // A deadline that is not an integer is read as in force: the file
        // is kept.
        let named: i64 = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM suspended
                 WHERE answer IS NULL AND ((holder = ?1 AND holder_live_ms = live_until_ms
                        AND (typeof(live_until_ms) != 'integer' OR live_until_ms > ?2))
                    OR (claimer = ?1
                        AND (typeof(lease_until_ms) != 'integer' OR lease_until_ms > ?2))))",
        )
        .bind(id)
        .bind(int(now_ms))
        .fetch_one(self.pool())
        .await
        .map_err(sql)?;
        Ok(named != 0)
    }

    async fn claim_to_end_unless_live(
        &self,
        run_id: &str,
        claim: &Claim,
    ) -> Result<bool, StoreError> {
        self.claim_to_end_where(run_id, claim, true).await
    }

    async fn delete_suspended(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        // The write lock first, so the row's delete, which compares the
        // claim, and its other tables' are one step.
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let removed = sqlx::query(
            "DELETE FROM suspended
             WHERE run_id = ?1 AND taken = 1 AND claimer = ?2 AND lease_until_ms = ?3
               AND answer IS NULL",
        )
        .bind(run_id)
        .bind(&held.claimer)
        .bind(int(held.lease_until_ms))
        .execute(&mut *transaction)
        .await
        .map_err(sql)?
        .rows_affected();
        if removed == 0 {
            transaction.rollback().await.map_err(sql)?;
            return Ok(false);
        }
        for statement in [
            "DELETE FROM suspended_requests WHERE run_id = ?1",
            "DELETE FROM suspended_scripts WHERE run_id = ?1",
            "DELETE FROM suspended_refusals WHERE run_id = ?1",
        ] {
            sqlx::query(statement)
                .bind(run_id)
                .execute(&mut *transaction)
                .await
                .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(true)
    }

    async fn give_back(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let given = sqlx::query(GIVE_BACK)
            .bind(run_id)
            .bind(&held.claimer)
            .bind(int(held.lease_until_ms))
            .execute(self.pool())
            .await
            .map_err(sql)?
            .rows_affected()
            == 1;
        Ok(given)
    }

    async fn end_lease(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let ended = sqlx::query(END_LEASE)
            .bind(run_id)
            .bind(&held.claimer)
            .bind(int(held.lease_until_ms))
            .execute(self.pool())
            .await
            .map_err(sql)?
            .rows_affected()
            == 1;
        Ok(ended)
    }

    async fn widen_claim(
        &self,
        run_id: &str,
        held: &Held,
        wall_ms: u64,
        lease_until_ms: u64,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let widened = sqlx::query(WIDEN_CLAIM)
            .bind(run_id)
            .bind(&held.claimer)
            .bind(int(held.lease_until_ms))
            .bind(int(wall_ms))
            .bind(int(lease_until_ms))
            .execute(self.pool())
            .await
            .map_err(sql)?
            .rows_affected()
            == 1;
        Ok(widened)
    }

    async fn not_running(
        &self,
        run_id: &str,
        approval_id: &str,
        mark: &[u8],
    ) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        sqlx::query(
            "UPDATE suspended SET live_until_ms = 0
             WHERE run_id = ?1 AND approval_id = ?2 AND substr(sealed, 1, ?4) = ?3",
        )
        .bind(run_id)
        .bind(approval_id)
        .bind(mark)
        .bind(i64::try_from(MARK_BYTES).unwrap_or(i64::MAX))
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(())
    }

    async fn put_answer(
        &self,
        run_id: &str,
        sealed: &[u8],
        held: &Held,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let mut transaction = self.pool().begin().await.map_err(sql)?;
        let kept = sqlx::query(KEEP_UNDER_CLAIM)
            .bind(sealed)
            .bind(run_id)
            .bind(&held.claimer)
            .bind(int(held.lease_until_ms))
            .execute(&mut *transaction)
            .await
            .map_err(sql)?
            .rows_affected()
            == 1;
        if kept {
            sqlx::query("DELETE FROM suspended_refusals WHERE run_id = ?1")
                .bind(run_id)
                .execute(&mut *transaction)
                .await
                .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(kept)
    }

    async fn put_refusal(
        &self,
        run_id: &str,
        sealed: &[u8],
        until_ms: u64,
        held: &Held,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let mut transaction = self.pool().begin().await.map_err(sql)?;
        let kept = sqlx::query(KEEP_UNDER_CLAIM)
            .bind(sealed)
            .bind(run_id)
            .bind(&held.claimer)
            .bind(int(held.lease_until_ms))
            .execute(&mut *transaction)
            .await
            .map_err(sql)?
            .rows_affected()
            == 1;
        if kept {
            sqlx::query(
                "INSERT INTO suspended_refusals (run_id, until_ms) VALUES (?1, ?2)
                 ON CONFLICT (run_id) DO UPDATE SET until_ms = excluded.until_ms",
            )
            .bind(run_id)
            .bind(i64::try_from(until_ms).unwrap_or(i64::MAX))
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(kept)
    }

    async fn refusals_due(&self, now_ms: u64, limit: u32) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT run_id FROM suspended_refusals WHERE until_ms <= ?1
             ORDER BY until_ms, run_id LIMIT ?2",
        )
        .bind(i64::try_from(now_ms).unwrap_or(i64::MAX))
        .bind(i64::from(limit))
        .fetch_all(self.pool())
        .await
        .map_err(sql)
    }

    async fn set_refusal_end(&self, run_id: &str, until_ms: Option<u64>) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        let query = match until_ms {
            Some(until) => sqlx::query(
                "INSERT INTO suspended_refusals (run_id, until_ms) VALUES (?1, ?2)
                 ON CONFLICT (run_id) DO UPDATE SET until_ms = excluded.until_ms",
            )
            .bind(run_id)
            .bind(i64::try_from(until).unwrap_or(i64::MAX)),
            None => sqlx::query("DELETE FROM suspended_refusals WHERE run_id = ?1").bind(run_id),
        };
        query.execute(self.pool()).await.map_err(sql)?;
        Ok(())
    }

    async fn put_script(&self, script: &SuspendedScript) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        let mut connection = self.pool().acquire().await.map_err(sql)?;
        put_script_on(&mut connection, script).await
    }

    async fn store_waiting(
        &self,
        row: &SuspendedRow,
        script: Option<&SuspendedScript>,
        approvals: &[crate::approvals::ApprovalRow],
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        if !put_row_on(&mut transaction, row).await? {
            // Ended here, not left to the drop: the write lock is let go
            // before this returns, as in `claim_suspended`.
            transaction.rollback().await.map_err(sql)?;
            return Ok(false);
        }
        if let Some(script) = script {
            put_script_on(&mut transaction, script).await?;
        }
        for approval in approvals {
            crate::approvals::insert_approval_on(&mut transaction, approval).await?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(true)
    }

    async fn waiting_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT c.run_id FROM suspended_scripts AS c
             JOIN suspended AS s ON s.run_id = c.run_id
             WHERE c.user = ?1 AND c.conversation = ?2 AND c.script_mac = ?3
               AND s.user = ?1 AND s.answer IS NULL
             ORDER BY c.run_id LIMIT ?4",
        )
        .bind(user)
        .bind(conversation)
        .bind(script_mac)
        .bind(i64::from(MAX_JOIN_CANDIDATES))
        .fetch_all(self.pool())
        .await
        .map_err(sql)
    }

    async fn refused_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT c.run_id FROM suspended_scripts AS c
             JOIN suspended AS s ON s.run_id = c.run_id
             JOIN suspended_refusals AS r ON r.run_id = c.run_id
             WHERE c.user = ?1 AND c.conversation = ?2 AND c.script_mac = ?3
               AND s.user = ?1 AND s.answer IS NOT NULL
             ORDER BY c.run_id DESC LIMIT ?4",
        )
        .bind(user)
        .bind(conversation)
        .bind(script_mac)
        .bind(i64::from(MAX_JOIN_CANDIDATES))
        .fetch_all(self.pool())
        .await
        .map_err(sql)
    }

    async fn take_kept(&self, run_id: &str, answer: &[u8]) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let taken = sqlx::query("DELETE FROM suspended WHERE run_id = ?1 AND answer = ?2")
            .bind(run_id)
            .bind(answer)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?
            .rows_affected()
            == 1;
        if taken {
            for statement in [
                "DELETE FROM suspended_requests WHERE run_id = ?1",
                "DELETE FROM suspended_scripts WHERE run_id = ?1",
                "DELETE FROM suspended_refusals WHERE run_id = ?1",
            ] {
                sqlx::query(statement)
                    .bind(run_id)
                    .execute(&mut *transaction)
                    .await
                    .map_err(sql)?;
            }
        }
        transaction.commit().await.map_err(sql)?;
        Ok(taken)
    }

    async fn conversation_runs(
        &self,
        user: &str,
        conversation: &str,
        limit: u32,
    ) -> Result<Vec<ConversationRun>, StoreError> {
        const WAITING: &str = "SELECT c.run_id FROM suspended_scripts AS c
             JOIN suspended AS s ON s.run_id = c.run_id
             WHERE c.user = ?1 AND c.conversation = ?2 AND s.user = ?1 AND s.answer IS NULL
             ORDER BY c.run_id ASC LIMIT ?3";
        const FINISHED: &str = "SELECT c.run_id FROM suspended_scripts AS c
             JOIN suspended AS s ON s.run_id = c.run_id
             WHERE c.user = ?1 AND c.conversation = ?2 AND s.user = ?1
               AND s.answer IS NOT NULL
             ORDER BY c.run_id DESC LIMIT ?3";
        let mut listed = Vec::new();
        for finished in [false, true] {
            let left = u64::from(limit).saturating_sub(listed.len() as u64);
            if left == 0 {
                break;
            }
            let text = if finished { FINISHED } else { WAITING };
            let runs: Vec<String> = sqlx::query_scalar(text)
                .bind(user)
                .bind(conversation)
                .bind(i64::try_from(left).unwrap_or(i64::MAX))
                .fetch_all(self.pool())
                .await
                .map_err(sql)?;
            listed.extend(
                runs.into_iter()
                    .map(|run_id| ConversationRun { run_id, finished }),
            );
        }
        Ok(listed)
    }

    async fn put_join(&self, join: &SuspendedJoin) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        // At most `MAX_JOINS_SHOWN` rows a run, what `runs show` reads: past
        // them a join is counted on the run's last row (F7 of the review of
        // #368). `BEGIN IMMEDIATE`: the count and the write are one.
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let kept: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM suspended_joins WHERE run_id = ?1")
                .bind(&join.run_id)
                .fetch_one(&mut *transaction)
                .await
                .map_err(sql)?;
        if kept < i64::from(MAX_JOINS_SHOWN) {
            sqlx::query(
                "INSERT INTO suspended_joins (run_id, at_ms, conversation, count)
                 VALUES (?1, ?2, ?3, 1)",
            )
            .bind(&join.run_id)
            .bind(int(join.at_ms))
            .bind(&join.conversation)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        } else {
            sqlx::query(
                "UPDATE suspended_joins SET count = count + 1 WHERE rowid =
                     (SELECT MAX(rowid) FROM suspended_joins WHERE run_id = ?1)",
            )
            .bind(&join.run_id)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(())
    }

    async fn joins(&self, run_id: &str) -> Result<Vec<SuspendedJoin>, StoreError> {
        joins_in(self.pool(), run_id).await
    }
}

/// The joins of run `run_id` in `pool`, oldest first, at most
/// [`MAX_JOINS_SHOWN`] (#341): what `runs show` reads too.
pub(crate) async fn joins_in(
    pool: &sqlx::SqlitePool,
    run_id: &str,
) -> Result<Vec<SuspendedJoin>, StoreError> {
    let rows = sqlx::query(
        "SELECT run_id, at_ms, conversation, count FROM suspended_joins
         WHERE run_id = ?1 ORDER BY at_ms, rowid LIMIT ?2",
    )
    .bind(run_id)
    .bind(i64::from(MAX_JOINS_SHOWN))
    .fetch_all(pool)
    .await
    .map_err(sql)?;
    rows.iter()
        .map(|row| {
            Ok(SuspendedJoin {
                run_id: row.try_get("run_id").map_err(sql)?,
                at_ms: u64::try_from(row.try_get::<i64, _>("at_ms").map_err(sql)?).unwrap_or(0),
                conversation: row.try_get("conversation").map_err(sql)?,
                count: u64::try_from(row.try_get::<i64, _>("count").map_err(sql)?).unwrap_or(1),
            })
        })
        .collect()
}

/// Stores `row` and its other requests on `connection`, in place of the
/// run's earlier ones: inside the caller's transaction.
/// `false`, and nothing written, when the store may not hold it
/// ([`SuspendedStore::put_suspended`]).
async fn put_row_on(
    connection: &mut sqlx::SqliteConnection,
    row: &SuspendedRow,
) -> Result<bool, StoreError> {
    let query = if row.taken {
        // Again, under the storer's claim alone.
        sqlx::query(
            "UPDATE suspended SET
                 user = ?2, approval_id = ?3, sequence = ?4, taken = 0, sealed = ?5,
                 answer = NULL, wall_ms = ?6, claimer = NULL, lease_until_ms = 0,
                 live_until_ms = ?7, holder = ?10, holder_live_ms = ?7
             WHERE run_id = ?1 AND taken = 1 AND claimer = ?8 AND lease_until_ms = ?9
               AND answer IS NULL",
        )
    } else {
        // The run's first row.
        sqlx::query(
            "INSERT INTO suspended
                 (run_id, user, approval_id, sequence, taken, sealed, wall_ms, lease_until_ms,
                  live_until_ms, holder, holder_live_ms)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, 0, ?7, ?8, ?7)
             ON CONFLICT (run_id) DO NOTHING",
        )
    };
    let mut query = query
        .bind(&row.run_id)
        .bind(&row.user)
        .bind(&row.approval_id)
        .bind(sequence_of(row.sequence)?)
        .bind(&row.sealed)
        .bind(int(row.wall_ms))
        .bind(int(row.live_until_ms));
    if row.taken {
        let held = row.held();
        query = query.bind(held.claimer).bind(int(held.lease_until_ms));
    }
    // `?10` after the claim's two, `?8` with none.
    let stored = query
        .bind(&row.holder)
        .execute(&mut *connection)
        .await
        .map_err(sql)?
        .rows_affected();
    if stored == 0 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM suspended_requests WHERE run_id = ?1")
        .bind(&row.run_id)
        .execute(&mut *connection)
        .await
        .map_err(sql)?;
    for also in &row.also {
        sqlx::query(
            "INSERT INTO suspended_requests (run_id, approval_id, sequence)
                 VALUES (?1, ?2, ?3)",
        )
        .bind(&row.run_id)
        .bind(&also.approval_id)
        .bind(sequence_of(also.sequence)?)
        .execute(&mut *connection)
        .await
        .map_err(sql)?;
    }
    Ok(true)
}

/// Stores `script` on `connection`, in place of the run's earlier key.
async fn put_script_on(
    connection: &mut sqlx::SqliteConnection,
    script: &SuspendedScript,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO suspended_scripts (run_id, user, conversation, script_mac)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (run_id) DO UPDATE SET
             user = excluded.user, conversation = excluded.conversation,
             script_mac = excluded.script_mac",
    )
    .bind(&script.run_id)
    .bind(&script.user)
    .bind(&script.conversation)
    .bind(&script.script_mac)
    .execute(&mut *connection)
    .await
    .map_err(sql)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = *b"app-006-state-key-for-the-tests!";

    fn row(run_id: &str, approval_id: &str) -> SuspendedRow {
        SuspendedRow {
            run_id: run_id.to_owned(),
            user: "local".to_owned(),
            approval_id: approval_id.to_owned(),
            sequence: 2,
            taken: false,
            wall_ms: 1_000,
            claimer: None,
            lease_until_ms: 0,
            live_until_ms: 0,
            holder: None,
            sealed: vec![1, 2, 3],
            answer: None,
            also: Vec::new(),
        }
    }

    /// N1 of the re-check of #368: a waiting run, its other request, its
    /// script key and its requests are stored all or none. With each of
    /// the four tables refusing writes in turn (a trigger), the write fails
    /// and leaves no row in any of them; with none refusing, all are there.
    #[tokio::test]
    async fn app_006_a_waiting_run_is_stored_with_its_requests_all_or_none() {
        let approval = |id: &str| crate::approvals::ApprovalRow {
            approval_id: id.to_owned(),
            run_id: "run_1".to_owned(),
            user: "local".to_owned(),
            kind: "call".to_owned(),
            text: "a request".to_owned(),
            created_ms: 0,
            expires_at_ms: 10_000,
            items: Vec::new(),
            state: crate::approvals::ApprovalState::Pending,
            tokens: std::collections::BTreeMap::new(),
            approver: None,
            channel: None,
            decided_ms: None,
        };
        let mut waiting = row("run_1", "apr_1");
        waiting.also = vec![AlsoWaits {
            approval_id: "apr_2".to_owned(),
            sequence: 3,
        }];
        let script = SuspendedScript {
            run_id: "run_1".to_owned(),
            user: "local".to_owned(),
            conversation: "c1".to_owned(),
            script_mac: "m1".to_owned(),
        };
        let tables = [
            "suspended",
            "suspended_requests",
            "suspended_scripts",
            "approvals",
        ];
        let count = async |store: &SqliteStore| -> Vec<i64> {
            let mut counts = Vec::new();
            for table in tables {
                counts.push(
                    // The four table names above, never input.
                    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                        "SELECT COUNT(*) FROM {table}"
                    )))
                    .fetch_one(store.pool())
                    .await
                    .expect("count"),
                );
            }
            counts
        };
        for refused in tables {
            let dir = tempfile::tempdir().expect("dir");
            let store = SqliteStore::open(dir.path().join("journal.db"))
                .await
                .expect("store");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TRIGGER refuse BEFORE INSERT ON {refused} \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END"
            )))
            .execute(store.pool())
            .await
            .expect("trigger");
            let stored = store
                .store_waiting(
                    &waiting,
                    Some(&script),
                    &[approval("apr_1"), approval("apr_2")],
                )
                .await;
            assert!(stored.is_err(), "{refused}: stored");
            assert_eq!(count(&store).await, [0, 0, 0, 0], "{refused}: rows left");
        }
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        store
            .store_waiting(
                &waiting,
                Some(&script),
                &[approval("apr_1"), approval("apr_2")],
            )
            .await
            .expect("stored");
        assert_eq!(count(&store).await, [1, 1, 1, 2]);
    }

    /// A claim by `who` at `now_ms`.
    fn claim(who: &str, now_ms: u64) -> Claim {
        Claim {
            claimer: who.to_owned(),
            now_ms,
            ..Default::default()
        }
    }

    /// `row` as claimed by `who` at `now_ms`.
    /// Claims run `run_id`'s row to end it, by `srv_t` at 0: the claim its
    /// end is kept under (B of the architect's review of #396).
    async fn end_claim(store: &dyn SuspendedStore, run_id: &str) -> Held {
        assert!(
            store
                .claim_to_end(run_id, &claim("srv_t", 0))
                .await
                .expect("claim to end"),
            "{run_id} is not claimed"
        );
        Held {
            claimer: "srv_t".to_owned(),
            lease_until_ms: LEASE_GRACE_MS,
        }
    }

    fn claimed(row: SuspendedRow, who: &str, now_ms: u64) -> SuspendedRow {
        SuspendedRow {
            taken: true,
            claimer: Some(who.to_owned()),
            lease_until_ms: now_ms + row.wall_ms + LEASE_GRACE_MS,
            ..row
        }
    }

    #[test]
    fn app_006_a_sealed_state_opens_only_for_its_run_and_user() {
        let key = ResultKey::new(KEY);
        let sealed = key
            .seal_state("run_1", "local", b"STATE-CANARY")
            .expect("seals");
        assert!(!sealed.windows(12).any(|w| w == b"STATE-CANARY"));
        assert_eq!(
            key.open_state("run_1", "local", &sealed).expect("opens"),
            b"STATE-CANARY"
        );
        assert!(key.open_state("run_2", "local", &sealed).is_err());
        assert!(key.open_state("run_1", "other", &sealed).is_err());
        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(key.open_state("run_1", "local", &flipped).is_err());
        assert!(
            key.open_state("run_1", "local", &sealed[..sealed.len() - 1])
                .is_err()
        );
        // An answer is not a state, nor a state an answer.
        let answer = key
            .seal_answer("run_1", "local", b"STATE-CANARY")
            .expect("seals");
        assert!(key.open_state("run_1", "local", &answer).is_err());
        assert!(key.open_answer("run_1", "local", &sealed).is_err());
        assert_eq!(
            key.open_answer("run_1", "local", &answer).expect("opens"),
            b"STATE-CANARY"
        );
        // A call's result row of the same run does not open as a state.
        let result = key.seal("run_1", 0, b"STATE-CANARY").expect("seals");
        assert!(key.open_state("run_1", "local", &result).is_err());
        assert!(
            ResultKey::new([9; 32])
                .open_state("run_1", "local", &sealed)
                .is_err()
        );
    }

    async fn claims_once(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        assert_eq!(
            store.suspended("run_1").await.expect("peek"),
            Some(row("run_1", "apr_1"))
        );
        let at = |now_ms| claim("srv_a", now_ms);
        assert_eq!(
            store
                .take_suspended("run_1", "apr_9", &at(10))
                .await
                .expect("take"),
            None
        );
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &at(10))
                .await
                .expect("take"),
            Some(claimed(row("run_1", "apr_1"), "srv_a", 10))
        );
        // Under its lease, nobody claims it again.
        let lease = 10 + 1_000 + LEASE_GRACE_MS;
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &claim("srv_b", lease - 1))
                .await
                .expect("take"),
            None
        );
        assert!(
            store
                .suspended("run_1")
                .await
                .expect("peek")
                .expect("kept")
                .taken
        );
        // The run's next ask stores a new row, unclaimed, under the claim
        // its storer holds (#435, part 1).
        assert!(
            store
                .put_suspended(&claimed(row("run_1", "apr_2"), "srv_a", 10))
                .await
                .expect("put")
        );
        assert_eq!(
            store
                .take_suspended("run_1", "apr_2", &at(20))
                .await
                .expect("take"),
            Some(claimed(row("run_1", "apr_2"), "srv_a", 20))
        );
        assert_eq!(store.suspended("run_9").await.expect("peek"), None);
        assert_eq!(
            store
                .take_suspended("run_9", "apr_1", &at(20))
                .await
                .expect("take"),
            None
        );
        // Past its lease with no answer kept, the claimer stopped mid-way:
        // the run is claimed again, by one caller (A2 of the review of
        // #280).
        let lease = 20 + 1_000 + LEASE_GRACE_MS;
        assert_eq!(
            store
                .take_suspended("run_1", "apr_2", &claim("srv_b", lease))
                .await
                .expect("take"),
            Some(claimed(row("run_1", "apr_2"), "srv_b", lease))
        );
        assert_eq!(
            store
                .take_suspended("run_1", "apr_2", &claim("srv_c", lease))
                .await
                .expect("take"),
            None
        );
        // The run's answer stays with its row, for every later resume, and
        // no store of the run writes over it, not even its own claimer's
        // (#435, criterion 2). It is kept under the claim that took the
        // row (B of the architect's review of #396).
        let held = claimed(row("run_1", "apr_2"), "srv_b", lease).held();
        assert!(
            store
                .put_answer("run_1", b"ANSWER", &held)
                .await
                .expect("answer")
        );
        let kept = store.suspended("run_1").await.expect("peek").expect("kept");
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        for again in [
            row("run_1", "apr_3"),
            claimed(row("run_1", "apr_3"), "srv_b", lease),
        ] {
            assert!(!store.put_suspended(&again).await.expect("put"));
        }
        let kept = store.suspended("run_1").await.expect("peek").expect("kept");
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        assert_eq!(kept.approval_id, "apr_2");
        // A run with no row keeps none.
        assert!(
            !store
                .put_answer("run_9", b"ANSWER", &held)
                .await
                .expect("answer")
        );
        assert_eq!(store.suspended("run_9").await.expect("peek"), None);
    }

    /// F1 of the re-check of #291 at `fc0021d5`, and M2 of the re-check of
    /// #368 at `4cf7ae16`: a stored row with an
    /// answer is an ended run. `take_suspended` never claims it, whether it
    /// was never claimed or was claimed and its lease passed, and neither
    /// does `claim_to_end`; `unclaimed` does not list it. The row and its
    /// answer stay.
    async fn never_claims_an_answered_row(store: &dyn SuspendedStore) {
        let at = |now_ms| claim("srv_a", now_ms);
        // Claimed to end, its answer kept, its lease passed: an answer is
        // kept only under a claim (B of the architect's review of #396).
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        assert!(
            store
                .claim_to_end("run_1", &at(10))
                .await
                .expect("claim to end")
        );
        let held = Held {
            claimer: "srv_a".to_owned(),
            lease_until_ms: 10 + LEASE_GRACE_MS,
        };
        assert!(
            store
                .put_answer("run_1", b"ANSWER", &held)
                .await
                .expect("answer")
        );
        let after = 10 + LEASE_GRACE_MS + 1;
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &at(after))
                .await
                .expect("take"),
            None
        );
        assert!(
            !store
                .claim_to_end("run_1", &at(after))
                .await
                .expect("claim to end")
        );
        let kept = store.suspended("run_1").await.expect("peek").expect("kept");
        assert_eq!(kept.lease_until_ms, held.lease_until_ms);
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        // Claimed, its answer kept, its lease passed.
        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("put");
        let taken = store
            .take_suspended("run_2", "apr_2", &at(10))
            .await
            .expect("take")
            .expect("taken");
        assert!(
            store
                .put_answer("run_2", b"ANSWER", &taken.held())
                .await
                .expect("answer")
        );
        let past = claim("srv_b", 10 + 1_000 + LEASE_GRACE_MS + 1);
        assert_eq!(
            store
                .take_suspended("run_2", "apr_2", &past)
                .await
                .expect("take"),
            None
        );
        assert!(
            !store
                .claim_to_end("run_2", &past)
                .await
                .expect("claim to end")
        );
        let kept = store.suspended("run_2").await.expect("peek").expect("kept");
        assert_eq!(kept.claimer.as_deref(), Some("srv_a"));
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        // A sweep lists only the row with no answer, even with every
        // lease passed.
        store
            .put_suspended(&row("run_3", "apr_3"))
            .await
            .expect("put");
        let listed: Vec<String> = store
            .unclaimed(u64::MAX, "", 100)
            .await
            .expect("unclaimed")
            .into_iter()
            .map(|r| r.run_id)
            .collect();
        assert_eq!(listed, ["run_3"]);
    }

    /// Rule 3 of B of the architect's review of #396: a run's end is kept
    /// only under the claim that holds its row. A claimer whose lease
    /// passed and whose row another claim took keeps neither an answer nor
    /// a refusal, and the new claimer's end is kept; a claimer whose lease
    /// passed with nobody claiming after it still holds the row.
    async fn keeps_an_end_only_under_its_claim(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        let first = store
            .take_suspended("run_1", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take")
            .expect("taken")
            .held();
        let past = first.lease_until_ms;
        let second = store
            .take_suspended("run_1", "apr_1", &claim("srv_a", past))
            .await
            .expect("take")
            .expect("taken again")
            .held();
        assert_eq!(second.claimer, first.claimer, "one process, two claims");
        assert!(second.lease_until_ms > first.lease_until_ms);
        assert!(
            !store
                .put_answer("run_1", b"LATE", &first)
                .await
                .expect("answer")
        );
        assert!(
            !store
                .put_refusal("run_1", b"LATE", 1, &first)
                .await
                .expect("refusal")
        );
        let row_now = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(row_now.answer, None);
        assert!(
            store
                .refusals_due(u64::MAX, 10)
                .await
                .expect("due")
                .is_empty()
        );
        assert!(
            store
                .put_answer("run_1", b"DONE", &second)
                .await
                .expect("answer")
        );
        // Past its lease, with nobody claiming after it, a claim still
        // holds the row.
        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("put");
        let only = store
            .take_suspended("run_2", "apr_2", &claim("srv_b", 10))
            .await
            .expect("take")
            .expect("taken")
            .held();
        assert!(
            store
                .put_answer("run_2", b"DONE", &only)
                .await
                .expect("answer")
        );
        // A row nobody claimed keeps nothing.
        store
            .put_suspended(&row("run_3", "apr_3"))
            .await
            .expect("put");
        assert!(
            !store
                .put_answer("run_3", b"DONE", &only)
                .await
                .expect("answer")
        );
    }

    /// N4 of the architect's review of #396, and its review at `34b9457c`:
    /// `give_back` returns a row untaken only from the claim that holds it,
    /// while it keeps no answer. Given back, the row has no claimer and no
    /// lease, and the next claim takes it at once. Refused, and the row
    /// unchanged: from a claim another claim replaced, once an answer is
    /// kept, from a lease that is not the claim's, and on a row nobody
    /// claimed or that is gone.
    async fn gives_back_only_from_its_own_claim(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        let first = store
            .take_suspended("run_1", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take")
            .expect("taken")
            .held();
        assert!(store.give_back("run_1", &first).await.expect("give back"));
        let given = store.suspended("run_1").await.expect("peek").expect("row");
        assert!(!given.taken, "{given:?}");
        assert_eq!(given.claimer, None, "{given:?}");
        assert_eq!(given.lease_until_ms, 0, "{given:?}");
        // At once: no lease to wait out.
        let second = store
            .take_suspended("run_1", "apr_1", &claim("srv_b", 11))
            .await
            .expect("take")
            .expect("taken again at once")
            .held();
        // Another claim holds it now.
        assert!(!store.give_back("run_1", &first).await.expect("give back"));
        // Not the claim's lease.
        let other_lease = Held {
            claimer: second.claimer.clone(),
            lease_until_ms: second.lease_until_ms + 1,
        };
        assert!(
            !store
                .give_back("run_1", &other_lease)
                .await
                .expect("give back")
        );
        let held = store.suspended("run_1").await.expect("peek").expect("row");
        assert!(held.taken, "{held:?}");
        assert_eq!(held.held(), second, "{held:?}");
        // An answer kept under the claim: the row is not given back.
        assert!(
            store
                .put_answer("run_1", b"DONE", &second)
                .await
                .expect("answer")
        );
        assert!(!store.give_back("run_1", &second).await.expect("give back"));
        let kept = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(kept.answer.as_deref(), Some(b"DONE".as_slice()));
        assert!(kept.taken, "{kept:?}");
        // A row nobody claimed, and a row that is gone.
        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("put");
        assert!(!store.give_back("run_2", &first).await.expect("give back"));
        assert_eq!(
            store.suspended("run_2").await.expect("peek"),
            Some(row("run_2", "apr_2"))
        );
        assert!(!store.give_back("run_9", &first).await.expect("give back"));
    }

    /// `claim_suspended` reads whether the row was taken in the same step
    /// as its claim (item 3 of the architect's read of #396 at
    /// `e838de3c`): not for a row never claimed, nor for one given back
    /// untaken (`give_back`); claimed before for one whose claimer ended its
    /// lease (`end_lease`, the given-back pair) and for one whose lease
    /// passed. A claim refused reads nothing.
    async fn reads_a_claim_again_in_the_claim(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        let take = |who: &'static str, now_ms: u64| async move {
            store
                .claim_suspended("run_1", "apr_1", &claim(who, now_ms))
                .await
                .expect("claim")
        };
        let (first, again) = take("srv_a", 10).await.expect("claimed");
        assert!(!again, "a row never claimed reads as claimed before");
        // Held: refused.
        assert!(take("srv_b", 11).await.is_none());
        // Given back untaken: not claimed before.
        assert!(
            store
                .give_back("run_1", &first.held())
                .await
                .expect("give back")
        );
        let (second, again) = take("srv_b", 12).await.expect("claimed");
        assert!(!again, "a row given back untaken reads as claimed before");
        // Its lease ended by its claimer: claimed before.
        assert!(
            store
                .end_lease("run_1", &second.held())
                .await
                .expect("end lease")
        );
        let (third, again) = take("srv_c", 13).await.expect("claimed");
        assert!(again, "a row whose lease was ended reads as never claimed");
        // Past its lease: claimed before.
        let (_, again) = take("srv_d", third.lease_until_ms).await.expect("claimed");
        assert!(again, "a row past its lease reads as never claimed");
        // A row that is gone, and a claim for another request: refused.
        assert!(
            store
                .claim_suspended("run_9", "apr_1", &claim("srv_e", 0))
                .await
                .expect("claim")
                .is_none()
        );
        assert!(
            store
                .claim_suspended("run_1", "apr_2", &claim("srv_e", u64::MAX / 2))
                .await
                .expect("claim")
                .is_none()
        );
    }

    #[tokio::test]
    async fn app_006_i3_a_claim_reads_whether_it_claims_again_in_memory() {
        reads_a_claim_again_in_the_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_i3_a_claim_reads_whether_it_claims_again_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        reads_a_claim_again_in_the_claim(&store).await;
    }

    /// `end_lease` ends a claim at once only from the claim that holds the
    /// row, while it keeps no answer (finding 1 of the architect's read of
    /// #396 at `178378a6`; item 5 of the read at `e838de3c`). Ended, the row
    /// stays taken by the same claimer with a lease of 0, the given-back
    /// pair, and the next claim takes it at once. Refused, and the row
    /// unchanged: from a claim another claim replaced, from a lease that is
    /// not the claim's, once an answer is kept, and on a row nobody claimed
    /// or that is gone.
    async fn ends_a_lease_only_from_its_own_claim(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        let first = store
            .take_suspended("run_1", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take")
            .expect("taken")
            .held();
        assert!(store.end_lease("run_1", &first).await.expect("end lease"));
        let ended = store.suspended("run_1").await.expect("peek").expect("row");
        assert!(ended.taken, "{ended:?}");
        assert_eq!(ended.claimer.as_deref(), Some("srv_a"), "{ended:?}");
        assert_eq!(ended.lease_until_ms, 0, "{ended:?}");
        // At once: no lease to wait out.
        let second = store
            .take_suspended("run_1", "apr_1", &claim("srv_b", 11))
            .await
            .expect("take")
            .expect("taken again at once")
            .held();
        // Another claim holds it now.
        assert!(!store.end_lease("run_1", &first).await.expect("end lease"));
        // Not the claim's lease.
        let other_lease = Held {
            claimer: second.claimer.clone(),
            lease_until_ms: second.lease_until_ms + 1,
        };
        assert!(
            !store
                .end_lease("run_1", &other_lease)
                .await
                .expect("end lease")
        );
        let held = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(held.held(), second, "{held:?}");
        // An answer kept under the claim: the claim is not ended.
        assert!(
            store
                .put_answer("run_1", b"DONE", &second)
                .await
                .expect("answer")
        );
        assert!(!store.end_lease("run_1", &second).await.expect("end lease"));
        let kept = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(kept.answer.as_deref(), Some(b"DONE".as_slice()));
        assert_eq!(kept.held(), second, "{kept:?}");
        // A row nobody claimed, and a row that is gone.
        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("put");
        assert!(!store.end_lease("run_2", &first).await.expect("end lease"));
        assert_eq!(
            store.suspended("run_2").await.expect("peek"),
            Some(row("run_2", "apr_2"))
        );
        assert!(!store.end_lease("run_9", &first).await.expect("end lease"));
    }

    #[tokio::test]
    async fn app_006_f1_a_claim_is_ended_at_once_only_from_its_own_claim_in_memory() {
        ends_a_lease_only_from_its_own_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_f1_a_claim_is_ended_at_once_only_from_its_own_claim_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        ends_a_lease_only_from_its_own_claim(&store).await;
    }

    /// `widen_claim` sets the row's `wall_ms` and the claim's lease only from
    /// the claim that holds the row, while it keeps no answer (finding 4 of
    /// the architect's read of #396 at `178378a6`; item 5 of the read at
    /// `e838de3c`). Widened, both are set, and the claim as it was before
    /// widens nothing again. Refused, and the row unchanged: from a claim
    /// another claim replaced, from a lease that is not the claim's, once an
    /// answer is kept, and on a row nobody claimed or that is gone.
    async fn widens_a_claim_only_from_its_own_claim(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        let first = store
            .take_suspended("run_1", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take")
            .expect("taken")
            .held();
        assert_eq!(first.lease_until_ms, 10 + 1_000 + LEASE_GRACE_MS);
        let widened_lease = first.lease_until_ms + 60_000;
        assert!(
            store
                .widen_claim("run_1", &first, 61_000, widened_lease)
                .await
                .expect("widen")
        );
        let widened = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(widened.wall_ms, 61_000, "{widened:?}");
        assert_eq!(widened.lease_until_ms, widened_lease, "{widened:?}");
        assert_eq!(widened.claimer.as_deref(), Some("srv_a"), "{widened:?}");
        // The claim as it was before: its lease is not the row's any more.
        assert!(
            !store
                .widen_claim("run_1", &first, 121_000, widened_lease + 60_000)
                .await
                .expect("widen")
        );
        let now_held = widened.held();
        // Past the widened lease another claim takes the row.
        let second = store
            .take_suspended("run_1", "apr_1", &claim("srv_b", widened_lease))
            .await
            .expect("take")
            .expect("taken past the lease")
            .held();
        assert!(
            !store
                .widen_claim("run_1", &now_held, 121_000, second.lease_until_ms + 60_000)
                .await
                .expect("widen")
        );
        // Not the claim's lease.
        let other_lease = Held {
            claimer: second.claimer.clone(),
            lease_until_ms: second.lease_until_ms + 1,
        };
        assert!(
            !store
                .widen_claim(
                    "run_1",
                    &other_lease,
                    121_000,
                    second.lease_until_ms + 60_000
                )
                .await
                .expect("widen")
        );
        let held = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(held.held(), second, "{held:?}");
        assert_eq!(held.wall_ms, 61_000, "{held:?}");
        // An answer kept under the claim: nothing is widened.
        assert!(
            store
                .put_answer("run_1", b"DONE", &second)
                .await
                .expect("answer")
        );
        assert!(
            !store
                .widen_claim("run_1", &second, 121_000, second.lease_until_ms + 60_000)
                .await
                .expect("widen")
        );
        let kept = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(kept.held(), second, "{kept:?}");
        assert_eq!(kept.wall_ms, 61_000, "{kept:?}");
        // A row nobody claimed, and a row that is gone.
        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("put");
        assert!(
            !store
                .widen_claim("run_2", &first, 61_000, widened_lease)
                .await
                .expect("widen")
        );
        assert_eq!(
            store.suspended("run_2").await.expect("peek"),
            Some(row("run_2", "apr_2"))
        );
        assert!(
            !store
                .widen_claim("run_9", &first, 61_000, widened_lease)
                .await
                .expect("widen")
        );
    }

    #[tokio::test]
    async fn app_006_f4_a_claim_is_widened_only_from_its_own_claim_in_memory() {
        widens_a_claim_only_from_its_own_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_f4_a_claim_is_widened_only_from_its_own_claim_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        widens_a_claim_only_from_its_own_claim(&store).await;
    }

    #[tokio::test]
    async fn app_002_n4_a_row_is_given_back_only_from_its_own_claim_in_memory() {
        gives_back_only_from_its_own_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_002_n4_a_row_is_given_back_only_from_its_own_claim_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        gives_back_only_from_its_own_claim(&store).await;
    }

    #[tokio::test]
    async fn app_002_b_an_end_is_kept_only_under_its_claim_in_memory() {
        keeps_an_end_only_under_its_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_002_b_an_end_is_kept_only_under_its_claim_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        keeps_an_end_only_under_its_claim(&store).await;
    }

    #[tokio::test]
    async fn app_006_a_row_with_an_answer_is_never_claimed_in_memory() {
        never_claims_an_answered_row(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_row_with_an_answer_is_never_claimed_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        never_claims_an_answered_row(&store).await;
    }

    /// #589, point 1 of the architect's amendments: a claim past a hold in
    /// force takes the row only while the row still holds the hold proved
    /// gone, as read: its claimer and lease, or its holder and
    /// `live_until_ms`, compared in the claim's own statement, in
    /// `claim_suspended`, `claim_to_end` and `claim_to_end_unless_live`. A
    /// row with an answer holds nothing for the sweep of lock files.
    async fn takes_a_proven_hold_only_as_read(store: &dyn SuspendedStore) {
        let gone = |claim: Option<(&str, u64)>, holder: Option<(&str, u64)>| Proven {
            claim: claim.map(|(claimer, lease_until_ms)| Held {
                claimer: claimer.to_owned(),
                lease_until_ms,
            }),
            holder: holder.map(|(holder, live)| (holder.to_owned(), live)),
        };
        let proving = |who: &str, now_ms: u64, proven: Proven| Claim {
            claimer: who.to_owned(),
            now_ms,
            proven,
            own_live: None,
        };
        let live = SuspendedRow {
            holder: Some("srv_h".to_owned()),
            live_until_ms: 50_000,
            ..row("run_1", "apr_1")
        };
        store.put_suspended(&live).await.expect("put");
        assert!(store.names_in_force("srv_h", 10).await.expect("named"));
        assert!(!store.names_in_force("srv_h", 50_000).await.expect("named"));
        let lease_a = 10 + 1_000 + LEASE_GRACE_MS;
        // A's own claim proves the holder gone: the statement takes a row
        // whose live hold is in force only so (8117966185, point 3).
        let taken = store
            .take_suspended(
                "run_1",
                "apr_1",
                &proving("srv_a", 10, gone(None, Some(("srv_h", 50_000)))),
            )
            .await
            .expect("take");
        assert_eq!(taken.map(|row| row.lease_until_ms), Some(lease_a));
        assert!(store.names_in_force("srv_a", 20).await.expect("named"));
        // Under A's lease: no proof, another claimer's, another lease.
        for proven in [
            Proven::default(),
            gone(Some(("srv_x", lease_a)), None),
            gone(Some(("srv_a", lease_a + 1)), None),
        ] {
            let claimed = store
                .take_suspended("run_1", "apr_1", &proving("srv_b", 20, proven.clone()))
                .await
                .expect("take");
            assert_eq!(claimed, None, "{proven:?}");
        }
        // A's claim proved gone, as read: B takes it.
        let claimed = store
            .take_suspended(
                "run_1",
                "apr_1",
                // Both holds in force, each proved gone (8117966185, 3).
                &proving(
                    "srv_b",
                    20,
                    gone(Some(("srv_a", lease_a)), Some(("srv_h", 50_000))),
                ),
            )
            .await
            .expect("take");
        assert_eq!(
            claimed.map(|row| row.claimer),
            Some(Some("srv_b".to_owned()))
        );
        // The same proof once more finds B's claim: not taken.
        let lease_b = 20 + 1_000 + LEASE_GRACE_MS;
        let stale = store
            .take_suspended(
                "run_1",
                "apr_1",
                &proving("srv_c", 30, gone(Some(("srv_a", lease_a)), None)),
            )
            .await
            .expect("take");
        assert_eq!(stale, None);
        // A holder proved gone with a `live_until_ms` the row no longer
        // holds is no proof; as read, it is.
        let other_live = gone(Some(("srv_b", lease_b)), Some(("srv_h", 49_999)));
        let claimed = store
            .take_suspended("run_1", "apr_1", &proving("srv_d", 40, other_live))
            .await
            .expect("take");
        assert_eq!(claimed, None);
        let as_read = gone(Some(("srv_b", lease_b)), Some(("srv_h", 50_000)));
        let claimed = store
            .take_suspended("run_1", "apr_1", &proving("srv_d", 40, as_read))
            .await
            .expect("take");
        assert!(claimed.is_some());
        // A row with an answer holds nothing.
        let held_d = Held {
            claimer: "srv_d".to_owned(),
            lease_until_ms: 40 + 1_000 + LEASE_GRACE_MS,
        };
        assert!(store.names_in_force("srv_d", 50).await.expect("named"));
        assert!(
            store
                .put_answer("run_1", &[9], &held_d)
                .await
                .expect("answer")
        );
        assert!(!store.names_in_force("srv_d", 50).await.expect("named"));
        assert!(!store.names_in_force("srv_h", 50).await.expect("named"));

        // `claim_to_end_unless_live`: a live row of a holder proved gone,
        // as read.
        store
            .put_suspended(&SuspendedRow {
                run_id: "run_2".to_owned(),
                ..live.clone()
            })
            .await
            .expect("put");
        let unless_live = |who: &str, now_ms: u64, proven: Proven| {
            let claim = proving(who, now_ms, proven);
            async move { store.claim_to_end_unless_live("run_2", &claim).await }
        };
        assert!(
            !unless_live("srv_e", 10, Proven::default())
                .await
                .expect("end")
        );
        assert!(
            !unless_live("srv_e", 10, gone(None, Some(("srv_h", 49_999))))
                .await
                .expect("end")
        );
        assert!(
            unless_live("srv_e", 10, gone(None, Some(("srv_h", 50_000))))
                .await
                .expect("end")
        );
        // E's claim holds; the holder's proof alone does not free it.
        assert!(
            !unless_live("srv_f", 20, gone(None, Some(("srv_h", 50_000))))
                .await
                .expect("end")
        );

        // `claim_to_end`: a claim proved gone, as read.
        store
            .put_suspended(&row("run_3", "apr_1"))
            .await
            .expect("put");
        store
            .take_suspended("run_3", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take");
        assert!(
            !store
                .claim_to_end("run_3", &claim("srv_b", 20))
                .await
                .expect("end")
        );
        assert!(
            store
                .claim_to_end(
                    "run_3",
                    &proving("srv_b", 20, gone(Some(("srv_a", lease_a)), None))
                )
                .await
                .expect("end")
        );
    }

    /// Finding 3 of the reviewer's read 8116573322, ruled in 8116620532: a
    /// `holder` counts only together with the `live_until_ms` it was written
    /// for. A row whose deadline a writer set without writing `holder` (an
    /// older `serve` on the same store, storing the run again) names no
    /// holder, so a proof of the holder it still shows claims nothing.
    async fn a_stale_holder_is_not_claimed_by_proof(store: &dyn SuspendedStore) {
        let claim = Claim {
            claimer: "srv_b".to_owned(),
            now_ms: 10,
            proven: Proven {
                claim: None,
                holder: Some(("srv_h".to_owned(), 60_000)),
            },
            own_live: None,
        };
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &claim)
                .await
                .expect("take"),
            None,
            "a holder beside a deadline it was not written for proved the hold gone"
        );
    }

    #[tokio::test]
    async fn app_006_589_a_stale_holder_is_not_claimed_by_proof_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        store
            .put_suspended(&SuspendedRow {
                holder: Some("srv_h".to_owned()),
                live_until_ms: 50_000,
                ..row("run_1", "apr_1")
            })
            .await
            .expect("put");
        // As `main`'s `put_row_on` stores a run again: it sets
        // `live_until_ms` and names no `holder`.
        sqlx::query("UPDATE suspended SET live_until_ms = ?2 WHERE run_id = ?1")
            .bind("run_1")
            .bind(60_000_i64)
            .execute(store.pool())
            .await
            .expect("an older writer's update");
        a_stale_holder_is_not_claimed_by_proof(&store).await;
    }

    /// #589, point 3 of the architect's read 8117966185: the claim's own
    /// statement holds what was read. An untaken row whose `live_until_ms`
    /// is ahead is taken by no claim that neither proves its holder gone
    /// nor is the live run's own, and stays as it was; once the hold has
    /// passed, any claim takes it.
    async fn takes_a_live_hold_only_past_its_bound(store: &dyn SuspendedStore) {
        let live_row = SuspendedRow {
            holder: Some("srv_h".to_owned()),
            live_until_ms: 50_000,
            ..row("run_1", "apr_1")
        };
        store.put_suspended(&live_row).await.expect("put");
        let before = store.suspended("run_1").await.expect("peek");
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &claim("srv_b", 10))
                .await
                .expect("take"),
            None,
            "a live hold was taken with no proof"
        );
        assert_eq!(store.suspended("run_1").await.expect("peek"), before);
        // The live run's own claim carries the deadline it stored the row
        // with; with another, it is not its own.
        let own = |live| Claim {
            claimer: "srv_h".to_owned(),
            now_ms: 10,
            own_live: Some(live),
            ..Default::default()
        };
        for (run_id, live, takes) in [("run_2", 50_000, true), ("run_3", 49_999, false)] {
            store
                .put_suspended(&SuspendedRow {
                    run_id: run_id.to_owned(),
                    ..live_row.clone()
                })
                .await
                .expect("put");
            let taken = store
                .take_suspended(run_id, "apr_1", &own(live))
                .await
                .expect("take");
            assert_eq!(taken.is_some(), takes, "{run_id}");
        }
        assert!(
            store
                .take_suspended("run_1", "apr_1", &claim("srv_b", 50_000))
                .await
                .expect("take")
                .is_some(),
            "not taken once its hold passed"
        );
    }

    #[tokio::test]
    async fn app_006_589_a_live_hold_is_taken_only_past_its_bound_in_memory() {
        takes_a_live_hold_only_past_its_bound(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_589_a_live_hold_is_taken_only_past_its_bound_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        takes_a_live_hold_only_past_its_bound(&store).await;
    }

    #[tokio::test]
    async fn app_006_589_a_proven_hold_is_taken_only_as_read_in_memory() {
        takes_a_proven_hold_only_as_read(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_589_a_proven_hold_is_taken_only_as_read_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        takes_a_proven_hold_only_as_read(&store).await;
    }

    #[tokio::test]
    async fn app_006_a_suspended_run_is_claimed_once_in_memory() {
        claims_once(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_suspended_run_is_claimed_once_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        claims_once(&store).await;
    }

    /// `run_id`'s script key, of user `local`.
    fn script(run_id: &str, conversation: &str, script_mac: &str) -> SuspendedScript {
        SuspendedScript {
            run_id: run_id.to_owned(),
            user: "local".to_owned(),
            conversation: conversation.to_owned(),
            script_mac: script_mac.to_owned(),
        }
    }

    /// #341: a waiting run is found by its user, conversation and script
    /// MAC, never once its answer is kept or it was removed; a
    /// conversation's runs list the waiting ones oldest first, then the
    /// finished ones newest first; joins are kept, oldest first, and
    /// outlive the row.
    async fn finds_scripts(store: &dyn SuspendedStore) {
        for (run_id, conversation, mac) in [
            ("run_1", "c1", "m1"),
            ("run_2", "c1", "m1"),
            ("run_3", "c1", "m2"),
            ("run_4", "c2", "m1"),
            ("run_5", "c1", "m1"),
            ("run_6", "c1", "m3"),
        ] {
            store
                .put_suspended(&row(run_id, &format!("apr_{run_id}")))
                .await
                .expect("put");
            store
                .put_script(&script(run_id, conversation, mac))
                .await
                .expect("script");
        }
        let mut other = row("run_7", "apr_7");
        other.user = "someone".to_owned();
        store.put_suspended(&other).await.expect("put");
        let mut theirs = script("run_7", "c1", "m1");
        theirs.user = "someone".to_owned();
        store.put_script(&theirs).await.expect("script");
        for run_id in ["run_5", "run_6"] {
            let held = end_claim(store, run_id).await;
            assert!(
                store
                    .put_answer(run_id, b"kept", &held)
                    .await
                    .expect("answer")
            );
        }

        let found = store
            .waiting_scripts("local", "c1", "m1")
            .await
            .expect("read");
        assert_eq!(found, ["run_1", "run_2"]);
        assert!(
            store
                .waiting_scripts("local", "c3", "m1")
                .await
                .expect("read")
                .is_empty()
        );

        let listed = store
            .conversation_runs("local", "c1", 16)
            .await
            .expect("list");
        let listed: Vec<(&str, bool)> = listed
            .iter()
            .map(|run| (run.run_id.as_str(), run.finished))
            .collect();
        assert_eq!(
            listed,
            [
                ("run_1", false),
                ("run_2", false),
                ("run_3", false),
                ("run_6", true),
                ("run_5", true)
            ]
        );
        let two = store
            .conversation_runs("local", "c1", 2)
            .await
            .expect("list");
        assert_eq!(two.len(), 2);

        let held = end_claim(store, "run_1").await;
        let removed = store.delete_suspended("run_1", &held).await;
        assert!(removed.expect("delete"), "the row stayed");
        let found = store
            .waiting_scripts("local", "c1", "m1")
            .await
            .expect("read");
        assert_eq!(found, ["run_2"]);

        for (at_ms, conversation) in [(20, "c1"), (10, "c9")] {
            store
                .put_join(&SuspendedJoin {
                    run_id: "run_1".to_owned(),
                    at_ms,
                    conversation: conversation.to_owned(),
                    count: 1,
                })
                .await
                .expect("join");
        }
        let joins = store.joins("run_1").await.expect("joins");
        let joins: Vec<(u64, &str)> = joins
            .iter()
            .map(|join| (join.at_ms, join.conversation.as_str()))
            .collect();
        assert_eq!(joins, [(10, "c9"), (20, "c1")]);
        assert!(store.joins("run_2").await.expect("joins").is_empty());
    }

    /// F7 of the review of #368: a run keeps at most `MAX_JOINS_SHOWN`
    /// rows; each join past them adds 1 to its last row's count, oldest
    /// rows first and unchanged.
    async fn counts_joins_past_the_bound(store: &dyn SuspendedStore) {
        let shown = u64::from(MAX_JOINS_SHOWN);
        for at_ms in 0..shown + 2 {
            store
                .put_join(&SuspendedJoin {
                    run_id: "run_1".to_owned(),
                    at_ms,
                    conversation: "c1".to_owned(),
                    count: 1,
                })
                .await
                .expect("join");
        }
        let joins = store.joins("run_1").await.expect("joins");
        assert_eq!(joins.len() as u64, shown);
        assert!(joins[..joins.len() - 1].iter().all(|join| join.count == 1));
        let last = joins.last().expect("a last row");
        assert_eq!((last.at_ms, last.count), (shown - 1, 3));
    }

    #[tokio::test]
    async fn app_006_joins_past_the_bound_are_counted_in_memory() {
        counts_joins_past_the_bound(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_joins_past_the_bound_are_counted_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        counts_joins_past_the_bound(&store).await;
    }

    #[tokio::test]
    async fn app_006_a_waiting_run_is_found_by_its_script_in_memory() {
        finds_scripts(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_waiting_run_is_found_by_its_script_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        finds_scripts(&store).await;
    }

    /// Q4 on #280: `doctor` counts the runs a `resume_run` could still
    /// continue, read-only: stored and not claimed.
    #[tokio::test]
    async fn app_006_a_reader_counts_the_runs_still_suspended() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        let reader = crate::JournalReader::open(&path).await.expect("reader");
        assert_eq!(reader.suspended_runs(0).await.expect("count"), 0);
        for run_id in ["run_1", "run_2", "run_3"] {
            store
                .put_suspended(&row(run_id, "apr_1"))
                .await
                .expect("put");
        }
        let taken = store
            .take_suspended("run_2", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take")
            .expect("taken");
        assert_eq!(reader.suspended_runs(0).await.expect("count"), 2);
        // A2 of the review of #280: a claim past its lease with no answer is
        // an interrupted run, which `resume_run` continues.
        let lease = 10 + 1_000 + LEASE_GRACE_MS;
        assert_eq!(reader.interrupted_runs(lease - 1).await.expect("count"), 0);
        assert_eq!(reader.interrupted_runs(lease).await.expect("count"), 1);
        assert!(
            store
                .put_answer("run_2", b"ANSWER", &taken.held())
                .await
                .expect("answer")
        );
        assert_eq!(reader.interrupted_runs(lease).await.expect("count"), 0);
    }

    /// #390, the architect's ruling on #396: `doctor` in passthrough counts
    /// only script runs. A run whose `run_started` names mode `direct` or
    /// `passthrough` is a one-call run and is left out; a script run, and a
    /// run whose start the journal does not hold, are counted. In a store
    /// with `suspended_requests` and in one from before it.
    #[tokio::test]
    async fn app_002_a_reader_counts_script_runs_apart_from_one_call_runs() {
        for several in [true, false] {
            let dir = tempfile::tempdir().expect("dir");
            let path = dir.path().join("journal.db");
            let store = SqliteStore::open(&path).await.expect("store");
            for run_id in ["run_code", "run_direct", "run_passthrough", "run_unknown"] {
                store
                    .put_suspended(&row(run_id, "apr_1"))
                    .await
                    .expect("put");
            }
            let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&path);
            let pool = sqlx::SqlitePool::connect_with(options).await.expect("db");
            for (run_id, mode) in [
                ("run_code", "code"),
                ("run_direct", "direct"),
                ("run_passthrough", "passthrough"),
            ] {
                sqlx::query(
                    "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
                     VALUES (?1, 0, 'run_started', ?2, NULL, 'h')",
                )
                .bind(run_id)
                .bind(format!("{{\"mode\":\"{mode}\",\"at_ms\":1000}}"))
                .execute(&pool)
                .await
                .expect("started");
            }
            if !several {
                sqlx::query("DROP TABLE suspended_requests")
                    .execute(&pool)
                    .await
                    .expect("drop");
            }
            pool.close().await;
            let reader = crate::JournalReader::open(&path).await.expect("reader");
            assert_eq!(
                reader.suspended_runs(0).await.expect("count"),
                4,
                "{several}"
            );
            assert_eq!(
                reader.suspended_script_runs(0).await.expect("count"),
                2,
                "{several}"
            );
        }
    }

    /// A journal written before the store of suspended runs has no such
    /// table, and so no suspended run.
    #[tokio::test]
    async fn app_006_a_journal_without_the_table_has_no_suspended_runs() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("old.db");
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let pool = sqlx::SqlitePool::connect_with(options).await.expect("db");
        sqlx::query("CREATE TABLE journal_entries (run_id TEXT)")
            .execute(&pool)
            .await
            .expect("table");
        pool.close().await;
        // Private, as every store file must be (#299, ruling B).
        #[cfg(unix)]
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("chmod");
        let reader = crate::JournalReader::open(&path).await.expect("reader");
        assert_eq!(reader.suspended_runs(0).await.expect("count"), 0);
    }

    /// S1 of the tester's read of #368: a kept refusal's end is kept in
    /// clear with it, for the sweep, and goes with its row or its answer.
    async fn keeps_refusal_ends(store: &dyn SuspendedStore) {
        // Each kept under the claim that took its row (B of the
        // architect's review of #396).
        let mut held = std::collections::BTreeMap::new();
        for run_id in ["run_1", "run_2", "run_3", "run_4"] {
            store
                .put_suspended(&row(run_id, "apr_1"))
                .await
                .expect("row");
            held.insert(run_id, end_claim(store, run_id).await);
        }
        for (run_id, until) in [
            ("run_1", 300),
            ("run_2", 100),
            ("run_3", 200),
            ("run_4", 900),
        ] {
            assert!(
                store
                    .put_refusal(run_id, b"no", until, &held[run_id])
                    .await
                    .expect("refusal")
            );
        }
        // A run with no row keeps neither.
        assert!(
            !store
                .put_refusal("run_none", b"no", 1, &held["run_1"])
                .await
                .expect("refusal")
        );
        assert_eq!(
            store
                .suspended("run_1")
                .await
                .expect("read")
                .expect("row")
                .answer,
            Some(b"no".to_vec())
        );
        // Due by their end, earliest first, at most `limit`.
        assert_eq!(
            store.refusals_due(300, 10).await.expect("due"),
            ["run_2", "run_3", "run_1"]
        );
        assert_eq!(
            store.refusals_due(300, 2).await.expect("due"),
            ["run_2", "run_3"]
        );
        assert!(store.refusals_due(99, 10).await.expect("due").is_empty());
        // A final answer, a removal and a take each drop the end.
        assert!(
            store
                .put_answer("run_2", b"done", &held["run_2"])
                .await
                .expect("answer")
        );
        assert!(store.take_kept("run_3", b"no").await.expect("take"));
        assert!(store.take_kept("run_1", b"no").await.expect("take"));
        assert_eq!(
            store.refusals_due(u64::MAX, 10).await.expect("due"),
            ["run_4"]
        );
        // Set and removed by the sweep.
        store.set_refusal_end("run_4", Some(50)).await.expect("set");
        assert_eq!(store.refusals_due(50, 10).await.expect("due"), ["run_4"]);
        store.set_refusal_end("run_4", None).await.expect("set");
        assert!(
            store
                .refusals_due(u64::MAX, 10)
                .await
                .expect("due")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn app_006_a_kept_refusals_end_is_kept_in_clear_for_the_sweep() {
        keeps_refusal_ends(&MemoryStore::new()).await;
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        keeps_refusal_ends(&store).await;
    }

    /// The re-check of #368 at `4cf7ae16`, should-fix 1: a run whose request
    /// list does not decode (a sequence that is not a number, or one below
    /// zero) is undecodable, as a row whose own column does not decode is;
    /// `unclaimed` skips it and reads the others.
    #[tokio::test]
    async fn app_006_a_run_whose_requests_do_not_decode_is_skipped() {
        for sequence in ["'not a number'", "-1"] {
            let dir = tempfile::tempdir().expect("dir");
            let store = SqliteStore::open(dir.path().join("journal.db"))
                .await
                .expect("store");
            store
                .put_suspended(&row("run_1", "apr_1"))
                .await
                .expect("row");
            store
                .put_suspended(&row("run_2", "apr_2"))
                .await
                .expect("row");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO suspended_requests (run_id, approval_id, sequence) \
                 VALUES ('run_1', 'apr_x', {sequence})"
            )))
            .execute(store.pool())
            .await
            .expect("insert");
            let error = store.suspended("run_1").await.expect_err("does not decode");
            assert!(error.is_undecodable(), "{sequence}: {error}");
            let unclaimed = store
                .unclaimed(0, "", 10)
                .await
                .expect("the others are read");
            let ids: Vec<&str> = unclaimed.iter().map(|row| row.run_id.as_str()).collect();
            assert_eq!(ids, ["run_2"], "{sequence}");
        }
    }

    /// The re-check of #368 at `e6b6100f`: `claim_to_end` holds a lease of
    /// [`LEASE_GRACE_MS`] from the claim's time in every store, whatever
    /// the run's wall-time limit (`row` has 1,000 ms).
    async fn ends_under_the_grace(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("row");
        let claim = Claim {
            claimer: "here".to_owned(),
            now_ms: 5_000,
            ..Default::default()
        };
        assert!(store.claim_to_end("run_1", &claim).await.expect("claim"));
        let claimed = store.suspended("run_1").await.expect("read").expect("row");
        assert_eq!(claimed.lease_until_ms, 5_000 + LEASE_GRACE_MS);
    }

    /// Item 6 of the review of #466: `claim_to_end_unless_live` does not
    /// take a row whose process may still run its run (`live_until_ms`
    /// after the claim's time), and takes it once that has passed;
    /// `claim_to_end`, which the run uses for its own end, takes it.
    async fn leaves_a_live_run(store: &dyn SuspendedStore, name: &str) {
        let mut live = row("run_1", "apr_1");
        live.live_until_ms = 6_000;
        store.put_suspended(&live).await.expect("row");
        let at = |now_ms| Claim {
            claimer: "here".to_owned(),
            now_ms,
            ..Default::default()
        };
        assert!(
            !store
                .claim_to_end_unless_live("run_1", &at(5_999))
                .await
                .expect("claim"),
            "{name}: a live run is claimed to end it"
        );
        let unclaimed = store.suspended("run_1").await.expect("read").expect("row");
        assert!(!unclaimed.taken, "{name}");
        assert!(
            store
                .claim_to_end_unless_live("run_1", &at(6_000))
                .await
                .expect("claim"),
            "{name}: past its live time"
        );
        // The run itself ends its own row whatever its live time.
        let mut own = row("run_2", "apr_2");
        own.live_until_ms = 6_000;
        store.put_suspended(&own).await.expect("row");
        assert!(
            store
                .claim_to_end("run_2", &at(5_999))
                .await
                .expect("claim"),
            "{name}: the run's own end"
        );
    }

    #[tokio::test]
    async fn app_006_claim_to_end_unless_live_leaves_a_live_run_in_both_stores() {
        leaves_a_live_run(&MemoryStore::new(), "memory").await;
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        leaves_a_live_run(&store, "sqlite").await;
    }

    /// The delta read of #466 at `b757a8dd`, "tests and docs": two rows
    /// only SQLite can hold, since the memory store's fields are integers.
    /// - A row whose `live_until_ms` is not an integer says nothing of a
    ///   run that may run, so `claim_to_end_unless_live` takes it at any
    ///   time (the `typeof` rule): it does not decode, and nothing else
    ///   ends it.
    /// - A taken row whose `lease_until_ms` is not an integer is never
    ///   claimable, by any claim and at any time: SQLite orders text after
    ///   every number, so no claim's time is past it. It is not listed for
    ///   the sweep either.
    #[tokio::test]
    async fn app_006_a_live_time_not_an_integer_is_claimable_to_end_and_a_lease_not_an_integer_never_is()
     {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        let edit = async |sql: &'static str| {
            let changed = sqlx::query(sql)
                .execute(store.pool())
                .await
                .expect("edit the row")
                .rows_affected();
            assert_eq!(changed, 1, "{sql}");
        };

        let mut live = row("run_1", "apr_1");
        live.live_until_ms = u64::MAX >> 2;
        store.put_suspended(&live).await.expect("row");
        assert!(
            !store
                .claim_to_end_unless_live("run_1", &claim("here", 0))
                .await
                .expect("claim"),
            "an integer live time still ahead keeps the run live"
        );
        edit("UPDATE suspended SET live_until_ms = 'soon' WHERE run_id = 'run_1'").await;
        assert!(
            store
                .claim_to_end_unless_live("run_1", &claim("here", 0))
                .await
                .expect("claim"),
            "a live time that is not an integer kept the row from being claimed to end"
        );

        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("row");
        edit(
            "UPDATE suspended SET taken = 1, claimer = 'gone', lease_until_ms = 'never' \
             WHERE run_id = 'run_2'",
        )
        .await;
        for now_ms in [0, 5_000, u64::MAX >> 2] {
            let at = claim("here", now_ms);
            assert!(
                !store.claim_to_end("run_2", &at).await.expect("claim"),
                "claim_to_end at {now_ms}"
            );
            assert!(
                !store
                    .claim_to_end_unless_live("run_2", &at)
                    .await
                    .expect("claim"),
                "claim_to_end_unless_live at {now_ms}"
            );
            assert!(
                store
                    .claim_suspended("run_2", "apr_2", &at)
                    .await
                    .expect("claim")
                    .is_none(),
                "claim_suspended at {now_ms}"
            );
            assert!(
                store
                    .unclaimed(now_ms, "", 100)
                    .await
                    .expect("list")
                    .iter()
                    .all(|row| row.run_id != "run_2"),
                "listed for the sweep at {now_ms}"
            );
        }
        let (taken, claimer, lease): (i64, Option<String>, String) = sqlx::query_as(
            "SELECT taken, claimer, CAST(lease_until_ms AS TEXT) FROM suspended \
             WHERE run_id = 'run_2'",
        )
        .fetch_one(store.pool())
        .await
        .expect("the row");
        assert_eq!(
            (taken, claimer.as_deref(), lease.as_str()),
            (1, Some("gone"), "never"),
            "the row was changed"
        );
    }

    #[tokio::test]
    async fn app_006_claim_to_end_leases_for_the_grace_in_both_stores() {
        ends_under_the_grace(&MemoryStore::new()).await;
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        ends_under_the_grace(&store).await;
    }

    /// #373 x #368 (the architect on #368, the read of `3c99b4ba`): the
    /// SQLite writes #368 adds took the store's write turn in a merge
    /// resolution, where it is easiest to lose again. With the turn held,
    /// each fails within the busy time; with it free, each goes through.
    #[tokio::test]
    async fn gat_005_the_suspended_runs_writes_take_the_stores_write_turn() {
        use std::future::Future;
        use std::time::{Duration, Instant};

        use crate::store::REFUSED_WITHIN;

        /// `write`'s result, its value dropped, and how long it took.
        async fn timed<T>(
            write: impl Future<Output = Result<T, StoreError>>,
        ) -> (Result<(), StoreError>, Duration) {
            let begun = Instant::now();
            let written = write.await.map(drop);
            (written, begun.elapsed())
        }

        /// Each write once, in the order that lets the next go through.
        async fn each(
            store: &SqliteStore,
            join: &SuspendedJoin,
        ) -> Vec<(&'static str, (Result<(), StoreError>, Duration))> {
            let waiting = row("run_1", "apr_1");
            let first = script("run_1", "c1", "m1");
            vec![
                (
                    "store_waiting",
                    timed(store.store_waiting(&waiting, Some(&first), &[])).await,
                ),
                (
                    "put_script",
                    timed(store.put_script(&script("run_1", "c1", "m2"))).await,
                ),
                (
                    "claim_to_end",
                    timed(store.claim_to_end("run_1", &claim("w", 0))).await,
                ),
                (
                    "put_refusal",
                    timed(store.put_refusal(
                        "run_1",
                        b"refused",
                        1_000,
                        &Held {
                            claimer: "w".to_owned(),
                            lease_until_ms: LEASE_GRACE_MS,
                        },
                    ))
                    .await,
                ),
                (
                    "set_refusal_end",
                    timed(store.set_refusal_end("run_1", Some(2_000))).await,
                ),
                (
                    "take_kept",
                    timed(store.take_kept("run_1", b"refused")).await,
                ),
                ("put_join", timed(store.put_join(join)).await),
            ]
        }

        let dir = tempfile::tempdir().expect("dir");
        let busy = Duration::from_millis(250);
        let store = SqliteStore::open_busy(
            dir.path().join("journal.db"),
            crate::store::Durability::Process,
            busy,
        )
        .await
        .expect("open");
        let join = SuspendedJoin {
            run_id: "run_1".to_owned(),
            at_ms: 5,
            conversation: "c1".to_owned(),
            count: 1,
        };
        {
            let _held = store.write_turn().await.expect("the turn");
            for (name, (written, took)) in each(&store, &join).await {
                assert!(
                    written.is_err(),
                    "{name} wrote while the store's writer held the turn"
                );
                assert!(
                    took < REFUSED_WITHIN,
                    "{name} waited past {REFUSED_WITHIN:?}: {took:?}"
                );
            }
        }
        for (name, (written, _)) in each(&store, &join).await {
            written.unwrap_or_else(|error| panic!("{name}, with the turn free: {error}"));
        }
        assert!(
            store.suspended("run_1").await.expect("read").is_none(),
            "take_kept took the run"
        );
        assert_eq!(store.joins("run_1").await.expect("read").len(), 1);
    }

    /// #376 x #291 (the architect's read of the merge of main into #291):
    /// marking a run's row as run by no process is a write, so it takes
    /// the store's write turn. While the store's writer holds the turn, it
    /// fails as a busy store does, within the bound, and the row keeps its
    /// `live_until_ms`. #368's
    /// `gat_005_the_suspended_runs_writes_take_the_stores_write_turn` tests
    /// the suspended runs' other writes, with the same bound; this one stays
    /// apart, since it also checks that a refused mark leaves the row as it
    /// was.
    #[tokio::test]
    async fn app_006_marking_a_run_free_takes_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open_busy(
            &dir.path().join("journal.db"),
            crate::Durability::Process,
            std::time::Duration::from_millis(250),
        )
        .await
        .expect("open");
        let live = SuspendedRow {
            live_until_ms: 5_000,
            holder: None,
            ..row("run_1", "apr_1")
        };
        store.put_suspended(&live).await.expect("put");
        {
            let _held = store.write_turn().await.expect("the turn");
            let begun = std::time::Instant::now();
            assert!(
                store
                    .not_running("run_1", "apr_1", live.mark())
                    .await
                    .is_err(),
                "the row was marked while the store's writer held the turn"
            );
            let took = begun.elapsed();
            assert!(
                took < crate::store::REFUSED_WITHIN,
                "the mark waited past {:?}: {took:?}",
                crate::store::REFUSED_WITHIN
            );
        }
        let row = store.suspended("run_1").await.expect("peek");
        assert_eq!(row, Some(live.clone()), "the refused mark wrote");
        store
            .not_running("run_1", "apr_1", live.mark())
            .await
            .expect("the turn is free");
        let row = store.suspended("run_1").await.expect("peek");
        assert_eq!(row.map(|row| row.live_until_ms), Some(0));
    }

    /// #544, in both stores: a live run's record is stored only while its
    /// row is still untaken, as the run stored it. A claim of the row, the
    /// row given back, the run stored again on another request or on the
    /// same one, and the row gone each refuse it, and nothing of the group
    /// is stored.
    #[tokio::test]
    async fn app_006_a_live_runs_record_needs_its_own_untaken_row() {
        let dir = tempfile::tempdir().expect("dir");
        let sqlite = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("open");
        let memory = MemoryStore::default();
        // What becomes of the row, and whether a record is stored then.
        let steps = [
            ("as stored", true),
            ("claimed", false),
            ("its claim's lease ended, still taken", false),
            ("claimed", false),
            ("given back, untaken", false),
            ("as stored again, its hold in force", true),
            ("its live hold ended", false),
            ("stored again on the same request", false),
            ("stored on another request", false),
            ("gone", false),
        ];
        for store in [
            &memory as &dyn SuspendedStoreAndJournal,
            &sqlite as &dyn SuspendedStoreAndJournal,
        ] {
            let live = SuspendedRow {
                live_until_ms: 5_000,
                holder: None,
                ..row("run_1", "apr_1")
            };
            store.put_suspended(&live).await.expect("put");
            let own = live.untaken();
            let mut stored = 0;
            let mut now_ms = 10_000;
            let mut held = None;
            for (step, may) in steps {
                match step {
                    "as stored" => {}
                    "its live hold ended" => {
                        let ended = store.not_running("run_1", "apr_1", live.mark());
                        ended.await.expect("ended");
                    }
                    // The run's first row once more, as only a new store
                    // makes it: the next step's own start.
                    "as stored again, its hold in force" => {
                        let claim = Claim {
                            claimer: "srv_2".to_owned(),
                            now_ms: now_ms + 500_000,
                            ..Claim::default()
                        };
                        let taken = store.take_suspended("run_1", "apr_1", &claim).await;
                        let taken = taken.expect("claim").expect("the row is free");
                        let again = SuspendedRow {
                            live_until_ms: live.live_until_ms,
                            ..taken
                        };
                        assert!(store.put_suspended(&again).await.expect("put"), "{step}");
                    }
                    "its claim's lease ended, still taken" => {
                        let held = held.take().expect("claimed before");
                        assert!(store.end_lease("run_1", &held).await.expect("ended"));
                    }
                    "claimed" => {
                        now_ms += 1_000;
                        let claim = Claim {
                            claimer: "srv_2".to_owned(),
                            now_ms,
                            ..Claim::default()
                        };
                        let taken = store.take_suspended("run_1", "apr_1", &claim).await;
                        held = Some(taken.expect("claim").expect("the row is free").held());
                    }
                    "given back, untaken" => {
                        let held = held.take().expect("claimed before");
                        assert!(store.give_back("run_1", &held).await.expect("given"));
                    }
                    "stored again on the same request" | "stored on another request" => {
                        now_ms += 1_000_000;
                        let claim = Claim {
                            claimer: "srv_2".to_owned(),
                            now_ms,
                            ..Claim::default()
                        };
                        let on = store.suspended("run_1").await.expect("read");
                        let on = on.expect("the row").approval_id;
                        let taken = store.take_suspended("run_1", &on, &claim).await;
                        let taken = taken.expect("claim").expect("the row is free");
                        let other = step == "stored on another request";
                        let mut again = SuspendedRow {
                            approval_id: if other { "apr_2" } else { "apr_1" }.to_owned(),
                            ..taken
                        };
                        // Sealed anew, as every store of a run is; on the
                        // other request, with the first row's mark again, so
                        // the request alone tells the two apart.
                        again.sealed = live.sealed.clone();
                        if !other {
                            again.sealed[0] ^= 1;
                        }
                        assert!(store.put_suspended(&again).await.expect("put"), "{step}");
                    }
                    _ => {
                        now_ms += 1_000_000;
                        let claim = Claim {
                            claimer: "srv_2".to_owned(),
                            now_ms,
                            ..Claim::default()
                        };
                        let taken = store.take_suspended("run_1", "apr_2", &claim).await;
                        let held = taken.expect("claim").expect("the row is free").held();
                        let gone = store.delete_suspended("run_1", &held).await;
                        assert!(gone.expect("deleted"), "{step}");
                    }
                }
                let entry = crate::Entry {
                    run_id: "run_1".to_owned(),
                    index: stored,
                    kind: crate::EntryKind::RunState,
                    data: serde_json::json!({"state": "running"}),
                    prev_hash: None,
                    hash: format!("{stored:064x}"),
                };
                let result = crate::SealedResult {
                    run_id: "run_1".to_owned(),
                    sequence: stored,
                    sealed: vec![1],
                };
                let appended = store.append_held("run_1", &[entry], &[result], &own).await;
                assert_eq!(appended, Ok(may), "{step}");
                let sealed = store.sealed_result("run_1", stored).await.expect("read");
                assert_eq!(sealed.is_some(), may, "{step}: its result");
                stored += u64::from(may);
                let entries = store.entries("run_1").await.expect("entries");
                assert_eq!(entries.len() as u64, stored, "{step}: its entry");
            }
        }
    }

    /// A store of runs and of their entries.
    trait SuspendedStoreAndJournal: SuspendedStore + crate::Store {}
    impl<T: SuspendedStore + crate::Store> SuspendedStoreAndJournal for T {}

    /// #435 part 1 (criteria 1 to 3): storing a run that is already stored
    /// is a compare-and-set on the storer's own claim. The storer's claim
    /// is the row it stores, as its claim left it: `taken`, its `claimer`
    /// and its `lease_until_ms` ([`SuspendedRow::held`]). (The test's
    /// choice; a `test-change:` may pass the claim another way.)
    ///
    /// - A run's first store, with no row yet, is as before (criterion 3).
    /// - A live run storing again under the claim it still holds (N3 of
    ///   #396) is as before: the row waits again, untaken, on its new
    ///   request (criterion 3).
    /// - A storer whose claim another claim took stores nothing, whether
    ///   the newer claimer is still running (no answer yet) or ended the
    ///   run (its answer kept): the row is as the newer claimer left it,
    ///   and a row that holds an answer is never claimed again
    ///   (criteria 1 and 2). Through both ways to store a row,
    ///   `store_waiting` and `put_suspended`.
    async fn stores_again_only_under_its_own_claim(store: &dyn SuspendedStore) {
        let holding = |run: SuspendedRow, held: &Held| SuspendedRow {
            taken: true,
            claimer: Some(held.claimer.clone()),
            lease_until_ms: held.lease_until_ms,
            ..run
        };
        let waiting_on = |approval_id: &str, sequence: u64| SuspendedRow {
            sequence,
            ..row("run_1", approval_id)
        };
        // Both ways to store a row say that they stored nothing.
        let stores_nothing = async |row: &SuspendedRow, why: &str| {
            let stored = store.store_waiting(row, None, &[]).await;
            assert!(!stored.expect("store"), "store_waiting: {why}");
            let stored = store.put_suspended(row).await;
            assert!(!stored.expect("store"), "put_suspended: {why}");
        };

        // The first store.
        store
            .store_waiting(&waiting_on("apr_1", 2), None, &[])
            .await
            .expect("the first store");
        let first = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(first, waiting_on("apr_1", 2), "the first store");
        // Another first store finds a row, unanswered, and leaves it.
        stores_nothing(&waiting_on("apr_9", 9), "a first store over a row").await;
        let kept = store.suspended("run_1").await.expect("peek");
        assert_eq!(kept, Some(first), "a first store wrote over a row");

        // A claims it and stores it again under its claim, still held.
        let a = store
            .take_suspended("run_1", "apr_1", &claim("srv_a", 10))
            .await
            .expect("take")
            .expect("taken")
            .held();
        store
            .store_waiting(&holding(waiting_on("apr_2", 3), &a), None, &[])
            .await
            .expect("stored again under the claim it holds");
        let again = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(again.approval_id, "apr_2", "stored again: {again:?}");
        assert_eq!(again.sequence, 3);
        assert!(!again.taken, "stored again, the row waits: {again:?}");
        assert_eq!(again.claimer, None);
        assert_eq!(again.lease_until_ms, 0);
        assert_eq!(again.answer, None);

        // A claims it again; its lease passes and B claims it, with no
        // answer yet. A's store, under the claim B took, stores nothing.
        let a = store
            .take_suspended("run_1", "apr_2", &claim("srv_a", 20))
            .await
            .expect("take")
            .expect("taken")
            .held();
        let b = store
            .take_suspended("run_1", "apr_2", &claim("srv_b", a.lease_until_ms))
            .await
            .expect("take")
            .expect("taken by B once A's lease passed")
            .held();
        assert_ne!(a, b);
        // B's own name under another lease is an older claim of B's.
        let older = Held {
            lease_until_ms: b.lease_until_ms - 1,
            ..b.clone()
        };
        let older = holding(waiting_on("apr_3", 4), &older);
        stores_nothing(&older, "the claim differs in its lease only").await;
        let lost = holding(waiting_on("apr_3", 4), &a);
        stores_nothing(&lost, "the claim is B's").await;
        let held_by_b = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(
            (held_by_b.approval_id.as_str(), held_by_b.sequence),
            ("apr_2", 3),
            "A stored the run over B's claim: {held_by_b:?}"
        );
        assert!(
            held_by_b.taken,
            "A's store gave B's row back: {held_by_b:?}"
        );
        assert_eq!(held_by_b.held(), b, "B's claim was written over");

        // B ends the run and keeps its answer. A's store stores nothing:
        // the row keeps B's answer and is never claimed again.
        assert!(
            store
                .put_answer("run_1", b"B-END", &b)
                .await
                .expect("answer"),
            "B's answer was not kept"
        );
        stores_nothing(&lost, "the claim is B's").await;
        let ended = store.suspended("run_1").await.expect("peek").expect("row");
        assert_eq!(
            ended.answer.as_deref(),
            Some(&b"B-END"[..]),
            "A's store wrote over B's answer: {ended:?}"
        );
        assert_eq!(
            (ended.approval_id.as_str(), ended.sequence, ended.taken),
            ("apr_2", 3, true),
            "{ended:?}"
        );
        assert_eq!(ended.held(), b);
        let later = b.lease_until_ms + 1;
        assert_eq!(
            store
                .take_suspended("run_1", "apr_2", &claim("srv_c", later))
                .await
                .expect("take"),
            None,
            "a row that holds an answer was claimed"
        );
        assert_eq!(
            store
                .take_suspended("run_1", "apr_3", &claim("srv_c", later))
                .await
                .expect("take"),
            None,
            "A's request claims the row"
        );
        assert!(
            !store
                .claim_to_end("run_1", &claim("srv_c", later))
                .await
                .expect("claim to end"),
            "a row that holds an answer was claimed to end"
        );
    }

    #[tokio::test]
    async fn app_006_a_run_is_stored_again_only_under_its_storers_claim_in_memory() {
        stores_again_only_under_its_own_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_run_is_stored_again_only_under_its_storers_claim_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        stores_again_only_under_its_own_claim(&store).await;
    }

    /// #435 criterion 12, in the store: marking a run free is scoped to the
    /// request the marker stored it under. A claimer that lost its claim
    /// names its own request (`apr_1`); the row a newer claimer stored again
    /// under `apr_2` keeps its `live_until_ms`. The row's own request frees
    /// it.
    async fn frees_a_run_only_under_its_own_request(store: &dyn SuspendedStore) {
        let newer = SuspendedRow {
            live_until_ms: 5_000,
            holder: None,
            ..row("run_1", "apr_2")
        };
        assert!(
            store.put_suspended(&newer).await.expect("put"),
            "not stored"
        );
        store
            .not_running("run_1", "apr_1", newer.mark())
            .await
            .expect("the stale mark");
        assert_eq!(
            store.suspended("run_1").await.expect("peek"),
            Some(newer.clone()),
            "a mark under another request freed the newer claimer's row"
        );
        // Stored again on the same request, its state is sealed anew (item 2
        // of the architect's 8083933200 on #519, F of 8085417356).
        store
            .not_running("run_1", "apr_2", b"an earlier store")
            .await
            .expect("a mark of an earlier store");
        assert_eq!(
            store.suspended("run_1").await.expect("peek"),
            Some(newer.clone()),
            "a mark of an earlier store freed the newer claimer's row"
        );
        store
            .not_running("run_1", "apr_2", newer.mark())
            .await
            .expect("the row's own mark");
        assert_eq!(
            store
                .suspended("run_1")
                .await
                .expect("peek")
                .map(|row| row.live_until_ms),
            Some(0)
        );
    }

    /// Item 3 of the architect's read of #519 (8083933200), in the store: a
    /// row is removed only under the claim that holds it, and never once it
    /// keeps an answer. An older claim, another claimer of the same lease
    /// and one of the same name under another lease remove nothing.
    async fn removes_a_row_only_under_its_claim(store: &dyn SuspendedStore) {
        assert!(
            store
                .put_suspended(&row("run_1", "apr_1"))
                .await
                .expect("put")
        );
        let held = end_claim(store, "run_1").await;
        let others = [
            Held {
                claimer: "srv_other".to_owned(),
                ..held.clone()
            },
            Held {
                lease_until_ms: held.lease_until_ms + 1,
                ..held.clone()
            },
        ];
        for other in &others {
            let removed = store.delete_suspended("run_1", other).await;
            assert!(!removed.expect("delete"), "removed under {other:?}");
        }
        assert!(store.suspended("run_1").await.expect("peek").is_some());
        assert!(
            store
                .put_answer("run_1", b"done", &held)
                .await
                .expect("answer")
        );
        let removed = store.delete_suspended("run_1", &held).await;
        assert!(!removed.expect("delete"), "a kept answer was removed");
        assert!(store.suspended("run_1").await.expect("peek").is_some());

        assert!(
            store
                .put_suspended(&row("run_2", "apr_1"))
                .await
                .expect("put")
        );
        let held = end_claim(store, "run_2").await;
        let removed = store.delete_suspended("run_2", &held).await;
        assert!(removed.expect("delete"), "not removed under its claim");
        assert_eq!(store.suspended("run_2").await.expect("peek"), None);
        let removed = store.delete_suspended("run_2", &held).await;
        assert!(!removed.expect("delete"), "a row that is gone was removed");
    }

    #[tokio::test]
    async fn app_006_a_row_is_removed_only_under_its_claim_in_memory() {
        removes_a_row_only_under_its_claim(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_row_is_removed_only_under_its_claim_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        removes_a_row_only_under_its_claim(&store).await;
    }

    #[tokio::test]
    async fn app_006_a_run_is_freed_only_under_its_own_request_in_memory() {
        frees_a_run_only_under_its_own_request(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_run_is_freed_only_under_its_own_request_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        frees_a_run_only_under_its_own_request(&store).await;
    }
}
