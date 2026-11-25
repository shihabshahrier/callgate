//! Stored outputs (EXE-004): what a script printed past `output_kb`, kept so
//! that a later script in the same session can page through it with
//! `callgate.read_output(handle, offset, limit)`.
//!
//! - Outputs are kept in memory, redacted, per session: the MCP session a
//!   call came in. A stateless 2026-07-28 HTTP request has no session, so
//!   its outputs belong to its principal, which is the one local user until
//!   HTTP clients authenticate.
//! - A session holds at most [`MAX_SESSION_BYTES`], and all sessions
//!   together at most the store's budget (`[execute] output_store_mb`,
//!   [`DEFAULT_STORE_BYTES`] by default). Storing past the first evicts the
//!   session's own least recently used outputs first; storing past the
//!   second, the least recently used of any session.
//! - An output lives [`IDLE`] after it was stored or last read.
//! - A handle is `out_` and 128 random bits in Crockford base32. Nothing but
//!   the handle, within its scope, finds an output.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_gate::approvals::Taint;
use callgate_mcp::{CallContext, Session};

use crate::calls::CROCKFORD;

/// Most bytes of outputs one session keeps.
pub(crate) const MAX_SESSION_BYTES: usize = 64 * 1024 * 1024;

/// MiB of outputs all sessions keep together, unless `[execute]
/// output_store_mb` says otherwise.
pub(crate) const DEFAULT_STORE_MB: u64 = 256;

/// [`DEFAULT_STORE_MB`] in bytes.
#[allow(clippy::cast_possible_truncation)] // 256 MiB fits every usize callgate builds for.
pub(crate) const DEFAULT_STORE_BYTES: usize = (DEFAULT_STORE_MB * 1024 * 1024) as usize;

/// How long an output lives after it was stored or last read.
pub(crate) const IDLE: Duration = Duration::from_secs(30 * 60);

/// Most bytes one `read_output` returns, whatever its `limit`: a page
/// travels to the worker in one protocol message.
pub(crate) const MAX_READ_BYTES: usize = 1024 * 1024;

/// What a handle starts with.
const HANDLE_PREFIX: &str = "out_";

/// Whose outputs: a session's, or, for a request with no session, its
/// principal's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Scope {
    Session(Session),
    /// The one local user: HTTP clients do not authenticate yet.
    Principal,
}

impl Scope {
    /// The scope of a call from `from`.
    pub(crate) fn of(from: &CallContext) -> Self {
        from.session()
            .map_or(Self::Principal, |session| Self::Session(session.clone()))
    }
}

/// A page of a stored output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    /// The text, whole characters only.
    pub(crate) text: String,
    /// Where it starts, in bytes: the offset asked for, moved down to a
    /// character boundary.
    pub(crate) offset: u64,
    /// The run that printed the output.
    pub(crate) run_id: String,
    /// That run's taint at its end, each label with the call that first
    /// added it (GAT-004), which reading the output adds to the reading
    /// run's.
    pub(crate) taint: Vec<Taint>,
}

/// The outputs of every scope.
pub(crate) struct Outputs {
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    /// Most bytes all scopes keep together.
    budget: usize,
    store: Mutex<Store>,
}

impl std::fmt::Debug for Outputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outputs")
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

/// Every scope's outputs, and the order they were used in.
#[derive(Default)]
struct Store {
    scopes: HashMap<Scope, Kept>,
    /// Every output by its last use, least recent first: the tick of that
    /// use, to the output's scope and handle.
    used: BTreeMap<u64, (Scope, String)>,
    /// Bytes of every scope's outputs.
    bytes: usize,
    /// The last use's tick. Uses are counted under the lock, with the clock
    /// read under it too, so a later tick is never an earlier time.
    tick: u64,
}

/// One scope's outputs.
#[derive(Default)]
struct Kept {
    outputs: HashMap<String, Output>,
    /// This scope's outputs by their last use, least recent first.
    used: BTreeMap<u64, String>,
    bytes: usize,
}

struct Output {
    text: Arc<str>,
    run_id: String,
    /// The run's taint at its end (ruling 4 on #208).
    taint: Vec<Taint>,
    /// When it was stored or last read.
    at: Instant,
    /// The tick of that use.
    tick: u64,
}

impl Store {
    /// Drops `scope`'s output `handle`, and the scope with its last output.
    fn remove(&mut self, scope: &Scope, handle: &str) {
        let Some(kept) = self.scopes.get_mut(scope) else {
            return;
        };
        let Some(output) = kept.outputs.remove(handle) else {
            return;
        };
        kept.used.remove(&output.tick);
        kept.bytes -= output.text.len();
        if kept.outputs.is_empty() {
            self.scopes.remove(scope);
        }
        self.used.remove(&output.tick);
        self.bytes -= output.text.len();
    }

    /// The least recently used output of any scope.
    fn oldest(&self) -> Option<(Scope, String)> {
        self.used.first_key_value().map(|(_, entry)| entry.clone())
    }

    /// Drops the outputs of every scope not used since `before`. They are
    /// the least recently used, so this stops at the first one still alive.
    fn expire(&mut self, before: Instant) {
        while let Some((scope, handle)) = self.oldest() {
            let alive = self
                .scopes
                .get(&scope)
                .and_then(|kept| kept.outputs.get(&handle))
                .is_some_and(|output| output.at >= before);
            if alive {
                return;
            }
            self.remove(&scope, &handle);
        }
    }

    /// Drops least recently used outputs until `bytes` more fit: `scope`'s
    /// own while it is past what a session keeps, then any scope's while
    /// all of them are past `budget`.
    fn make_room(&mut self, scope: &Scope, bytes: usize, budget: usize) {
        while let Some(kept) = self.scopes.get(scope)
            && kept.bytes + bytes > MAX_SESSION_BYTES
        {
            let Some(handle) = kept.used.first_key_value().map(|(_, h)| h.clone()) else {
                break;
            };
            self.remove(scope, &handle);
        }
        while self.bytes + bytes > budget {
            let Some((scope, handle)) = self.oldest() else {
                break;
            };
            self.remove(&scope, &handle);
        }
    }

    /// The next use's tick.
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }
}

impl Default for Outputs {
    fn default() -> Self {
        Self::new(DEFAULT_STORE_BYTES)
    }
}

impl Outputs {
    /// Outputs that all scopes together keep at most `budget` bytes of.
    pub(crate) fn new(budget: usize) -> Self {
        Self::with_clock(budget, Instant::now)
    }

    /// The store `[execute] output_store_mb` sets, as
    /// [`config::resolve`](crate::config::resolve) gives it: `mb` MiB.
    pub(crate) fn from_mb(mb: u64) -> Self {
        Self::new(usize::try_from(mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX))
    }

    /// [`new`](Self::new), aged by `clock`.
    pub(crate) fn with_clock(
        budget: usize,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            clock: Box::new(clock),
            budget,
            store: Mutex::new(Store::default()),
        }
    }

    /// Most bytes all scopes keep together.
    pub(crate) fn budget(&self) -> usize {
        self.budget
    }

    fn store_lock(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Keeps `text`, which run `run_id` printed, for `scope`, with that run's
    /// `taint` at its end (GAT-004), and returns its handle. `None` when it
    /// cannot be kept: it is larger than a session or the whole store holds,
    /// or no random handle could be made.
    pub(crate) fn store(
        &self,
        scope: Scope,
        run_id: &str,
        text: String,
        taint: &[Taint],
    ) -> Option<String> {
        let bytes = text.len();
        if bytes > MAX_SESSION_BYTES.min(self.budget) {
            return None;
        }
        let handle = new_handle()?;
        let mut store = self.store_lock();
        let now = (self.clock)();
        // Expired outputs of every scope go, so a session that ended frees
        // its memory too.
        if let Some(before) = now.checked_sub(IDLE) {
            store.expire(before);
        }
        // A handle drawn twice (2^-128) replaces the older output, so the
        // byte counts stay exact.
        store.remove(&scope, &handle);
        store.make_room(&scope, bytes, self.budget);
        let tick = store.next_tick();
        store.bytes += bytes;
        store.used.insert(tick, (scope.clone(), handle.clone()));
        let kept = store.scopes.entry(scope).or_default();
        kept.bytes += bytes;
        kept.used.insert(tick, handle.clone());
        kept.outputs.insert(
            handle.clone(),
            Output {
                text: text.into(),
                run_id: run_id.to_owned(),
                taint: taint.to_vec(),
                at: now,
                tick,
            },
        );
        Some(handle)
    }

    /// At most `limit` bytes of the output `handle` names in `scope`, from
    /// `offset`; both ends move down to a character boundary, and a page
    /// that is not at the end holds at least one character. `None` when
    /// `scope` holds no such output (any longer).
    pub(crate) fn read(
        &self,
        scope: &Scope,
        handle: &str,
        offset: u64,
        limit: u64,
    ) -> Option<Page> {
        let mut store = self.store_lock();
        let now = (self.clock)();
        if let Some(before) = now.checked_sub(IDLE) {
            store.expire(before);
        }
        let tick = store.tick + 1;
        let Store {
            scopes,
            used,
            tick: last,
            ..
        } = &mut *store;
        let kept = scopes.get_mut(scope)?;
        let output = kept.outputs.get_mut(handle)?;
        // The read is this output's latest use.
        *last = tick;
        if let Some(entry) = used.remove(&output.tick) {
            used.insert(tick, entry);
        }
        if let Some(entry) = kept.used.remove(&output.tick) {
            kept.used.insert(tick, entry);
        }
        output.tick = tick;
        output.at = now;
        let text = &output.text;
        let start = floor_boundary(text, usize::try_from(offset).unwrap_or(usize::MAX));
        let limit = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .min(MAX_READ_BYTES);
        let mut end = floor_boundary(text, start.saturating_add(limit));
        if end == start && limit > 0 && start < text.len() {
            end = text[start..]
                .char_indices()
                .nth(1)
                .map_or(text.len(), |(next, _)| start + next);
        }
        Some(Page {
            text: text[start..end].to_owned(),
            offset: u64::try_from(start).unwrap_or(u64::MAX),
            run_id: output.run_id.clone(),
            taint: output.taint.clone(),
        })
    }
}

/// `at`, or the end of `text` if it is past it, moved down to a character
/// boundary.
pub(crate) fn floor_boundary(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// `out_` and 128 bits from the operating system's random source, in 26
/// Crockford base32 digits.
fn new_handle() -> Option<String> {
    random_id(HANDLE_PREFIX)
}

/// `prefix` and 128 bits from the operating system's random source, in 26
/// Crockford base32 digits: an output handle, an approval id.
pub(crate) fn random_id(prefix: &str) -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    let value = u128::from_be_bytes(bytes);
    let mut id = String::with_capacity(prefix.len() + 26);
    id.push_str(prefix);
    for digit in (0..26).rev() {
        let index = ((value >> (digit * 5)) & 0x1f) as usize;
        id.push(char::from(CROCKFORD[index]));
    }
    Some(id)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A clock the test moves, in seconds from its start.
    fn clock() -> (Arc<AtomicU64>, Outputs) {
        clock_with(DEFAULT_STORE_BYTES)
    }

    /// [`clock`], for a store of `budget` bytes.
    fn clock_with(budget: usize) -> (Arc<AtomicU64>, Outputs) {
        let start = Instant::now();
        let seconds = Arc::new(AtomicU64::new(0));
        let now = seconds.clone();
        let outputs = Outputs::with_clock(budget, move || {
            start + Duration::from_secs(now.load(Ordering::Relaxed))
        });
        (seconds, outputs)
    }

    const MIB: usize = 1024 * 1024;

    fn mib(n: usize) -> String {
        "z".repeat(n * MIB)
    }

    fn http(id: &str) -> Scope {
        Scope::Session(Session::Http(id.into()))
    }

    /// The byte counts agree with what is kept, and every output is in both
    /// orders.
    fn assert_consistent(outputs: &Outputs) {
        let store = outputs.store_lock();
        let mut total = 0;
        let mut count = 0;
        for (scope, kept) in &store.scopes {
            assert!(!kept.outputs.is_empty(), "{scope:?} kept with no outputs");
            let bytes: usize = kept.outputs.values().map(|o| o.text.len()).sum();
            assert_eq!(kept.bytes, bytes, "{scope:?}");
            assert_eq!(kept.used.len(), kept.outputs.len(), "{scope:?}");
            for (handle, output) in &kept.outputs {
                assert_eq!(kept.used.get(&output.tick), Some(handle));
                assert_eq!(
                    store.used.get(&output.tick),
                    Some(&(scope.clone(), handle.clone()))
                );
            }
            total += bytes;
            count += kept.outputs.len();
        }
        assert_eq!(store.bytes, total);
        assert_eq!(store.used.len(), count);
        assert!(store.bytes <= outputs.budget());
    }

    fn stdio() -> Scope {
        Scope::Session(Session::Stdio)
    }

    fn page(outputs: &Outputs, handle: &str, offset: u64, limit: u64) -> Option<String> {
        outputs
            .read(&stdio(), handle, offset, limit)
            .map(|page| page.text)
    }

    #[test]
    fn exe_004_handles_are_128_random_bits() {
        let outputs = Outputs::default();
        let a = outputs
            .store(stdio(), "run_1", "a".into(), &[])
            .expect("stored");
        let b = outputs
            .store(stdio(), "run_1", "a".into(), &[])
            .expect("stored");
        assert_ne!(a, b);
        for handle in [&a, &b] {
            let id = handle.strip_prefix("out_").expect("prefix");
            assert_eq!(id.len(), 26, "{handle}");
            assert!(id.bytes().all(|c| CROCKFORD.contains(&c)), "{handle}");
        }
    }

    #[test]
    fn exe_004_pages_cut_on_character_boundaries() {
        let outputs = Outputs::default();
        let text = format!("x{}", "é".repeat(10));
        let handle = outputs
            .store(stdio(), "run_1", text.clone(), &[])
            .expect("stored");
        let read = outputs.read(&stdio(), &handle, 2, 4).expect("read");
        assert_eq!((read.text.as_str(), read.offset), ("éé", 1));
        assert_eq!(read.run_id, "run_1");
        assert_eq!(page(&outputs, &handle, 0, 2).as_deref(), Some("x"));
        // A limit narrower than the next character still moves on.
        assert_eq!(page(&outputs, &handle, 1, 1).as_deref(), Some("é"));
        assert_eq!(page(&outputs, &handle, 0, 0).as_deref(), Some(""));
        // At or past the end: nothing.
        assert_eq!(page(&outputs, &handle, 21, 10).as_deref(), Some(""));
        assert_eq!(
            page(&outputs, &handle, u64::MAX, u64::MAX).as_deref(),
            Some("")
        );
        // Pages read in order give back the whole text.
        let mut offset = 0;
        let mut whole = String::new();
        loop {
            let read = outputs.read(&stdio(), &handle, offset, 3).expect("read");
            if read.text.is_empty() {
                break;
            }
            offset = read.offset + read.text.len() as u64;
            whole.push_str(&read.text);
        }
        assert_eq!(whole, text);
    }

    #[test]
    fn exe_004_a_page_is_at_most_one_mib() {
        let outputs = Outputs::default();
        let handle = outputs
            .store(stdio(), "run_1", "y".repeat(MAX_READ_BYTES + 10), &[])
            .expect("stored");
        let text = page(&outputs, &handle, 0, u64::MAX).expect("read");
        assert_eq!(text.len(), MAX_READ_BYTES);
    }

    #[test]
    fn exe_004_outputs_are_scoped() {
        let outputs = Outputs::default();
        let handle = outputs
            .store(stdio(), "run_1", "a".into(), &[])
            .expect("stored");
        for other in [Scope::Principal, Scope::Session(Session::Http("s1".into()))] {
            assert_eq!(outputs.read(&other, &handle, 0, 1), None, "{other:?}");
        }
        assert_eq!(page(&outputs, "out_00000000000000000000000000", 0, 1), None);
        assert_eq!(page(&outputs, &handle, 0, 1).as_deref(), Some("a"));
        let from = CallContext::new();
        assert_eq!(Scope::of(&from), Scope::Principal);
        assert_eq!(Scope::of(&from.with_session(Session::Stdio)), stdio());
    }

    #[test]
    fn exe_004_a_session_keeps_64_mib_least_recently_used_out_first() {
        let (seconds, outputs) = clock();
        let mut handles = Vec::new();
        for n in 0..4 {
            seconds.store(n, Ordering::Relaxed);
            handles.push(
                outputs
                    .store(stdio(), "run_1", mib(16), &[])
                    .expect("stored"),
            );
        }
        seconds.store(10, Ordering::Relaxed);
        assert!(page(&outputs, &handles[0], 0, 1).is_some());
        seconds.store(11, Ordering::Relaxed);
        handles.push(
            outputs
                .store(stdio(), "run_1", mib(1), &[])
                .expect("stored"),
        );
        assert_eq!(
            page(&outputs, &handles[1], 0, 1),
            None,
            "the least recently used stayed"
        );
        for handle in [&handles[0], &handles[2], &handles[3], &handles[4]] {
            assert!(page(&outputs, handle, 0, 1).is_some());
        }
        // Another session's outputs are its own budget.
        let other = http("s1");
        let theirs = outputs
            .store(other.clone(), "run_2", mib(16), &[])
            .expect("stored");
        assert!(outputs.read(&other, &theirs, 0, 1).is_some());
        assert!(page(&outputs, &handles[2], 0, 1).is_some());
        // More than a session holds is not kept.
        assert_eq!(outputs.store(stdio(), "run_1", mib(64) + "z", &[]), None);
        assert_consistent(&outputs);
    }

    #[test]
    fn exe_004_an_output_lives_30_minutes_after_its_last_read() {
        let (seconds, outputs) = clock();
        let read = outputs
            .store(stdio(), "run_1", "a".into(), &[])
            .expect("stored");
        let idle = outputs
            .store(stdio(), "run_1", "b".into(), &[])
            .expect("stored");
        seconds.store(29 * 60, Ordering::Relaxed);
        assert!(page(&outputs, &read, 0, 1).is_some());
        seconds.store(30 * 60 + 1, Ordering::Relaxed);
        assert_eq!(page(&outputs, &idle, 0, 1), None, "expired");
        assert!(page(&outputs, &read, 0, 1).is_some(), "its read kept it");
        seconds.store(61 * 60, Ordering::Relaxed);
        assert_eq!(page(&outputs, &read, 0, 1), None, "expired");
        // Storing drops every scope's expired outputs.
        let other = Scope::Session(Session::Http("s1".into()));
        outputs
            .store(other.clone(), "run_2", "c".into(), &[])
            .expect("stored");
        seconds.store(92 * 60, Ordering::Relaxed);
        outputs
            .store(stdio(), "run_3", "d".into(), &[])
            .expect("stored");
        assert!(!outputs.store_lock().scopes.contains_key(&other));
        assert_consistent(&outputs);
    }

    #[test]
    fn exe_004_all_sessions_keep_the_budget_least_recently_used_out_first() {
        let (seconds, outputs) = clock_with(4 * MIB);
        let a = outputs
            .store(http("a"), "run_1", mib(1), &[])
            .expect("stored");
        seconds.store(1, Ordering::Relaxed);
        let b = outputs
            .store(http("b"), "run_2", mib(1), &[])
            .expect("stored");
        seconds.store(2, Ordering::Relaxed);
        let c = outputs
            .store(http("c"), "run_3", mib(1), &[])
            .expect("stored");
        // A read makes `a` the most recently used.
        seconds.store(3, Ordering::Relaxed);
        assert!(outputs.read(&http("a"), &a, 0, 1).is_some());
        seconds.store(4, Ordering::Relaxed);
        let d = outputs
            .store(stdio(), "run_4", mib(2), &[])
            .expect("stored");
        // 5 MiB would not fit: `b`, of another session, went to make room.
        assert_eq!(outputs.read(&http("b"), &b, 0, 1), None, "b stayed");
        assert!(!outputs.store_lock().scopes.contains_key(&http("b")));
        for (scope, handle) in [(http("a"), &a), (http("c"), &c), (stdio(), &d)] {
            assert!(outputs.read(&scope, handle, 0, 1).is_some(), "{scope:?}");
        }
        assert_eq!(outputs.store_lock().bytes, 4 * MIB);
        assert_consistent(&outputs);
        // More than the whole store holds is not kept, and evicts nothing.
        assert_eq!(outputs.store(stdio(), "run_5", mib(4) + "z", &[]), None);
        assert_eq!(outputs.store_lock().bytes, 4 * MIB);
        // Exactly the budget is kept, in place of everything else.
        let all = outputs
            .store(http("e"), "run_6", mib(4), &[])
            .expect("stored");
        assert_eq!(outputs.store_lock().scopes.len(), 1);
        assert!(outputs.read(&http("e"), &all, 0, 1).is_some());
        assert_consistent(&outputs);
    }

    #[test]
    fn exe_004_a_session_evicts_its_own_outputs_before_the_budget_takes_others() {
        // A session past 64 MiB loses its own oldest output, even when
        // another session's is older.
        let (seconds, outputs) = clock_with(256 * MIB);
        let other = outputs
            .store(http("s1"), "run_1", mib(1), &[])
            .expect("stored");
        let mut own = Vec::new();
        for n in 1..=4 {
            seconds.store(n, Ordering::Relaxed);
            own.push(
                outputs
                    .store(stdio(), "run_2", mib(16), &[])
                    .expect("stored"),
            );
        }
        seconds.store(5, Ordering::Relaxed);
        let last = outputs
            .store(stdio(), "run_3", mib(1), &[])
            .expect("stored");
        assert_eq!(page(&outputs, &own[0], 0, 1), None, "its own oldest stayed");
        assert!(outputs.read(&http("s1"), &other, 0, 1).is_some());
        assert!(page(&outputs, &last, 0, 1).is_some());
        assert_consistent(&outputs);
    }

    #[test]
    fn exe_004_a_budget_under_64_mib_bounds_each_output() {
        let outputs = Outputs::new(MIB);
        assert_eq!(outputs.store(stdio(), "run_1", mib(1) + "z", &[]), None);
        assert!(outputs.store(stdio(), "run_1", mib(1), &[]).is_some());
        assert_consistent(&outputs);
    }

    #[test]
    fn exe_004_expiry_and_eviction_keep_the_counts_exact() {
        let (seconds, outputs) = clock_with(8 * MIB);
        let mut handles: Vec<(Scope, String)> = Vec::new();
        for n in 0..40u64 {
            seconds.store(n * 60, Ordering::Relaxed);
            let scope = http(&format!("s{}", n % 5));
            let size = MIB / 2 + usize::try_from(n).expect("small") * 1000;
            let handle = outputs
                .store(scope.clone(), "run_1", "q".repeat(size), &[])
                .expect("stored");
            if n % 3 == 0 {
                // Reading an older one moves it to the back.
                if let Some((scope, handle)) = handles.get(handles.len() / 2) {
                    let _ = outputs.read(scope, handle, 0, 1);
                }
            }
            handles.push((scope, handle));
            assert_consistent(&outputs);
        }
        seconds.store(40 * 60 + 31 * 60, Ordering::Relaxed);
        assert_eq!(outputs.read(&http("s0"), &handles[0].1, 0, 1), None);
        assert!(
            outputs.store_lock().scopes.is_empty(),
            "every output expired"
        );
        assert_consistent(&outputs);
    }
}
