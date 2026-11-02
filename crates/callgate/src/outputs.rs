//! Stored outputs (EXE-004): what a script printed past `output_kb`, kept so
//! that a later script in the same session can page through it with
//! `callgate.read_output(handle, offset, limit)`.
//!
//! - Outputs are kept in memory, redacted, per session: the MCP session a
//!   call came in. A stateless 2026-07-28 HTTP request has no session, so
//!   its outputs belong to its principal, which is the one local user until
//!   HTTP clients authenticate.
//! - A session holds at most [`MAX_SESSION_BYTES`]; storing past that evicts
//!   the least recently used outputs first.
//! - An output lives [`IDLE`] after it was stored or last read.
//! - A handle is `out_` and 128 random bits in Crockford base32. Nothing but
//!   the handle, within its scope, finds an output.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_mcp::{CallContext, Session};

use crate::calls::CROCKFORD;

/// Most bytes of outputs one session keeps.
pub(crate) const MAX_SESSION_BYTES: usize = 64 * 1024 * 1024;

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
}

/// The outputs of every scope.
pub(crate) struct Outputs {
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    scopes: Mutex<HashMap<Scope, Kept>>,
}

impl std::fmt::Debug for Outputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outputs").finish_non_exhaustive()
    }
}

/// One scope's outputs.
#[derive(Default)]
struct Kept {
    outputs: HashMap<String, Output>,
    bytes: usize,
}

struct Output {
    text: Arc<str>,
    run_id: String,
    used: Instant,
}

impl Kept {
    fn remove(&mut self, handle: &str) {
        if let Some(output) = self.outputs.remove(handle) {
            self.bytes -= output.text.len();
        }
    }

    /// Drops the outputs not used since `before`.
    fn expire(&mut self, before: Instant) {
        let stale: Vec<String> = self
            .outputs
            .iter()
            .filter(|(_, output)| output.used < before)
            .map(|(handle, _)| handle.clone())
            .collect();
        for handle in stale {
            self.remove(&handle);
        }
    }

    /// Drops the least recently used outputs until `bytes` more fit.
    fn make_room(&mut self, bytes: usize) {
        while self.bytes + bytes > MAX_SESSION_BYTES {
            let Some(oldest) = self
                .outputs
                .iter()
                .min_by_key(|(_, output)| output.used)
                .map(|(handle, _)| handle.clone())
            else {
                return;
            };
            self.remove(&oldest);
        }
    }
}

impl Default for Outputs {
    fn default() -> Self {
        Self::with_clock(Instant::now)
    }
}

impl Outputs {
    /// Outputs aged by `clock`.
    pub(crate) fn with_clock(clock: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self {
            clock: Box::new(clock),
            scopes: Mutex::new(HashMap::new()),
        }
    }

    fn scopes(&self) -> std::sync::MutexGuard<'_, HashMap<Scope, Kept>> {
        self.scopes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Keeps `text`, which run `run_id` printed, for `scope`, and returns its
    /// handle. `None` when it cannot be kept: it is larger than a session
    /// holds, or no random handle could be made.
    pub(crate) fn store(&self, scope: Scope, run_id: &str, text: String) -> Option<String> {
        if text.len() > MAX_SESSION_BYTES {
            return None;
        }
        let handle = new_handle()?;
        let now = (self.clock)();
        let mut scopes = self.scopes();
        // Expired outputs of every scope go, so a session that ended frees
        // its memory too.
        if let Some(before) = now.checked_sub(IDLE) {
            for kept in scopes.values_mut() {
                kept.expire(before);
            }
            scopes.retain(|_, kept| !kept.outputs.is_empty());
        }
        let kept = scopes.entry(scope).or_default();
        kept.make_room(text.len());
        kept.bytes += text.len();
        kept.outputs.insert(
            handle.clone(),
            Output {
                text: text.into(),
                run_id: run_id.to_owned(),
                used: now,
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
        let now = (self.clock)();
        let mut scopes = self.scopes();
        let kept = scopes.get_mut(scope)?;
        if let Some(before) = now.checked_sub(IDLE) {
            kept.expire(before);
        }
        let output = kept.outputs.get_mut(handle)?;
        output.used = now;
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
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    let value = u128::from_be_bytes(bytes);
    let mut handle = String::with_capacity(HANDLE_PREFIX.len() + 26);
    handle.push_str(HANDLE_PREFIX);
    for digit in (0..26).rev() {
        let index = ((value >> (digit * 5)) & 0x1f) as usize;
        handle.push(char::from(CROCKFORD[index]));
    }
    Some(handle)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A clock the test moves, in seconds from its start.
    fn clock() -> (Arc<AtomicU64>, Outputs) {
        let start = Instant::now();
        let seconds = Arc::new(AtomicU64::new(0));
        let now = seconds.clone();
        let outputs =
            Outputs::with_clock(move || start + Duration::from_secs(now.load(Ordering::Relaxed)));
        (seconds, outputs)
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
        let a = outputs.store(stdio(), "run_1", "a".into()).expect("stored");
        let b = outputs.store(stdio(), "run_1", "a".into()).expect("stored");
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
            .store(stdio(), "run_1", text.clone())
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
            .store(stdio(), "run_1", "y".repeat(MAX_READ_BYTES + 10))
            .expect("stored");
        let text = page(&outputs, &handle, 0, u64::MAX).expect("read");
        assert_eq!(text.len(), MAX_READ_BYTES);
    }

    #[test]
    fn exe_004_outputs_are_scoped() {
        let outputs = Outputs::default();
        let handle = outputs.store(stdio(), "run_1", "a".into()).expect("stored");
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
        let mib = |n: usize| "z".repeat(n * 1024 * 1024);
        let mut handles = Vec::new();
        for n in 0..4 {
            seconds.store(n, Ordering::Relaxed);
            handles.push(outputs.store(stdio(), "run_1", mib(16)).expect("stored"));
        }
        seconds.store(10, Ordering::Relaxed);
        assert!(page(&outputs, &handles[0], 0, 1).is_some());
        seconds.store(11, Ordering::Relaxed);
        handles.push(outputs.store(stdio(), "run_1", mib(1)).expect("stored"));
        assert_eq!(
            page(&outputs, &handles[1], 0, 1),
            None,
            "the least recently used stayed"
        );
        for handle in [&handles[0], &handles[2], &handles[3], &handles[4]] {
            assert!(page(&outputs, handle, 0, 1).is_some());
        }
        // Another session's outputs are its own budget.
        let other = Scope::Session(Session::Http("s1".into()));
        let theirs = outputs
            .store(other.clone(), "run_2", mib(16))
            .expect("stored");
        assert!(outputs.read(&other, &theirs, 0, 1).is_some());
        assert!(page(&outputs, &handles[2], 0, 1).is_some());
        // More than a session holds is not kept.
        assert_eq!(outputs.store(stdio(), "run_1", mib(64) + "z"), None);
    }

    #[test]
    fn exe_004_an_output_lives_30_minutes_after_its_last_read() {
        let (seconds, outputs) = clock();
        let read = outputs.store(stdio(), "run_1", "a".into()).expect("stored");
        let idle = outputs.store(stdio(), "run_1", "b".into()).expect("stored");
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
            .store(other.clone(), "run_2", "c".into())
            .expect("stored");
        seconds.store(92 * 60, Ordering::Relaxed);
        outputs.store(stdio(), "run_3", "d".into()).expect("stored");
        assert!(!outputs.scopes().contains_key(&other));
    }
}
