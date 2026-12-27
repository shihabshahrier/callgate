//! The per-run hash chain, and stable rendering for snapshot tests.

use std::collections::HashMap;
use std::fmt;

use callgate_gate::canonical_json;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{Entry, EntryKind};

/// The hash of an entry: SHA-256 (lowercase hex) of the canonical JSON of its
/// run, index, kind, data and the previous entry's hash. Editing any of them,
/// or moving the entry, changes it.
pub(crate) fn entry_hash(
    run_id: &str,
    index: u64,
    kind: EntryKind,
    data: &Value,
    prev_hash: Option<&str>,
) -> String {
    let covered = json!({
        "run_id": run_id,
        "index": index,
        "kind": kind.as_str(),
        "data": data,
        "prev_hash": prev_hash,
    });
    hex_sha256(canonical_json(&covered).as_bytes())
}

pub(crate) fn hex_sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The ways an entry breaks its run's chain (cli.md, `runs show`; #425).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainFault {
    /// It belongs to another run.
    WrongRun,
    /// Its index is not its place: an entry was removed, added or moved.
    WrongIndex,
    /// It does not link to the entry before it.
    WrongLink,
    /// Its hash is not its content's.
    WrongHash,
    /// Its `kind` is one this build does not know.
    UnknownKind,
    /// It does not decode: `data` that is not JSON, a column of the wrong
    /// type (#498).
    Undecodable,
    /// Its `kind` has no place where it is: a run's chain starts with its
    /// `run_started` and holds no other, nor a `grant_revoked`, which is
    /// all a grant's chain holds.
    WrongKind,
    /// Its text parses, and is not the text callgate writes for what it
    /// parses to: another reader could find something else in it.
    WrongText,
}

impl ChainFault {
    /// The fault in one word, as `runs show --json` gives it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WrongRun => "wrong_run",
            Self::WrongIndex => "wrong_index",
            Self::WrongLink => "wrong_link",
            Self::WrongHash => "wrong_hash",
            Self::UnknownKind => "unknown_kind",
            Self::Undecodable => "undecodable",
            Self::WrongKind => "wrong_kind",
            Self::WrongText => "wrong_text",
        }
    }
}

/// Whether `id` is a grant's (APP-004), whose revocation is a chain of its
/// own, and not a run's: read from the id, never from what the store holds
/// under it, which whoever can write the file can change (#425).
pub fn is_grant_id(id: &str) -> bool {
    id.starts_with("grt_")
}

/// Why an entry of `kind` has no place at `index` of chain `id`, if it has
/// none ([`ChainFault::WrongKind`]).
pub(crate) fn misplaced(id: &str, index: u64, kind: EntryKind) -> Option<&'static str> {
    if is_grant_id(id) {
        return (kind != EntryKind::GrantRevoked)
            .then_some("a grant's chain holds revocations only");
    }
    if kind == EntryKind::GrantRevoked {
        return Some("a revocation is in its grant's chain");
    }
    ((index == 0) != (kind == EntryKind::RunStarted))
        .then_some("a run's first entry, and no other, is its start")
}

/// Whether `entry`, which [`misplaced`] finds out of its place, is one
/// callgate writes there: the first entry stored of a run whose start the
/// store refused, such as its end. It holds only while the entry's own hash
/// does, which covers its kind: a start changed to another kind is none. A
/// revocation is none either, whatever its hash.
pub(crate) fn stands_for_a_start(id: &str, entry: &Entry) -> bool {
    !is_grant_id(id)
        && entry.index == 0
        && entry.kind != EntryKind::GrantRevoked
        && entry.hash
            == entry_hash(
                &entry.run_id,
                entry.index,
                entry.kind,
                &entry.data,
                entry.prev_hash.as_deref(),
            )
}

/// A run's entries do not form an intact chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainError {
    /// The position in the list of the first entry that breaks the chain.
    pub position: usize,
    /// Which way it breaks it.
    pub fault: ChainFault,
    /// What is wrong there.
    pub reason: String,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "journal chain broken at entry {}: {}",
            self.position, self.reason
        )
    }
}

impl std::error::Error for ChainError {}

/// Checks that `entries` are one run's complete journal, unchanged: indexes
/// count from 0, each entry links to the one before, and every hash is the
/// hash of its entry. Catches edited, removed, reordered, duplicated and
/// inserted entries. (Removing entries from the end leaves an intact, shorter
/// chain; a run-level check covers that.)
pub fn verify_chain(entries: &[Entry]) -> Result<(), ChainError> {
    let broken = |position: usize, fault: ChainFault, reason: String| {
        Err(ChainError {
            position,
            fault,
            reason,
        })
    };
    let Some(first) = entries.first() else {
        return Ok(());
    };
    let mut previous: Option<&str> = None;
    for (position, entry) in entries.iter().enumerate() {
        if entry.run_id != first.run_id {
            return broken(
                position,
                ChainFault::WrongRun,
                format!("belongs to another run, {}", entry.run_id),
            );
        }
        if entry.index != position as u64 {
            return broken(
                position,
                ChainFault::WrongIndex,
                format!("has index {}", entry.index),
            );
        }
        if entry.prev_hash.as_deref() != previous {
            return broken(
                position,
                ChainFault::WrongLink,
                "does not link to the entry before it".into(),
            );
        }
        let expected = entry_hash(
            &entry.run_id,
            entry.index,
            entry.kind,
            &entry.data,
            entry.prev_hash.as_deref(),
        );
        if entry.hash != expected {
            return broken(
                position,
                ChainFault::WrongHash,
                "its hash does not match its content".into(),
            );
        }
        previous = Some(&entry.hash);
    }
    Ok(())
}

/// Stable text for a run's entries, for snapshot tests: run ids, decision ids,
/// hashes (any 64-character hex value) and times are replaced with
/// placeholders numbered in order of appearance, so two runs that behave the
/// same render the same. Equal ids and hashes get the same placeholder, which
/// keeps links visible; every time gets its own.
pub fn render(entries: &[Entry]) -> String {
    let mut names = Placeholders::default();
    let mut out = String::new();
    for entry in entries {
        let run = names.name("run", &entry.run_id);
        let data = names.replace(&entry.data, None);
        let prev = match &entry.prev_hash {
            Some(hash) => names.name("hash", hash),
            None => "-".to_owned(),
        };
        let hash = names.name("hash", &entry.hash);
        out.push_str(&format!(
            "{} {} {} prev={prev} hash={hash}\n    {}\n",
            entry.index,
            entry.kind.as_str(),
            run,
            canonical_json(&data)
        ));
    }
    out
}

#[derive(Default)]
struct Placeholders {
    seen: HashMap<(&'static str, String), usize>,
    counts: HashMap<&'static str, usize>,
}

impl Placeholders {
    fn name(&mut self, kind: &'static str, value: &str) -> String {
        let key = (kind, value.to_owned());
        let number = match self.seen.get(&key) {
            Some(number) => *number,
            None => {
                let count = self.counts.entry(kind).or_insert(0);
                *count += 1;
                let number = *count;
                self.seen.insert(key, number);
                number
            }
        };
        format!("<{kind} {number}>")
    }

    fn fresh(&mut self, kind: &'static str) -> String {
        let count = self.counts.entry(kind).or_insert(0);
        *count += 1;
        format!("<{kind} {count}>")
    }

    fn replace(&mut self, value: &Value, key: Option<&str>) -> Value {
        match (value, key) {
            (Value::String(text), Some("decision_id")) => {
                Value::String(self.name("decision", text))
            }
            // Each time is its own placeholder: whether two records fell in the
            // same millisecond is not behaviour.
            (Value::Number(_), Some("at_ms")) => Value::String(self.fresh("time")),
            (Value::String(text), _) if is_hex64(text) => Value::String(self.name("hash", text)),
            (Value::Array(items), _) => {
                Value::Array(items.iter().map(|item| self.replace(item, None)).collect())
            }
            (Value::Object(map), _) => {
                let mut out = Map::new();
                for (k, v) in map {
                    out.insert(k.clone(), self.replace(v, Some(k)));
                }
                Value::Object(out)
            }
            (other, _) => other.clone(),
        }
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
