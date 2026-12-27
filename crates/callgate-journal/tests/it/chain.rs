//! JRN-001: append-only, hash-chained per run, so tampering is detectable
//! (data.md: "each record includes the hash of the previous one").

use std::sync::Arc;

use callgate_journal::{
    ChainFault, Entry, EntryKind, GrantRevoked, Journal, JournalConfig, JournalReader, RunRecord,
    SqliteStore, verify_chain,
};
use serde_json::json;

use crate::support::{entries, is_hex64, memory_journal, sample_run};

async fn sample() -> Vec<Entry> {
    let journal = memory_journal(JournalConfig::default());
    sample_run(&journal, "run_1").await;
    entries(&journal, "run_1").await
}

#[tokio::test]
async fn jrn_001_every_entry_links_to_the_previous_one() {
    let entries = sample().await;

    assert_eq!(entries[0].prev_hash, None);
    for (i, entry) in entries.iter().enumerate() {
        assert_eq!(entry.index, i as u64);
        assert!(is_hex64(&entry.hash), "{}", entry.hash);
        if i > 0 {
            assert_eq!(
                entry.prev_hash.as_deref(),
                Some(entries[i - 1].hash.as_str())
            );
        }
    }
    assert!(verify_chain(&entries).is_ok());
}

#[tokio::test]
async fn jrn_001_tampering_is_detected() {
    let original = sample().await;
    let mut cases: Vec<(&str, Vec<Entry>)> = Vec::new();

    let mut edited = original.clone();
    edited[2].data["verdict"] = json!("deny");
    cases.push(("edited data", edited));

    let mut removed = original.clone();
    removed.remove(2);
    cases.push(("removed entry", removed));

    let mut swapped = original.clone();
    swapped.swap(1, 3);
    cases.push(("reordered entries", swapped));

    let mut inserted = original.clone();
    inserted.insert(2, original[1].clone());
    cases.push(("duplicated entry", inserted));

    let mut relinked = original.clone();
    relinked[3].prev_hash = Some(original[1].hash.clone());
    cases.push(("changed link", relinked));

    let mut rehashed = original.clone();
    rehashed[2].data["verdict"] = json!("deny");
    rehashed[2].hash = "0".repeat(64);
    cases.push(("edited data with a made-up hash", rehashed));

    for (name, entries) in cases {
        assert!(verify_chain(&entries).is_err(), "{name} was not detected");
    }
}

/// The ruling 8114185603 on #587: only an entry callgate can write out of
/// its place, one at entry 0 of a run whose start was not stored, is shown.
/// A second start, a revocation in a run's chain and another kind in a
/// grant's are left out though their hashes hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_an_entry_callgate_never_writes_there_is_left_out_whatever_its_hash() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let store = SqliteStore::open(&path).await.expect("store");
    let journal = Journal::new(Arc::new(store), JournalConfig::default());
    for id in ["run_two_starts", "run_two_starts", "grt_started"] {
        journal.run_started(RunRecord::new(id, "python")).await;
    }
    let revoked = GrantRevoked {
        grant_id: "run_revoked".to_owned(),
        revoker: "alice".to_owned(),
        at_ms: 1,
    };
    journal.grant_revoked(revoked).await;
    journal.close().await.expect("all are stored");

    let reader = JournalReader::open(&path).await.expect("reader");
    for (id, shown, place) in [
        ("run_two_starts", &[EntryKind::RunStarted][..], 1),
        ("run_revoked", &[], 0),
        ("grt_started", &[], 0),
    ] {
        let chain = reader.chain(id).await.expect("it is read");
        let kinds: Vec<_> = chain.entries.iter().map(|entry| entry.kind).collect();
        assert_eq!(kinds, shown, "{id}");
        let left_out: Vec<_> = chain
            .left_out
            .iter()
            .map(|e| (e.position, e.fault))
            .collect();
        assert_eq!(left_out, [(place, ChainFault::WrongKind)], "{id}");
        assert_eq!(chain.broken.as_ref(), chain.left_out.first(), "{id}");
    }
}
