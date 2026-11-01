//! JRN-001: append-only, hash-chained per run, so tampering is detectable
//! (data.md: "each record includes the hash of the previous one").

use callgate_journal::{Entry, JournalConfig, verify_chain};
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
