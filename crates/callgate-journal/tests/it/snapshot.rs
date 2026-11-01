//! JRN-001 acceptance: every end-to-end test asserts its journal against a
//! snapshot. `render` makes that possible: stable text with ids, hashes and
//! times replaced by numbered placeholders.

use callgate_journal::{JournalConfig, render};

use crate::support::{entries, memory_journal, sample_run};

#[tokio::test]
async fn jrn_001_identical_runs_render_identically() {
    // Different run ids, decision ids and times; the same behaviour.
    let first = memory_journal(JournalConfig::default());
    let second = memory_journal(JournalConfig::default());
    sample_run(&first, "run_aaaa").await;
    sample_run(&second, "run_bbbb").await;

    let a = render(&entries(&first, "run_aaaa").await);
    let b = render(&entries(&second, "run_bbbb").await);

    assert_eq!(a, b);
    assert!(!a.contains("run_aaaa"), "run ids are placeholders:\n{a}");
}

#[tokio::test]
async fn jrn_001_render_snapshot() {
    let journal = memory_journal(JournalConfig::default());
    sample_run(&journal, "run_1").await;

    insta::assert_snapshot!(render(&entries(&journal, "run_1").await));
}
