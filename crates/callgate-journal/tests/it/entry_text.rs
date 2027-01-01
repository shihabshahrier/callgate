//! JRN-001 (#425): what `append` writes is always read back. An entry whose
//! text is not the canonical text of its value is refused, so the canonical
//! text must be a fixed point: were it not, an honest run would end as one
//! whose chain cannot be trusted, and no retry would help.

use std::sync::Arc;

use callgate_gate::{Call, Gate, InForce, RunState, canonical_json};
use callgate_journal::{
    CallRecord, Entry, EntryKind, EntryText, Journal, JournalConfig, MemoryStore, RunEnd,
    RunFinished, RunRecord, SqliteStore, Store, verify_chain,
};
use callgate_policy::{Policy, Rule, Verdict};
use proptest::prelude::*;
use serde_json::{Value, json};

use crate::support::FixedState as _;

/// The key serde_json writes its own numbers under. An object that holds it
/// first does not read back as the object it is.
const NUMBER_KEY: &str = "$serde_json::private::Number";

/// The reviewer's value (8111689537 on #587): it parses, and its canonical
/// text, where the key sorts first, does not.
fn unreadable() -> Value {
    let text = format!(r#"{{"a":1,"{NUMBER_KEY}":"x"}}"#);
    serde_json::from_str(&text).expect("it parses")
}

fn entry(index: u64, data: Value, prev_hash: Option<String>) -> Entry {
    Entry {
        run_id: "run_1".to_owned(),
        index,
        kind: EntryKind::RunState,
        data,
        prev_hash,
        hash: format!("{index:064x}"),
    }
}

/// The writer checks its own text (ruling 8111787331): an entry whose text
/// no read would take back is refused, and nothing it came with is stored.
/// The refusal says nothing the entry holds, and is no chain that cannot be
/// trusted: what is stored is whole.
async fn refuses_what_no_read_takes_back(store: &impl Store) {
    let first = entry(0, json!({"state": "running"}), None);
    let second = entry(1, unreadable(), Some(first.hash.clone()));
    let error = store
        .append(&[first.clone(), second])
        .await
        .expect_err("an entry no read takes back was stored");
    assert!(!error.to_string().contains("private"), "{error}");
    assert!(!error.is_undecodable(), "{error}");
    let stored = store.entries("run_1").await.expect("the run is read");
    assert_eq!(stored, [], "part of the write was stored");
    store.append(&[first]).await.expect("the store goes on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_an_entry_no_read_takes_back_is_not_stored() {
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(dir.path().join("journal.db")).await;
    refuses_what_no_read_takes_back(&store.expect("store")).await;
    refuses_what_no_read_takes_back(&MemoryStore::default()).await;
}

/// The same through the journal: the call is refused before it could be
/// sent, its run is the one that is told, and another run whose records
/// wait in the same batch is stored whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_a_call_no_read_would_take_back_fails_only_its_run() {
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(dir.path().join("journal.db")).await;
    let store = Arc::new(store.expect("store"));
    let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
    for run in ["run_1", "run_2"] {
        journal.run_started(RunRecord::new(run, "python")).await;
    }
    journal.flush().await.expect("both started");

    let args = unreadable();
    let (call, other) = (
        CallRecord::new("run_1", 1, "svc.refund", args.clone()),
        CallRecord::new("run_2", 1, "svc.refund", json!({"a": 1})),
    );
    journal.call(call).await;
    journal.call(other).await;
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let gate = Gate::new(journal.clone());
    // Whatever the gate says, a call is sent only while its run is writable
    // (data.md, "Journal": no audit, no action), which is asked after it.
    let _ = gate
        .check_fixed(
            &in_force,
            &Call::new("svc.refund", args).sequence(1),
            &RunState::new("run_1"),
        )
        .await;
    assert!(journal.ensure_writable("run_1").is_err(), "it is not told");
    assert!(journal.ensure_writable("run_2").is_ok(), "the other is");
    journal
        .run_finished(RunFinished::new("run_2", RunEnd::Done))
        .await;
    let _ = journal.flush().await;

    let failed = store.entries("run_1").await.expect("run_1 is read");
    verify_chain(&failed).expect("what is stored of it is whole");
    let whole = store.entries("run_2").await.expect("run_2 is read");
    verify_chain(&whole).expect("the other run is whole");
    let kinds: Vec<_> = whole.iter().map(|entry| entry.kind).collect();
    let expected = [
        EntryKind::RunStarted,
        EntryKind::Call,
        EntryKind::RunFinished,
    ];
    assert_eq!(kinds, expected);
}

/// A number literal: any JSON allows, and the forms where a reader that
/// goes through a double, or through 64 bits, writes something else.
fn number() -> impl Strategy<Value = String> {
    let any_form = "-?(0|[1-9][0-9]{0,30})(\\.[0-9]{1,25})?([eE][+-]?[0-9]{1,3})?";
    prop_oneof![
        4 => proptest::string::string_regex(any_form).expect("a valid regex"),
        1 => any::<f64>()
            .prop_filter("JSON has no such number", |n| n.is_finite())
            .prop_map(|n| format!("{n:e}")),
        1 => proptest::sample::select(vec![
            "0", "-0", "-0.0", "0e0", "-0E-5", "1.0", "1.00", "1e2", "100", "1E+2", "1e400",
            "-1e400", "1e-400", "1e21", "1e20", "123456789012345678901234567890", "1e-6",
            "1e-7", "9007199254740993", "9007199254740993.0", "18446744073709551616",
            "-9223372036854775809", "5e-324", "1.7976931348623157e308", "0.1", "0.10",
        ])
        .prop_map(str::to_owned),
    ]
}

/// The stand-in for [`NUMBER_KEY`] in a generated text: put in place once the
/// text is read, since the reader takes the key for a number.
const STAND_IN: &str = "number key";

/// `value` with every key that is [`STAND_IN`] made [`NUMBER_KEY`].
fn with_number_key(value: Value) -> Value {
    match value {
        Value::Array(items) => items.into_iter().map(with_number_key).collect(),
        Value::Object(map) => {
            let named = |(key, value)| {
                let key = if key == STAND_IN {
                    NUMBER_KEY.to_owned()
                } else {
                    key
                };
                (key, with_number_key(value))
            };
            Value::Object(map.into_iter().map(named).collect())
        }
        other => other,
    }
}

/// A key: a string, and now and then [`NUMBER_KEY`]'s stand-in.
fn key() -> impl Strategy<Value = String> {
    prop_oneof![30 => string(), 1 => Just(format!("\"{STAND_IN}\""))]
}

/// A string literal: raw text with what must be escaped escaped, and
/// escapes JSON allows but does not need. Half of it is past U+FFFF or just
/// under it, where an order by UTF-16 and one by code points differ.
fn string() -> impl Strategy<Value = String> {
    let part = prop_oneof![
        any::<char>().prop_map(raw),
        proptest::sample::select(vec![
            '\u{0}',
            '\u{1f}',
            '\u{7f}',
            '"',
            '\\',
            '/',
            '\u{2028}',
            '\u{d7ff}',
            '\u{e000}',
            '\u{fffd}',
            '\u{ffff}',
            '\u{10000}',
            '\u{1f600}',
            '\u{10ffff}',
        ])
        .prop_flat_map(|c| prop_oneof![Just(raw(c)), Just(escaped(c))]),
    ];
    proptest::collection::vec(part, 0..5).prop_map(|parts| format!("\"{}\"", parts.concat()))
}

/// `c` as a serializer writes it inside a literal.
fn raw(c: char) -> String {
    let quoted = Value::from(c.to_string()).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

/// `c` as `\u` escapes, which JSON allows for any character.
fn escaped(c: char) -> String {
    let mut units = [0; 2];
    let units = c.encode_utf16(&mut units);
    units.iter().map(|unit| format!("\\u{unit:04X}")).collect()
}

/// A JSON text, spaced, with its keys in any order and some repeated.
fn json_text() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        4 => number(),
        2 => string(),
        1 => proptest::sample::select(vec!["true", "false", "null", "{}", "[ ]"])
            .prop_map(str::to_owned),
    ];
    leaf.prop_recursive(5, 40, 5, |inner| {
        let list = proptest::collection::vec(inner.clone(), 0..5)
            .prop_map(|items| format!("[{}]", items.join(" ,")));
        let object = proptest::collection::vec((key(), inner), 0..5).prop_map(|members| {
            let members: Vec<_> = members
                .into_iter()
                .map(|(key, value)| format!("{key} : {value}"))
                .collect();
            format!("{{ {} }}", members.join(", "))
        });
        prop_oneof![list, object]
    })
}

/// Whether a store takes `data` as an entry's.
fn is_stored(data: &Value) -> bool {
    let runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = { runtime }.build().expect("runtime");
    let store = MemoryStore::default();
    let stored = runtime.block_on(store.append(&[entry(0, data.clone(), None)]));
    stored.is_ok()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_048))]

    /// The writer's check passes exactly when the entry's text is read back
    /// as that text, and it passes for every value without
    /// [`NUMBER_KEY`]: no honest entry is refused.
    #[test]
    fn jrn_001_what_append_writes_is_read_back(text in json_text()) {
        let value: Value = serde_json::from_str(&text).expect("a JSON text");
        let has_key = text.contains(STAND_IN);
        let value = with_number_key(value);
        let written = canonical_json(&value);
        let read = EntryText::parse(&written).map(EntryText::into_data);
        let read_back = read.as_ref().is_ok_and(|read| canonical_json(read) == written);
        prop_assert!(read_back || has_key, "{read:?}: {written} is refused, of {text}");
        prop_assert_eq!(is_stored(&value), read_back, "{}", written);
    }
}
