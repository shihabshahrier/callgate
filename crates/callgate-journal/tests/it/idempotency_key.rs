//! JRN-004 criterion 3 (#221; finding 2 of the review of #242): the
//! idempotency key is a function of exactly its four parts, the run id,
//! the call's sequence, the tool and the arguments' hash. The same parts
//! give the same key, changing any one part changes it, and it is 64
//! lowercase hex characters. Parts that run together (`a` and `12`
//! against `a1` and `2`) or hold the separators of a naive encoding give
//! different keys too.

use callgate_gate::args_hash;
use callgate_journal::idempotency_key;
use proptest::prelude::*;
use serde_json::{Map, Value, json};

fn hex64(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Text with the characters a naive encoding of the parts would trip on.
fn tricky() -> impl Strategy<Value = String> {
    proptest::string::string_regex(r#"[a-z0-9_.|,:"\\\[\] {}\u{0}\u{e9}]{0,12}"#)
        .expect("a valid regex")
}

/// Arguments: an object of up to four keys, each a string, an integer, a
/// boolean or null.
fn arguments() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        tricky().prop_map(Value::String),
        any::<i64>().prop_map(|n| json!(n)),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    proptest::collection::btree_map(tricky(), leaf, 0..4)
        .prop_map(|map| Value::Object(map.into_iter().collect::<Map<_, _>>()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn jrn_004_the_idempotency_key_is_a_function_of_exactly_its_four_parts(
        run in tricky(),
        seq in 0u64..1_000_000,
        tool in tricky(),
        args in arguments(),
        other_run in tricky(),
        other_seq in 0u64..1_000_000,
        other_tool in tricky(),
        other_args in arguments(),
    ) {
        let hash = args_hash(&args);
        let key = idempotency_key(&run, seq, &tool, &hash);
        prop_assert!(hex64(&key), "not 64 lowercase hex: {key}");
        prop_assert_eq!(&key, &idempotency_key(&run, seq, &tool, &hash), "not deterministic");

        if other_run != run {
            prop_assert_ne!(&key, &idempotency_key(&other_run, seq, &tool, &hash));
        }
        if other_seq != seq {
            prop_assert_ne!(&key, &idempotency_key(&run, other_seq, &tool, &hash));
        }
        if other_tool != tool {
            prop_assert_ne!(&key, &idempotency_key(&run, seq, &other_tool, &hash));
        }
        let other_hash = args_hash(&other_args);
        if other_hash != hash {
            prop_assert_ne!(&key, &idempotency_key(&run, seq, &tool, &other_hash));
        }
    }
}

#[test]
fn jrn_004_parts_that_run_together_give_different_keys() {
    let hash = args_hash(&json!({}));
    // The run id's end and the sequence's start.
    assert_ne!(
        idempotency_key("run_a", 12, "svc.t", &hash),
        idempotency_key("run_a1", 2, "svc.t", &hash)
    );
    // A separator inside a part.
    assert_ne!(
        idempotency_key("run|1", 2, "svc.t", &hash),
        idempotency_key("run", 1, "2|svc.t", &hash)
    );
    assert_ne!(
        idempotency_key("run\",1", 2, "svc.t", &hash),
        idempotency_key("run", 1, "\",2,svc.t", &hash)
    );
    // The tool against the arguments' hash.
    assert_ne!(
        idempotency_key("run", 1, "svc.t", &args_hash(&json!({"a": 1}))),
        idempotency_key("run", 1, "svc.t", &args_hash(&json!({"a": "1"})))
    );
}
