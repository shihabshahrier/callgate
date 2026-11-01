//! GAT-001: the arguments hash a permit is bound to (and that the dispatcher
//! re-checks). Same arguments, same hash; any other arguments, another hash.

use callgate_gate::args_hash;
use proptest::prelude::*;
use serde_json::{Value, json};

#[test]
fn gat_001_args_hash_is_64_lowercase_hex() {
    let hex = args_hash(&json!({"a": 1})).to_string();

    assert_eq!(hex.len(), 64, "{hex}");
    assert!(
        hex.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')),
        "{hex}"
    );
}

#[test]
fn gat_001_args_hash_ignores_key_order() {
    let a: Value =
        serde_json::from_str(r#"{"owner":"acme","n":7,"nested":{"x":1,"y":[1,2]}}"#).expect("json");
    let b: Value =
        serde_json::from_str(r#"{"nested":{"y":[1,2],"x":1},"n":7,"owner":"acme"}"#).expect("json");

    assert_eq!(args_hash(&a), args_hash(&b));
}

#[test]
fn gat_001_args_hash_tells_apart_values_that_look_alike() {
    let pairs = [
        (json!({"n": 1}), json!({"n": "1"})),
        (json!({"n": 1}), json!({"n": 1.5})),
        (json!({"a": [1, 2]}), json!({"a": [2, 1]})),
        (json!({"a": null}), json!({})),
        (json!({"a": "x", "b": "y"}), json!({"a": "xb", "": "y"})),
        // Above 2^53 a double cannot hold these exactly; the hash must still
        // tell them apart, or an approval for one id would verify for the other.
        (
            json!({"id": 1_234_567_890_123_456_789_u64}),
            json!({"id": 1_234_567_890_123_456_788_u64}),
        ),
        (
            json!({"id": 9_007_199_254_740_993_u64}),
            json!({"id": 9_007_199_254_740_992_u64}),
        ),
    ];
    for (a, b) in pairs {
        assert_ne!(args_hash(&a), args_hash(&b), "{a} and {b} share a hash");
    }
}

fn small_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        "[a-c]{0,3}".prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map("[a-c]{0,2}", inner, 0..4)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn gat_001_equal_arguments_hash_equal_and_different_ones_differ(a in small_json(), b in small_json()) {
        prop_assert_eq!(args_hash(&a) == args_hash(&b), a == b);
    }
}

/// The worked example in data.md, "Canonical arguments" (#55), verified
/// independently of the implementation.
#[test]
fn gat_001_args_hash_matches_the_worked_example() {
    let args: Value = serde_json::from_str(
        r#"{"reason": "duplicate charge", "order_id": 1234567890123456789, "notify": true, "amount": 450.5}"#,
    )
    .expect("json");
    let neighbour: Value = serde_json::from_str(
        r#"{"reason": "duplicate charge", "order_id": 1234567890123456788, "notify": true, "amount": 450.5}"#,
    )
    .expect("json");

    assert_eq!(
        args_hash(&args).to_string(),
        "2dd724a2555df653770700ac266b1e90c447ff0d2287b2f563bacae964438122"
    );
    assert_eq!(
        args_hash(&neighbour).to_string(),
        "866ac4ff5f17eece6c97b587197b13c031138fc8fabb95c6164446aef6f448e1"
    );
}

#[test]
fn gat_001_args_hash_is_exact_for_integers_beyond_64_bits() {
    // "Integers of any size are written exactly": these must survive parsing
    // and canonicalization without rounding.
    let a: Value = serde_json::from_str(r#"{"id": 123456789012345678901234567890}"#).expect("json");
    let b: Value = serde_json::from_str(r#"{"id": 123456789012345678901234567891}"#).expect("json");

    assert_ne!(args_hash(&a), args_hash(&b));
}

#[test]
fn gat_001_args_hash_follows_jcs_for_non_integers() {
    // RFC 8785 number formatting for numbers with a fraction or exponent.
    let pairs = [
        (r#"{"n": 1.0}"#, r#"{"n": 1}"#),
        (r#"{"n": 1e2}"#, r#"{"n": 100}"#),
        (r#"{"n": 4.50}"#, r#"{"n": 4.5}"#),
    ];
    for (a, b) in pairs {
        let a: Value = serde_json::from_str(a).expect("json");
        let b: Value = serde_json::from_str(b).expect("json");
        assert_eq!(args_hash(&a), args_hash(&b), "{a} vs {b}");
    }
}
