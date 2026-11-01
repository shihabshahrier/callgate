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
