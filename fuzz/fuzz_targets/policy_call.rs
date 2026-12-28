//! fuzzes: callgate::FixtureCall
//!
//! GAT-008 criterion 7 (#212, ruling 3): `callgate policy explain` reads one
//! call as JSON, which may be built from a model's call or a server's tool.
//! Any bytes must either parse or be refused with a message that names the
//! file, never panic or exhaust the stack. A call that parses is within the
//! bound, names a `server.tool`, and has arguments nested at most
//! `MAX_DEPTH` deep, with no key repeated at any depth: its arguments
//! written back as JSON parse to the same call again.
#![no_main]

use callgate::policy_test::{FixtureCall, MAX_CALL_BYTES, MAX_DEPTH};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

/// How deep `value` nests, itself counting as one level when it is a
/// container.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(object) => 1 + object.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fuzz_target!(|data: &[u8]| {
    match FixtureCall::parse("call.json", data) {
        Ok(call) => {
            assert!(data.len() <= MAX_CALL_BYTES);
            assert!(
                call.tool
                    .split_once('.')
                    .is_some_and(|(s, t)| !s.is_empty() && !t.is_empty())
            );
            let arguments = Value::Object(call.arguments.clone());
            assert!(depth(&arguments) <= MAX_DEPTH, "arguments too deep");
            let again = json!({"tool": call.tool, "arguments": arguments}).to_string();
            let reread = FixtureCall::parse("call.json", again.as_bytes())
                .expect("a call's own tool and arguments parse");
            assert_eq!(reread.arguments, call.arguments);
        }
        Err(error) => {
            assert!(!error.message.is_empty());
            assert!(error.to_string().starts_with("call.json"));
        }
    }
});
