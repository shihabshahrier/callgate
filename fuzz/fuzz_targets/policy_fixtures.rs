//! fuzzes: callgate::Fixtures
//!
//! GAT-008 criterion 7 (#212, ruling 3): `callgate policy test` reads a
//! fixture file, TOML with `[[fixture]]` entries, which anyone who sends a
//! suite may have written. Any bytes must either parse or be refused with a
//! message that names the file, never panic or exhaust the stack. A file
//! that parses is within the bound and has at least one fixture, each with
//! a name, a `server.tool` and arguments nested at most `MAX_DEPTH` deep.
#![no_main]

use callgate::policy_test::{Fixtures, MAX_DEPTH, MAX_FIXTURES_BYTES};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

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
    match Fixtures::parse("fixtures.toml", data) {
        Ok(parsed) => {
            assert!(data.len() <= MAX_FIXTURES_BYTES);
            assert!(!parsed.fixtures.is_empty());
            for fixture in &parsed.fixtures {
                let call = &fixture.call;
                assert!(
                    call.tool
                        .split_once('.')
                        .is_some_and(|(s, t)| !s.is_empty() && !t.is_empty())
                );
                let arguments = Value::Object(call.arguments.clone());
                assert!(depth(&arguments) <= MAX_DEPTH, "arguments too deep");
            }
        }
        Err(error) => {
            assert!(!error.message.is_empty());
            assert!(error.to_string().starts_with("fixtures.toml"));
        }
    }
});
