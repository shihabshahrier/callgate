//! fuzzes: callgate::MetaToolCall
//!
//! TRU-003 (#232), EXP-002: the arguments of `search_tools`, `get_tool`,
//! `call_tool` and `execute_code` are the model's. Any arguments parse into
//! a call or are refused with a DX-002 error, without a panic. An error's
//! sentences are bounded (1,024 bytes each, data.md "Redact, then cut"), and
//! it quotes a key the model wrote only when that key, escaped, is at most
//! 256 bytes (#146, #147).
//!
//! Needs code mode's argument checks (`Args` in `code.rs`) as a public step
//! before any meta-tool acts: `callgate::MetaToolCall::parse(tool,
//! arguments)`, giving the parsed call or the `ModelError` the model gets.
#![no_main]

use callgate::MetaToolCall;
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const TOOLS: [&str; 5] = [
    "search_tools",
    "get_tool",
    "call_tool",
    "execute_code",
    "nope",
];

fuzz_target!(|data: &[u8]| {
    let [which, arguments @ ..] = data else {
        return;
    };
    let tool = TOOLS[usize::from(*which) % TOOLS.len()];
    let Ok(arguments) = serde_json::from_slice::<Map<String, Value>>(arguments) else {
        return;
    };
    let Err(error) = MetaToolCall::parse(tool, &arguments) else {
        return;
    };
    for sentence in [error.message(), error.reason(), error.next()] {
        assert!(
            sentence.len() <= 1024,
            "a sentence of {} bytes",
            sentence.len()
        );
    }
    let text = error.text();
    for key in arguments.keys() {
        let escaped = format!("{key:?}");
        if escaped.len() > 256 && key.len() >= 32 {
            assert!(
                !text.contains(key.as_str()),
                "a key of {} bytes was quoted",
                key.len()
            );
        }
    }
});
