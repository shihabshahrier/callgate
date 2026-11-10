//! fuzzes: callgate_mcp::ServerJsonRpcMessage
//!
//! TRU-003 (#232): every JSON-RPC message a server sends callgate is read
//! as rmcp's `ServerJsonRpcMessage`, a downstream server's answers,
//! requests and notifications (CON-001). Any bytes parse or are
//! refused without a panic, and what parses writes back to JSON that parses
//! to the same message: reading and writing agree.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rmcp::model::ServerJsonRpcMessage;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(message) = serde_json::from_slice::<ServerJsonRpcMessage>(data) else {
        return;
    };
    let written = serde_json::to_vec(&message).expect("a parsed message writes");
    let again: ServerJsonRpcMessage =
        serde_json::from_slice(&written).expect("what callgate writes parses");
    let once: Value = serde_json::from_slice(&written).expect("JSON");
    let twice = serde_json::to_value(&again).expect("a parsed message writes");
    assert_eq!(once, twice, "the message changed on a round trip");
});
