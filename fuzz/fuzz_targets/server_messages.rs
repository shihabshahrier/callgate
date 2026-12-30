//! fuzzes: callgate_mcp::ServerJsonRpcMessage
//! fuzzes: callgate_mcp::KeyScan
//!
//! TRU-003 (#232): every JSON-RPC message a server sends callgate is read
//! as rmcp's `ServerJsonRpcMessage`, a downstream server's answers,
//! requests and notifications (CON-001). Any bytes parse or are
//! refused without a panic, and what parses writes back to JSON that parses
//! to the same message: reading and writing agree. A message that repeats a
//! key in any object is refused by callgate's own scan before rmcp reads it
//! (the ruling on #336), so every message rmcp reads has one reading and
//! the round trip holds with no carve-out. The `repeated_key_*` seeds are
//! such messages (callgate-mcp's `tru_003_the_repeated_key_seeds_are_refused`
//! checks the scan refuses each).
//!
//! A message that, as parsed, holds a float its field cannot hold
//! (`priority` `1e39`, which reads as infinity and writes as `null`) is
//! refused once rmcp has parsed it (`callgate_mcp::parsed_refusal`, #742), so
//! the target returns for it too. The `infinite_priority_*` seeds are such
//! messages.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rmcp::model::ServerJsonRpcMessage;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    // What callgate's scan refuses never reaches rmcp (#336).
    if callgate_mcp::repeated_key(data).is_some() {
        return;
    }
    let Ok(message) = serde_json::from_slice::<ServerJsonRpcMessage>(data) else {
        return;
    };
    // What callgate refuses after the parse never reaches it either (#742):
    // a float its field cannot hold reads as infinity, and writes as null.
    if callgate_mcp::parsed_refusal(&message).is_some() {
        return;
    }
    let written = serde_json::to_vec(&message).expect("a parsed message writes");
    let again: ServerJsonRpcMessage =
        serde_json::from_slice(&written).expect("what callgate writes parses");
    let once: Value = serde_json::from_slice(&written).expect("JSON");
    let twice = serde_json::to_value(&again).expect("a parsed message writes");
    assert_eq!(once, twice, "the message changed on a round trip");
});
