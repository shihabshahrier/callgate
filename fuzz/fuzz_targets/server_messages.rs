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
//!
//! So is a message whose parse made a key serde_json keeps for itself: a
//! number that does not fit 64 bits where rmcp reads an object, which
//! serde_json hands over as a map keyed `$serde_json::private::Number`
//! (`made_key_*` seeds). And what the target writes must pass callgate's
//! own scan: what callgate writes, callgate would read.
//!
//! A refused message must hold what its refusal says (#756): with each
//! number a 32-bit float cannot hold made `1.5`, the text is no longer
//! refused as not finite; a made key's value is a number of the text
//! (`callgate_mcp::refusal_holds`). Otherwise the refusal would hide what
//! this target looks for, a message rmcp reads differently the second time,
//! so the target fails with a message of its own.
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
    // a float its field cannot hold, or a key serde_json keeps for itself
    // that the parse made. The message must hold what the refusal says, or
    // the refusal hides the instability this target looks for (#756).
    if let Some((refusal, step)) = callgate_mcp::parsed_refusal_step(&message) {
        if let Err(missing) = callgate_mcp::refusal_holds::<ServerJsonRpcMessage>(
            data,
            &refusal,
            callgate_mcp::parsed_refusal,
        ) {
            panic!(
                "parsed_refusal's {step:?} step refused a message as {}, but the message {missing}",
                refusal.named(None)
            );
        }
        return;
    }
    let written = serde_json::to_vec(&message).expect("a parsed message writes");
    // What callgate writes, callgate would read: its own scan passes it
    // (#742; the architect's ruling 8207388802 on #746).
    assert!(
        callgate_mcp::repeated_key(&written).is_none(),
        "callgate's own scan refuses what callgate wrote"
    );
    let again: ServerJsonRpcMessage =
        serde_json::from_slice(&written).expect("what callgate writes parses");
    let once: Value = serde_json::from_slice(&written).expect("JSON");
    let twice = serde_json::to_value(&again).expect("a parsed message writes");
    assert_eq!(once, twice, "the message changed on a round trip");
});
