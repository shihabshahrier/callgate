//! fuzzes: callgate::RequestState
//!
//! TRU-003 for APP-003 (#272; agreed on 24 Nov): an MCP client echoes the
//! `requestState` callgate gave it (APP-005), so any text either verifies
//! or is refused, never a panic, whatever the key rings it is checked
//! under. A text longer than `MAX_REQUEST_STATE_CHARS` is refused before
//! anything in it is decoded, so what verifying allocates stays small.
//! What verifies is exactly what `RequestState::sign` writes for it, under
//! the approval key ring for a request's state and a plan's (APP-001) and
//! the resume key ring for a stored run's, so one state has one text. A
//! stored run's state and a plan's verify only for their own user, and a
//! stored run's never without the resume key ring. Expiry is
//! the callers' check (`mcp.rs` refuses a state past its `expires_at_ms`),
//! not `verify`'s: a state past its expiry verifies here, as the seed
//! `valid_past_its_expiry` does.
#![no_main]

use std::sync::LazyLock;

use callgate::{MAX_REQUEST_STATE_CHARS, RequestState};
use callgate_gate::approvals::{KeyLine, KeyRing};
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

/// A ring of one key of 32 bytes of `byte`, with no expiry.
fn ring(byte: u8) -> KeyRing {
    KeyRing::new(vec![KeyLine {
        secret: [byte; 32],
        expires_at_ms: None,
    }])
    .expect("a ring of one key")
}

/// The seeds' approval key ring (bytes of 1) and resume key ring (bytes of
/// 2).
static KEYS: LazyLock<KeyRing> = LazyLock::new(|| ring(1));
static RESUME: LazyLock<KeyRing> = LazyLock::new(|| ring(2));

/// The user every seed is signed for, and the time it is checked at.
const USER: &str = "local";
const NOW_MS: u64 = 1_800_000_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (keys, resume) = (&*KEYS, &*RESUME);
    let mut ours = None;
    for resume_keys in [Some(resume), None] {
        let (state, peak) = callgate_fuzz::peak_during(|| {
            RequestState::verify(text, keys, resume_keys, USER, NOW_MS)
        });
        assert!(peak <= 256 * 1024, "{peak} bytes allocated to verify a state");
        let Some(state) = state else {
            continue;
        };
        assert!(text.len() <= MAX_REQUEST_STATE_CHARS);
        let signer = match &state.run_id {
            Some(_) if !state.plan => {
                resume_keys.expect("a stored run's state needs the resume ring")
            }
            _ => keys,
        };
        assert_eq!(state.sign(signer, USER), text, "two texts for one state");
        ours = ours.or(state.run_id);
    }
    // A stored run's or a plan's state of `USER` is not another user's.
    if ours.is_some() {
        assert_eq!(
            RequestState::verify(text, keys, Some(resume), "someone", NOW_MS),
            None,
            "another user's run verified"
        );
    }
});
