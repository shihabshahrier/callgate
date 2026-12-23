//! fuzzes: callgate_gate::TokenForm
//!
//! TRU-003 for APP-003 (#272): an approval token, `v1.<key id>.<base64url
//! tag>`, comes back from an approval channel (APP-005 on), so it is
//! untrusted. Any text either has the token's form or is refused as
//! malformed, never a panic, and parsing allocates a few bytes whatever its
//! length. A form that parses writes back to the same text, so one tag has
//! one token. A token checks against a ring of one key only as the token
//! that key signs, and one that is not well formed is refused as
//! malformed, before its key is looked up.
#![no_main]

use std::sync::LazyLock;

use callgate_gate::approvals::{
    Invalid, KeyLine, KeyRing, MAX_TOKEN_CHARS, TokenForm, check_for, sign_for,
};
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

/// The ring the seeds' valid token is signed under: one key of 32 bytes of
/// 7, with no expiry.
static RING: LazyLock<KeyRing> = LazyLock::new(|| {
    KeyRing::new(vec![KeyLine {
        secret: [7; 32],
        expires_at_ms: None,
    }])
    .expect("a ring of one key")
});

/// What the seeds' valid token is signed for.
const PURPOSE: &str = "fuzz";
const BYTES: &str = "bytes";
const NOW_MS: u64 = 1_800_000_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(token) = std::str::from_utf8(data) else {
        return;
    };
    let ring = &*RING;
    let (form, peak) = callgate_fuzz::peak_during(|| TokenForm::parse(token));
    assert!(peak <= 1024, "{peak} bytes allocated to parse a token");
    match &form {
        Ok(form) => {
            assert!(token.len() <= MAX_TOKEN_CHARS, "{} characters", token.len());
            assert_eq!(form.key_id.len(), 16);
            assert!(form.key_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert_eq!(form.text(), token, "two texts for one token");
        }
        Err(invalid) => assert_eq!(*invalid, Invalid::Malformed),
    }
    let (checked, peak) =
        callgate_fuzz::peak_during(|| check_for(ring, PURPOSE, token, BYTES, NOW_MS));
    assert!(peak <= 4096, "{peak} bytes allocated to check a token");
    if checked.is_ok() {
        assert_eq!(token, sign_for(ring, PURPOSE, BYTES), "another token verified");
    }
    if form.is_err() {
        assert_eq!(checked, Err(Invalid::Malformed));
    }
});
