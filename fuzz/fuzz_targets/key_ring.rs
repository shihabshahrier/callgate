//! fuzzes: callgate::KeyRingText
//!
//! TRU-003 for APP-003 (#272): a key ring secret (`callgate.approval-key`,
//! `callgate.resume-key`) is the operator's, but it is read from a file or
//! the environment, so any text either parses into a ring or is refused
//! cleanly, never a panic. What the parse allocates does not grow with the
//! text: at most 8 lines are read, and no field is decoded unless it has a
//! key's length. A ring that parses holds one distinct key per line, 1 to
//! 8, and checks at any time without a panic. A refusal names a line, from
//! 1 to 8, or none, and never quotes a key.
#![no_main]

use callgate::KeyRingText;
use callgate_gate::approvals::MAX_KEYS;
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (parsed, peak) = callgate_fuzz::peak_during(|| KeyRingText::parse(text));
    assert!(peak <= 64 * 1024, "{peak} bytes allocated to parse a key ring");
    match parsed {
        Ok(ring) => {
            let ids = ring.key_ids();
            assert!((1..=MAX_KEYS).contains(&ids.len()), "{} keys", ids.len());
            assert_eq!(ids.len(), text.trim().lines().count(), "a key per line");
            let mut distinct = ids.clone();
            distinct.sort();
            distinct.dedup();
            assert_eq!(distinct.len(), ids.len(), "a key repeats");
            for now_ms in [0, 1_800_000_000_000, u64::MAX] {
                let _ = ring.check(now_ms);
            }
        }
        Err(error) => {
            assert!(error.line <= MAX_KEYS, "line {}", error.line);
            // A key is 44 characters of base64; the messages quote none.
            for field in text.split_whitespace().filter(|field| field.len() >= 24) {
                assert!(
                    !error.message.contains(field),
                    "the refusal quotes the text: {error}"
                );
            }
        }
    }
});
