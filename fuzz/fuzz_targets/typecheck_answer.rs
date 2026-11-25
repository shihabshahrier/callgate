//! fuzzes: callgate_proto::CheckerMessage
//!
//! EXE-005 / TRU-003 (OQ3 on #228): the host reads the type checker's
//! answers as untrusted, since the checker parses the model's text. Any
//! byte stream decodes to messages that keep every bound, or to an error,
//! without panics or allocating past 16 times its size plus 64 KiB,
//! whatever a length prefix claims.
#![no_main]

use callgate_proto::typecheck::{
    CheckerMessage, MAX_CANDIDATES, MAX_FINDINGS, MAX_NAME_BYTES, decode_checker_message,
};
use libfuzzer_sys::fuzz_target;

// Ruling 3 on #232: what one input may make the parser allocate.
#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    loop {
        let (decoded, peak) = callgate_fuzz::peak_during(|| decode_checker_message(rest));
        assert!(
            peak <= 16 * rest.len() + 64 * 1024,
            "decoding {} bytes allocated {peak}",
            rest.len()
        );
        let Ok(Some((message, used))) = decoded else {
            return;
        };
        if let CheckerMessage::Checked { findings, .. } = &message {
            assert!(findings.len() <= MAX_FINDINGS);
            for finding in findings {
                assert!(finding.line >= 1 && finding.column >= 1);
                assert!(finding.tool.len() <= MAX_NAME_BYTES);
                assert!(finding.candidates.len() <= MAX_CANDIDATES);
            }
        }
        rest = &rest[used..];
    }
});
