//! fuzzes: callgate_proto::SchemaAnswer
//!
//! #347 (ADR-019, criterion 6), TRU-003: the host reads a schema worker's
//! answers, and a schema worker has read a server's schema, so what it
//! sends is untrusted. Any byte stream must decode to answers or an error,
//! without panics, hangs or unbounded allocation; a frame is never over
//! `MAX_SCHEMA_ANSWER_BYTES`; and every answer that decodes encodes back to
//! the same frame's meaning.
#![no_main]

use callgate_proto::schema::{MAX_SCHEMA_ANSWER_BYTES, decode_schema_answer};
use libfuzzer_sys::fuzz_target;

// Ruling 3 on #232: what one input may make the parser allocate.
#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    // Decode frames until the stream ends or an error, as the host does on
    // a schema worker's stdout.
    let mut rest = data;
    loop {
        let (decoded, peak) = callgate_fuzz::peak_during(|| decode_schema_answer(rest));
        assert!(
            peak <= 16 * rest.len() + 64 * 1024,
            "{peak} bytes allocated to decode from {} bytes",
            rest.len()
        );
        let Ok(Some((answer, used))) = decoded else {
            break;
        };
        assert!(
            used > 4 && used <= rest.len() && used <= 4 + MAX_SCHEMA_ANSWER_BYTES,
            "a frame claimed {used} of {} bytes",
            rest.len()
        );
        // What decodes, encodes, and decodes to itself.
        let again = answer.encode().expect("a decoded answer encodes");
        let (back, _) = decode_schema_answer(&again)
            .expect("its encoding decodes")
            .expect("whole");
        assert_eq!(back, answer);
        rest = &rest[used..];
    }
});
