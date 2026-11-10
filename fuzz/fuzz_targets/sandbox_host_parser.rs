//! fuzzes: callgate_proto::WorkerMessage
//!
//! EXE-001 / TRU-003: the host-side parser of the sandbox protocol reads what a
//! sandboxed script controls. Any byte stream must decode to messages or an
//! error, without panics, hangs or unbounded allocation.
#![no_main]

use libfuzzer_sys::fuzz_target;

// Ruling 3 on #232: what one input may make the parser allocate.
#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    // Decode frames until the stream ends or an error, as the host does on a
    // worker's stdout.
    let mut rest = data;
    loop {
        // A frame's length prefix may claim far more than the stream holds:
        // the parser reads from the buffer and allocates for what it
        // decodes, never for what a prefix claims.
        let (decoded, peak) = callgate_fuzz::peak_during(|| callgate_proto::decode_worker_message(rest));
        assert!(
            peak <= 16 * rest.len() + 64 * 1024,
            "{peak} bytes allocated to decode from {} bytes",
            rest.len()
        );
        let Ok(Some((_, used))) = decoded else {
            break;
        };
        assert!(used > 4 && used <= rest.len(), "a frame claimed {used} of {} bytes", rest.len());
        rest = &rest[used..];
    }
});
