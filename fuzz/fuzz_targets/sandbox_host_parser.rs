//! EXE-001 / TRU-003: the host-side parser of the sandbox protocol reads what a
//! sandboxed script controls. Any byte stream must decode to messages or an
//! error, without panics, hangs or unbounded allocation.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Decode frames until the stream ends or an error, as the host does on a
    // worker's stdout.
    let mut rest = data;
    while let Ok(Some((_, used))) = callgate_proto::decode_worker_message(rest) {
        assert!(used > 4 && used <= rest.len(), "a frame claimed {used} of {} bytes", rest.len());
        rest = &rest[used..];
    }
});
