//! fuzzes: callgate_proto::WorkerMessage
//!
//! EXE-001: whatever the host-side parser accepts, it encodes back to a frame
//! that decodes to the same message.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some((message, _))) = callgate_proto::decode_worker_message(data) {
        let bytes = message.encode().expect("a decoded message encodes");
        let (again, used) = callgate_proto::decode_worker_message(&bytes)
            .expect("an encoded message decodes")
            .expect("a complete frame");
        assert_eq!(again, message);
        assert_eq!(used, bytes.len());
    }
});
