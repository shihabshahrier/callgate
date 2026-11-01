//! EXE-001 acceptance: a property test round-trips every message type.

use callgate_proto::{decode_host_message, decode_worker_message};
use proptest::prelude::*;

use crate::strategies::{host_message, worker_message};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn exe_001_round_trip_worker_messages(message in worker_message()) {
        let bytes = message.encode().expect("encode");

        let (decoded, used) = decode_worker_message(&bytes)
            .expect("decode")
            .expect("a complete frame");

        prop_assert_eq!(decoded, message);
        prop_assert_eq!(used, bytes.len());
    }

    #[test]
    fn exe_001_round_trip_host_messages(message in host_message()) {
        let bytes = message.encode().expect("encode");

        let (decoded, used) = decode_host_message(&bytes)
            .expect("decode")
            .expect("a complete frame");

        prop_assert_eq!(decoded, message);
        prop_assert_eq!(used, bytes.len());
    }

    /// Any prefix of a valid frame is "not yet", never an error or a message.
    #[test]
    fn exe_001_prefixes_of_a_frame_are_incomplete(message in worker_message(), cut in any::<prop::sample::Index>()) {
        let bytes = message.encode().expect("encode");
        let cut = cut.index(bytes.len());

        prop_assert!(matches!(decode_worker_message(&bytes[..cut]), Ok(None)));
    }

    /// Arbitrary bytes never panic the host parser, and a decoded frame never
    /// claims more bytes than it was given.
    #[test]
    fn exe_001_arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(Some((_, used))) = decode_worker_message(&bytes) {
            prop_assert!(used > 4 && used <= bytes.len());
        }
    }
}
