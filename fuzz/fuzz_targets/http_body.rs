//! fuzzes: callgate_mcp::BoundedBody
//!
//! TRU-003 (#232), CON-001 (#170): an HTTP server's answer body, which it
//! controls, is read in chunks no further than the bound on one message. A
//! `Content-Length` over the bound is refused before any of the body is
//! read; a body that grows past it stops being read at the chunk that
//! passes it. What is kept never passes the bound, whatever the length the
//! server declares.
//!
//! Needs the reading in `http.rs`'s `read_bounded` as a public, synchronous
//! step, `callgate_mcp::BoundedBody::read(declared, chunks, bound)`, over
//! any chunks: `BoundedBody::Whole(bytes)` or `BoundedBody::Over(size)`,
//! where `size` is the declared length, or the bytes read so far.
#![no_main]

use std::cell::Cell;

use callgate_mcp::BoundedBody;
use libfuzzer_sys::fuzz_target;

#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    // The bound, the declared length (0xffff for none), the chunk size,
    // then the body.
    let [bound, declared_hi, declared_lo, step, body @ ..] = data else {
        return;
    };
    let bound = usize::from(*bound) * 16;
    let declared = u16::from_be_bytes([*declared_hi, *declared_lo]);
    let declared = (declared != u16::MAX).then_some(u64::from(declared));
    let step = usize::from(*step).max(1);
    let pulled = Cell::new(0usize);
    let chunks = body.chunks(step).inspect(|_| pulled.set(pulled.get() + 1));
    let (read, peak) = callgate_fuzz::peak_during(|| BoundedBody::read(declared, chunks, bound));
    // A growing buffer may hold twice what it keeps, but never what a
    // declared length over the bound asks for.
    assert!(
        peak <= 2 * bound + step + 4096,
        "{peak} bytes allocated under a bound of {bound}"
    );
    match read {
        BoundedBody::Whole(bytes) => {
            assert!(
                declared.is_none_or(|d| d <= bound as u64),
                "{declared:?} over {bound} was read"
            );
            assert!(bytes.len() <= bound, "{} bytes kept", bytes.len());
            assert_eq!(bytes, body, "the body is not what was sent");
        }
        BoundedBody::Over(Some(size)) if declared.is_some_and(|d| d > bound as u64) => {
            assert_eq!(Some(size), declared);
            assert_eq!(pulled.get(), 0, "a body declared over the bound was read");
        }
        BoundedBody::Over(Some(size)) => {
            assert!(size > bound as u64, "over at {size}, within {bound}");
            assert!(
                body.len() > bound,
                "a body of {} bytes is over {bound}",
                body.len()
            );
            // Reading stops at the chunk that passes the bound.
            assert_eq!(
                pulled.get(),
                bound / step + 1,
                "chunks of {step} pulled past the bound"
            );
        }
        BoundedBody::Over(None) => panic!("over, with no size"),
    }
});
