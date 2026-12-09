//! fuzzes: callgate_mcp::Events
//!
//! CON-001 (#170): callgate splits an HTTP server's SSE response, which the
//! server controls, into events bounded at 16 MiB (here at a bound the input
//! sets), before the SSE parser reads them. Any byte stream, in any chunks,
//! must split without panics or unbounded allocation; the bytes passed on
//! must not depend on where the chunks were cut; and each event passed on
//! must be within the bound, unless it is the error callgate puts in place
//! of an answer over it. And no event `sse-stream` reads from the bytes
//! passed on, as rmcp reads them, repeats a key or nests too deep (#336; F1
//! of the architect's review of #339): the scan reads what the parser is
//! handed, never a second framing of the stream.
#![no_main]

use libfuzzer_sys::fuzz_target;

// Ruling 3 on #232: what one input may make the parser allocate.
#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    // The first byte sets the bound, the second where the chunks are cut.
    let [bound, step, bytes @ ..] = data else {
        return;
    };
    let bound = usize::from(*bound);
    let step = usize::from(*step).max(1);
    let (whole, peak) =
        callgate_fuzz::peak_during(|| callgate_mcp::split_sse_events(bytes, &[], bound));
    assert!(
        peak <= 4 * bytes.len() + 64 * 1024,
        "{peak} bytes allocated to split {} bytes",
        bytes.len()
    );
    let cuts: Vec<usize> = (step..bytes.len()).step_by(step).collect();
    let chunked = callgate_mcp::split_sse_events(bytes, &cuts, bound);
    assert_eq!(whole, chunked, "the output depends on the chunks");
    let (passed, _) = whole;
    for data in parsed(&passed) {
        assert!(
            callgate_mcp::refusal(data.as_bytes()).is_none(),
            "an event that is refused was passed on: {data:?}"
        );
    }
    // Each event passed on ends with a blank line (the last one may be the
    // unfinished end of the response), and is counted as rmcp counts it: its
    // lines, one byte for each line's end.
    let mut size = 0;
    for line in passed.split_inclusive(|b| *b == b'\n') {
        if line == b"\n" {
            size = 0;
            continue;
        }
        size += line.len();
        let replaced = line.starts_with(b"data: {\"jsonrpc\":\"2.0\",\"id\":");
        assert!(
            replaced || size <= bound,
            "an event of {size} bytes passed, over {bound}"
        );
    }
});

/// The `data` of each event `sse-stream` reads from `passed`, as rmcp reads
/// it, up to its first error (rmcp drops the stream there).
fn parsed(passed: &[u8]) -> Vec<String> {
    use futures_util::{FutureExt as _, StreamExt as _};
    let chunks = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::copy_from_slice(
        passed,
    ))]);
    let mut events = sse_stream::SseStream::from_bytes_stream(chunks);
    let mut data = Vec::new();
    while let Some(Some(Ok(event))) = events.next().now_or_never() {
        data.extend(event.data);
    }
    data
}
