//! CON-001 (#170): callgate splits an HTTP server's SSE response, which the
//! server controls, into events bounded at 16 MiB (here at a bound the input
//! sets), before the SSE parser reads them. Any byte stream, in any chunks,
//! must split without panics or unbounded allocation; the bytes passed on
//! must not depend on where the chunks were cut; and each event passed on
//! must be within the bound, unless it is the error callgate puts in place
//! of an answer over it.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The first byte sets the bound, the second where the chunks are cut.
    let [bound, step, bytes @ ..] = data else {
        return;
    };
    let bound = usize::from(*bound);
    let step = usize::from(*step).max(1);
    let whole = callgate_mcp::split_sse_events(bytes, &[], bound);
    let cuts: Vec<usize> = (step..bytes.len()).step_by(step).collect();
    let chunked = callgate_mcp::split_sse_events(bytes, &cuts, bound);
    assert_eq!(whole, chunked, "the output depends on the chunks");
    let (passed, _) = whole;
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
