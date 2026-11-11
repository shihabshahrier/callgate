//! fuzzes: callgate_proto::SpanContext
//!
//! JRN-006, ruling OQ2 on #223: a client's `_meta.traceparent` is parsed
//! strictly before it becomes a run span's parent. Any text must parse or
//! be refused without a panic; what parses is exactly 55 characters,
//! version `00`, with ids that are not all zero, and writes back to text
//! that parses to the same context.
#![no_main]

use callgate_proto::trace::parse_traceparent;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Some(context) = parse_traceparent(text) {
        assert_eq!(text.len(), 55, "{text:?}");
        assert!(text.starts_with("00-"), "{text:?}");
        assert_ne!(context.trace_id, [0; 16]);
        assert_ne!(context.span_id, [0; 8]);
        let written = context.traceparent();
        assert_eq!(parse_traceparent(&written), Some(context), "{written:?}");
    }
});
