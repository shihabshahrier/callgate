//! fuzzes: callgate_mcp::LineScan
//!
//! CON-003 (#162), CON-001 (#170): callgate's reader under rmcp scans every
//! line a stdio server writes, which the server controls, for the `id` of
//! an answer over the bound on one message, and cuts such a line at the
//! bound. Any byte stream must scan without panics or unbounded allocation,
//! pass on no line longer than the bound (its `\n` included), report each
//! answer over the bound at most once and only when it does not fit, and
//! each refused line (a repeated key or nesting too deep, #336) at most
//! once, never both. A whole answer over the bound that serde reads
//! unambiguously is reported once, as an answer or as a refusal, with the
//! id serde reads: never dropped (H11 of the Phase 2 gate, 8179914587 on
//! #206), unless the id is longer than the scan keeps, which no id callgate
//! sends is (`stdio_scan_keeps_id`, 8182336143 on #744).
//!
//! #453 (rule 1 of the architect's 8244720795): each line that does not
//! parse is given exactly once, as the answer to the request its `id` names
//! or as a line to count, and never also as an answer over the bound or a
//! refusal. A whole line within the bound that is not refused is given so
//! exactly when serde_json does not read it as JSON and it is not white
//! space alone. The `id` it is given with is one some token of the line
//! reads as, read as the scan reads it, with rmcp's `RequestId`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rmcp::model::RequestId;
use serde::Deserialize as _;

// Ruling 3 on #232: what one input may make the parser allocate.
#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    // The first byte sets the bound, so short inputs pass it.
    let Some((&bound, bytes)) = data.split_first() else {
        return;
    };
    let bound = usize::from(bound);
    let (scanned, peak) =
        callgate_fuzz::peak_during(|| callgate_mcp::scan_stdio_lines(bytes, bound));
    let callgate_mcp::ScannedStdioLines {
        passed,
        answers: reports,
        refused,
        unreadable,
    } = scanned;
    // What it passes on is at most the input, and each report an id.
    assert!(
        peak <= 4 * bytes.len() + 64 * 1024,
        "{peak} bytes allocated to scan {} bytes",
        bytes.len()
    );
    for line in passed.split_inclusive(|b| *b == b'\n') {
        assert!(line.len() <= bound.max(1), "a line of {} bytes passed, over {bound}", line.len());
    }
    let lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    let mut last = None;
    for (line, _) in &reports {
        assert!(last < Some(*line), "line {line} was reported twice");
        last = Some(*line);
        // With its `\n`, the line does not fit in the bound.
        let length = lines[*line].len() + 1;
        assert!(length > bound, "line {line} of {length} bytes is within {bound}");
    }
    let mut last = None;
    for (line, _) in &refused {
        assert!(last < Some(*line), "line {line} was refused twice");
        last = Some(*line);
        assert!(
            reports.iter().all(|(at, _)| at != line),
            "line {line} was reported as an answer and refused"
        );
    }
    let mut last = None;
    for (line, id) in &unreadable {
        assert!(last < Some(*line), "line {line} was given twice as one callgate cannot read");
        last = Some(*line);
        assert!(
            reports.iter().all(|(at, _)| at != line) && refused.iter().all(|(at, _)| at != line),
            "line {line} was given as one callgate cannot read and as an answer or a refusal"
        );
        // The line holds the id, by value (8250258155 on #782): some token
        // of it reads as the id, the way the scan reads one, with
        // `RequestId`. A number in any form that reads as the same id is
        // taken: `788e5` is read as 78800000, by the scan and by rmcp
        // alike, so the bytes serde writes back need not be in the line. A
        // string is read from each `"`, escapes and all, so a line with a
        // `\` is checked too. What this does not catch, as the check by
        // bytes did not: which token was the `id`'s value, since a token
        // elsewhere in the line with the same value passes.
        if let Some(id) = id {
            let text = lines[*line];
            let number = text
                .split(|b| !matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                .any(|token| {
                    serde_json::from_slice::<RequestId>(token).is_ok_and(|read| read == *id)
                });
            let string = text.iter().enumerate().filter(|(_, b)| **b == b'"').any(|(at, _)| {
                RequestId::deserialize(&mut serde_json::Deserializer::from_slice(&text[at..]))
                    .is_ok_and(|read| read == *id)
            });
            assert!(number || string, "line {line} was given with an id it does not hold");
        }
    }
    for (index, line) in lines.iter().enumerate() {
        // A whole line within the bound, not refused: given as one callgate
        // cannot read exactly when serde reads no JSON in it (after one BOM,
        // which rmcp drops) and it is not white space alone.
        if index + 1 < lines.len()
            && line.len() < bound
            && refused.iter().all(|(at, _)| *at != index)
        {
            let read = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
            let blank = read.iter().all(|b| matches!(b, b' ' | b'\t' | b'\r'));
            let json = serde_json::from_slice::<Value>(read).is_ok();
            let given = unreadable.iter().any(|(at, _)| *at == index);
            assert_eq!(given, !blank && !json, "line {index}");
        }
        // Whole lines only, and only where no key could be read twice or
        // differently: serde keeps the last of a repeated key, the scan the
        // first.
        let whole = index + 1 < lines.len();
        let text = String::from_utf8_lossy(line);
        if !whole || text.matches("\"id\"").count() != 1 || text.contains('\\') {
            continue;
        }
        let Ok(Value::Object(message)) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let answer = (message.contains_key("result") || message.contains_key("error"))
            && !message.contains_key("method");
        let id = message.get("id").filter(|id| id.is_string() || id.is_i64());
        // An id longer than the scan keeps is no id callgate sends, and the
        // scan drops it on purpose (8182336143 on #744). With no backslash
        // in the line, serde writes an id back as it was written.
        let id = id.filter(|id| {
            callgate_mcp::stdio_scan_keeps_id(&serde_json::to_vec(id).expect("an id"))
        });
        if let Some(id) = id.filter(|_| answer && line.len() + 1 > bound) {
            // As an answer, or as a refusal with the id: one of them.
            let reported = reports.iter().find(|(at, _)| *at == index).map(|(_, id)| id);
            let refusal = refused.iter().find(|(at, _)| *at == index);
            let reported = reported.or(refusal.and_then(|(_, id)| id.as_ref()));
            let reported = reported.map(|id| serde_json::to_value(id).expect("an id"));
            assert_eq!(reported.as_ref(), Some(id), "line {index}");
        }
    }
});
