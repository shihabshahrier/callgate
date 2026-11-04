//! CON-003 (#162): callgate's reader under rmcp scans every line a stdio
//! server writes, which the server controls, for the `id` of an answer over
//! the bound on one message. Any byte stream must scan without panics or
//! unbounded allocation, report each line at most once and only when it is
//! over the bound, and, for an answer serde reads unambiguously, report the
//! id serde reads.
#![no_main]

use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    // The first byte sets the bound, so short inputs pass it.
    let Some((&bound, bytes)) = data.split_first() else {
        return;
    };
    let bound = usize::from(bound);
    let reports = callgate_mcp::scan_stdio_lines(bytes, bound);
    let lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    let mut last = None;
    for (line, _) in &reports {
        assert!(last < Some(*line), "line {line} was reported twice");
        last = Some(*line);
        // The line, its `\n` included when it has one.
        let length = lines[*line].len() + usize::from(*line + 1 < lines.len());
        assert!(length > bound, "line {line} of {length} bytes is within {bound}");
    }
    for (index, line) in lines.iter().enumerate() {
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
        if let Some(id) = id.filter(|_| answer && line.len() + 1 > bound) {
            let reported = reports.iter().find(|(at, _)| *at == index);
            let reported = reported.map(|(_, id)| serde_json::to_value(id).expect("an id"));
            assert_eq!(reported.as_ref(), Some(id), "line {index}");
        }
    }
});
