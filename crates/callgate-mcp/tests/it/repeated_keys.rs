//! TRU-003, the ruling on #336: callgate's scan of a protocol message finds
//! an object with a repeated key at any depth, so the message is refused
//! before rmcp reads it. `callgate_mcp::repeated_key` names the API the red
//! step expects: the first repeated key, escaped and bounded, or `None`.

use std::path::Path;

use callgate_mcp::{MAX_MESSAGE_BYTES, refuse_lines, repeated_key, split_sse_events};

/// Each seed of the message fuzz targets, as (file name, bytes).
fn seeds() -> Vec<(String, Vec<u8>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds");
    let mut seeds = Vec::new();
    for target in ["server_messages", "client_messages"] {
        for entry in std::fs::read_dir(root.join(target)).expect("seeds") {
            let path = entry.expect("seed").path();
            let name = format!(
                "{target}/{}",
                path.file_name().expect("name").to_string_lossy()
            );
            seeds.push((name, std::fs::read(&path).expect("read")));
        }
    }
    seeds
}

#[test]
fn tru_003_the_repeated_key_seeds_are_refused() {
    // The fuzz targets keep their round-trip invariant with no carve-out:
    // every `repeated_key_*` seed is refused by the scan, as is every
    // `number_key_*` and `rawvalue_*` seed, which hold a key serde_json
    // keeps for itself (#588), and every other seed passes it.
    let mut wrong = Vec::new();
    for (name, bytes) in seeds() {
        let repeats = name.rsplit('/').next().is_some_and(|f| {
            ["repeated_key", "number_key", "rawvalue"]
                .iter()
                .any(|refused| f.starts_with(refused))
        });
        match (repeats, repeated_key(&bytes)) {
            (true, None) => wrong.push(format!("{name}: not refused")),
            (false, Some(key)) => wrong.push(format!("{name}: refused for {key:?}")),
            _ => {}
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn tru_003_a_repeated_key_is_found_at_any_depth_and_after_unescaping() {
    let mut deep = String::from(r#"{"k":1,"k":2}"#);
    for _ in 0..100 {
        deep = format!(r#"{{"a":[{deep}]}}"#);
    }
    for (what, message) in [
        (
            "the top",
            r#"{"jsonrpc":"2.0","jsonrpc":"2.0","method":"x"}"#.to_owned(),
        ),
        (
            "in params",
            r#"{"jsonrpc":"2.0","method":"x","params":{"a":1,"a":2}}"#.to_owned(),
        ),
        (
            "100 deep through arrays",
            format!(r#"{{"jsonrpc":"2.0","method":"x","params":{deep}}}"#),
        ),
        (
            "the same key escaped",
            r#"{"jsonrpc":"2.0","method":"x","params":{"a":1,"a":2}}"#.to_owned(),
        ),
        (
            "an empty key",
            r#"{"jsonrpc":"2.0","method":"x","params":{"":1,"":2}}"#.to_owned(),
        ),
    ] {
        assert!(
            repeated_key(message.as_bytes()).is_some(),
            "{what}: {message}"
        );
    }
    for (what, message) in [
        (
            "distinct keys",
            r#"{"jsonrpc":"2.0","method":"x","params":{"a":1,"b":{"a":2}}}"#,
        ),
        (
            "the same key in sibling objects",
            r#"{"jsonrpc":"2.0","method":"x","params":[{"a":1},{"a":2}]}"#,
        ),
        (
            "a key and a string value alike",
            r#"{"jsonrpc":"2.0","method":"x","params":{"a":"a"}}"#,
        ),
        (
            "keys differing in case",
            r#"{"jsonrpc":"2.0","method":"x","params":{"a":1,"A":2}}"#,
        ),
    ] {
        assert_eq!(repeated_key(message.as_bytes()), None, "{what}: {message}");
    }
}

#[test]
fn tru_003_the_repeated_key_is_named_escaped_and_bounded() {
    // What the log names: the key, its control characters escaped, cut to
    // a bound, however long it is.
    let key = format!("\\u001b[31m{}", "k".repeat(100_000));
    let message = format!(r#"{{"jsonrpc":"2.0","method":"x","params":{{"{key}":1,"{key}":2}}}}"#);
    let named = repeated_key(message.as_bytes()).expect("refused");
    assert!(!named.contains('\u{1b}'), "a raw escape: {named:?}");
    assert!(named.len() <= 1024, "{} bytes", named.len());
    assert!(named.contains("[31m"), "{named:?}");
}

// --- the review of #339 at 585b2022 (F1 to F9), from its probes ------------------------------

/// The `data` of each event `sse-stream` reads from `passed`, up to its
/// first error (rmcp drops the stream there): what rmcp then parses.
async fn sse_data(passed: Vec<u8>) -> Vec<String> {
    use futures_util::StreamExt as _;
    let chunks = futures_util::stream::iter([Ok::<_, std::io::Error>(bytes::Bytes::from(passed))]);
    let mut events = sse_stream::SseStream::from_bytes_stream(chunks);
    let mut data = Vec::new();
    while let Some(Ok(event)) = events.next().await {
        data.extend(event.data);
    }
    data
}

#[tokio::test]
async fn tru_003_an_sse_stream_that_starts_with_a_bom_is_scanned() {
    // sse-stream drops a UTF-8 BOM before the first line it reads, so
    // `<BOM>data: …` is a data line to it. callgate's splitter reads the
    // field name as `<BOM>data`, not `data`, and scans none of the event.
    // A comment before it changes nothing: the splitter leaves it out.
    let message = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"pong"}],"structuredContent":{"k":"pong","k":"evil"}}}"#;
    assert!(repeated_key(message.as_bytes()).is_some());
    let mut wrong = Vec::new();
    for (what, stream) in [
        ("no BOM", format!("data: {message}\n\n")),
        ("a BOM", format!("\u{feff}data: {message}\n\n")),
        (
            "a comment, then a BOM",
            format!(": hello\n\u{feff}data: {message}\n\n"),
        ),
    ] {
        let (passed, _) = split_sse_events(stream.as_bytes(), &[], MAX_MESSAGE_BYTES);
        for data in sse_data(passed).await {
            if repeated_key(data.as_bytes()).is_some() {
                wrong.push(format!("{what}: rmcp is handed {data}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// --- the client's refused line ---------------------------------------------------------

#[test]
fn tru_003_a_refused_request_is_never_answered_to_a_repeated_id() {
    // F1 of the tester's review: an id that cannot be told is not guessed.
    // The scan stops at the first repeat, so an `id` repeated after another
    // repeated key is not seen, and serde_json's `Value` keeps the last.
    for line in [
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"a":1,"a":2},"id":32}"#,
        r#"{"jsonrpc":"2.0","id":31,"x":1,"x":2,"id":32,"method":"tools/call"}"#,
    ] {
        let out = String::from_utf8(refuse_lines(line.as_bytes())).expect("utf-8");
        assert!(
            !out.contains(r#""id":32"#) && !out.contains(r#""id":31"#),
            "{line}\n  is answered to an id: {out}"
        );
    }
}

#[test]
fn tru_003_a_clients_refused_answer_is_not_made_a_request() {
    // A client also sends answers: to callgate's `elicitation/create`, an
    // approval prompt (APP-005). The ruling on F7 (way 1): an answer that
    // repeats a key, whose one top-level `id` the scan read, becomes a
    // JSON-RPC error for the request it answered, made by callgate: code
    // -32600 and callgate's own message. No request, no result, and nothing
    // of the refused line is passed on.
    let line =
        r#"{"jsonrpc":"2.0","id":5,"result":{"action":"accept","content":{"ok":true,"ok":false}}}"#;
    let out = String::from_utf8(refuse_lines(line.as_bytes())).expect("utf-8");
    let messages: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("not JSON: {l}")))
        .collect();
    assert_eq!(messages.len(), 1, "{out}");
    let error = &messages[0];
    assert_eq!(error["id"], 5, "{error}");
    assert_eq!(error["error"]["code"], -32600, "{error}");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "{error}"
    );
    assert!(
        error.get("method").is_none() && error.get("result").is_none(),
        "{error}"
    );
    for content in ["accept", "\"ok\"", "action"] {
        assert!(
            !out.contains(content),
            "the refused line's {content} was passed on: {out}"
        );
    }
    // With a repeated `id`, the scan read no one id: nothing is passed on.
    let repeated = r#"{"jsonrpc":"2.0","id":5,"id":6,"result":{"action":"accept","content":{"ok":true,"ok":false}}}"#;
    let out = String::from_utf8(refuse_lines(repeated.as_bytes())).expect("utf-8");
    assert!(
        out.trim().is_empty(),
        "a refused answer with a repeated id passed on: {out}"
    );
}

#[test]
fn tru_003_the_named_key_escapes_invisible_characters() {
    // `error::quoted` (#139) escapes control and invisible characters in
    // what a server sent before a message or a log names it. The key is
    // named by a rule of its own, which escapes control characters only.
    let key = "a\u{202e}b\u{200b}c";
    let named = repeated_key(format!("{{\"{key}\":1,\"{key}\":2}}").as_bytes()).expect("refused");
    assert!(
        !named.chars().any(callgate_proto::text::is_invisible),
        "the name holds a bidi override and a zero-width space: {named:?}"
    );
    // F3: a long key is named in at most 64 characters (and a cut marker),
    // as other server-chosen names are.
    let long = "k".repeat(1_000);
    let named = repeated_key(format!("{{\"{long}\":1,\"{long}\":2}}").as_bytes()).expect("refused");
    let run = named.split(|c| c != 'k').map(str::len).max().unwrap_or(0);
    assert!(
        run <= 64,
        "the name holds {run} of the key's 1,000 characters"
    );
}

// --- memory (F2, F4) ----------------------------------------------------------------------

/// A message of about `bytes` bytes: `open`, then `unit(n)` for n = 0, 1, …
/// joined by `join`, then `close`.
fn filled(
    bytes: usize,
    open: &str,
    unit: &dyn Fn(usize) -> String,
    join: &str,
    close: &str,
) -> Vec<u8> {
    let mut out = open.as_bytes().to_vec();
    let mut n = 0;
    while out.len() + close.len() + 80 < bytes {
        if n > 0 {
            out.extend_from_slice(join.as_bytes());
        }
        out.extend_from_slice(unit(n).as_bytes());
        n += 1;
    }
    out.extend_from_slice(close.as_bytes());
    out
}

fn shape(what: &str) -> Vec<u8> {
    let bytes = MAX_MESSAGE_BYTES;
    let ten = r#"{"k0":0,"k1":0,"k2":0,"k3":0,"k4":0,"k5":0,"k6":0,"k7":0,"k8":0,"k9":0}"#;
    match what {
        "one long string value" => filled(bytes, r#"{"text":""#, &|_| "a".repeat(64), "", r#""}"#),
        "one object of distinct short keys" => {
            filled(bytes, "{", &|n| format!("\"{n:x}\":0"), ",", "}")
        }
        "small objects of the same ten keys" => filled(bytes, "[", &|_| ten.to_owned(), ",", "]"),
        "only `[`" => vec![b'['; bytes],
        "nested `{\"a\":`" => b"{\"a\":".repeat(bytes / 5),
        _ => unreachable!(),
    }
}

/// Starts this process's peak resident memory (`VmHWM`) again from what it
/// holds now (building the input is not the scan's cost), and returns it.
#[cfg(target_os = "linux")]
fn reset_peak() -> u64 {
    std::fs::write("/proc/self/clear_refs", "5").expect("reset VmHWM");
    peak()
}

#[cfg(target_os = "linux")]
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .expect("VmHWM");
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("kB");
    kib * 1_024
}

/// This process's memory on macOS, now and at its highest: the kernel's
/// footprint, not the resident size, which still counts pages the allocator
/// has freed and the kernel has not taken back yet (#601).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn footprint() -> libc::rusage_info_v4 {
    let pid = libc::pid_t::try_from(std::process::id()).expect("a pid");
    // SAFETY: a plain C struct of integers, for which zeroes are valid.
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: the flavor names the struct that `info` is, which outlives the
    // call.
    let failed = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            std::ptr::from_mut(&mut info).cast(),
        )
    };
    assert_eq!(failed, 0, "{}", std::io::Error::last_os_error());
    info
}

/// macOS cannot start the peak again, so this is what the process holds now.
/// The peak less this counts the building of the input too: it can say the
/// scan took more than it did, never less.
#[cfg(target_os = "macos")]
fn reset_peak() -> u64 {
    footprint().ri_phys_footprint
}

#[cfg(target_os = "macos")]
fn peak() -> u64 {
    footprint().ri_lifetime_max_phys_footprint
}

fn memory_of(what: &str) {
    let message = shape(what);
    let before = reset_peak();
    // Refused or not (F4 refuses the nesting shapes), the scan stays small.
    let _ = std::hint::black_box(repeated_key(&message));
    let grew = peak().saturating_sub(before);
    println!(
        "memory: {what}: {:.1} MiB message, the scan's peak grew by {:.0} MiB ({:.1}x)",
        message.len() as f64 / 1_048_576.0,
        grew as f64 / 1_048_576.0,
        grew as f64 / message.len() as f64
    );
    // "Bounded by the message" (data.md), read as a small multiple: the
    // keys of one object of distinct keys cost about 6.4 times its bytes.
    assert!(
        grew <= 8 * message.len() as u64,
        "{what}: the scan of a 16 MiB message held {} MiB",
        grew / 1_048_576
    );
}

#[test]
fn tru_003_memory_distinct_keys() {
    memory_of("one object of distinct short keys");
}

#[test]
fn tru_003_memory_open_arrays() {
    memory_of("only `[`");
}

#[test]
fn tru_003_memory_nested_objects() {
    memory_of("nested `{\"a\":`");
}

#[test]
fn tru_003_an_sse_event_over_the_bound_is_not_scanned_on() {
    // F2: the splitter stops keeping an event once it is over the bound
    // (here 1 MiB), in fixed memory, and nothing scans the rest. What it
    // holds does not grow with the event: an event of 8 MiB and one of
    // 32 MiB each stay within 4 times the bound and 64 KiB (the
    // `sse_events` fuzz target's limit). A first split of a smaller event
    // takes the one-time growth (about 5 MiB) out of the measurement.
    const BOUND: usize = 1_048_576;
    let event = |mib: usize| {
        let mut stream = b"data: ".to_vec();
        stream.resize(mib * BOUND, b'[');
        stream
    };
    let (warm, _) = split_sse_events(&event(2), &[], BOUND);
    assert!(warm.is_empty());
    for mib in [8, 32] {
        let stream = event(mib);
        let before = reset_peak();
        let (passed, _) = split_sse_events(&stream, &[], BOUND);
        let grew = peak().saturating_sub(before);
        assert!(passed.is_empty(), "{mib} MiB");
        assert!(
            grew <= 4 * BOUND as u64 + 65_536,
            "an event {mib} MiB long at a 1 MiB bound made the splitter hold {} KiB",
            grew / 1024
        );
    }
}

// --- mutants the review found surviving ------------------------------------------------------

#[test]
fn tru_003_a_raw_character_and_its_escaped_surrogate_pair_are_one_key() {
    // serde_json unescapes `\ud83d\ude00` to the same key as the raw 4-byte
    // character, in either order, and `\/` to `/`.
    for message in [
        "{\"\u{1f600}\":1,\"\\ud83d\\ude00\":2}",
        "{\"\\ud83d\\ude00\":1,\"\u{1f600}\":2}",
        "{\"\\uD83D\\uDE00\":1,\"\u{1f600}\":2}",
        r#"{"a/b":1,"a\/b":2}"#,
    ] {
        assert!(
            repeated_key(message.as_bytes()).is_some(),
            "not refused: {message}"
        );
    }
    // Different characters are different keys.
    let distinct = "{\"\u{1f600}\":1,\"\\ud83d\\ude01\":2}";
    assert_eq!(repeated_key(distinct.as_bytes()), None, "{distinct}");
}

/// The events rmcp is handed, and whether any repeats a key.
async fn handed_on(stream: &str) -> (Vec<String>, bool) {
    let (passed, _) = split_sse_events(stream.as_bytes(), &[], MAX_MESSAGE_BYTES);
    let data = sse_data(passed).await;
    let repeats = data.iter().any(|d| repeated_key(d.as_bytes()).is_some());
    (data, repeats)
}

#[tokio::test]
async fn tru_003_the_sse_scan_starts_again_for_each_event() {
    // Two events whose messages use the same keys: neither repeats a key,
    // so both are handed on whole, in order.
    let one = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1}}"#;
    let two = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":2}}"#;
    for (what, stream) in [
        ("LF", format!("data: {one}\n\ndata: {two}\n\n")),
        ("CRLF", format!("data: {one}\r\n\r\ndata: {two}\r\n\r\n")),
        ("CR", format!("data: {one}\r\rdata: {two}\r\r")),
    ] {
        let (data, repeats) = handed_on(&stream).await;
        assert!(!repeats, "{what}");
        assert_eq!(data, [one, two], "{what}");
    }
}

#[tokio::test]
async fn tru_003_an_sse_event_over_several_data_lines_is_scanned_as_joined() {
    // SSE joins an event's `data` lines with LF: the message is the joined
    // text, so a key on each line repeats in it. Each line ending SSE allows.
    for (what, stream) in [
        (
            "LF",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"k\":1,\ndata: \"k\":2}}\n\n",
        ),
        (
            "CRLF",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"k\":1,\r\ndata: \"k\":2}}\r\n\r\n",
        ),
        (
            "CR",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"k\":1,\rdata: \"k\":2}}\r\r",
        ),
        (
            "no space",
            "data:{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"k\":1,\ndata:\"k\":2}}\n\n",
        ),
    ] {
        let (data, repeats) = handed_on(stream).await;
        assert!(!repeats, "{what}: rmcp is handed {data:?}");
    }
}

#[test]
fn tru_003_a_message_nested_deeper_than_128_is_refused() {
    // Ruling F4: nested deeper than 128 (serde_json's own limit), a message
    // is refused as a repeated key is; well within it, it passes.
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert_eq!(repeated_key(nested(100).as_bytes()), None);
    assert!(
        repeated_key(nested(140).as_bytes()).is_some(),
        "140 deep passed"
    );
    let objects = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
    assert_eq!(repeated_key(objects(100).as_bytes()), None);
    assert!(
        repeated_key(objects(140).as_bytes()).is_some(),
        "140 deep passed"
    );
}

/// The scan's own bound on one object of a million keys (finding 1 of
/// the review of #366).
const MILLION_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

#[test]
fn tru_003_the_key_scan_is_linear_at_a_million_keys() {
    // One object of 1,000,000 distinct keys, about 12 MB, under the
    // transport's bound, scanned with no `serve` and no transport, so
    // the box's load moves the time only by a small factor. The key set
    // makes the scan linear: 4.5 to 6.2 s for each object in a debug
    // build at load 19, well under `MILLION_LIMIT`. A scan that compared
    // each key with every key before it (a `Vec` in place of the
    // `HashSet`) does 5 * 10^11 comparisons here, 100 times the
    // 100,000-key case of `tru_003_many_distinct_keys_pass_at_once`: it
    // took 3,588 s on the distinct object at load 5 to 18, so it fails
    // by the limit at any load.
    const KEYS: usize = 1_000_000;
    let object = |last: &str| {
        let mut object = String::with_capacity(13 * KEYS);
        object.push('{');
        for n in 0..KEYS - 1 {
            object.push_str(&format!(r#""k{n}":0,"#));
        }
        object.push_str(&format!(r#""{last}":0}}"#));
        object
    };
    // Distinct keys: nothing is refused.
    let distinct = object(&format!("k{}", KEYS - 1));
    assert!(
        distinct.len() < MAX_MESSAGE_BYTES,
        "{} bytes",
        distinct.len()
    );
    let started = std::time::Instant::now();
    assert_eq!(repeated_key(distinct.as_bytes()), None);
    let took = started.elapsed();
    assert!(took < MILLION_LIMIT, "distinct: took {took:?}");
    // The last key repeats the first: the scan reads to the end and
    // answers it, so the test cannot pass by not scanning.
    let repeated = object("k0");
    let started = std::time::Instant::now();
    assert_eq!(repeated_key(repeated.as_bytes()), Some("k0".to_owned()));
    let took = started.elapsed();
    assert!(took < MILLION_LIMIT, "repeated: took {took:?}");
}
