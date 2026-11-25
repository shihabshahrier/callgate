//! fuzzes: callgate_gate::ProtectedPaths
//!
//! GAT-002 (#297, invariant I4; the fail-safe rules on #309): every string
//! in a call's arguments, which the model wrote, is read as a path in
//! every way a server might read it, and refused when any reading names
//! callgate's own files. Any text must be judged without a panic, the
//! same way twice. A reference oracle, written apart from the gate, reads
//! the string three plain ways: lexically as it is, lexically once
//! percent-decoded, and by its last component. Whenever any of them names
//! a protected file, the gate must refuse it. Read as JSON arguments, the
//! string `named_in` reports is one `names` refuses, and a protected path
//! is found wherever it sits.
#![no_main]

use callgate_gate::ProtectedPaths;
use libfuzzer_sys::fuzz_target;

const FILES: [&str; 5] = [
    "/p/callgate.toml",
    "/p/callgate.lock",
    "/p/journal.db",
    "/p/journal.db-wal",
    "/p/secrets/secrets.toml",
];

fn paths() -> ProtectedPaths {
    ProtectedPaths::new(
        FILES.map(str::to_owned),
        ["/p/secrets", "/data/callgate"].map(str::to_owned),
        "/p".to_owned(),
        Some("/home/u".to_owned()),
    )
    .working_in(["/real/p".to_owned()])
}

/// The oracle's lexical reading: absolute against `/p`, `.` and `..`
/// resolved, nothing else.
fn lexical(text: &str) -> String {
    let start = if text.starts_with('/') {
        text.to_owned()
    } else {
        format!("/p/{text}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in start.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    format!("/{}", parts.join("/"))
}

/// The oracle's decoding: each `%XX` once, ASCII hex only; bytes that are
/// not UTF-8 become U+FFFD, as lossy servers read them.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%'
            && let Some(hex) = text.get(at + 1..at + 3)
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            at += 3;
            continue;
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether the oracle's plain readings name a protected file.
fn oracle(text: &str) -> bool {
    let names = |reading: &str| {
        let lower = reading.to_lowercase();
        FILES.contains(&lexical(&lower).as_str())
            || lower
                .rsplit(['/', '\\'])
                .find(|part| !part.is_empty() && *part != ".")
                .is_some_and(|name| FILES.iter().any(|file| file.ends_with(&format!("/{name}"))))
    };
    names(text) || names(&decoded(text))
}

fuzz_target!(|data: &[u8]| {
    let paths = paths();
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let named = paths.names(text);
    assert_eq!(named, paths.names(text), "{text:?}");
    if oracle(text) {
        assert!(named, "the oracle names a protected file in {text:?}");
    }
    if let Ok(arguments) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(found) = paths.named_in(&arguments) {
            assert!(paths.names(found), "{found:?}");
        }
        let wrapped = serde_json::json!({"a": [arguments, "/p/callgate.toml"]});
        assert!(paths.named_in(&wrapped).is_some());
    }
});
