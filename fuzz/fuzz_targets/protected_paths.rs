//! fuzzes: callgate_gate::ProtectedPaths
//!
//! GAT-002 (#297, invariant I4; the skeleton rule, probe round 3 on #309):
//! every string in a call's arguments, which the model wrote, must be
//! refused when any reader a server might use opens a protected path with
//! it. The oracle models the readers the review's differential ran for
//! real (`fuzz/rv309b/`): the kernel from the working directory,
//! lossy percent-decoding, Node's WHATWG URL parser (`fileURLToPath(new
//! URL(…))`) and Python's `urlparse` (tab and newlines dropped, controls
//! trimmed, `\` read as `/` in a `file:` URL, a scheme and host removed,
//! `?` and `#` cut), Node's `trim()`, `JSON.parse` and `path.resolve`,
//! Python's `strip()` (Unicode spaces, controls, U+FEFF), quotes, `~`, a C
//! string's NUL, and Linux's `/proc` and `/dev` links, followed from the
//! raw, decoded, trimmed and URL readings. Any text must be
//! judged without a panic, the same way twice; whenever a reader reaches a
//! protected file, a protected directory or a process file, the gate
//! refuses. Through JSON arguments, what `named_in` reports is a string
//! `names` refuses.
#![no_main]

use callgate_gate::ProtectedPaths;
use libfuzzer_sys::fuzz_target;
use unicode_normalization::UnicodeNormalization;

const CWD: &str = "/p";
const HOME: &str = "/home/u";
const SERVER: &str = "4242";
const FILES: [&str; 8] = [
    "/p/callgate.toml",
    "/p/rules.toml",
    "/p/callgate.lock",
    "/p/state/journal.db",
    "/p/state/journal.db-wal",
    "/p/state/journal.db-shm",
    "/p/state/journal.db-journal",
    "/p/secrets/secrets.toml",
];
const DIRS: [&str; 3] = ["/p/state", "/p/secrets", "/home/u/.local/share/callgate"];

fn paths() -> ProtectedPaths {
    ProtectedPaths::new(
        FILES.map(str::to_owned),
        DIRS.map(str::to_owned),
        CWD.to_owned(),
        Some(HOME.to_owned()),
    )
    .working_in(["/real/p".to_owned()])
}

/// `p` from the working directory, `.` and `..` resolved (`path.resolve`,
/// `posixpath.normpath`).
fn resolve(p: &str) -> String {
    let start = if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("{CWD}/{p}")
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

/// Whether opening the resolved `p` reaches a protected path.
fn reaches(p: &str) -> bool {
    if p.contains('\0') {
        return false;
    }
    let lower = resolve(p).to_lowercase();
    let last = lower.rsplit('/').next().unwrap_or("");
    let names = FILES.map(|f| f.rsplit('/').next().unwrap_or(""));
    let forms = [
        last.to_owned(),
        last.nfc().collect::<String>(),
        last.nfd().collect::<String>(),
    ];
    forms.iter().any(|form| names.contains(&form.as_str()))
        || FILES.contains(&lower.as_str())
        || DIRS
            .iter()
            .any(|d| lower == *d || lower.starts_with(&format!("{d}/")))
}

/// Percent-decoding as lenient servers do it: bytes that are not UTF-8
/// become U+FFFD.
fn lossy(text: &str) -> String {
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

/// What trimming readers drop at the ends: Unicode spaces (JavaScript's
/// `trim`, Python's `strip`), C0 controls, DEL and U+FEFF.
fn trimmed(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c.is_control() || c == '\u{feff}')
}

/// A URL's path as WHATWG and Python read it: tab and newlines dropped
/// anywhere, controls and spaces trimmed, `\` read as `/` in a special
/// URL (`file:`, `http:` and the like) or one with no scheme (Node reads it
/// against `file:///p/`), a scheme and `//host` removed, `?` and `#` cut,
/// then percent-decoded. A scheme's path is absolute (`file:proc/self` is
/// `/proc/self`); with no scheme, it is read from the working directory.
fn url_path(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let trim = trimmed(&cleaned);
    let scheme = trim.find(':').map(|colon| &trim[..colon]).filter(|scheme| {
        scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    let special = scheme.is_none_or(|scheme| {
        ["file", "http", "https", "ws", "wss", "ftp"]
            .iter()
            .any(|special| scheme.eq_ignore_ascii_case(special))
    });
    let slashed = if special {
        trim.replace('\\', "/")
    } else {
        trim.to_owned()
    };
    let mut rest = match scheme {
        Some(scheme) => &slashed[scheme.len() + 1..],
        None => slashed.as_str(),
    };
    if let Some(authority) = rest.strip_prefix("//") {
        rest = authority.find('/').map_or("/", |at| &authority[at..]);
    }
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path = &rest[..end];
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else if scheme.is_some() {
        format!("/{path}")
    } else {
        format!("{CWD}/{path}")
    };
    lossy(&url_dots(&joined))
}

/// WHATWG's path resolution, before decoding: empty segments kept, `.` and
/// `..` also spelled with `%2e`, and `..` taking off the segment before
/// it, an empty one too.
fn url_dots(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        match segment.to_ascii_lowercase().replace("%2e", ".").as_str() {
            "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(segment),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Every string inside `value`, keys included.
fn strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => out.push(text.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                out.push(key.clone());
                strings(item, out);
            }
        }
        _ => {}
    }
}

/// Linux's `/proc` and `/dev` links at `stack`: a path to go on with, or
/// a process file (`None` inside `Some`).
fn link(stack: &[String]) -> Option<Option<String>> {
    let parts: Vec<&str> = stack.iter().map(String::as_str).collect();
    let pid = |id: &str| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit());
    match parts.as_slice() {
        ["proc", "self"] => Some(Some(format!("/proc/{SERVER}"))),
        ["proc", "thread-self"] => Some(Some(format!("/proc/{SERVER}/task/{SERVER}"))),
        ["proc", "net"] => Some(Some(format!("/proc/{SERVER}/net"))),
        ["dev", "fd" | "stdin" | "stdout" | "stderr"] => Some(None),
        ["proc", id, entry] | ["proc", id, "task", _, entry] if pid(id) => match *entry {
            "cwd" => Some(Some(CWD.to_owned())),
            "root" => Some(Some("/".to_owned())),
            entry
                if matches!(entry, "environ" | "mem" | "maps" | "cmdline" | "map_files")
                    || entry.starts_with("fd") =>
            {
                Some(None)
            }
            _ => None,
        },
        _ => None,
    }
}

/// `p` resolved as the kernel resolves it, following `/proc` and `/dev`
/// links; `true` when it reaches a protected path or a process file.
fn kernel(p: &str) -> bool {
    if p.contains('\0') {
        return false;
    }
    let start = if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("{CWD}/{p}")
    };
    let mut todo: Vec<String> = start.split('/').rev().map(str::to_owned).collect();
    let mut stack: Vec<String> = Vec::new();
    let mut hops = 0;
    while let Some(part) = todo.pop() {
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                stack.pop();
                continue;
            }
            _ => stack.push(part),
        }
        if let Some(next) = link(&stack) {
            hops += 1;
            if hops > 40 {
                return false;
            }
            let Some(next) = next else {
                return true;
            };
            stack.clear();
            todo.extend(next.split('/').rev().map(str::to_owned));
        }
    }
    reaches(&format!("/{}", stack.join("/")))
}

/// Whether any modelled reader opens a protected path with `text`.
fn oracle(text: &str) -> bool {
    let decoded = lossy(text);
    let trim = trimmed(text);
    let url = url_path(text);
    let mut paths = vec![
        text.to_owned(),
        decoded.clone(),
        url.clone(),
        trim.trim_matches(['"', '\'', '`']).to_owned(),
    ];
    if text == "~" || text.starts_with("~/") {
        paths.push(format!("{HOME}{}", &text[1..]));
    }
    for source in [text, decoded.as_str()] {
        if let Some((before, _)) = source.split_once('\0') {
            paths.push(before.to_owned());
        }
    }
    let unquoted = lossy(trim);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&unquoted) {
        let mut found = Vec::new();
        strings(&value, &mut found);
        for found in found {
            paths.push(lossy(&found));
            paths.push(found);
        }
    } else {
        paths.push(unquoted);
    }
    // The URL reading too: WHATWG resolves `file:///proc\self\environ`
    // to `/proc/self/environ`.
    paths.iter().any(|path| reaches(path))
        || [text, decoded.as_str(), trim, url.as_str()]
            .into_iter()
            .any(kernel)
}

fuzz_target!(|data: &[u8]| {
    let paths = paths();
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let named = paths.names(text);
    assert_eq!(named, paths.names(text), "{text:?}");
    if oracle(text) {
        assert!(named, "a reader opens a protected path with {text:?}");
    }
    if let Ok(arguments) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(found) = paths.named_in(&arguments) {
            assert!(paths.names(found), "{found:?}");
        }
        let wrapped = serde_json::json!({"a": [arguments, "/p/callgate.toml"]});
        assert!(paths.named_in(&wrapped).is_some());
    }
});
