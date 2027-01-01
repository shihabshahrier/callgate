//! Real source text, from this repository's own files, for the rows and the
//! benches of the check for protected paths (#822): it holds `callgate`, the
//! last component of the directory `serve` protects by default, a `%` and a
//! `\`, and names no protected path.
//!
//! [`pinned`] is a fixed copy, for what is held to a bound or compared from
//! run to run. [`live`] is the files as they are, for the bench's large cases,
//! which need more than a copy should hold and are reported only.

use std::path::Path;

/// 32 KiB of this repository's source, copied; its first lines say from where.
const PINNED: &str = include_str!("source_text/pinned.txt");

/// The length of [`pinned`]'s text, in bytes.
pub const PINNED_BYTES: usize = 32 << 10;

/// Files of this repository that the check does not refuse, in the order
/// they are joined: over 1 MiB in all.
const LIVE_FILES: [&str; 12] = [
    "crates/callgate-journal/src/results.rs",
    "crates/callgate-mcp/src/line.rs",
    "crates/callgate-exec/src/pool.rs",
    "crates/callgate-mcp/src/front.rs",
    "crates/callgate-mcp/src/sse.rs",
    "crates/callgate/src/recorded.rs",
    "crates/callgate-proto/src/prescan.rs",
    "crates/callgate-worker/src/script.rs",
    "crates/callgate/src/calls/direct.rs",
    "crates/callgate-testkit/src/mock.rs",
    "crates/callgate/src/approvals/mcp.rs",
    "xtask/src/package.rs",
];

/// What to do when the live files no longer give a text for the bench.
pub const LIVE_HELP: &str = "the files listed in LIVE_FILES \
    (crates/callgate-testkit/src/source_text.rs) have changed: take out of the list a file that \
    names a protected path, and add others until it holds the length asked for";

/// The first `len` bytes of the fixed copy, a few less where that would cut a
/// character. At most [`PINNED_BYTES`].
pub fn pinned(len: usize) -> String {
    assert!(len <= PINNED.len(), "the copy holds {} bytes", PINNED.len());
    let text = start_of(PINNED, len);
    assert!(holds_all(text), "{len} bytes of the copy hold too little");
    text.to_owned()
}

/// The first `len` bytes of [`LIVE_FILES`] as they are, a few less where that
/// would cut a character. Panics with [`LIVE_HELP`] when they cannot be read,
/// are too short or hold too little; whether the check refuses the text is for
/// the caller to ask.
pub fn live(len: usize) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut text = String::with_capacity(len);
    for file in LIVE_FILES {
        if text.len() >= len {
            break;
        }
        let path = root.join(file);
        text += &std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}; {LIVE_HELP}", path.display()));
    }
    assert!(
        text.len() >= len,
        "{} of {len} bytes; {LIVE_HELP}",
        text.len()
    );
    let text = start_of(&text, len);
    assert!(
        holds_all(text),
        "the text lacks `callgate`, a `%` or a `\\`; {LIVE_HELP}"
    );
    text.to_owned()
}

/// `source` with the name changed by a letter in each case it is written in,
/// so that it holds no protected directory's last component: the check reads
/// it lower-cased.
pub fn without_the_name(source: &str) -> String {
    let text = ["c", "C"].iter().fold(source.to_owned(), |text, first| {
        let changed = if *first == "c" { "k" } else { "K" };
        ["allgate", "allGate", "ALLGATE"]
            .iter()
            .fold(text, |text, rest| {
                text.replace(&format!("{first}{rest}"), &format!("{changed}{rest}"))
            })
    });
    assert!(
        !text.to_lowercase().contains("callgate"),
        "the source writes the name in a case this does not change"
    );
    text
}

/// The first `len` bytes of `text`, a few less where that would cut a
/// character.
fn start_of(text: &str, len: usize) -> &str {
    let mut end = len;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Whether `text` holds what a path needs at every step of the check.
fn holds_all(text: &str) -> bool {
    ["callgate", "%", "\\"]
        .iter()
        .all(|held| text.contains(held))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The copy is as long as it says, and both lengths the rows cut from it
    /// hold what they need.
    #[test]
    fn gat_002_822_the_copied_source_holds_what_its_rows_need() {
        assert_eq!(PINNED.len(), PINNED_BYTES);
        for len in [12 << 10, PINNED_BYTES] {
            let text = pinned(len);
            assert!(text.len() > len - 4 && !text.contains('\r'), "{len}");
            assert_eq!(without_the_name(&text).len(), text.len(), "{len}");
        }
        let cased = "callgate Callgate-Conversation CALLGATE_WORKER";
        let changed = "kallgate Kallgate-Conversation KALLGATE_WORKER";
        assert_eq!(without_the_name(cased), changed);
    }
}
