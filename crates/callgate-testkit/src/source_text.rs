//! Real source text, from this repository's own files, for the rows and the
//! benches of the check for protected paths (#822): it holds `callgate`, the
//! last component of the directory `serve` protects by default, a `%` and a
//! `\`, and names no protected path.

use std::path::Path;

/// Files of this repository that the check does not refuse, in the order
/// they are joined: over 1 MiB in all.
const FILES: [&str; 12] = [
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

/// The first `len` bytes of this repository's source, a few less where that
/// would cut a character.
pub fn source(len: usize) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut text = String::with_capacity(len);
    for file in FILES {
        if text.len() >= len {
            break;
        }
        let path = root.join(file);
        text += &std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    }
    assert!(text.len() >= len, "the files hold {} bytes", text.len());
    let mut end = len;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    for held in ["callgate", "%", "\\"] {
        assert!(text.contains(held), "{len} bytes of source hold no {held}");
    }
    text
}

/// [`source`] with the name changed by a letter, so that it holds no
/// protected directory's last component.
pub fn source_without_the_name(len: usize) -> String {
    source(len).replace("callgate", "kallgate")
}
