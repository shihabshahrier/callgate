//! fuzzes: callgate::TomlEntry
//!
//! CON-002 (#17, 8109468138 "Bounds and fuzzing"): `callgate init` takes
//! imported `[mcp_servers.<name>]` entries out of Codex's `config.toml` by
//! their spans, sub-tables included wherever they stand (8151063400, point
//! 3), and puts one `[mcp_servers.callgate]` in their place; `--undo` puts
//! them back. For any text whose servers the scanner finds: a splice changes
//! nothing outside the spans it reports, and its result scans with exactly
//! the kept entries and callgate's; putting the entries back gives a text
//! that scans with the original entries again.
#![no_main]

use std::collections::BTreeSet;

use callgate::client_files::{Splice, splice_toml, toml_entries, unsplice_toml};
use libfuzzer_sys::fuzz_target;

const NAME: &str = "callgate";
const ENTRY: &str =
    "[mcp_servers.callgate]\ncommand = \"/bin/callgate\"\nargs = [\"serve\", \"--stdio\"]\n";

fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let Ok(entries) = toml_entries(text) else {
        return;
    };
    // Every piece is whole lines of the text, and no two overlap.
    let mut pieces: Vec<_> = entries
        .iter()
        .flat_map(|e| e.pieces.iter().cloned())
        .collect();
    pieces.sort_by_key(|piece| piece.start);
    for pair in pieces.windows(2) {
        assert!(pair[0].end <= pair[1].start, "two pieces overlap");
    }
    for piece in &pieces {
        assert!(piece.start <= piece.end && piece.end <= text.len());
        assert!(piece.start == 0 || text.as_bytes()[piece.start - 1] == b'\n');
    }
    let removed: BTreeSet<String> = entries
        .iter()
        .enumerate()
        .filter(|(n, entry)| entry.name == NAME || choice >> (n % 8) & 1 == 1)
        .map(|(_, entry)| entry.name.clone())
        .collect();
    let Some(splice) = splice_toml(text, &entries, &removed, ENTRY) else {
        return;
    };
    assert_outside_unchanged(text, &splice);
    // What goes is the removed entries' pieces and the white space between.
    let gone_pieces: Vec<_> = entries
        .iter()
        .filter(|entry| removed.contains(&entry.name))
        .flat_map(|entry| entry.pieces.iter().cloned())
        .collect();
    for range in &splice.deleted {
        for at in range.clone() {
            let in_piece = gone_pieces.iter().any(|piece| piece.contains(&at));
            let blank = matches!(text.as_bytes()[at], b' ' | b'\t' | b'\r' | b'\n');
            assert!(
                in_piece || blank,
                "byte {at} went, outside every removed entry"
            );
        }
    }
    let after = toml_entries(&splice.text).expect("the splice's result scans");
    let mut expected: Vec<&str> = entries
        .iter()
        .map(|entry| entry.name.as_str())
        .filter(|name| !removed.contains(*name))
        .chain([NAME])
        .collect();
    expected.sort_unstable();
    let mut found: Vec<&str> = after.iter().map(|entry| entry.name.as_str()).collect();
    found.sort_unstable();
    assert_eq!(
        found, expected,
        "the result's entries are not the kept ones and callgate's"
    );

    let Some(back) = unsplice_toml(&splice.text, &after, text, &entries, &removed, NAME) else {
        return;
    };
    let restored = toml_entries(&back).expect("the restored text scans");
    let mut names: Vec<&str> = restored.iter().map(|entry| entry.name.as_str()).collect();
    names.sort_unstable();
    let mut original: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    original.sort_unstable();
    assert_eq!(names, original, "undo did not give the entries back");
});

/// Every byte of `text` outside the splice's deleted ranges is in its result,
/// in order, with only the reported insertions between.
fn assert_outside_unchanged(text: &str, splice: &Splice) {
    let bytes = text.as_bytes();
    let mut gone = vec![false; bytes.len()];
    for range in &splice.deleted {
        assert!(range.start <= range.end && range.end <= bytes.len());
        gone[range.clone()].fill(true);
    }
    let mut inserted = splice.inserted.clone();
    inserted.sort_by_key(|(at, _)| *at);
    let mut next = inserted.iter().peekable();
    let mut rebuilt = Vec::with_capacity(splice.text.len());
    for (at, byte) in bytes.iter().enumerate() {
        while let Some((_, text)) = next.next_if(|(offset, _)| *offset == at) {
            rebuilt.extend_from_slice(text.as_bytes());
        }
        if !gone[at] {
            rebuilt.push(*byte);
        }
    }
    for (_, text) in next {
        rebuilt.extend_from_slice(text.as_bytes());
    }
    assert_eq!(
        rebuilt,
        splice.text.as_bytes(),
        "the result is not the text less its deleted ranges with its insertions"
    );
}
