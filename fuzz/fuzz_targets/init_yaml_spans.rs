//! fuzzes: callgate::YamlEntry
//!
//! CON-002 (#17, 8113532998 and 8166093952): `callgate init` takes
//! imported entries out of goose's `config.yaml` by their spans and puts
//! one `callgate` entry in their place; `--undo` puts them back. The reader
//! takes any text: it refuses a shape it cannot edit safely (an alias
//! anywhere, an anchor or tag under `extensions`, flow style there, nesting
//! past its depth), and never expands an alias or recurses on the text. For
//! any text whose entries it finds: each entry is whole lines and no two
//! overlap; the ids it counts in any shape are the same ones; a splice
//! changes nothing outside the spans it reports, and its result reads with
//! exactly the kept entries and callgate's, everything outside `extensions`
//! hashing as before; putting the entries back gives a text that reads with
//! the original entries and values again.
#![no_main]

use std::collections::BTreeSet;

use callgate::client_files::Splice;
use callgate::client_files::yaml::{
    splice_yaml, unsplice_yaml, yaml_entry, yaml_file, yaml_servers, yaml_step,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const NAME: &str = "callgate";
const CMD: &str = "/opt/callgate dir/callgate";
const CONFIG: &str = "/home/u/conf: a #1/callgate.toml";

fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    // Any text: read, or refused, never a panic.
    let names = yaml_servers(text);
    let Ok(file) = yaml_file(text) else {
        return;
    };
    // The ids counted in any shape are the entries found for editing.
    let found: Vec<&str> = file.entries.iter().map(|e| e.name.as_str()).collect();
    let counted = names.expect("a file read for editing has its ids counted");
    assert_eq!(
        counted.iter().map(String::as_str).collect::<Vec<_>>(),
        found,
        "the ids counted are not the entries found"
    );
    // Every entry is whole lines of the text, and no two overlap.
    let mut spans: Vec<_> = file.entries.iter().map(|e| e.span.clone()).collect();
    spans.sort_by_key(|span| span.start);
    for pair in spans.windows(2) {
        assert!(pair[0].end <= pair[1].start, "two entries overlap");
    }
    for span in &spans {
        assert!(span.start < span.end && span.end <= text.len());
        assert!(span.start == 0 || text.as_bytes()[span.start - 1] == b'\n');
        assert!(
            span.end == text.len() || text.as_bytes()[span.end - 1] == b'\n',
            "an entry does not end its line"
        );
    }
    let removed: BTreeSet<String> = file
        .entries
        .iter()
        .enumerate()
        .filter(|(n, entry)| entry.name == NAME || choice >> (n % 8) & 1 == 1)
        .map(|(_, entry)| entry.name.clone())
        .collect();
    // `init` edits a file only when it takes a server out of it.
    if removed.is_empty() {
        return;
    }
    let args: Vec<String> = ["serve", "--stdio", "--config", CONFIG]
        .map(str::to_owned)
        .to_vec();
    let step = yaml_step(text, &file, &removed);
    let entry = yaml_entry(file.indent, step, NAME, CMD, &args);
    let Some(splice) = splice_yaml(text, &file.entries, &removed, &entry) else {
        return;
    };
    assert_outside_unchanged(text, &splice);
    // What goes is the removed entries' lines and the white space between.
    let gone: Vec<_> = file
        .entries
        .iter()
        .filter(|entry| removed.contains(&entry.name))
        .map(|entry| entry.span.clone())
        .collect();
    for range in &splice.deleted {
        for at in range.clone() {
            let in_entry = gone.iter().any(|span| span.contains(&at));
            let blank = matches!(text.as_bytes()[at], b' ' | b'\t' | b'\r' | b'\n');
            assert!(
                in_entry || blank,
                "byte {at} went, outside every removed entry"
            );
        }
    }
    let after = yaml_file(&splice.text).expect("the splice's result reads");
    assert_eq!(after.outside, file.outside, "the splice changed the rest");
    let mut expected: Vec<(&str, &Value)> = file
        .entries
        .iter()
        .filter(|e| !removed.contains(&e.name))
        .map(|e| (e.name.as_str(), &e.value))
        .collect();
    let own = json!({
        "name": NAME,
        "type": "stdio",
        "enabled": true,
        "cmd": CMD,
        "args": args,
    });
    expected.push((NAME, &own));
    expected.sort_by_key(|(name, _)| *name);
    let mut result: Vec<(&str, &Value)> = after
        .entries
        .iter()
        .map(|e| (e.name.as_str(), &e.value))
        .collect();
    result.sort_by_key(|(name, _)| *name);
    assert_eq!(
        result, expected,
        "the result's entries are not the kept ones and callgate's"
    );

    let Some(back) = unsplice_yaml(
        &splice.text,
        &after.entries,
        text,
        &file.entries,
        &removed,
        NAME,
    ) else {
        return;
    };
    // Ruling 8182336724, item 3: undo of the target's own splice, with
    // nothing changed between, puts back the input byte for byte.
    assert_eq!(back, text, "undo did not give the input back byte for byte");
    let restored = yaml_file(&back).expect("the restored text reads");
    assert_eq!(restored.outside, file.outside, "undo changed the rest");
    let mut again: Vec<(&str, &Value)> = restored
        .entries
        .iter()
        .map(|e| (e.name.as_str(), &e.value))
        .collect();
    again.sort_by_key(|(name, _)| *name);
    let mut original: Vec<(&str, &Value)> = file
        .entries
        .iter()
        .map(|e| (e.name.as_str(), &e.value))
        .collect();
    original.sort_by_key(|(name, _)| *name);
    assert_eq!(again, original, "undo did not give the entries back");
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
