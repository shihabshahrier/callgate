//! fuzzes: callgate::Member
//!
//! CON-002 (#17, 8109468138 "Bounds and fuzzing"): `callgate init` takes
//! imported entries out of a client's JSON or JSONC file by their spans and
//! puts one callgate entry in their place, and `--undo` puts them back. A
//! splice bug corrupts a user's file. For any text: blanking keeps every
//! offset and line; a splice changes nothing outside the spans it reports,
//! and its result parses with exactly the kept entries and the callgate
//! entry in the servers object; putting the entries back gives a file whose
//! servers are the original ones again.
#![no_main]

use std::collections::BTreeSet;

use callgate::client_files::{
    JsonSection, Member, Splice, blank_jsonc, object_members, splice_json, unsplice_json,
    value_span,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const KEY: &str = "callgate";

fuzz_target!(|data: &[u8]| {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let Some(blanked) = blank_jsonc(text) else {
        return;
    };
    // Blanking keeps every offset and every line, and only puts spaces in.
    assert_eq!(blanked.len(), text.len());
    for (a, b) in text.bytes().zip(blanked.bytes()) {
        assert!(a == b || b == b' ', "blanking put in {b:#x} for {a:#x}");
        assert_eq!(a == b'\n', b == b'\n', "blanking moved a line");
    }
    let Ok(root) = serde_json::from_str::<Value>(&blanked) else {
        return;
    };
    // A key that repeats is read as serde_json reads it, the last one
    // counting, so the comparisons below hold for such texts too.
    for servers in ["servers", "mcpServers"] {
        let keys = vec![servers.to_owned()];
        let Some(members) = object_members(&blanked, &keys) else {
            continue;
        };
        // Which entries go: by the choice byte's bits; callgate's own always.
        let removed: BTreeSet<String> = members
            .iter()
            .enumerate()
            .filter(|(n, member)| member.key == KEY || choice >> (n % 8) & 1 == 1)
            .map(|(_, member)| member.key.clone())
            .collect();
        check(text, &blanked, &root, &members, keys, removed);
    }
});

fn check(
    text: &str,
    blanked: &str,
    root: &Value,
    members: &[Member],
    keys: Vec<String>,
    removed: BTreeSet<String>,
) {
    let sections = [JsonSection {
        keys: keys.clone(),
        removed: removed.clone(),
    }];
    let entry = json!({"command": "/bin/callgate", "args": ["serve", "--stdio"]});
    let Some(splice) = splice_json(text, blanked, &sections, KEY, &entry) else {
        return;
    };
    assert_outside_unchanged(text, &splice);
    // What goes is inside the servers object: the removed entries, and the
    // white space, comments and commas between them.
    let object = value_span(blanked, &keys).expect("the servers object");
    for range in &splice.deleted {
        for at in range.clone() {
            assert!(
                object.start < at && at + 1 < object.end,
                "a byte outside the servers went"
            );
            let in_entry = members
                .iter()
                .filter(|member| removed.contains(&member.key))
                .any(|member| (member.key_start..member.value.end).contains(&at));
            // Read blanked: a comment inside a run of removed entries goes
            // with the run.
            let between = matches!(blanked.as_bytes()[at], b' ' | b'\t' | b'\r' | b'\n' | b',');
            assert!(
                in_entry || between,
                "byte {at} went, outside every removed entry"
            );
        }
    }
    let after = blank_jsonc(&splice.text).expect("the splice's result blanks");
    let after_root: Value = serde_json::from_str(&after).expect("the splice's result parses");
    let before = root[&keys[0]].as_object().expect("an object of servers");
    let now = after_root[&keys[0]]
        .as_object()
        .expect("still an object of servers");
    let mut expected: Vec<&String> = before
        .keys()
        .filter(|key| !removed.contains(*key))
        .collect();
    let key = KEY.to_owned();
    expected.push(&key);
    expected.sort();
    expected.dedup();
    let mut found: Vec<&String> = now.keys().collect();
    found.sort();
    assert_eq!(
        found.iter().map(|k| k.as_str()).collect::<Vec<_>>(),
        expected.iter().map(|k| k.as_str()).collect::<Vec<_>>()
    );
    for (key, value) in now {
        if key == KEY {
            assert_eq!(value, &entry);
        } else {
            assert_eq!(Some(value), before.get(key), "a kept entry changed");
        }
    }
    // Everything outside the servers object reads as it did.
    let mut outside = root.clone();
    let mut outside_now = after_root.clone();
    outside[&keys[0]] = Value::Null;
    outside_now[&keys[0]] = Value::Null;
    assert_eq!(
        outside, outside_now,
        "something outside the servers changed"
    );

    let Some(back) = unsplice_json(&splice.text, &after, text, blanked, &sections, KEY) else {
        return;
    };
    let back_blanked = blank_jsonc(&back).expect("the restored text blanks");
    let back_root: Value = serde_json::from_str(&back_blanked).expect("the restored text parses");
    assert_eq!(&back_root, root, "undo did not give the servers back");
}

/// Every byte of `text` outside the splice's deleted ranges is in its result,
/// in order, with only the reported insertions between.
fn assert_outside_unchanged(text: &str, splice: &Splice) {
    let bytes = text.as_bytes();
    let mut gone = vec![false; bytes.len()];
    for range in &splice.deleted {
        assert!(range.start <= range.end && range.end <= bytes.len());
        gone[range.clone()].fill(true);
    }
    let mut rebuilt = Vec::with_capacity(splice.text.len());
    let mut inserted = splice.inserted.clone();
    inserted.sort_by_key(|(at, _)| *at);
    let mut next = inserted.iter().peekable();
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
