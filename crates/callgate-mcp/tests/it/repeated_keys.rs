//! TRU-003, the ruling on #336: callgate's scan of a protocol message finds
//! an object with a repeated key at any depth, so the message is refused
//! before rmcp reads it. `callgate_mcp::repeated_key` names the API the red
//! step expects: the first repeated key, escaped and bounded, or `None`.

use std::path::Path;

use callgate_mcp::repeated_key;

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
    // every `repeated_key_*` seed is refused by the scan, and every other
    // seed passes it.
    let mut wrong = Vec::new();
    for (name, bytes) in seeds() {
        let repeats = name
            .rsplit('/')
            .next()
            .is_some_and(|f| f.starts_with("repeated_key"));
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
