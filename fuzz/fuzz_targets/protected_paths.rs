//! fuzzes: callgate_gate::ProtectedPaths
//!
//! GAT-002 (#297, invariant I4): every string in a call's arguments, which
//! the model wrote, is read as a path, through the `/proc` and `/dev`
//! links the kernel resolves, and checked against callgate's own files.
//! Any text must be judged without a panic, the same way twice, and the
//! same with a `./` in front when it is relative. Read as JSON arguments,
//! the string `named_in` reports is one `names` refuses, and a protected
//! path is found wherever it sits.
#![no_main]

use callgate_gate::ProtectedPaths;
use callgate_gate::protected::MAX_PATH_BYTES;
use libfuzzer_sys::fuzz_target;

fn paths() -> ProtectedPaths {
    ProtectedPaths::new(
        [
            "/p/callgate.toml",
            "/p/callgate.lock",
            "/p/journal.db",
            "/p/journal.db-wal",
            "/p/secrets/secrets.toml",
        ]
        .map(str::to_owned),
        ["/p/secrets", "/data/callgate"].map(str::to_owned),
        "/p".to_owned(),
        Some("/home/u".to_owned()),
    )
    .working_in(["/real/p".to_owned()])
}

fuzz_target!(|data: &[u8]| {
    let paths = paths();
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let named = paths.names(text);
    assert_eq!(named, paths.names(text), "{text:?}");
    if !text.is_empty()
        && !text.starts_with(['/', '~'])
        && !text.contains('%')
        && text.len() + 2 <= MAX_PATH_BYTES
    {
        assert_eq!(named, paths.names(&format!("./{text}")), "{text:?}");
    }
    if let Ok(arguments) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(found) = paths.named_in(&arguments) {
            assert!(paths.names(found), "{found:?}");
        }
        let wrapped = serde_json::json!({"a": [arguments, "/p/callgate.toml"]});
        assert!(paths.named_in(&wrapped).is_some());
    }
});
