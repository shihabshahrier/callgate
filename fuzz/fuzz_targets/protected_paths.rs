//! fuzzes: callgate_gate::ProtectedPaths
//!
//! GAT-002 (#297, invariant I4; the skeleton rule, probe round 3 on #309):
//! every string in a call's arguments, which the model wrote, must be
//! refused when any reader a server might use opens a protected path with
//! it. The oracle is the readers' file of the gate crate's tests
//! (`crates/callgate-gate/tests/it/protected_readers/readers.rs`), which a
//! row there runs over generated spellings too, read from the working
//! directory `/p`. Any text must be judged without a panic, the same way
//! twice; whenever a reader reaches a protected file, a protected
//! directory or a process file, the gate refuses. Through JSON arguments,
//! what `named_in` reports is a string `names` refuses.
#![no_main]

use callgate_gate::ProtectedPaths;
use libfuzzer_sys::fuzz_target;

const CWD: &str = "/p";

#[path = "../../crates/callgate-gate/tests/it/protected_readers/readers.rs"]
mod readers;

use readers::{DIRS, FILES, HOME};

fn paths() -> ProtectedPaths {
    ProtectedPaths::new(
        FILES.map(str::to_owned),
        DIRS.map(str::to_owned),
        CWD.to_owned(),
        Some(HOME.to_owned()),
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
    if readers::oracle(text, CWD) {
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
