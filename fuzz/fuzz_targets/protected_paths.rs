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
//! directory or a process file, the gate refuses. The second oracle is the
//! readers that cut a path out of a longer string at any place where a
//! name cannot go on (`crates/callgate-gate/src/protected/cut_readers.rs`,
//! which rule 5's walk is held to in a unit row of the gate crate): whenever one of them opens a
//! protected directory in a form the text has before it is cut (as it is,
//! percent-decoded by `readers.rs`, with tab, CR and LF dropped, with `\`
//! as `/`, lower-cased), the gate refuses. A string `names` refuses
//! is refused where it stands as a word: each of the text's first 16 words
//! of each kind (split at every whitespace character, and at the six ASCII
//! ones alone) that `names` refuses means the text is refused, with no
//! reader model in it. Through JSON arguments, what `named_in` reports is a
//! string `names` refuses.
#![no_main]

use callgate_gate::ProtectedPaths;
use libfuzzer_sys::fuzz_target;

const CWD: &str = "/p";

/// The delimiters of the second kind of word: space, tab, LF, VT, FF and CR
/// (C's `isspace`).
const ASCII_WHITESPACE: [char; 6] = [' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];

/// How many words of each kind are checked.
const WORDS: usize = 16;

#[path = "../../crates/callgate-gate/tests/it/protected_readers/readers.rs"]
mod readers;

#[path = "../../crates/callgate-gate/src/protected/cut_readers.rs"]
mod cut_readers;

use readers::{DIRS, FILES, HOME};

/// Where the readers that cut read a text: from `/p`, with the readers'
/// home and protected directories.
const PLACE: cut_readers::Place<'static> = cut_readers::Place {
    cwd: CWD,
    home: Some(HOME),
    dirs: &DIRS,
};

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
    if PLACE.any_cut_opens(text, readers::lossy) {
        assert!(
            named,
            "a reader that cuts opens a protected directory with {text:?}"
        );
    }
    let unicode = text.split(char::is_whitespace);
    let ascii = text.split(ASCII_WHITESPACE);
    for word in (unicode.filter(|word| !word.is_empty()).take(WORDS))
        .chain(ascii.filter(|word| !word.is_empty()).take(WORDS))
    {
        if paths.names(word) {
            assert!(
                named,
                "{word:?} is refused, and not {text:?} it is a word of"
            );
        }
    }
    if let Ok(arguments) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(found) = paths.named_in(&arguments) {
            assert!(paths.names(found), "{found:?}");
        }
        let wrapped = serde_json::json!({"a": [arguments, "/p/callgate.toml"]});
        assert!(paths.named_in(&wrapped).is_some());
    }
});
