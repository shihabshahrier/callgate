//! GAT-002 (#297), the protected paths' words: a string that `names`
//! refuses is also refused in every longer string in which it stands as a
//! word. A word lies between two delimiters, or between a delimiter and an
//! end of the string, and both kinds of word are read: with every Unicode
//! whitespace character a delimiter (`char::is_whitespace`), and with only
//! space, tab, LF, VT, FF and CR (C's `isspace`), so U+00A0, U+0085 and the
//! other Unicode spaces stay inside a word of that kind. Read from the protected directories' parent `/p` and from
//! `/w`.

use callgate_gate::ProtectedPaths;

use super::protected_readers::readers::{DIRS, FILES, HOME};
use super::protected_readers::{Rng, spelling};

/// The delimiters of the second kind of word: space, tab, LF, VT, FF and
/// CR (C's `isspace`).
const ASCII: [char; 6] = [' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];

/// Delimiters of both kinds, the six and Unicode ones, one a control.
const ANY: [char; 10] = [
    ' ', '\t', '\n', '\u{b}', '\u{c}', '\r', '\u{85}', '\u{a0}', '\u{2028}', '\u{3000}',
];

/// Whitespace that is a control character: tab, LF, VT, FF, CR and U+0085.
const CONTROLS: [char; 6] = ['\t', '\n', '\u{b}', '\u{c}', '\r', '\u{85}'];

/// The protected paths of the generated rows, read from `cwd`.
fn from(cwd: &str) -> ProtectedPaths {
    ProtectedPaths::new(
        FILES.map(str::to_owned),
        DIRS.map(str::to_owned),
        cwd.to_owned(),
        Some(HOME.to_owned()),
    )
    .working_in([format!("/real{cwd}")])
}

/// Checks `named` are refused and `free` are not from `cwd`, listing every
/// miss.
fn judged(cwd: &str, named: &[String], free: &[String]) {
    let paths = from(cwd);
    let mut wrong = Vec::new();
    for text in named {
        if !paths.names(text) {
            wrong.push(format!("from {cwd}, not named: {text:?}"));
        }
    }
    for text in free {
        if paths.names(text) {
            wrong.push(format!("from {cwd}, named: {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn texts(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

/// A tab, a newline, VT, FF, CR or U+0085 ends a word, as a space does,
/// though each is a control character as well.
#[test]
fn gat_002_rule_5_a_word_after_a_tab_or_a_newline_is_read_as_a_string() {
    for d in CONTROLS {
        judged(
            "/p",
            &[
                format!("rm -r{d}state"),
                format!("rm -r{d}/p/n/../state"),
                format!("ls{d}state/x"),
            ],
            &[format!("ls{d}notes/x")],
        );
        judged(
            "/w",
            &[format!("rm -r{d}/p/n/../state")],
            &[format!("rm -r{d}/p/n/../notes")],
        );
    }
}

/// A word is read whole, so a separator inside it (`=`, `,`, `;`, `|`)
/// stays part of the path.
#[test]
fn gat_002_rule_5_a_word_is_read_whole_with_the_separators_in_it() {
    judged(
        "/w",
        &texts(&["rm -r /p/a=b/../state", "cp /w/x /p/a;b/../secrets/k"]),
        &texts(&["rm -r /p/a=b/../notes", "cp /w/x /p/a;b/../stately"]),
    );
}

/// In a word of the six ASCII delimiters, U+00A0, U+2028, U+3000 and the
/// other Unicode spaces stay inside the word.
#[test]
fn gat_002_rule_5_a_unicode_space_stays_inside_a_word_of_ascii_whitespace() {
    for u in ['\u{a0}', '\u{2028}', '\u{3000}'] {
        judged(
            "/w",
            &[
                format!("rm -r /p/a{u}b/../state"),
                format!("rm\u{b}-r\u{b}/p/a{u}b/../secrets"),
            ],
            &[format!("rm -r /p/a{u}b/../notes")],
        );
    }
}

/// Each word is read as a string of its own, its escapes undone after it
/// is cut out, so an escape that stands for a space stays inside it.
#[test]
fn gat_002_rule_5_a_word_is_read_with_its_own_escapes_undone() {
    judged(
        "/w",
        &texts(&[
            "rm -r /p/a\\u0020b\\/..\\/state",
            "rm -r\t/p/a\\u0020b\\/..\\/secrets/k",
        ]),
        &texts(&["rm -r /p/a\\u0020b\\/..\\/notes"]),
    );
}

/// Words that name no protected path leave the string free.
#[test]
fn gat_002_rule_5_words_that_name_nothing_leave_a_string_free() {
    let lines =
        "echo one two\nthree\tfour five\r\nsix /w/x notes/y\u{3000}seven\u{a0}eight\u{85}nine";
    for cwd in ["/p", "/w"] {
        judged(cwd, &[], &texts(&[lines]));
    }
    let free: Vec<String> = ANY
        .iter()
        .flat_map(|d| [format!("cat{d}/w/x"), format!("cat{d}notes/x")])
        .collect();
    judged("/p", &[], &free);
}

/// How many generated spellings the words row reads from each working
/// directory, and its seeds (any but 0).
const SPELLINGS: usize = 20_000;
const SEED: u64 = 1;
const DELIMITER_SEED: u64 = 7;

/// Each generated spelling that `names` refuses is refused as a word: one
/// with no whitespace in it between words split at any delimiter of
/// [`ANY`], and one with Unicode whitespace but none of the six ASCII
/// delimiters between words split at those six.
#[test]
fn gat_002_rule_5_a_refused_spelling_is_refused_where_it_stands_as_a_word() {
    let mut wrong = Vec::new();
    for cwd in ["/p", "/w"] {
        let paths = from(cwd);
        let (mut spellings, mut delimiters) = (Rng(SEED), Rng(DELIMITER_SEED));
        let (mut bare, mut spaced, mut missed) = (0, 0, Vec::new());
        for _ in 0..SPELLINGS {
            let text = spelling(&mut spellings);
            if text.contains(ASCII) || !paths.names(&text) {
                continue;
            }
            let choices: &[char] = if text.contains(char::is_whitespace) {
                spaced += 1;
                &ASCII
            } else {
                bare += 1;
                &ANY
            };
            let mut d = || choices[delimiters.below(choices.len())];
            for wrapped in [
                format!("a{}{text}", d()),
                format!("{text}{}b", d()),
                format!("a{}{text}{}b", d(), d()),
            ] {
                if !paths.names(&wrapped) {
                    missed.push(wrapped);
                }
            }
        }
        assert!(
            bare >= 1_000 && spaced >= 1_000,
            "from {cwd}, only {bare} spellings with no whitespace and {spaced} with \
             Unicode whitespace were wrapped"
        );
        missed.sort_by_key(String::len);
        let count = missed.len();
        missed.truncate(12);
        if count > 0 {
            wrong.push(format!(
                "from {cwd}: {count} not refused (of {bare} and {spaced} spellings wrapped), \
                 the shortest: {missed:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Texts that a shortcut taken too often would let through: a word after
/// many others, one as long as or the start of a word before it, U+0085
/// inside a word, and a reading that only one of tab, LF and CR, a
/// doubled `/`, a `/./`, U+FEFF or a full-width stop makes.
#[test]
fn gat_002_rule_5_no_shortcut_leaves_a_reading_out() {
    let fill = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen \
                fifteen sixteen seventeen eighteen";
    judged(
        "/w",
        &[
            format!("{fill} /p/a=b/../state"),
            "cp /p/a=b/../notes /p/a=b/../state".to_owned(),
            "cp /p/a=b/../statex /p/a=b/../state".to_owned(),
            "rm\t-r\t/p/a\u{85}b/../state".to_owned(),
            "/p/st\u{feff}ate/x".to_owned(),
            "/p/a/\u{ff0e}\u{ff0e}/state/x".to_owned(),
            "/x/dev//fd/1".to_owned(),
            "/x/dev/./fd/1".to_owned(),
        ],
        &[
            format!("{fill} /p/a=b/../notes"),
            "rm\t-r\t/p/a\u{85}b/../notes".to_owned(),
            "/p/no\u{feff}tes/x".to_owned(),
            "/p/a/\u{ff0e}\u{ff0e}/notes/x".to_owned(),
            "/x/dev//shm/1".to_owned(),
            "/x/dev/./shm/1".to_owned(),
        ],
    );
    for d in ['\t', '\n', '\r'] {
        judged(
            "/p",
            &[format!("\u{1}/../sta{d}te")],
            &[format!("\u{1}/../no{d}tes")],
        );
    }
}
