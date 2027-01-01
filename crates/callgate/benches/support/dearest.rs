//! The dearest text a check for protected paths stops at one of its counts
//! with (#815, rule 7 in `callgate_gate::protected`): what each count stands
//! for in time. The strings are the differential's corpus of misses, its
//! generator's first batch, the fuzz target's seeds and some characters apart,
//! each at several lengths, read under `serve`'s own paths and under
//! setups that make a path dearer.

use std::time::{Duration, Instant};

use callgate_gate::ProtectedPaths;
use callgate_gate::protected::Units;
use callgate_testkit::protected_strings;
use serde_json::{Value, json};

/// A text and the paths it is read with, for one count.
pub struct Dearest {
    paths: ProtectedPaths,
    args: Value,
    count: u64,
}

impl Dearest {
    /// One check, which stops at the count, timed.
    pub fn timed(&self) -> Duration {
        let units = Units::up_to(self.count);
        let begun = Instant::now();
        let answer = self.paths.named_within(&self.args, &units);
        let took = begun.elapsed();
        assert_eq!(answer, None, "the check stops at its count");
        took
    }
}

/// `/` and a path of `len` bytes in names of 50.
fn long(len: usize) -> String {
    format!("/{}", "d".repeat(49)).repeat(len / 50)
}

/// The setups, by name: `serve`'s own (`own`), and with two protected
/// directories a long working directory, a long home, several working
/// directories, and many protected files and directories.
fn setups(own: ProtectedPaths) -> Vec<(&'static str, ProtectedPaths)> {
    let home = || Some("/home/u".to_owned());
    let paths = |cwd: &str, home| {
        ProtectedPaths::new(
            ["/p/callgate.toml".to_owned(), "/p/journal.db".to_owned()],
            ["/p/state".to_owned(), "/p/secrets".to_owned()],
            cwd.to_owned(),
            home,
        )
    };
    vec![
        ("serve's own", own),
        ("a long working directory", paths(&long(4000), home())),
        ("a long home", paths("/p", Some(long(4000)))),
        (
            "several working directories",
            paths("/p", home()).working_in((0..8).map(|i| format!("{}/w{i}", long(500)))),
        ),
        (
            "many protected files and directories",
            ProtectedPaths::new(
                (0..64).map(|i| format!("/p/file-{i}.toml")),
                (0..64).map(|i| format!("/p/dir-{i}/state")),
                "/p".to_owned(),
                home(),
            ),
        ),
    ]
}

/// Characters and pairs whose work lies apart from a sentence's: letters
/// whose lower case depends on those around them, alone and with marks; one
/// NFKC joins, one whose lower case is longer, whitespace, controls, and each
/// mark the rules search for.
const APART: [&str; 22] = [
    "\u{3a3}",
    "\u{3a3}\u{301}",
    "\u{3a3}\u{20dd}",
    "\u{1100}",
    "\u{995}",
    "\u{130}",
    "\u{ff0f}",
    "\u{2028}",
    "\u{301}",
    "\u{1}",
    "%",
    "\\",
    "/",
    "../",
    "~/",
    ":",
    "?",
    "\"",
    " ",
    "a ",
    "dev/",
    "S",
];

/// The strings, none of which ends the check by naming a path: the names
/// they hold are changed by a letter.
fn strings() -> Vec<String> {
    let mut strings: Vec<String> = APART
        .iter()
        .flat_map(|apart| ["", "x%", "state"].map(|after| format!("{apart}{after}")))
        .collect();
    strings.extend(protected_strings::corpus());
    strings.extend(protected_strings::generated(protected_strings::BATCH));
    strings.extend(protected_strings::seeds());
    strings.retain(|text| !text.is_empty());
    for text in &mut strings {
        *text = text
            .replace("callgate", "callgata")
            .replace("journal", "jourmal")
            .replace("proc", "prod");
    }
    strings
}

/// `text` again and again up to `len` bytes, a number between the copies
/// when `apart`, so no copy's words and tokens are an earlier one's.
fn grown(text: &str, len: usize, apart: bool) -> String {
    let mut out = String::with_capacity(len + text.len() + 8);
    let mut copy = 0;
    while out.len() < len {
        out.push_str(text);
        if apart {
            out.push_str(&format!("{copy} "));
        }
        copy += 1;
    }
    out
}

/// A count's lengths of text, as parts of it. A long text's steps are long
/// too, and the one that would pass the count is not taken, so a short text
/// that just reaches it takes the most time.
const PARTS: [usize; 5] = [200, 100, 50, 25, 12];

/// The dearest text for each of `counts`, ascending, printed with its time.
/// At the first, each string is tried at one length under one setup, in
/// turn; the dearest of those at every length under every setup; and at
/// each later count the dearest strings of the one before.
pub fn of(own: ProtectedPaths, counts: &[u64]) -> Vec<Dearest> {
    let strings = strings();
    let setups = setups(own);
    let args = |text: usize, part: usize, count: u64| {
        let len = usize::try_from(count).expect("a small number") / part;
        json!(grown(&strings[text], len, text % 2 == 1))
    };
    let stops = |text: usize, part: usize, setup: usize, count: u64, runs: usize| {
        let args = args(text, part, count);
        let least = (0..runs)
            .filter_map(|_| {
                let units = Units::up_to(count);
                let begun = Instant::now();
                let answer = setups[setup].1.named_within(&args, &units);
                let took = begun.elapsed();
                answer.is_none().then_some(took)
            })
            .min()?;
        Some((least, text, part, setup))
    };
    let mut tried: Vec<(Duration, usize, usize, usize)> = (0..strings.len())
        .filter_map(|text| {
            let part = PARTS[text % PARTS.len()];
            stops(
                text,
                part,
                (text / PARTS.len()) % setups.len(),
                counts[0],
                1,
            )
        })
        .collect();
    let mut dearest = Vec::new();
    for (&count, keep) in counts.iter().zip([300, 20]) {
        tried.sort_unstable_by_key(|&(took, ..)| std::cmp::Reverse(took));
        let mut seen = std::collections::BTreeSet::new();
        let mut texts: Vec<usize> = tried.iter().map(|&(_, text, ..)| text).collect();
        texts.retain(|&text| seen.insert(text));
        texts.truncate(keep);
        // At every count: the sample above tries each at one length only.
        texts.extend((0..3 * APART.len()).filter(|text| seen.insert(*text)));
        tried = texts
            .into_iter()
            .flat_map(|text| PARTS.map(move |part| (text, part)))
            .flat_map(|(text, part)| (0..setups.len()).map(move |setup| (text, part, setup)))
            .filter_map(|(text, part, setup)| stops(text, part, setup, count, 3))
            .collect();
        let &(took, text, part, setup) = tried.iter().max().expect("a text that stops");
        println!(
            "the dearest at {count} units: {took:?}, {} bytes with {}",
            count / part as u64,
            setups[setup].0
        );
        dearest.push(Dearest {
            paths: setups[setup].1.clone(),
            args: args(text, part, count),
            count,
        });
    }
    dearest
}
