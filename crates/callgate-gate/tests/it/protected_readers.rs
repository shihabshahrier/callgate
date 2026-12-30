//! GAT-002 (#297), rule 5 of the protected paths: every way a modelled
//! reader reads a string, `names` reads it too, from any working
//! directory. Generated spellings (what stands before and after a path, a
//! scheme, a path with pieces put in, an end, a JSON document around it
//! one time in eight), each judged by the readers of
//! [`readers`] and by `ProtectedPaths::names`, from the protected
//! directories' parent `/p` and from `/w`. The seed is fixed, so a run
//! judges the same texts every time; a larger run is the same program with
//! another seed and count.

pub(super) mod readers;

use callgate_gate::ProtectedPaths;

use readers::{DIRS, FILES, HOME, oracle, stricter};

/// What stands before and after the path.
const EDGES: &[&str] = &[
    "",
    " ",
    "\u{1}",
    "\t",
    "\n",
    "\u{a0}",
    "\u{2028}",
    "\u{3000}",
    "\u{feff}",
    "\u{7f}",
    "\u{85}",
    "\u{200b}",
    "\u{fffd}",
    "\"",
    "'",
    "`",
    " \u{1}",
    "\u{1} ",
    "\u{a0}\u{1}",
    "\" ",
    "\"\u{1}",
    "(",
    "[",
    "x ",
    "x=",
];
/// A JSON document around it, one time in eight.
const DOCUMENTS: &[(&str, &str)] = &[
    ("{\"u\":\"", "\"}"),
    ("[\"", "\"]"),
    ("\"", "\""),
    ("[\" ", " \"]"),
];
const SCHEMES: &[&str] = &[
    "",
    "",
    "file:",
    "FILE:",
    "file:/",
    "file://",
    "file://h",
    "file://h/",
    "x:",
    "a+b:",
    "http:",
    "http://h",
    "http://h/",
    "c:",
    "fi\tle:",
];
/// What is put between the components.
const PIECES: &[&str] = &[
    "p",
    "state",
    "secrets",
    "home",
    "u",
    ".local",
    "share",
    "callgate",
    "w",
    "..",
    ".",
    "",
    "a",
    "a=b",
    "a,b",
    "a;b",
    "a|b",
    "a b",
    "a:b",
    "a(b",
    "a[b",
    "a{b",
    "a<b",
    "a'b",
    "a\"b",
    "a`b",
    "%2e%2e",
    "%2E.",
    ".\u{1}.",
    ".\u{feff}.",
    "\u{1}",
    "a\\",
    "~",
    "\u{ff0e}\u{ff0e}",
    "\u{a0}",
    "..\u{a0}",
    ".. ",
    "..\u{fffd}",
    "\u{fffd}",
    "a?b",
    "a#b",
    "%2f",
    "%00",
    "\0",
    "%3f",
    "%23",
    "\u{1}..",
];
const BASES: &[&[&str]] = &[
    &["p", "state"],
    &["p", "secrets"],
    &["home", "u", ".local", "share", "callgate"],
    &["state"],
    &["..", "p", "state"],
    &["~", ".local", "share", "callgate"],
];
const ENDS: &[&str] = &["", "", "/", "/x", "?q", "#f", "/..\u{a0}", "/x?q#f"];

pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 11) % n as u64).expect("below n")
    }

    pub(super) fn of<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }
}

/// One spelling: an edge, a scheme, a path with pieces put in, an end, an
/// edge.
pub(super) fn spelling(rng: &mut Rng) -> String {
    let mut parts = rng.of(BASES).to_vec();
    for _ in 0..rng.below(4) {
        let at = rng.below(parts.len() + 1);
        if rng.below(2) == 0 {
            parts.insert(at, "..");
        }
        parts.insert(at, rng.of(PIECES));
    }
    let mut text = rng.of(SCHEMES).to_owned();
    if rng.below(2) == 0 {
        text.push('/');
    }
    text += &parts.join(if rng.below(8) == 0 { "\\" } else { "/" });
    text += rng.of(ENDS);
    text = format!("{}{text}{}", rng.of(EDGES), rng.of(EDGES));
    if rng.below(8) == 0 {
        let (before, after) = DOCUMENTS[rng.below(DOCUMENTS.len())];
        text = format!("{before}{text}{after}");
    }
    text
}

/// How many texts the row judges from each working directory, and its
/// seed (any but 0).
const TEXTS: usize = 60_000;
const SEED: u64 = 1;

#[test]
fn gat_002_rule_5_refuses_every_generated_spelling_a_modelled_reader_opens() {
    let mut wrong = Vec::new();
    for cwd in ["/p", "/w"] {
        let paths = ProtectedPaths::new(
            FILES.map(str::to_owned),
            DIRS.map(str::to_owned),
            cwd.to_owned(),
            Some(HOME.to_owned()),
        )
        .working_in([format!("/real{cwd}")]);
        let mut rng = Rng(SEED);
        let (mut opened, mut missed) = (0, Vec::new());
        for _ in 0..TEXTS {
            let text = spelling(&mut rng);
            if !(oracle(&text, cwd) || stricter(&text, cwd)) {
                continue;
            }
            opened += 1;
            if !paths.names(&text) {
                missed.push(text);
            }
        }
        assert!(
            opened > TEXTS / 10,
            "from {cwd}, a reader opens only {opened} of {TEXTS}"
        );
        missed.sort_by_key(String::len);
        let count = missed.len();
        missed.truncate(12);
        if count > 0 {
            wrong.push(format!(
                "from {cwd}: {count} not refused, the shortest: {missed:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
