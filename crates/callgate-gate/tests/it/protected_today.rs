//! GAT-002 (#814, criterion 1): the protected-path check answers as it did
//! before #814 for every string. [`today`] is that check, kept verbatim; each
//! row gives it and `callgate_gate::ProtectedPaths`, built from the same
//! paths, the strings of the protected-path differential
//! (`cargo xtask protected-diff`) and wants one answer for each:
//!
//! - the corpus of earlier misses, `fuzz/rv309b/misses.jsonl`, in full;
//! - the strings of the differential's own generator, `gen` in
//!   `fuzz/rv309b/differential.py`, seeded as the job seeds it: the job's
//!   100,000 cases at seed 309, in batches of 20,000.
//!
//! The differential's layout gets every string; the other layouts, which
//! reach the cases where #814's shorter ways do not apply (a working
//! directory or the home inside a protected directory, a working directory
//! that starts at `/dev` or `/proc` or holds a `%`; the `/proc` and the `%`
//! ones also as one that `working_in` adds after `new`), get the corpus and
//! the first batch. Strings the generator almost never makes, refused only
//! for a word of them, have a row of their own.

mod escapes;
#[allow(dead_code)]
mod today;

use callgate_gate::ProtectedPaths;

use super::protected_readers::readers::{DIRS, FILES, HOME};
use callgate_testkit::protected_strings::{BATCH, corpus, generated};

/// The job's number of cases (`xtask/src/protected_diff.rs`).
const CASES: u64 = 100_000;

/// Both checks, built from the same paths.
struct Both {
    name: &'static str,
    now: ProtectedPaths,
    today: today::ProtectedPaths,
}

fn both(
    name: &'static str,
    files: &[&str],
    dirs: &[&str],
    cwd: &str,
    home: Option<&str>,
    working: &[&str],
) -> Both {
    let files = || files.iter().map(|path| (*path).to_owned());
    let dirs = || dirs.iter().map(|path| (*path).to_owned());
    let working = || working.iter().map(|path| (*path).to_owned());
    let home = home.map(str::to_owned);
    Both {
        name,
        now: ProtectedPaths::new(files(), dirs(), cwd.to_owned(), home.clone())
            .working_in(working()),
        today: today::ProtectedPaths::new(files(), dirs(), cwd.to_owned(), home)
            .working_in(working()),
    }
}

/// The differential's layout (`paths` in `xtask/src/protected_diff.rs`).
fn differential_layout() -> Both {
    both(
        "the differential's",
        &FILES,
        &DIRS,
        "/p",
        Some(HOME),
        &["/real/p"],
    )
}

/// Every string, one answer from both; the first that differs is named.
fn agree(layout: &Both, strings: &[String]) {
    let mut named = 0usize;
    for text in strings {
        let today = layout.today.names(text);
        assert_eq!(
            layout.now.names(text),
            today,
            "layout {}: the check answers {} for {text:?}, as it did {today}",
            layout.name,
            !today,
        );
        named += usize::from(today);
    }
    // The strings are aimed at the protected paths: a run that names none
    // of them read nothing.
    assert!(named > 0, "layout {}: no string named a path", layout.name);
}

/// Protected directories named as a cut of rule 5 cuts: each name holds a
/// separator, a space or a quote.
const CUT_NAMES: [&str; 5] = ["/p/x,y", "/q/a=b", "/p/a b", "/p/it's", "/p/h#:"];

/// Criterion 1, the differential's layout: the corpus and the job's cases.
#[test]
fn gat_002_814_the_check_answers_as_before_for_the_differentials_strings() {
    let layout = differential_layout();
    agree(&layout, &corpus());
    agree(&layout, &generated(CASES));
}

/// The other layouts.
fn layouts() -> Vec<Both> {
    let project = [
        "/home/u/work/acme/callgate.toml",
        "/home/u/work/acme/callgate.lock",
        "/home/u/.local/share/callgate/journal.db",
        "/home/u/.local/share/callgate/journal.db-wal",
        "/home/u/.local/share/callgate/journal.db-shm",
        "/home/u/.local/share/callgate/journal.db-journal",
        "/home/u/.local/share/callgate/keychain-names",
        "/home/u/.local/share/callgate/init-undo.json",
    ];
    vec![
        // A project beside callgate's own directory, as `serve` sets it.
        both(
            "a project",
            &project,
            &["/home/u/.local/share/callgate"],
            "/home/u/work/acme",
            Some(HOME),
            &[],
        ),
        // The working directory inside a protected directory.
        both("cwd inside", &FILES, &DIRS, "/p/state/w", Some(HOME), &[]),
        // The home inside a protected directory.
        both(
            "home inside",
            &FILES,
            &DIRS,
            "/p",
            Some("/p/state/h"),
            &["/real/p"],
        ),
        // A working directory that starts at `/dev`.
        both(
            "cwd under /dev",
            &["/dev/p/callgate.toml", "/dev/p/state/journal.db"],
            &["/dev/p/state"],
            "/dev/p",
            Some(HOME),
            &[],
        ),
        // The differential's layout with a second working directory under
        // `/proc`, which `working_in` adds after `new` (the reviewer's note 1
        // on 8270346065).
        both(
            "a second working directory under /proc",
            &FILES,
            &DIRS,
            "/p",
            Some(HOME),
            &["/real/p", "/proc/4242/cwd"],
        ),
        // The differential's layout with a working directory that holds a
        // `%`, one that decodes to `/proc/4242/cwd` (note 3).
        both(
            "a working directory with a %",
            &FILES,
            &DIRS,
            "/p",
            Some(HOME),
            &["/real/p", "/%70roc/4242/cwd"],
        ),
        // The same with the `%` in the working directory itself.
        both(
            "cwd with a %",
            &FILES,
            &DIRS,
            "/%70roc/4242/cwd",
            Some(HOME),
            &[],
        ),
        // The root as working directory, with a `%` in a protected
        // directory's name.
        both(
            "cwd at the root",
            &FILES,
            &["/p/%41b", "/p/state"],
            "/",
            None,
            &[],
        ),
    ]
}

/// Criterion 1, the layouts where the shorter ways do not apply, or apply
/// with other paths: the corpus and the job's first batch.
#[test]
fn gat_002_814_the_check_answers_as_before_in_every_layout() {
    let mut strings = corpus();
    strings.extend(generated(BATCH));
    for layout in &layouts() {
        agree(layout, &strings);
    }
}

/// Under a working directory in `/proc`, the text read whole is resolved
/// also when nothing is left of it once its controls are removed: from
/// `/proc/4242/cwd`, the empty path is `/proc/4242/cwd` itself (the
/// reviewer's note 2 on 8270346065). The working directory is one that
/// `working_in` adds, as `serve` adds the canonical working directory.
#[test]
fn gat_002_814_a_text_of_controls_alone_is_refused_from_a_working_directory_in_proc() {
    let layout = both(
        "a second working directory under /proc",
        &FILES,
        &DIRS,
        "/p",
        Some(HOME),
        &["/proc/4242/cwd"],
    );
    for text in ["\u{1}", "\u{7f}", "\u{1}\u{85}\u{1f}"] {
        assert!(layout.today.names(text), "before #814: {text:?}");
        assert!(layout.now.names(text), "{text:?} is not refused");
    }
}

/// The strings of the reviewer's test read of #814 (8270785213, and
/// 8271128433 for the last): each is refused by the check as it was, most
/// only for a word of them, and each shows, in its layout, a mistake in
/// #814's shorter ways that no string of the rows above shows. Both checks
/// must refuse each.
#[test]
fn gat_002_814_the_strings_of_the_shorter_ways_mistakes_are_refused() {
    let dev = both(
        "cwd under /dev",
        &["/dev/p/callgate.toml", "/dev/p/state/journal.db"],
        &["/dev/p/state"],
        "/dev/p",
        Some(HOME),
        &[],
    );
    let dev_added = both(
        "a working directory under /dev added by working_in",
        &["/dev/p/callgate.toml", "/dev/p/state/journal.db"],
        &["/dev/p/state"],
        "/p",
        Some(HOME),
        &["/dev/p"],
    );
    let inside = both("cwd inside", &FILES, &DIRS, "/p/state/w", Some(HOME), &[]);
    let root = both(
        "cwd at the root",
        &FILES,
        &["/p/%41b", "/p/state"],
        "/",
        None,
        &[],
    );
    let differential = differential_layout();
    let cases: [(&Both, &str, &str); 10] = [
        (
            &dev,
            "../fd/3",
            "the working-directory exception without `dev`",
        ),
        (
            &dev_added,
            "../fd/3",
            "the same, for a working directory `working_in` adds",
        ),
        (
            &inside,
            "/\t//..?",
            "words screened with the working directory inside a protected directory",
        ),
        (
            &root,
            "a\u{85}\u{ff50}roc/self/mem",
            "a word that is not ASCII taken for simple",
        ),
        (
            &root,
            "a\u{85}proc\\self\\mem",
            "a word with a `\\` taken for simple",
        ),
        (
            &root,
            "a\u{85}proc\u{7f}/self/mem",
            "a word with a control character taken for simple",
        ),
        (
            &root,
            "a\u{85}proc%2fself/mem",
            "a word with a `%` taken for simple",
        ),
        (
            &root,
            "a\u{85}PROC/self/mem",
            "a word screened without lower-casing it",
        ),
        (
            &differential,
            "cat /dev/a,b/../fd/3",
            "words screened without `proc/` and `dev/`",
        ),
        (
            &differential,
            "cat dev/x /dev/a,b/../fd/3",
            "the search for words stopped after the first that holds a mark",
        ),
    ];
    for (layout, text, mistake) in cases {
        assert!(
            layout.today.names(text),
            "layout {}: {text:?} is refused by the check as it was",
            layout.name
        );
        assert!(
            layout.now.names(text),
            "layout {}: {text:?} is not refused ({mistake})",
            layout.name
        );
    }
}

/// The layouts in which a base itself decodes into a protected directory,
/// and one whose directories' names the cuts cut (#822).
fn layouts_of_822() -> Vec<Both> {
    vec![
        both(
            "a home that decodes into a protected directory",
            &["/p/callgate.toml"],
            &["/home/u/keys"],
            "/p",
            Some("/home/u/k%65ys"),
            &[],
        ),
        both(
            "a home that decodes under a protected directory",
            &["/p/callgate.toml"],
            &["/home/u/keys"],
            "/p",
            Some("/home/u%2fkeys"),
            &[],
        ),
        both(
            "a working directory that decodes into a protected directory",
            &["/p/callgate.toml"],
            &["/p/state"],
            "/p/st%61te",
            Some(HOME),
            &[],
        ),
        both(
            "names the cuts cut",
            &["/p/callgate.toml"],
            &CUT_NAMES,
            "/p",
            Some(HOME),
            &[],
        ),
    ]
}

/// #822, criterion 2: texts with a `%` in every kind of piece, real escapes
/// and not, get the answer they got before, in every layout.
#[test]
fn gat_002_822_a_text_with_a_percent_sign_is_answered_as_before_in_every_layout() {
    let mut all = layouts();
    all.push(differential_layout());
    all.extend(layouts_of_822());
    let texts = escapes::texts(40_000);
    std::thread::scope(|scope| {
        for layout in &all {
            scope.spawn(|| agree(layout, &texts));
        }
    });
}

/// #822: a text for each condition under which work is left out (the second
/// reader's, 8280749125 and 8284539840). Each is answered as it was, and
/// the other way with its condition gone; random texts show some of them a
/// few times in 100,000.
#[test]
fn gat_002_822_the_texts_of_each_condition_are_answered_as_before() {
    let layout = |dirs: &[&str], cwd: &str, home: &str| {
        both("its own", &["/c/callgate.toml"], dirs, cwd, Some(home), &[])
    };
    let state = || layout(&["/p/state"], "/p", HOME);
    let root = || layout(&["/p/state"], "/", HOME);
    let in_state = || layout(&["/p/state"], "/p/st%61te", HOME);
    let keys = || layout(&["/home/u/keys"], "/p", "/home/u/k%65ys");
    let cases = [
        (
            state(),
            "%2%66%2573tate",
            true,
            "P1 looks in the decoded form",
        ),
        (
            in_state(),
            "%",
            true,
            "P1's exception, the working directory",
        ),
        (keys(), "~/%", true, "P1's exception, the home"),
        (
            root(),
            "proc%2f%ef%bc%8f",
            true,
            "P2 looks in the decoded form",
        ),
        (root(), "=proc%2f%2c", true, "P2 looks in the decoded token"),
        (
            root(),
            "%\ndev%2ffd",
            true,
            "P3 reads a word with an escape",
        ),
        (keys(), "a ~/=%", true, "P3's exception, the home"),
        (state(), "p'%2fst%61te", true, "P5a: an escape is a mark"),
        (
            layout(&["/home/u/keys"], "/p", "/home/u%2fkeys"),
            "%2c~/%",
            true,
            "P5a: every `%` is a mark, for the home",
        ),
        (
            in_state(),
            "/x,%",
            true,
            "P5a: every `%` is a mark, for the working directory",
        ),
        (
            layout(&["/p/x,y"], "/p", HOME),
            "%3a/p//../x,y",
            false,
            "P5a: a name that a cut splits is passed over",
        ),
    ];
    for (layout, text, refused, condition) in cases {
        assert_eq!(
            layout.today.names(text),
            refused,
            "{condition}: {text:?}, as it was"
        );
        assert_eq!(layout.now.names(text), refused, "{condition}: {text:?}");
    }
}

/// #822: the same facts where a base itself holds a `%`, so that every form
/// is read: here breaking a fact changes an answer, which another path does
/// not give back. The random row found the texts (the tester's, 8286451324).
#[test]
fn gat_002_822_each_fact_shows_where_a_base_holds_a_percent_sign() {
    let layout = |dirs: &[&str], cwd: &str, home: &str| {
        both("its own", &["/c/callgate.toml"], dirs, cwd, Some(home), &[])
    };
    let in_state = || layout(&["/p/state"], "/p/st%61te", HOME);
    let keys = || layout(&["/home/u/keys"], "/p", "/home/u/k%65ys");
    let cases = [
        (in_state(), "%252f..", true, "rule 5 decodes once"),
        (keys(), "~%2525", false, "no trim takes a `%`"),
        (in_state(), "%2E%2e", false, "no trim takes a hex digit"),
        (keys(), "a~/%?x", false, "the same, up to a `?`"),
        (
            layout(&["/p/\u{e9}t"], "/p/x%41", HOME),
            "/p/%c3/%a9t",
            false,
            "a `/` ends an unfinished character",
        ),
        (
            keys(),
            "te%h%23:(%25%~/k%65ysh%23:",
            false,
            "no cut is at a `%`",
        ),
    ];
    for (layout, text, refused, fact) in cases {
        assert_eq!(
            layout.today.names(text),
            refused,
            "{fact}: {text:?}, as it was"
        );
        assert_eq!(layout.now.names(text), refused, "{fact}: {text:?}");
    }
}

/// #822, P5a: a name that one cut splits is read in the tokens of a cut that
/// does not: the quotes hold `file:p/x,y`, which a URL reader reads as
/// `/p/x,y`, and the cut at `,` only its halves (8284466990).
#[test]
fn gat_002_822_a_name_that_a_cut_splits_is_read_in_a_cut_that_does_not() {
    let layout = both(
        "a working directory apart",
        &["/c/callgate.toml"],
        &["/p/x,y"],
        "/w",
        Some(HOME),
        &[],
    );
    for (text, refused) in [("a=\"file:p/x,y\"", true), ("a=\"file:p/x,z\"", false)] {
        assert_eq!(layout.today.names(text), refused, "{text:?}, as it was");
        assert_eq!(layout.now.names(text), refused, "{text:?}");
    }
}

/// #822, P5b: a token answered no in one reading stands for itself alone in
/// the next. The first token is in both readings; the second, a byte apart
/// from it once its letter is decoded, names the path, which only a URL
/// reader's reading of a token shows (`file:p/state` is `/p/state`).
#[test]
fn gat_002_822_a_token_answered_no_does_not_answer_for_another() {
    let layout = both(
        "a working directory apart",
        &["/c/callgate.toml"],
        &["/p/state"],
        "/w",
        Some(HOME),
        &[],
    );
    for (text, refused) in [
        ("file:q/state,file:\\u0070/state", true),
        ("file:q/state,file:\\u0071/state", false),
    ] {
        assert_eq!(layout.today.names(text), refused, "{text:?}, as it was");
        assert_eq!(layout.now.names(text), refused, "{text:?}");
    }
}

/// #822: the three facts the argument for leaving work out rests on. Rule 1
/// decodes three rounds, and rule 5 once more and in one place; no character
/// a token is cut or trimmed at is a `%` or a hex digit; and a `/` ends an
/// unfinished character. Each text is written so deep that only rule 5's own
/// decoding shows its path.
#[test]
fn gat_002_822_rule_5_decodes_once_and_no_cut_or_trim_takes_part_of_an_escape() {
    let layout = both(
        "its own",
        &["/c/callgate.toml"],
        &["/p/state", "/p/\u{e9}t"],
        "/p",
        Some(HOME),
        &[],
    );
    // `escape`, decoded to itself after the three rounds of rule 1.
    let deep = |escape: &str| escape.replace('%', "%252525");
    let cases = [
        (deep("/p/st%61te"), true, "decoded once after the rounds"),
        (
            deep("/p/st%2561te"),
            false,
            "a fifth decoding: rule 5 decodes once",
        ),
        (
            deep("x,\"%2e/stat%65\",x"),
            true,
            "a `%` at a token's start and a hex digit at its end stay in it",
        ),
        (
            deep("x \u{a0}%2e/stat%65?q"),
            true,
            "the same, trimmed and up to a `?`",
        ),
        (
            deep("%c3/../%c3%a9t"),
            true,
            "a `/` ends the character before it",
        ),
        (
            deep("/p/st%61te,xstate"),
            true,
            "the tokens are read in order, an escape's before a later name's",
        ),
        (deep("%c3/%a9t"), false, "no character is made across a `/`"),
    ];
    for (text, refused, fact) in cases {
        assert_eq!(
            layout.today.names(&text),
            refused,
            "{fact}: {text:?}, as it was"
        );
        assert_eq!(layout.now.names(&text), refused, "{fact}: {text:?}");
    }
}
