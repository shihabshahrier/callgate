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

/// Criterion 1, the differential's layout: the corpus and the job's cases.
#[test]
fn gat_002_814_the_check_answers_as_before_for_the_differentials_strings() {
    let layout = differential_layout();
    agree(&layout, &corpus());
    agree(&layout, &generated(CASES));
}

/// Criterion 1, the layouts where the shorter ways do not apply, or apply
/// with other paths: the corpus and the job's first batch.
#[test]
fn gat_002_814_the_check_answers_as_before_in_every_layout() {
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
    let layouts = [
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
    ];
    let mut strings = corpus();
    strings.extend(generated(BATCH));
    for layout in &layouts {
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
