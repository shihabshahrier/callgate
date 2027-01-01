//! GAT-002 (#815): the check for protected paths counts its own work, and
//! stops at a count (rule 7). No row here reads a clock: what the count
//! stands for in time is `gate_check`'s, held by `cargo xtask bench-check`.
//!
//! The strings are #814's generator, the differential's corpus of misses
//! and the fuzz target's seeds, under several setups, since a path's work is
//! that of its base and its token together.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

// Test code, as this whole file is: said here and at [`strings`] too, since
// the check of the crate's sources (`gat_003_…`) reads each file alone.
#[cfg(test)]
use callgate_testkit::{protected_strings, source_text};
use serde_json::{Value, json};

use super::{
    ADDED, Answered, FIRST_COUNT, KEPT_BYTES, KEPT_ENTRY, KEPT_TOKEN, PASSES, Pass, ProtectedPaths,
    READ, Units,
};
use crate::{ArgumentCheck, PathCheck as _};

/// Every pass, by its number.
const NAMES: [Pass; PASSES] = [
    Pass::Text,
    Pass::Items,
    Pass::Key,
    Pass::Word,
    Pass::Marks,
    Pass::Found,
    Pass::MarkedWord,
    Pass::WordMarks,
    Pass::Dropped,
    Pass::Percent,
    Pass::Json,
    Pass::Reading,
    Pass::Controls,
    Pass::Fold,
    Pass::FoldMade,
    Pass::FoldLower,
    Pass::Lower,
    Pass::Slashed,
    Pass::Collapsed,
    Pass::Case,
    Pass::Skeleton,
    Pass::SkeletonMade,
    Pass::Name,
    Pass::Link,
    Pass::LinkDecoded,
    Pass::DecodedLink,
    Pass::HeldLink,
    Pass::LinkWords,
    Pass::LinkMarks,
    Pass::LinkCut,
    Pass::LinkToken,
    Pass::EveryToken,
    Pass::Below,
    Pass::LinkBase,
    Pass::LinkPath,
    Pass::Slashes,
    Pass::Lexical,
    Pass::Url,
    Pass::UrlParts,
    Pass::DirName,
    Pass::Escape,
    Pass::DirDecoded,
    Pass::DecodedDirName,
    Pass::DirPath,
    Pass::Walk,
    Pass::WalkParts,
    Pass::WalkDir,
    Pass::DirCuts,
    Pass::DirMarks,
    Pass::DirMarksFound,
    Pass::DirCut,
    Pass::DirToken,
    Pass::Answered,
    Pass::Source,
    Pass::SourceForm,
    Pass::DirBase,
    Pass::Under,
];

/// `/` and a path of `len` bytes in names of 50.
fn long(len: usize) -> String {
    let mut path = String::new();
    while path.len() < len {
        path.push('/');
        path.push_str(&"d".repeat(49));
    }
    path
}

/// The paths of the rows, by name: a short setup as the differential's, a
/// long working directory, a long home, several working directories, two from
/// which every word or every form is read, and many protected files and
/// directories.
fn setups() -> Vec<(&'static str, ProtectedPaths)> {
    let files = || (0..3).map(|i| format!("/p/{}", ["callgate.toml", "journal.db", "x.key"][i]));
    let dirs = || ["/p/state".to_owned(), "/p/secrets".to_owned()];
    let home = || Some("/home/u".to_owned());
    vec![
        (
            "short",
            ProtectedPaths::new(files(), dirs(), "/p".to_owned(), home()),
        ),
        (
            "a long working directory",
            ProtectedPaths::new(files(), dirs(), long(4000), home()),
        ),
        (
            "a long home",
            ProtectedPaths::new(files(), dirs(), "/p".to_owned(), Some(long(4000))),
        ),
        (
            "several working directories",
            ProtectedPaths::new(files(), dirs(), "/p".to_owned(), home())
                .working_in((0..8).map(|i| format!("{}/w{i}", long(500)))),
        ),
        (
            "a working directory inside a protected one",
            ProtectedPaths::new(files(), dirs(), "/p/state/w".to_owned(), home()),
        ),
        (
            "a working directory with a percent sign",
            ProtectedPaths::new(files(), dirs(), "/w%".to_owned(), home()),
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

/// The generator's first batch, the corpus of misses, the fuzz target's
/// seeds, and one in fifty of them repeated, so some take long.
#[cfg(test)]
fn strings() -> Vec<String> {
    let mut strings = protected_strings::corpus();
    strings.extend(protected_strings::generated(protected_strings::BATCH));
    strings.extend(protected_strings::seeds());
    let repeated: Vec<String> = strings
        .iter()
        .step_by(50)
        .map(|text| text.repeat(16))
        .collect();
    strings.extend(repeated);
    // Forms longer than their text, and letters whose lower case depends on
    // those around them, each under several setups.
    for text in ["\u{bd}", "\u{bd} A", "\u{3a3}", "\u{391}\u{3a3}\u{301} "] {
        strings.extend([20, 21, 22, 23, 24, 25, 26].map(|times| text.repeat(times)));
    }
    strings
}

/// `check` on each setup with its share of the strings, each string under
/// one; every mistake it returns, at most ten named.
fn over_the_strings(check: impl Fn(&ProtectedPaths, &Value) -> Option<String>) {
    let strings = strings();
    let setups = setups();
    let mut wrong = Vec::new();
    for (at, (setup, paths)) in setups.iter().enumerate() {
        for text in strings.iter().skip(at).step_by(setups.len()) {
            if let Some(mistake) = check(paths, &json!(text)) {
                let text: String = text.chars().take(60).collect();
                wrong.push(format!("{setup}: {text:?}: {mistake}"));
            }
        }
    }
    let first: Vec<&String> = wrong.iter().take(10).collect();
    assert!(wrong.is_empty(), "{} wrong, first {first:#?}", wrong.len());
}

/// The units of a whole check of `args`, and its answer.
fn whole(paths: &ProtectedPaths, args: &Value) -> (u64, bool) {
    let units = Units::up_to(u64::MAX);
    let named = paths
        .named_within(args, &units)
        .expect("a check with no count to stop at ends");
    (units.done(), named)
}

/// What the passes read and added since the last call, by pass.
fn taken() -> ([u64; PASSES], [u64; PASSES]) {
    (
        READ.with(|read| read.replace([0; PASSES])),
        ADDED.with(|added| added.replace([0; PASSES])),
    )
}

/// Row 2: under any count a check gives the whole check's answer, or says
/// that it stopped. One unit less than the whole check's stops it.
#[test]
fn gat_002_815_a_check_that_stops_has_no_answer() {
    over_the_strings(|paths, args| {
        let (done, named) = whole(paths, args);
        for count in [0, done / 3, done.saturating_sub(1), done] {
            let units = Units::up_to(count);
            let answer = paths.named_within(args, &units);
            let wanted = (count >= done).then_some(named);
            if answer != wanted {
                return Some(format!("{answer:?} at {count} of {done} units"));
            }
        }
        (done == 0).then(|| "no unit counted".to_owned())
    });
}

/// Row 3: every step adds at least a unit for each byte it reads, a path
/// its base and its token together. Each step that adds units is a pass of
/// its own, so none is covered by another's. The bytes are recorded where
/// they are read, apart from the units.
#[test]
fn gat_002_815_every_pass_adds_what_it_reads() {
    let every = std::cell::Cell::new([0; PASSES]);
    over_the_strings(|paths, args| {
        taken();
        // In an object and an array, whose entries are counted too.
        let (done, _) = whole(paths, &json!({"text": [args]}));
        let (read, added) = taken();
        let mut all = every.get();
        for (sum, bytes) in all.iter_mut().zip(read) {
            *sum += bytes;
        }
        every.set(all);
        let uncounted: Vec<String> = NAMES
            .iter()
            .filter(|&&pass| added[pass as usize] < read[pass as usize])
            .map(|&pass| {
                let (added, read) = (added[pass as usize], read[pass as usize]);
                format!("{pass:?} read {read} bytes for {added} units")
            })
            .collect();
        let sum: u64 = added.iter().sum();
        if !uncounted.is_empty() {
            return Some(uncounted.join(", "));
        }
        (sum != done).then(|| format!("{sum} units added, {done} counted"))
    });
    let unread: Vec<&Pass> = NAMES
        .iter()
        .filter(|&&pass| every.get()[pass as usize] == 0)
        .collect();
    assert!(unread.is_empty(), "no string reached {unread:?}");
}

/// A step that lower-cases text outside ASCII goes character by character,
/// as NFKC does, and adds the same 8 units a byte; over the normalized form
/// it is that form's bytes.
#[test]
fn gat_002_815_lower_casing_adds_what_it_takes() {
    let (_, paths) = setups().swap_remove(0);
    for text in [
        "\u{c9}",
        "\u{3a3}",
        "\u{391}\u{3a3}\u{301} ",
        "\u{bd}\u{c9}",
    ] {
        taken();
        let (_, named) = whole(&paths, &json!(text.repeat(100)));
        assert!(!named, "{text:?}");
        let (read, added) = taken();
        for pass in [Pass::Lower, Pass::FoldLower] {
            let (read, added) = (read[pass as usize], added[pass as usize]);
            assert!(read > 0, "{text:?}: {pass:?} read nothing");
            assert!(
                added >= 8 * read,
                "{text:?}: {pass:?} read {read} bytes for {added} units"
            );
        }
    }
}

/// A preview reads a script's sites one after another. Together they hold
/// the thread for one first count, not for one each: then it is given back,
/// once, and the site that did not fit is read from its start. None of these
/// takes a slot, since each ends under a count of its own.
#[cfg(test)]
#[tokio::test]
async fn gat_002_815_a_previews_sites_hold_the_thread_for_one_count() {
    /// The units added before each time the thread is given back, by a host
    /// with no slot to give.
    #[derive(Default)]
    struct Held(std::sync::Mutex<Vec<u64>>);

    impl Held {
        fn note(&self) {
            let units = taken().1.iter().sum();
            self.0.lock().expect("the units").push(units);
        }
    }

    #[async_trait::async_trait]
    impl crate::Offload for Held {
        async fn run(&self, _: &str, _: Arc<dyn crate::PathCheck>) -> Option<bool> {
            panic!("a site under the first count took a slot");
        }

        async fn give_back(&self) {
            self.note();
        }
    }

    let (_, paths) = setups().swap_remove(0);
    let text = json!({"text": "abc def ".repeat(500)});
    let (one, _) = whole(&paths, &text);
    assert!(one * 2 < FIRST_COUNT, "{one} units a site");
    let policy = callgate_policy::Policy::new(Vec::new()).expect("a policy");
    let in_force = crate::InForce::of(policy).protecting(paths);
    let held = Arc::new(Held::default());
    let gate = crate::Gate::new(Arc::new(crate::MemoryDecisionLog::new())).offloading(held.clone());
    let site = crate::Call::new("svc.ping", text);
    let unknowns = crate::Unknowns::default();
    let many = usize::try_from(3 * FIRST_COUNT / one).expect("a small number");
    taken();
    let read = gate
        .read_sites(&in_force, &vec![(&site, &unknowns); many], "")
        .await;
    held.note();
    assert_eq!(read.len(), many);
    let held = held.0.lock().expect("the units");
    assert!(
        held.iter().all(|units| *units <= FIRST_COUNT),
        "units each time the thread was held: {held:?}"
    );
    // Nor is it given back for every site.
    assert!(held.len() <= 5, "{held:?} for {many} sites");
}

/// Row 4: a check that stopped read no more bytes than its count.
#[test]
fn gat_002_815_a_stopped_check_read_no_more_than_its_count() {
    over_the_strings(|paths, args| {
        let (done, _) = whole(paths, args);
        let count = done / 3;
        taken();
        let units = Units::up_to(count);
        let answer = paths.named_within(args, &units);
        let (read, _) = taken();
        let read: u64 = read.iter().sum();
        if answer.is_some() {
            return Some(format!("{answer:?} at {count} of {done} units"));
        }
        (read > count || units.done() > count)
            .then(|| format!("{read} bytes and {} units at {count}", units.done()))
    });
}

/// The count runs over the whole call: many short strings, as values, as
/// keys and at a depth, stop where one long string of their work does, and
/// strings with nothing in them are counted too.
#[test]
fn gat_002_815_the_count_runs_over_the_whole_call() {
    let (_, paths) = setups().swap_remove(0);
    let (one, _) = whole(&paths, &json!("abc def"));
    let many = usize::try_from(FIRST_COUNT / one.max(1) + 1).expect("a small number");
    let keys: serde_json::Map<String, Value> =
        (0..many).map(|i| (format!("{i:07}"), json!(1))).collect();
    let empty = usize::try_from(FIRST_COUNT).expect("a small number") + 1;
    for (what, args) in [
        ("values", json!(vec!["abc def"; many.min(1 << 20)])),
        ("keys", Value::Object(keys)),
        (
            "values in objects",
            json!(vec![json!({"k": ["abc def"]}); many.min(1 << 20)]),
        ),
        ("empty strings", json!(vec![""; empty])),
        ("numbers", json!(vec![7; empty])),
    ] {
        let units = Units::up_to(FIRST_COUNT);
        assert_eq!(paths.named_within(&args, &units), None, "{what}");
        assert!(units.done() <= FIRST_COUNT, "{what}: {}", units.done());
    }
}

/// A path's units are those of the path as it is read: the same text takes
/// more under a longer base, once for each base, and under more protected
/// names. The text holds a protected directory's last component, without
/// which rule 5 makes no path of it (#822). From inside a protected directory
/// a path of the text is a protected one, so that check ends at it, and its
/// units say nothing of the others'.
#[test]
fn gat_002_815_the_units_follow_the_setup() {
    let setups = setups();
    let text = json!("100% a/xstate,c/../d ~/xstate dev/x;y=proc/z");
    let units: Vec<(&str, (u64, bool))> = setups
        .iter()
        .map(|(setup, paths)| (*setup, whole(paths, &text)))
        .collect();
    let (_, (short, _)) = units[0];
    for (setup, (done, named)) in &units {
        let inside = *setup == "a working directory inside a protected one";
        assert_eq!(*named, inside, "{setup}, of {units:?}");
        assert!(
            inside || *setup == "short" || *done > short,
            "{setup}: {done}, of {units:?}"
        );
    }
}

/// Row 9, the gate's half: a check whose call is gone stops at its next
/// step, with no answer.
#[test]
fn gat_002_815_a_check_whose_call_is_gone_stops() {
    let (_, paths) = setups().swap_remove(0);
    let args = json!({"path": "/p/callgate.toml"});
    for gone in [false, true] {
        let ended = AtomicBool::new(gone);
        let units = Units::up_to(u64::MAX).until(&ended);
        let wanted = (!gone).then_some(true);
        assert_eq!(paths.named_within(&args, &units), wanted, "gone: {gone}");
    }
}

/// Row 6: in a slot the check gives the answer it gives on the async
/// thread, or stops at its second count; to its end it always answers.
#[test]
fn gat_002_815_a_check_in_a_slot_gives_the_same_answer() {
    let shared: Vec<(Arc<ProtectedPaths>, &str)> = setups()
        .into_iter()
        .map(|(setup, paths)| (Arc::new(paths), setup))
        .collect();
    let mut wrong = Vec::new();
    let mut stopped = 0;
    for (at, text) in strings().iter().enumerate() {
        let (paths, setup) = &shared[at % shared.len()];
        let args = Arc::new(json!({"text": text}));
        let named = paths.named_in(&args).is_some();
        let check = ArgumentCheck {
            protected: Arc::clone(paths),
            args,
        };
        let here = AtomicBool::new(false);
        let (second, end) = (check.to_second_count(&here), check.to_its_end(&here));
        stopped += usize::from(second.is_none());
        if second.is_some_and(|answer| answer != named) || end != Some(named) {
            wrong.push(format!("{setup}: {text:?}: {named}, {second:?}, {end:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {}", wrong.len(), wrong[0]);
    assert!(stopped > 0, "no string passed the second count");
}

/// The paths `serve` sets for a project and a default home: the protected
/// directory's last component is `callgate`.
#[cfg(test)]
fn as_serve_sets_them() -> ProtectedPaths {
    let state = "/home/u/.local/share/callgate";
    ProtectedPaths::new(
        [
            "/home/u/work/acme/callgate.toml".to_owned(),
            "/home/u/work/acme/callgate.lock".to_owned(),
            format!("{state}/journal.db"),
            format!("{state}/keychain-names"),
        ],
        [state.to_owned()],
        "/home/u/work/acme".to_owned(),
        Some("/home/u".to_owned()),
    )
}

/// The bytes `passes` read in a check of `text`, which names nothing.
#[cfg(test)]
fn read_by<const N: usize>(paths: &ProtectedPaths, text: &str, passes: [Pass; N]) -> [usize; N] {
    taken();
    let (_, named) = whole(paths, &json!(text));
    assert!(!named, "the text names no protected path");
    let (read, _) = taken();
    passes.map(|pass| usize::try_from(read[pass as usize]).expect("a small number"))
}

/// #822: source code of this repository that holds the protected directory's
/// last component, a `%` and a `\\`: rule 5 reads the tokens around the name
/// and the escapes, each once for all the readings. Before, it cut every
/// token of every form, 23 bytes for each byte of the readings, and read 16.
#[test]
fn gat_002_822_source_code_with_the_name_is_read_around_it() {
    let paths = as_serve_sets_them();
    for len in [12 << 10, source_text::PINNED_BYTES] {
        let text = source_text::pinned(len);
        let readings: usize = super::readings(&text).iter().map(String::len).sum();
        let [tokens, sources] = read_by(&paths, &text, [Pass::DirToken, Pass::Source]);
        assert!(
            tokens <= 6 * readings && sources <= 9 * readings,
            "{len} bytes, {readings} in its readings: {tokens} bytes of tokens cut, \
             {sources} of sources read"
        );
    }
}

/// #822: the same source with the name changed by a letter: a `%` in it
/// makes rule 5 read nothing apart (P1).
#[test]
fn gat_002_822_source_code_without_the_name_is_not_cut() {
    let paths = as_serve_sets_them();
    for len in [12 << 10, source_text::PINNED_BYTES] {
        let text = source_text::without_the_name(&source_text::pinned(len));
        let read = read_by(&paths, &text, [Pass::Walk, Pass::DirToken, Pass::Source]);
        assert_eq!(read, [0; 3], "{len} bytes: walked, cut and read by rule 5");
    }
}

/// #822: a `%` that decodes to nothing, as in a format or a remainder, makes
/// rule 4 resolve no path (P2), and no word be read as a string of its own
/// (P3).
#[test]
fn gat_002_822_a_percent_sign_that_decodes_to_nothing_costs_no_path_and_no_word() {
    let paths = as_serve_sets_them();
    let text = "the device took %d of %s, process 100% n";
    let [paths_read, readings] = read_by(&paths, text, [Pass::LinkBase, Pass::Reading]);
    assert_eq!(paths_read, 0, "bytes of paths rule 4 resolved");
    assert_eq!(readings, text.len(), "bytes read as one string or a word");
    // In a text that is not ASCII each word is asked whether it is simple:
    // only the one that is not ASCII is read.
    let text = "\u{e9} took %d of %s";
    let [readings] = read_by(&paths, text, [Pass::Reading]);
    assert_eq!(readings, text.len() + "\u{e9}".len(), "{text:?}");
}

/// #822, P1: an escape that decodes to no protected directory's last
/// component makes rule 5 read nothing apart.
#[test]
fn gat_002_822_an_escape_that_makes_no_name_is_not_walked_or_cut() {
    let paths = as_serve_sets_them();
    let read = read_by(
        &paths,
        "a%20b c%2fd",
        [Pass::Walk, Pass::DirToken, Pass::Source],
    );
    assert_eq!(read, [0; 3], "walked, cut and read by rule 5");
}

/// #822, P2: an escape that decodes to something else than `proc/` or `dev/`
/// makes rule 4 resolve no path, also in a text that holds `proc`.
#[test]
fn gat_002_822_an_escape_that_makes_no_link_costs_no_path() {
    let paths = as_serve_sets_them();
    let [paths_read] = read_by(&paths, "process a%20b c%2fd", [Pass::LinkBase]);
    assert_eq!(paths_read, 0, "bytes of paths rule 4 resolved");
}

/// #822, P4: a form's copy with `\\` read as `/`, and the form without control
/// characters, are made once for rules 4 and 5.
#[test]
fn gat_002_822_rule_5_takes_the_copies_rule_4_made() {
    let paths = as_serve_sets_them();
    let text = "a\\qz";
    let read = read_by(&paths, text, [Pass::Controls, Pass::Slashed]);
    assert_eq!(read, [text.len(); 2], "controls looked for, and `\\`");
}

/// #822, P5b: a token answered no in one reading is not read again in the
/// next. Rule 5 reads each form whole, and the token that holds the name
/// once: the text has two readings, and the first also a form with `\\` read
/// as `/`.
#[test]
fn gat_002_822_a_token_answered_no_is_read_once_for_all_readings() {
    let paths = as_serve_sets_them();
    let (token, rest) = ("a/qcallgate", "b\\u0071");
    let text = format!("{token},{rest}");
    let [sources] = read_by(&paths, &text, [Pass::Source]);
    let unescaped = format!("{token},bq");
    assert_eq!(sources, 2 * text.len() + unescaped.len() + token.len());
}

/// #822, P5b (8284505856, 8284539840): what a check keeps is bounded in
/// bytes, each token counted with its entry, so short tokens reach the bound
/// too. The last that fits is kept and the next is not; nor is a long one.
#[test]
fn gat_002_822_what_a_check_keeps_is_bounded_with_each_entry() {
    let answered = Answered::default();
    let token = |i: usize| format!("{i:08}");
    let fit = KEPT_BYTES / (8 + KEPT_ENTRY);
    assert!(
        8 * fit < KEPT_BYTES / 4,
        "the entries reach the bound, not the text"
    );
    for i in 0..=fit {
        answered.keep(&token(i));
    }
    assert!(answered.holds(&token(0)) && answered.holds(&token(fit - 1)));
    assert!(!answered.holds(&token(fit)), "one past the bound is kept");

    let answered = Answered::default();
    for (len, kept) in [(KEPT_TOKEN, true), (KEPT_TOKEN + 1, false)] {
        let token = "a".repeat(len);
        answered.keep(&token);
        assert_eq!(answered.holds(&token), kept, "{len} bytes");
    }
}

/// #822, P5b: past the bound a token is read again in each reading, and the
/// check still answers: as many tokens as are kept and a tenth more, each in
/// two readings.
#[test]
fn gat_002_822_past_the_bound_a_token_is_read_again() {
    let paths = as_serve_sets_them();
    let token = |i: usize| format!("{i:06}callgate");
    let len = token(0).len();
    let fit = KEPT_BYTES / (len + KEPT_ENTRY);
    for (tokens, again) in [(fit, 0), (fit + fit / 10, fit / 10)] {
        let mut text: String = (0..tokens).map(|i| token(i) + ",").collect();
        let whole = text.len();
        text.push_str("\\t");
        // The readings: as it is, and with the tab, which is a form with the
        // tab and one without; and the first with `\\` read as `/`.
        let forms = (whole + 2) * 2 + (whole + 1) + whole;
        let [sources] = read_by(&paths, &text, [Pass::Source]);
        let read = sources - forms;
        assert_eq!(read % len, 0, "{tokens} tokens: {read} bytes");
        // Three more forms hold each token.
        assert_eq!(
            read / len,
            tokens + 3 * again,
            "{tokens} tokens, {fit} kept"
        );
    }
}
