//! GAT-002 (#815): the check for protected paths counts its own work, and
//! stops at a count (rule 7). No row here reads a clock: what the count
//! stands for in time is `gate_check`'s, held by `cargo xtask bench-check`.
//!
//! The strings are #814's generator, the differential's corpus of misses
//! and the fuzz target's seeds, under several setups, since a path's work is
//! that of its base and its token together.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::{Value, json};

use super::{ADDED, FIRST_COUNT, PASSES, Pass, ProtectedPaths, READ, Units};
use crate::{ArgumentCheck, PathCheck as _};

// Test code, as this whole file is: said here too, since the check of the
// crate's sources for I/O (`gat_003_…`) reads each file alone.
#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
#[path = "../../tests/it/protected_strings.rs"]
mod protected_strings;

/// Every pass, by its number.
const NAMES: [Pass; PASSES] = [
    Pass::Text,
    Pass::Word,
    Pass::Decode,
    Pass::Form,
    Pass::Skeleton,
    Pass::Name,
    Pass::Link,
    Pass::Token,
    Pass::Base,
    Pass::Resolve,
    Pass::Walk,
    Pass::Source,
    Pass::Dir,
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

/// Row 3: every pass adds at least a unit for each byte it reads, a path
/// its base and its token together. The bytes are recorded where they are
/// read, apart from the units.
#[test]
fn gat_002_815_every_pass_adds_what_it_reads() {
    let every = std::cell::Cell::new([0; PASSES]);
    over_the_strings(|paths, args| {
        taken();
        let (done, _) = whole(paths, args);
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
/// names. From inside a protected directory a path of the text is a protected
/// one, so that check ends at it, and its units say nothing of the others'.
#[test]
fn gat_002_815_the_units_follow_the_setup() {
    let setups = setups();
    let text = json!("100% a/b,c/../d ~/e% dev/x;y=proc/z");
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
