//! Test hooks for the exits with no stop (#850), in test-hooks builds only:
//! a panic on `main`, `serve`'s early-end deadline and a write to a closed
//! output each kill what the registries ([`crate::slots`]) hold, then exit.
//!
//! - **The record** (`CALLGATE_TEST_EXIT_RECORD=<file>`): one line per event,
//!   appended in the order the events happen, so a test reads the order from
//!   the process's own record and not from times. `spawn server <name>` and
//!   `spawn child <program>` are written just before a child is spawned;
//!   `exit` when an exit's kill begins; `read servers <ids>` and
//!   `read children <ids>` just before the kill reads a registry, with the
//!   numbers it holds then; `hold <who> <pid>` when a spawn is held.
//! - **A spawn held before its child is entered**
//!   (`CALLGATE_TEST_HOLD_ENTRY=<who>`, where `<who>` is `server:<name>` or
//!   `child:<program>`): the spawn waits, after its child runs and before it
//!   is entered, until the record holds `exit`, and 20 ms more; at most 60 s.
//! - **An exit held after its kill** (`CALLGATE_TEST_EXIT_HOLD_MS=<ms>`):
//!   the exit waits that long after its kill, before the process ends, so
//!   what the rest of the process does meanwhile shows.
//! - **A write race** (#853, `CALLGATE_TEST_WRITE_RACE=<streams>`, used by
//!   `callgate-cli`): `serve` writes to each stream named (`stdout` or
//!   `stderr`, comma-separated) from a thread of its own, all at the same
//!   moment. The record has `failed <stream>` when a failed write enters
//!   its exit, `stop servers` when that exit's stop of the servers begins,
//!   and `write returned <stream> <n>` when racing write `n` returned. The
//!   first entrant of the exit waits, at most 2 s, until another racing
//!   write has returned or entered the exit too ([`wait_for_lines`]).

use std::io::Write as _;
use std::time::{Duration, Instant};

use crate::slots::Slots;

/// The variable that names the record's file.
const RECORD: &str = "CALLGATE_TEST_EXIT_RECORD";

/// Appends `line` to the record, when there is one.
pub fn record(line: &str) {
    let Some(path) = std::env::var_os(RECORD) else {
        return;
    };
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        // One write: lines of two threads do not mix.
        let _ = file.write_all(format!("{line}\n").as_bytes());
    }
}

/// Records what `slots` holds now, as the kill of registry `name` is about
/// to read it.
pub fn record_read(name: &str, slots: &Slots) {
    let mut ids = Vec::new();
    slots.each(|id| ids.push(id.to_string()));
    record(format!("read {name} {}", ids.join(" ")).trim_end());
}

/// Holds the spawn of `who`, whose child `pid` runs and is not entered yet,
/// while `CALLGATE_TEST_HOLD_ENTRY` names it: until the record holds
/// `exit`, and 20 ms more, at most 60 s.
pub fn hold_before_entry(who: &str, pid: Option<u32>) {
    if std::env::var("CALLGATE_TEST_HOLD_ENTRY").ok().as_deref() != Some(who) {
        return;
    }
    record(&format!("hold {who} {}", pid.unwrap_or(0)));
    let Some(path) = std::env::var_os(RECORD) else {
        return;
    };
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(60) {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().any(|line| line == "exit") {
            std::thread::sleep(Duration::from_millis(20));
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Waits until the record holds at least `count` lines that `counted`
/// counts, at most `limit` (#853). Returns at once when there is no record.
pub fn wait_for_lines(counted: impl Fn(&str) -> bool, count: usize, limit: Duration) {
    let Some(path) = std::env::var_os(RECORD) else {
        return;
    };
    let began = Instant::now();
    while began.elapsed() < limit {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().filter(|line| counted(line)).count() >= count {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Holds an exit after its kill for `CALLGATE_TEST_EXIT_HOLD_MS`, if set.
pub fn hold_after_kill() {
    if let Some(ms) = std::env::var("CALLGATE_TEST_EXIT_HOLD_MS")
        .ok()
        .and_then(|ms| ms.parse().ok())
    {
        std::thread::sleep(Duration::from_millis(ms));
    }
}
