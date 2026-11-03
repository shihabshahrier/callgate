//! Resource exhaustion through conditions (TRU-002): the operator writes a
//! `matches()` pattern; the model, a script or a downstream server writes the
//! argument it runs over. A pattern that a backtracking engine runs in
//! exponential time on a crafted argument (ReDoS) must still decide in time
//! linear in the argument, or not load at all (threat model, B1/B2 resource
//! exhaustion; #31).

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use callgate_policy::{CallFacts, Policy, Rule, Verdict};
use serde_json::json;

/// Characters in each hostile argument. A backtracking engine needs about
/// 2^N steps for the nested patterns below at N = 30; at this length it never
/// finishes. A linear-time engine takes milliseconds, even in a debug build.
const LEN: usize = 64 * 1024;

/// Generous for a slow CI runner; any backtracking engine misses it by ages.
const BUDGET: Duration = Duration::from_secs(10);

/// The verdict of `condition` as an allow rule, over `{"q": q}`, or a panic
/// when the evaluation does not finish within [`BUDGET`]. The evaluation runs
/// on its own thread so a regression fails the test instead of hanging it.
fn verdict_in_budget(condition: &str, q: String) -> Verdict {
    let policy = Policy::new(vec![Rule::new("r", Verdict::Allow).when(condition)])
        .unwrap_or_else(|error| panic!("{condition} should load: {error}"));
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let verdict = policy.evaluate(&CallFacts::new("shop.search", json!({ "q": q })));
        let _ = send.send(verdict.verdict);
    });
    receive.recv_timeout(BUDGET).unwrap_or_else(|_| {
        panic!("{condition} took longer than {BUDGET:?} on a {LEN}-character argument")
    })
}

#[test]
fn tru_002_exhaustion_matches_decides_in_linear_time_on_hostile_arguments() {
    let near_miss = format!("{}!", "a".repeat(LEN));
    // Patterns an operator could plausibly write, each catastrophic for a
    // backtracking engine on `near_miss` (nested or overlapping repetition),
    // with a suffix that makes a string of `a`s match.
    for (pattern, suffix) in [
        (r"^(a+)+$", ""),
        (r"^(a|aa)+$", ""),
        (r"^(a|a?)+$", ""),
        (r"^([A-Za-z0-9_]+[ \\t]?)*$", ""),
        // The same with a Unicode class: a far larger automaton.
        (r"^([\\p{L}\\p{Nd}_]+[ \\t]?)*$", ""),
        (r"^(.*a){20}$", ""),
        (r"^([a-z0-9]+[.-]?)+$", ""),
        (r"^(([a-z])+.)+[A-Z]([a-z])+$", "Aa"),
    ] {
        let condition = format!(r#"args.q.matches("{pattern}")"#);
        assert_eq!(
            verdict_in_budget(&condition, near_miss.clone()),
            Verdict::Deny,
            "{condition} matched a string ending in `!`"
        );
        // The deny above is a non-match, not a condition that failed closed.
        assert_eq!(
            verdict_in_budget(&condition, format!("{}{suffix}", "a".repeat(LEN))),
            Verdict::Allow,
            "{condition} did not match the string it should"
        );
    }
}

#[test]
fn tru_002_exhaustion_matches_refuses_backreferences_at_load() {
    // Backreferences have no linear-time algorithm; a pattern that needs one
    // is a load error, never a slow evaluation.
    for pattern in [r"^(a+)\\1$", r"^(?P<x>a+)(?P=x)$", r"^(a+)\\k<1>$"] {
        let condition = format!(r#"args.q.matches("{pattern}")"#);
        let error = Policy::new(vec![Rule::new("r", Verdict::Allow).when(&condition)])
            .expect_err(&condition);
        assert!(
            error.message.contains("not a valid regular expression"),
            "{condition}: {error}"
        );
    }
}
