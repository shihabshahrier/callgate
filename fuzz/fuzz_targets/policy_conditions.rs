//! fuzzes: callgate_policy::Policy
//!
//! TRU-003 (#232), GAT-002: `Policy::new` compiles a rule's tool patterns
//! and CEL condition, and `Policy::evaluate` reads a call's arguments, which
//! the model writes. Any text must compile or be refused, and any arguments
//! evaluate, without a panic. Evaluation is deterministic (no clock,
//! randomness or I/O in the gate), and a rule can only give its own verdict
//! or the default deny: a deny-only policy never allows, and an allow-only
//! one never asks.
#![no_main]

use callgate_policy::{CallFacts, Policy, Rule, Verdict};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // The condition, a tool pattern, the tool called and its arguments,
    // separated by NUL.
    let mut parts = text.splitn(4, '\0');
    let (Some(condition), Some(pattern), Some(tool), Some(arguments)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return;
    };
    let Ok(arguments) = serde_json::from_str::<Value>(arguments) else {
        return;
    };
    for verdict in [Verdict::Allow, Verdict::Deny] {
        let rule = Rule::new("r", verdict).tools([pattern]).when(condition);
        let Ok(policy) = Policy::new(vec![rule]) else {
            continue;
        };
        let facts = CallFacts::new(tool, arguments.clone());
        let first = policy.evaluate(&facts);
        assert_eq!(
            first,
            policy.evaluate(&facts),
            "evaluation is not deterministic"
        );
        assert!(
            first.verdict == verdict || first.verdict == Verdict::Deny,
            "a {verdict:?} rule gave {:?}",
            first.verdict
        );
        assert!(
            first.matched.iter().all(|id| id == "r"),
            "matched {:?}",
            first.matched
        );
    }
});
