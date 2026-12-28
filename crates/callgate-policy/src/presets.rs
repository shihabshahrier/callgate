//! The built-in presets (GAT-006; gate.md, "Presets" and "Preset rules
//! (normative)"): `read-only`, `ask-on-write`, `no-trifecta` and `strict`.
//!
//! A preset is a list of ordinary rules, merged with the operator's rules
//! and the other presets under most-restrictive-wins. Each rule here is
//! gate.md's, field for field, with `seen(x)` written out as
//! `(run.seen(x) || conv.seen(x))`. A test reads gate.md's block and
//! compares it with [`rules`], so neither side changes alone.
//!
//! Every preset rule id is `<preset>/<name>`. `/` is reserved for them: an
//! operator's rule id may not contain it (ruling 3 on #210), so a preset
//! added later never collides with an operator's rule.

use crate::{Rule, Verdict};

/// What separates a preset's name from its rule's name in a preset rule id.
/// An operator's rule id may not contain it.
pub const ID_SEPARATOR: char = '/';

/// The built-in presets, in gate.md's order.
pub const NAMES: [&str; 4] = ["read-only", "ask-on-write", "no-trifecta", "strict"];

/// One preset rule, with its fields as gate.md writes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleSource {
    /// `<preset>/<name>`.
    pub id: &'static str,
    /// Tool patterns; every preset rule has `["*"]`.
    pub tools: &'static [&'static str],
    /// The condition, with `seen(x)` written out.
    pub when: Option<&'static str>,
    /// The verdict when the rule matches.
    pub verdict: Verdict,
    /// The reason given with an ask or a deny it decides.
    pub reason: Option<&'static str>,
}

impl RuleSource {
    /// The rule, as an operator could write it in `[[rule]]`.
    pub fn rule(&self) -> Rule {
        let mut rule = Rule::new(self.id, self.verdict).tools(self.tools.iter().copied());
        if let Some(when) = self.when {
            rule = rule.when(when);
        }
        if let Some(reason) = self.reason {
            rule = rule.reason(reason);
        }
        rule
    }
}

/// The rules of the preset `name`; `None` when callgate has no preset of
/// that name. Names are exact: no case folding, no trimming.
pub fn rules(name: &str) -> Option<&'static [RuleSource]> {
    match name {
        "read-only" => Some(READ_ONLY),
        "ask-on-write" => Some(ASK_ON_WRITE),
        "no-trifecta" => Some(NO_TRIFECTA),
        "strict" => Some(STRICT),
        _ => None,
    }
}

const EVERY_TOOL: &[&str] = &["*"];
const NO_SINKS: &str = "tool.sinks.size() == 0";
const ANY_SINK: &str = "tool.sinks.size() > 0";
const DESTRUCTIVE: &str = r#""destructive" in tool.sinks"#;

/// `const fn` so the tables below stay plain data.
const fn rule(
    id: &'static str,
    when: Option<&'static str>,
    verdict: Verdict,
    reason: Option<&'static str>,
) -> RuleSource {
    RuleSource {
        id,
        tools: EVERY_TOOL,
        when,
        verdict,
        reason,
    }
}

/// Allow tools with no sink labels; deny everything else.
const READ_ONLY: &[RuleSource] = &[
    rule("read-only/reads", Some(NO_SINKS), Verdict::Allow, None),
    rule("read-only/sinks", Some(ANY_SINK), Verdict::Deny, None),
];

/// Allow tools with no sink labels; ask for any sink.
const ASK_ON_WRITE: &[RuleSource] = &[
    rule("ask-on-write/reads", Some(NO_SINKS), Verdict::Allow, None),
    rule("ask-on-write/sinks", Some(ANY_SINK), Verdict::Ask, None),
];

/// Everything is allowed except the lethal trifecta and destructive calls.
const NO_TRIFECTA: &[RuleSource] = &[
    rule("no-trifecta/base", None, Verdict::Allow, None),
    rule(
        "no-trifecta/exfiltration",
        Some(
            r#"(run.seen("untrusted") || conv.seen("untrusted")) && ((run.seen("private") || conv.seen("private")) || "private" in tool.sources) && ("egress" in tool.sinks || "public" in tool.sinks)"#,
        ),
        Verdict::Ask,
        Some(
            "This conversation has read untrusted content and private data, and this call sends \
             data out.",
        ),
    ),
    rule(
        "no-trifecta/destructive",
        Some(DESTRUCTIVE),
        Verdict::Ask,
        None,
    ),
];

/// Ask for any sink; deny `destructive`; deny `egress` and `public` after
/// `untrusted` has been seen.
const STRICT: &[RuleSource] = &[
    rule("strict/reads", Some(NO_SINKS), Verdict::Allow, None),
    rule("strict/sinks", Some(ANY_SINK), Verdict::Ask, None),
    rule("strict/destructive", Some(DESTRUCTIVE), Verdict::Deny, None),
    rule(
        "strict/exfiltration",
        Some(
            r#"(run.seen("untrusted") || conv.seen("untrusted")) && ("egress" in tool.sinks || "public" in tool.sinks)"#,
        ),
        Verdict::Deny,
        None,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Policy;

    #[test]
    fn gat_006_every_preset_rule_id_is_its_preset_and_a_name() {
        for name in NAMES {
            let sources = rules(name).expect("a preset");
            assert!(!sources.is_empty(), "{name}");
            for source in sources {
                let (preset, rest) = source
                    .id
                    .split_once(ID_SEPARATOR)
                    .unwrap_or_else(|| panic!("{}", source.id));
                assert_eq!(preset, name, "{}", source.id);
                assert!(
                    !rest.is_empty() && !rest.contains(ID_SEPARATOR),
                    "{}",
                    source.id
                );
            }
            Policy::new(sources.iter().map(RuleSource::rule).collect())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}
