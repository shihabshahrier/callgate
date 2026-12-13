//! GAT-006 (#210): the built-in presets `read-only`, `ask-on-write`,
//! `no-trifecta` and `strict`.
//!
//! - Criterion 1, ruling 1 on the testability review: each preset's rules
//!   are gate.md's "Preset rules (normative)" word for word, with `seen(x)`
//!   expanded to `(run.seen(x) || conv.seen(x))`. The test reads the block
//!   from gate.md, so neither side can change alone. A snapshot pins the
//!   rules as well.
//! - Criterion 4: a preset merges with operator rules and other presets
//!   under most-restrictive-wins; adding one never loosens a verdict,
//!   except an `allow` for a call no rule matched before.
//!
//! The API these tests expect: `callgate_policy::presets::rules(name) ->
//! Option<&[RuleSource]>`, where a `RuleSource` has the rule's fields as
//! gate.md writes them: `id`, `tools`, `when` (optional), `verdict` and
//! `reason` (optional).

use std::path::Path;

use callgate_policy::presets::{RuleSource, rules};
use callgate_policy::{CallFacts, DenyCode, Policy, Rule, Verdict};
use proptest::prelude::*;
use serde_json::{Value, json};
use toml::de::{DeTable, DeValue};

use crate::support::{rank, rule};

const PRESETS: [&str; 4] = ["read-only", "ask-on-write", "no-trifecta", "strict"];

/// One rule's fields, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fields {
    id: String,
    tools: Vec<String>,
    when: Option<String>,
    verdict: Verdict,
    reason: Option<String>,
}

fn fields(source: &RuleSource) -> Fields {
    Fields {
        id: source.id.to_string(),
        tools: source.tools.iter().map(ToString::to_string).collect(),
        when: source.when.as_ref().map(ToString::to_string),
        verdict: source.verdict,
        reason: source.reason.as_ref().map(ToString::to_string),
    }
}

/// A preset's rules as policy rules, as an operator could write them.
fn as_rules(name: &str) -> Vec<Rule> {
    rules(name)
        .unwrap_or_else(|| panic!("no preset {name}"))
        .iter()
        .map(|source| {
            let fields = fields(source);
            let mut rule = Rule::new(fields.id, fields.verdict).tools(fields.tools);
            if let Some(when) = fields.when {
                rule = rule.when(when);
            }
            if let Some(reason) = fields.reason {
                rule = rule.reason(reason);
            }
            rule
        })
        .collect()
}

/// `seen(x)` written as `(run.seen(x) || conv.seen(x))`, wherever `seen` is
/// not a member call already.
fn expand_seen(when: &str) -> String {
    let mut out = String::new();
    let mut rest = when;
    while let Some(at) = rest.find("seen(") {
        let member = rest[..at].ends_with('.');
        out.push_str(&rest[..at]);
        let after = &rest[at + "seen(".len()..];
        let close = after.find(')').expect("a closing parenthesis");
        let argument = &after[..close];
        if member {
            out.push_str(&format!("seen({argument})"));
        } else {
            out.push_str(&format!("(run.seen({argument}) || conv.seen({argument}))"));
        }
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// gate.md's normative presets: each `# <name>` section of the block, its
/// rules in order.
fn normative() -> Vec<(String, Vec<Fields>)> {
    let gate_md = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/gate.md"),
    )
    .expect("gate.md");
    let section = gate_md
        .split("### Preset rules (normative)")
        .nth(1)
        .expect("the normative presets section");
    let block = section
        .split("```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the section's TOML block");
    let mut presets: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        if let Some(comment) = line.strip_prefix("# ") {
            let name = comment.split(':').next().unwrap_or(comment).trim();
            presets.push((name.to_owned(), String::new()));
        } else if let Some((_, text)) = presets.last_mut() {
            text.push_str(line);
            text.push('\n');
        }
    }
    presets
        .into_iter()
        .map(|(name, text)| {
            let table = DeTable::parse(&text)
                .unwrap_or_else(|e| panic!("gate.md's {name} preset is not TOML: {e}"))
                .into_inner();
            let table = json_of(&DeValue::Table(table));
            let rules = table["rule"]
                .as_array()
                .expect("[[rule]] entries")
                .iter()
                .map(|rule| {
                    let text = |key: &str| rule.get(key).and_then(Value::as_str).map(str::to_owned);
                    Fields {
                        id: text("id").expect("an id"),
                        tools: rule["tools"]
                            .as_array()
                            .expect("tools")
                            .iter()
                            .map(|t| t.as_str().expect("a pattern").to_owned())
                            .collect(),
                        when: text("when").map(|when| expand_seen(&when)),
                        verdict: match text("verdict").as_deref() {
                            Some("allow") => Verdict::Allow,
                            Some("ask") => Verdict::Ask,
                            Some("deny") => Verdict::Deny,
                            other => panic!("verdict {other:?}"),
                        },
                        reason: text("reason"),
                    }
                })
                .collect();
            (name, rules)
        })
        .collect()
}

/// A TOML value as JSON (strings, booleans, arrays and tables are all
/// gate.md's block holds).
fn json_of(value: &DeValue<'_>) -> Value {
    match value {
        DeValue::String(s) => json!(s),
        DeValue::Boolean(b) => json!(b),
        DeValue::Array(items) => Value::Array(items.iter().map(|i| json_of(i.get_ref())).collect()),
        DeValue::Table(table) => Value::Object(
            table
                .iter()
                .map(|(k, v)| (k.get_ref().to_string(), json_of(v.get_ref())))
                .collect(),
        ),
        other => json!(format!("{other:?}")),
    }
}

#[test]
fn gat_006_each_preset_is_gate_md_word_for_word() {
    let normative = normative();
    let names: Vec<&str> = normative.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, PRESETS, "gate.md's presets, in order");
    for (name, expected) in &normative {
        let loaded: Vec<Fields> = rules(name)
            .unwrap_or_else(|| panic!("no preset {name}"))
            .iter()
            .map(fields)
            .collect();
        assert_eq!(&loaded, expected, "preset {name}");
    }
}

#[test]
fn gat_006_seen_expands_to_run_or_conversation_taint() {
    // The expansion the comparison relies on, checked on its own.
    assert_eq!(
        expand_seen(r#"seen("untrusted") && x.seen("y")"#),
        r#"(run.seen("untrusted") || conv.seen("untrusted")) && x.seen("y")"#
    );
}

#[test]
fn gat_006_an_unknown_preset_has_no_rules() {
    for name in [
        "",
        "Strict",
        "no_trifecta",
        "read only",
        "strict/",
        "default",
    ] {
        assert!(rules(name).is_none(), "{name:?}");
    }
}

#[test]
fn gat_006_each_preset_compiles_and_its_rules_are_pinned() {
    for name in PRESETS {
        let compiled = Policy::new(as_rules(name));
        assert!(compiled.is_ok(), "{name}: {:?}", compiled.err());
        let pinned: String = rules(name)
            .expect("a preset")
            .iter()
            .map(|source| {
                let fields = fields(source);
                format!(
                    "{} {:?} tools={:?} when={:?} reason={:?}\n",
                    fields.id, fields.verdict, fields.tools, fields.when, fields.reason
                )
            })
            .collect();
        insta::assert_snapshot!(format!("gat_006_preset_{name}"), pinned);
    }
}

// --- criterion 4: merging -----------------------------------------------------------------

const LABEL_SETS: [&[&str]; 8] = [
    &[],
    &["untrusted"],
    &["private"],
    &["write"],
    &["egress"],
    &["public", "write"],
    &["destructive"],
    &["finance", "egress"],
];
const TAINTS: [&[&str]; 4] = [&[], &["untrusted"], &["private"], &["untrusted", "private"]];
const OPERATOR: [(&str, Verdict, &str, Option<&str>); 6] = [
    ("reads", Verdict::Allow, "github.get_*", None),
    ("mail", Verdict::Allow, "mail.*", None),
    (
        "ask-big",
        Verdict::Ask,
        "*",
        Some("has(args.n) && args.n > 3"),
    ),
    ("no-drop", Verdict::Deny, "*.delete_*", None),
    (
        "egress-ok",
        Verdict::Allow,
        "*",
        Some(r#""egress" in tool.sinks"#),
    ),
    (
        "untrusted-ask",
        Verdict::Ask,
        "*",
        Some(r#"run.seen("untrusted")"#),
    ),
];
const TOOLS: [&str; 4] = [
    "github.get_issue",
    "mail.send",
    "github.delete_repo",
    "crm.update",
];

/// The facts of one call: its tool, labels (split by kind) and taint.
fn facts(tool: &str, labels: &[&str], run: &[&str], conv: &[&str], n: i64) -> CallFacts {
    let (sources, sinks): (Vec<&str>, Vec<&str>) = labels
        .iter()
        .partition(|label| matches!(**label, "untrusted" | "private" | "finance"));
    CallFacts::new(tool, json!({"n": n}))
        .sources(sources)
        .sinks(sinks)
        .run_taint(run.iter().copied())
        .conversation_taint(conv.iter().copied())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Criterion 4: operator rules alone, then with presets added: the
    /// verdict never loosens, except a call no rule matched before.
    #[test]
    fn gat_006_adding_a_preset_never_loosens_a_verdict(
        operator in prop::collection::vec(0..OPERATOR.len(), 0..=OPERATOR.len()),
        presets in prop::collection::vec(0..PRESETS.len(), 1..=PRESETS.len()),
        tool in 0..TOOLS.len(),
        labels in 0..LABEL_SETS.len(),
        run in 0..TAINTS.len(),
        conv in 0..TAINTS.len(),
        n in 0_i64..6,
    ) {
        let mut chosen: Vec<usize> = operator;
        chosen.sort_unstable();
        chosen.dedup();
        let operator_rules: Vec<Rule> = chosen
            .iter()
            .map(|&i| {
                let (id, verdict, tools, when) = OPERATOR[i];
                rule(id, verdict, &[tools], when)
            })
            .collect();
        let mut names: Vec<&str> = presets.iter().map(|&i| PRESETS[i]).collect();
        names.sort_unstable();
        names.dedup();
        let mut with_presets = operator_rules.clone();
        for name in &names {
            with_presets.extend(as_rules(name));
        }
        let call = facts(TOOLS[tool], LABEL_SETS[labels], TAINTS[run], TAINTS[conv], n);
        let before = Policy::new(operator_rules).expect("operator rules").evaluate(&call);
        let after = Policy::new(with_presets).expect("with presets").evaluate(&call);
        if before.code != Some(DenyCode::NoMatchingRule) {
            prop_assert!(
                rank(after.verdict) >= rank(before.verdict),
                "{names:?} loosened {:?} to {:?}", before, after
            );
        }
        // Most restrictive wins: whatever a preset says alone, the merged
        // verdict is at least as strict.
        for name in &names {
            let alone = Policy::new(as_rules(name)).expect("a preset").evaluate(&call);
            prop_assert!(rank(after.verdict) >= rank(alone.verdict), "{name}: {:?} {:?}", alone, after);
        }
    }
}
