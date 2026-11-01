//! GAT-002: a policy is compiled when it is loaded; mistakes are errors then,
//! not surprises at decision time.

use callgate_policy::{Policy, Rule, Verdict};

use crate::support::rule;

fn rejected(rules: Vec<Rule>) -> bool {
    Policy::new(rules).is_err()
}

#[test]
fn gat_002_invalid_policies_are_rejected_at_load() {
    let cases: Vec<(&str, Vec<Rule>)> = vec![
        (
            "CEL syntax error",
            vec![rule("r", Verdict::Allow, &["*"], Some("args.n >"))],
        ),
        (
            "unknown variable",
            vec![rule(
                "r",
                Verdict::Allow,
                &["*"],
                Some(r#"tooll.name == "x""#),
            )],
        ),
        // No clock, randomness or I/O in policy evaluation.
        (
            "clock function",
            vec![rule("r", Verdict::Allow, &["*"], Some("now() > 0"))],
        ),
        (
            "unknown function",
            vec![rule("r", Verdict::Allow, &["*"], Some("fetch(args.url)"))],
        ),
        (
            "invalid pattern",
            vec![rule("r", Verdict::Allow, &["github.[issues"], None)],
        ),
        (
            "empty pattern",
            vec![rule("r", Verdict::Allow, &[""], None)],
        ),
        (
            "pattern without a tool part",
            vec![rule("r", Verdict::Allow, &["github."], None)],
        ),
        ("empty id", vec![rule("", Verdict::Allow, &["*"], None)]),
        (
            "duplicate id",
            vec![
                rule("same", Verdict::Allow, &["*"], None),
                rule("same", Verdict::Deny, &["*"], None),
            ],
        ),
    ];
    let mut accepted = Vec::new();
    for (name, rules) in cases {
        if !rejected(rules) {
            accepted.push(name);
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted invalid policies: {accepted:?}"
    );
}

#[test]
fn gat_002_load_error_names_the_rule() {
    let Err(error) = Policy::new(vec![
        rule("fine", Verdict::Allow, &["*"], None),
        rule("broken-rule", Verdict::Allow, &["*"], Some("args.n >")),
    ]) else {
        panic!("a syntax error must reject the policy");
    };

    assert!(error.to_string().contains("broken-rule"), "{error}");
}

#[test]
fn gat_002_valid_conditions_load() {
    let ok = Policy::new(vec![
        rule("a", Verdict::Allow, &["*"], Some("tool.sinks.size() == 0")),
        rule(
            "b",
            Verdict::Ask,
            &["github.*"],
            Some(r#""public" in tool.sinks && run.calls > 3"#),
        ),
        rule(
            "c",
            Verdict::Deny,
            &["*.delete_*"],
            Some(r#"args.database == "prod""#),
        ),
    ]);

    assert!(ok.is_ok(), "{:?}", ok.err().map(|e| e.to_string()));
}
