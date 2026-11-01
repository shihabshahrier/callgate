//! GAT-002: rules matched on argument conditions (`when`, CEL), and the
//! fail-closed rule for conditions that cannot be evaluated.

use callgate_policy::{Caller, DenyCode, Verdict};
use serde_json::{Value, json};

use crate::support::{call, evaluate, rule};

fn allows(when: &str, facts: &callgate_policy::CallFacts) -> bool {
    evaluate(vec![rule("r", Verdict::Allow, &["*"], Some(when))], facts).verdict == Verdict::Allow
}

#[test]
fn gat_002_conditions_on_arguments_and_context() {
    let args = json!({
        "owner": "acme",
        "repo": "api",
        "n": 7,
        "tags": ["bug", "p1"],
        "nested": {"visibility": "private"}
    });
    let facts = call("github.get_issue", args).caller(Caller::Code);
    let cases = [
        (r#"args.owner == "acme""#, true),
        (r#"args.owner == "other""#, false),
        ("args.n > 3", true),
        ("args.n > 10", false),
        (r#""bug" in args.tags"#, true),
        (r#""p2" in args.tags"#, false),
        (r#"args.nested.visibility == "private""#, true),
        ("has(args.repo)", true),
        ("has(args.missing)", false),
        (
            r#"args.owner == "acme" && args.repo in ["api", "web"]"#,
            true,
        ),
        (r#"caller == "code""#, true),
        (r#"caller == "direct""#, false),
        (r#"tool.server == "github""#, true),
        (r#"tool.name == "get_issue""#, true),
        ("true", true),
        ("false", false),
    ];
    let mut wrong = Vec::new();
    for (when, expected) in cases {
        if allows(when, &facts) != expected {
            wrong.push(format!("{when}: expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "conditions:\n{}", wrong.join("\n"));
}

#[test]
fn gat_002_conditions_see_labels_and_run_calls() {
    let reads = call("github.get_issue", json!({}));
    let send = call("mail.send", json!({}))
        .sources(["private"])
        .sinks(["egress"])
        .run_calls(12);

    assert!(allows("tool.sinks.size() == 0", &reads));
    assert!(!allows("tool.sinks.size() == 0", &send));
    assert!(allows(r#""egress" in tool.sinks"#, &send));
    assert!(allows(r#""private" in tool.sources"#, &send));
    assert!(allows("run.calls > 10", &send));
    assert!(!allows("run.calls > 10", &reads));
}

/// `args.missing == 1` raises an error (no such key) when the call has no
/// `missing` argument; `"yes"` is not a boolean.
const FAILING: [&str; 2] = ["args.missing == 1", r#""yes""#];

#[test]
fn gat_002_a_failing_condition_never_allows() {
    for when in FAILING {
        let evaluation = evaluate(
            vec![rule("r", Verdict::Allow, &["*"], Some(when))],
            &call("a.b", json!({})),
        );

        assert_eq!(evaluation.verdict, Verdict::Deny, "{when}");
        assert_eq!(evaluation.code, Some(DenyCode::NoMatchingRule), "{when}");
    }
}

#[test]
fn gat_002_a_failing_condition_on_ask_or_deny_still_applies() {
    for when in FAILING {
        for verdict in [Verdict::Ask, Verdict::Deny] {
            let rules = vec![
                rule("allow-all", Verdict::Allow, &["*"], None),
                rule("guard", verdict, &["*"], Some(when)),
            ];

            let evaluation = evaluate(rules, &call("a.b", json!({})));

            assert_eq!(evaluation.verdict, verdict, "{when} on a {verdict:?} rule");
            assert!(evaluation.matched.iter().any(|id| id == "guard"));
        }
    }
}

#[test]
fn gat_002_conditions_see_arguments_of_every_json_type() {
    let args: Value =
        json!({"s": "x", "i": -3, "f": 1.5, "b": true, "z": null, "l": [1], "m": {"k": 1}});
    let facts = call("a.b", args);
    for when in [
        r#"args.s == "x""#,
        "args.i == -3",
        "args.f == 1.5",
        "args.b",
        "args.z == null",
        "args.l[0] == 1",
        "args.m.k == 1",
    ] {
        assert!(allows(when, &facts), "{when}");
    }
}
