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

/// The eight escapes whose meaning in Rust's `regex` is Unicode-aware (#149):
/// `\d` matches Bengali digits, `\b` is a boundary before `এ`, so an
/// ASCII-minded pattern is bypassed by non-ASCII input, and the other default
/// would be just as wrong the other way.
const AMBIGUOUS: [&str; 8] = [r"\b", r"\B", r"\d", r"\D", r"\w", r"\W", r"\s", r"\S"];

/// A `when` whose `matches()` pattern is `pattern` (a CEL string literal, so
/// each backslash is written twice).
fn matching(pattern: &str) -> String {
    format!(r#"args.url.matches("{}")"#, pattern.replace('\\', r"\\"))
}

#[test]
fn gat_002_unicode_ambiguous_regex_escapes_are_refused() {
    // #149, item 3: each of the eight escapes is refused in a `matches()`
    // pattern, alone, in a character class, and in BikroyBuddy's deny rule.
    // The error names the escape and an explicit form to use instead.
    let mut wrong = Vec::new();
    for escape in AMBIGUOUS {
        for pattern in [
            format!("x{escape}y"),
            format!("[{escape}.-]+"),
            format!(r"bkash-bonus\.com{escape}"),
        ] {
            let when = matching(&pattern);
            match Policy::new(vec![rule("deny-links", Verdict::Deny, &["*"], Some(&when))]) {
                Ok(_) => wrong.push(format!("{pattern}: loaded")),
                Err(error) => {
                    let message = error.to_string();
                    if !message.contains(escape) {
                        wrong.push(format!(
                            "{pattern}: the error does not name {escape}: {message}"
                        ));
                    }
                    if !(message.contains('[') || message.contains(r"\p{")) {
                        wrong.push(format!(
                            "{pattern}: the error names no explicit form to use: {message}"
                        ));
                    }
                    if !message.contains("deny-links") {
                        wrong.push(format!(
                            "{pattern}: the error does not name the rule: {message}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn gat_002_explicit_classes_and_escaped_backslashes_still_load() {
    // The explicit forms the error points to load, and so does an escaped
    // backslash before one of those letters (`\\d` is a backslash, then `d`).
    let mut refused = Vec::new();
    for pattern in [
        "[0-9]+",
        r"\p{Nd}+",
        "[A-Za-z0-9_]+",
        "[^A-Za-z0-9_]",
        r"bkash-bonus\.com(?:[^a-z0-9_]|$)",
        r"[ \t\r\n]+",
        r"\\d",
        r"\\b\\w",
        r"a\.b",
    ] {
        let when = matching(pattern);
        if let Err(error) = Policy::new(vec![rule("r", Verdict::Deny, &["*"], Some(&when))]) {
            refused.push(format!("{pattern}: {error}"));
        }
    }
    assert!(
        refused.is_empty(),
        "refused explicit patterns:\n{}",
        refused.join("\n")
    );
}

#[test]
fn gat_002_user_variables_are_refused_until_team_mode() {
    // #149, item 1: `user.id` and `user.groups` are team-mode variables
    // (Phase 4). Until then a condition on them is refused, and the error
    // says so.
    for when in [r#"user.id == "u1""#, r#""admins" in user.groups"#] {
        let Err(error) = Policy::new(vec![rule("team", Verdict::Allow, &["*"], Some(when))]) else {
            panic!("{when}: loaded");
        };
        let message = error.to_string();
        assert!(
            message.contains("team mode") && message.contains("Phase 4"),
            "{when}: the error does not say `user` arrives with team mode in Phase 4: {message}"
        );
    }
}

#[test]
fn gat_002_gate_md_documents_what_the_loader_does() {
    // #149: gate.md and the policy crate agree.
    let gate = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/gate.md"),
    )
    .expect("gate.md");
    assert!(
        !gate.contains("`unless`"),
        "gate.md still suggests `unless`, which rules do not accept"
    );
    let user = gate
        .lines()
        .find(|line| line.contains("`user.id`"))
        .expect("gate.md lists `user.id`");
    assert!(
        user.contains("Phase 4"),
        "gate.md does not mark `user.*` as team mode (Phase 4), refused until then: {user}"
    );
    for escape in AMBIGUOUS {
        assert!(
            gate.contains(escape),
            "gate.md does not say {escape} is refused in `matches()`"
        );
    }
    for code in ["no_matching_rule", "denied_by_rule", "approval_unavailable"] {
        assert!(
            gate.contains(code),
            "gate.md does not list the decision code {code}"
        );
    }
}

/// Item 3 of the architect's review of `2d47678b` on #289: a rule's id is on
/// every grant offer it answers, so it has a cap. A policy with a longer id
/// is refused at load, naming the rule.
#[test]
fn app_004_a_rule_id_past_its_cap_is_refused_at_load() {
    use callgate_policy::MAX_RULE_ID_CHARS;
    let at_cap = "r".repeat(MAX_RULE_ID_CHARS);
    assert!(Policy::new(vec![rule(&at_cap, Verdict::Ask, &["*"], None)]).is_ok());
    let past = "r".repeat(MAX_RULE_ID_CHARS + 1);
    let Err(error) = Policy::new(vec![rule(&past, Verdict::Ask, &["*"], None)]) else {
        panic!("a rule id of {} characters loaded", MAX_RULE_ID_CHARS + 1);
    };
    assert_eq!(error.rule, past);
    assert!(error.to_string().contains("characters"), "{error}");
}
