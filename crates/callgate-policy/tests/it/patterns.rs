//! GAT-002 acceptance: glob semantics as documented. A tool name is
//! `server.tool`, split at its first `.`; `*` alone matches every tool;
//! otherwise each part of `S.T` must match whole, and inside a part `*`
//! matches any run of characters (empty included).

use callgate_policy::Verdict;
use proptest::prelude::*;
use serde_json::json;

use crate::support::{call, evaluate, rule};

/// The documented semantics, written out as the test oracle.
fn oracle(pattern: &str, tool: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let (Some((p_server, p_tool)), Some((t_server, t_tool))) =
        (pattern.split_once('.'), tool.split_once('.'))
    else {
        return false;
    };
    part_matches(p_server.as_bytes(), t_server.as_bytes())
        && part_matches(p_tool.as_bytes(), t_tool.as_bytes())
}

/// Whole-part match where `*` is any run of bytes.
fn part_matches(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|skip| part_matches(rest, &text[skip..])),
        Some((c, rest)) => text.first() == Some(c) && part_matches(rest, &text[1..]),
    }
}

fn allowed(pattern: &str, tool: &str) -> bool {
    let evaluation = evaluate(
        vec![rule("p", Verdict::Allow, &[pattern], None)],
        &call(tool, json!({})),
    );
    evaluation.verdict == Verdict::Allow
}

#[test]
fn gat_002_pattern_examples() {
    let cases = [
        ("*", "github.get_issue", true),
        ("*", "admin.users.list", true),
        ("github.*", "github.get_issue", true),
        ("github.*", "github.issues.list", true),
        ("github.*", "gitlab.get_issue", false),
        ("github.*", "github", false),
        ("*.delete_*", "db.delete_rows", true),
        ("*.delete_*", "db.soft_delete_rows", false),
        ("*.*", "a.b", true),
        ("github.get_issue", "github.get_issue", true),
        ("github.get_issue", "github.get_issues", false),
        ("github.get_issue", "GitHub.get_issue", false),
        ("git*.get_*", "github.get_file", true),
        ("git*.get_*", "gitlab.get_file", true),
        ("git*.get_*", "github.list_files", false),
        ("github.issues.*", "github.issues.list", true),
        ("github.issues.*", "github.issues", false),
        ("*hub.*", "github.x", true),
        ("*hub.*", "hubspot.x", false),
        ("a.*b", "a.b", true),
        ("a.*b", "a.xb.b", true),
        ("a.*b", "a.bx", false),
    ];
    let mut wrong = Vec::new();
    for (pattern, tool, expected) in cases {
        assert_eq!(
            oracle(pattern, tool),
            expected,
            "oracle disagrees on {pattern} / {tool}"
        );
        if allowed(pattern, tool) != expected {
            wrong.push(format!(
                "{pattern:?} vs {tool:?}: expected match = {expected}"
            ));
        }
    }
    assert!(wrong.is_empty(), "pattern semantics:\n{}", wrong.join("\n"));
}

#[test]
fn gat_002_a_rule_matches_if_any_of_its_patterns_matches() {
    let evaluation = evaluate(
        vec![rule(
            "two",
            Verdict::Allow,
            &["linear.*", "github.get_*"],
            None,
        )],
        &call("github.get_issue", json!({})),
    );

    assert_eq!(evaluation.verdict, Verdict::Allow);
}

/// Server names: lowercase letters, `_`, `-`; patterns may add `*`.
fn server_part(star: bool) -> impl Strategy<Value = String> {
    let alphabet = if star { "[ab_*-]{1,4}" } else { "[ab_-]{1,4}" };
    proptest::string::string_regex(alphabet).expect("regex")
}

/// Tool parts may also contain `.`, but neither start nor end with it.
fn tool_part(star: bool) -> impl Strategy<Value = String> {
    let alphabet = if star {
        "[ab*_-]([ab._*-]{0,4}[ab*_-])?"
    } else {
        "[ab_-]([ab._-]{0,4}[ab_-])?"
    };
    proptest::string::string_regex(alphabet).expect("regex")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn gat_002_pattern_matching_follows_the_documented_semantics(
        p_server in server_part(true),
        p_tool in tool_part(true),
        t_server in server_part(false),
        t_tool in tool_part(false),
    ) {
        let pattern = format!("{p_server}.{p_tool}");
        let tool = format!("{t_server}.{t_tool}");

        prop_assert_eq!(allowed(&pattern, &tool), oracle(&pattern, &tool), "{} vs {}", pattern, tool);
    }
}
