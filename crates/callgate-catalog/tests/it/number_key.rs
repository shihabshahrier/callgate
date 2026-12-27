//! #588, criterion 3, in the catalog: JSON held in a server's text
//! ([`parse_structure`], which redaction follows too) stays text when an
//! object in it holds serde_json's own key for a number, as a text too deep
//! to parse does; a lock that holds the key does not load; and a script
//! whose plan has it in a literal has no plan.

use callgate_catalog::plan::{Tools, extract};
use callgate_catalog::{Normalized, parse_structure};
use rmcp::model::CallToolResult;
use rstest::rstest;
use serde_json::{Value, json};

use crate::in_process::normalize;

const KEY: &str = "$serde_json::private::Number";

#[rstest]
// The reviewer's two texts (8113489163, point 3).
#[case::alone_inside(r#"{"x":{"$serde_json::private::Number":"12"}}"#)]
#[case::not_first(r#"{"a":1,"$serde_json::private::Number":"x"}"#)]
#[case::first(r#"{"$serde_json::private::Number":"12","a":1}"#)]
#[case::alone(r#"{"$serde_json::private::Number":"12"}"#)]
#[case::in_a_list(r#"[1,[{"a":1,"$serde_json::private::Number":"12"}]]"#)]
#[case::escaped(r#"{"x":{"\u0024serde_json::private::Number":"12"}}"#)]
fn typ_003_json_text_with_the_number_key_stays_text(#[case] text: &str) {
    assert_eq!(parse_structure(text), None);
    let result: CallToolResult =
        serde_json::from_value(json!({"content": [{"type": "text", "text": text}]}))
            .expect("a result");
    match normalize(&result, None) {
        Normalized::Value(value) => assert_eq!(value, json!(text)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn typ_003_json_text_that_only_mentions_the_number_key_is_parsed() {
    for text in [
        format!(r#"{{"a":"{KEY}"}}"#),
        format!(r#"["{KEY}"]"#),
        r#"{"a":[0,-1,1.5,123456789012345678901234567890]}"#.to_owned(),
    ] {
        let parsed = parse_structure(&text).unwrap_or_else(|| panic!("not parsed: {text}"));
        assert_eq!(parsed.to_string(), text);
    }
}

/// A lock with one tool whose schema has `object` as a default.
fn lock(object: &str) -> String {
    format!(
        "{{\n  \"version\": 1,\n  \"tools\": {{\n    \"svc.t\": {{\n      \"pin\": \"{}\",\n      \
         \"tool\": {{\"name\": \"t\", \"inputSchema\": {{\"type\": \"object\", \"default\": {object}}}}}\n    \
         }}\n  }}\n}}\n",
        "0".repeat(64)
    )
}

#[rstest]
#[case::alone(r#"{"$serde_json::private::Number":"12"}"#)]
#[case::first(r#"{"$serde_json::private::Number":"12","a":1}"#)]
#[case::not_first(r#"{"a":1,"$serde_json::private::Number":"x"}"#)]
#[case::escaped(r#"{"\u0024serde_json::private::Number":"12"}"#)]
fn con_004_a_lock_with_the_number_key_does_not_load(#[case] object: &str) {
    let error = callgate_catalog::lock::Lock::parse(&lock(object)).expect_err("it loaded");
    assert!(
        error.message.contains(KEY),
        "the reason is not the key: {}",
        error.message
    );
    // The place: the line the object is on.
    assert_eq!(error.line, Some(6), "{error:?}");
}

fn shop() -> Tools {
    let mut tools = Tools::new();
    tools.insert("shop".into(), ["refund".to_owned()].into_iter().collect());
    tools
}

#[rstest]
#[case::alone("shop.refund(note={'$serde_json::private::Number': '12'})")]
#[case::first("shop.refund(note={'$serde_json::private::Number': '12', 'a': 1})")]
#[case::not_first("shop.refund(note={'a': 1, '$serde_json::private::Number': 'x'})")]
#[case::in_a_list("shop.refund(note=[1, ({'$serde_json::private::Number': 1},)])")]
#[case::in_a_dict("shop.refund(note={'a': {'b': 1, '$serde_json::private::Number': '12'}})")]
#[case::a_position("shop.refund({'$serde_json::private::Number': '12'})")]
#[case::a_mapping("shop.refund(**{'$serde_json::private::Number': '12'})")]
#[case::escaped("shop.refund(note={'\\x24serde_json::private::Number': '12'})")]
fn app_001_a_plan_literal_with_the_number_key_is_refused_at_its_line(#[case] call: &str) {
    let code = format!("n = 1\nprint(n)\nprint({call})\n");
    let error = extract(&code, &shop()).expect_err("it has a plan");
    let said = error.to_string();
    assert!(said.contains("line 3"), "{said}");
    assert!(said.contains(KEY), "{said}");
}

/// The key where no tool gets it is the script's own business. In a dict
/// that is known only when it runs, the worker refuses it then.
#[test]
fn app_001_the_number_key_outside_a_tools_arguments_has_a_plan() {
    let code = format!(
        "d = {{'{KEY}': 1}}\nprint(d)\nshop.refund(note='{KEY}')\nshop.refund(note=['{KEY}'])\n\
         shop.refund(note={{'a': d, '{KEY}': 1}})\n"
    );
    let plan = extract(&code, &shop()).expect("a plan");
    assert_eq!(plan.sites.len(), 3);
    assert!(!plan.sites[2].literal);
    let note: Value = plan.sites[0].keywords_json();
    assert_eq!(note, json!({"note": KEY}));
}
