//! DX-002: the error catalog, `docs/reference/errors.md`, and the codes in
//! `callgate_proto::errors::ErrorCode` agree one to one, and every entry's
//! example is a rendering of its own code (`<code>: <message> <reason>
//! <next>`, at most 1,024 bytes).

use std::collections::BTreeSet;
use std::path::Path;

use callgate_proto::errors::ErrorCode;

/// The catalog's sections: each `### <code>` heading and the text examples
/// under it, up to the next heading.
fn catalog() -> Vec<(String, Vec<String>)> {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("docs/reference/errors.md");
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_example = false;
    let mut example = String::new();
    for line in text.lines() {
        if let Some(code) = line.strip_prefix("### ") {
            sections.push((code.trim().to_owned(), Vec::new()));
        } else if line.starts_with("## ") {
            // A new group; its sections follow.
        } else if line == "```text" {
            in_example = true;
            example.clear();
        } else if line == "```" && in_example {
            in_example = false;
            if let Some((_, examples)) = sections.last_mut() {
                examples.push(example.trim_end_matches('\n').to_owned());
            }
        } else if in_example {
            example.push_str(line);
            example.push('\n');
        }
    }
    sections
}

#[test]
fn dx_002_every_code_has_one_catalog_entry_and_every_entry_a_code() {
    let sections = catalog();
    let headings: Vec<&str> = sections.iter().map(|(code, _)| code.as_str()).collect();
    let documented: BTreeSet<&str> = headings.iter().copied().collect();
    assert_eq!(
        documented.len(),
        headings.len(),
        "a code has more than one section: {headings:?}"
    );
    let codes: BTreeSet<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
    let missing: Vec<&&str> = codes.difference(&documented).collect();
    let extra: Vec<&&str> = documented.difference(&codes).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "codes without a catalog entry: {missing:?}; catalog entries without a code: {extra:?}"
    );
}

#[test]
fn dx_002_every_catalog_example_is_a_rendering_of_its_code() {
    let mut wrong = Vec::new();
    for (code, examples) in catalog() {
        if examples.is_empty() {
            wrong.push(format!("{code}: no example"));
        }
        for example in examples {
            if !example.starts_with(&format!("{code}: ")) {
                wrong.push(format!(
                    "{code}: the example does not start with `{code}: `: {example}"
                ));
            }
            if example.len() > 1024 {
                wrong.push(format!("{code}: the example is {} bytes", example.len()));
            }
            if example.contains('\n') {
                wrong.push(format!(
                    "{code}: the example is more than one line: {example}"
                ));
            }
            for internal in ["panicked", "/home/", "C:\\Users", "src/", ".rs:"] {
                if example.contains(internal) {
                    wrong.push(format!("{code}: the example shows {internal:?}: {example}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// EXP-004 criterion 7 (#227): a caller a tool's calling mode refuses gets
/// `not_callable_from_code` (in a script, as `PermissionError`) or
/// `not_callable_directly`, model-facing codes with catalog entries and
/// examples (errors.md gains both).
#[test]
fn exp_004_calling_mode_refusals_are_model_facing_codes() {
    for wanted in ["not_callable_from_code", "not_callable_directly"] {
        assert!(
            ErrorCode::ALL.iter().any(|code| code.as_str() == wanted),
            "no `{wanted}` in ErrorCode"
        );
        assert!(
            catalog()
                .iter()
                .any(|(code, examples)| code == wanted && !examples.is_empty()),
            "errors.md has no `### {wanted}` section with an example"
        );
    }
}

/// CON-004 criterion 9 (#224): a call to a quarantined tool is refused with
/// `tool_quarantined`, a model-facing code with its own catalog entry and
/// example (errors.md gains it).
#[test]
fn con_004_tool_quarantined_is_a_model_facing_code() {
    assert!(
        ErrorCode::ALL
            .iter()
            .any(|code| code.as_str() == "tool_quarantined"),
        "no `tool_quarantined` in ErrorCode"
    );
    assert!(
        catalog()
            .iter()
            .any(|(code, examples)| code == "tool_quarantined" && !examples.is_empty()),
        "errors.md has no `### tool_quarantined` section with an example"
    );
}

/// APP-003 criterion 8 (#215): a pending approval fails closed. At its
/// expiry the call is denied with `approval_expired`, a model-facing code
/// with its own catalog entry and example (errors.md gains it).
#[test]
fn app_003_approval_expired_is_a_model_facing_code() {
    assert!(
        ErrorCode::ALL
            .iter()
            .any(|code| code.as_str() == "approval_expired"),
        "no `approval_expired` in ErrorCode"
    );
    assert!(
        catalog()
            .iter()
            .any(|(code, examples)| code == "approval_expired" && !examples.is_empty()),
        "errors.md has no `### approval_expired` section with an example"
    );
}

/// GAT-007 (#211), criterion 8: `budget_exceeded` is a model-facing code
/// with its catalog entry and an example, which names a budget's id and,
/// for a window, when it resets.
#[test]
fn gat_007_budget_exceeded_is_a_catalogued_model_facing_code() {
    assert!(
        ErrorCode::ALL
            .iter()
            .any(|code| code.as_str() == "budget_exceeded"),
        "no ErrorCode is `budget_exceeded`"
    );
    let sections = catalog();
    let examples = sections
        .iter()
        .find(|(code, _)| code == "budget_exceeded")
        .map(|(_, examples)| examples.clone())
        .unwrap_or_default();
    assert!(
        examples.iter().any(|e| e.contains("reset")),
        "errors.md has no `budget_exceeded` example saying when a window resets: {examples:?}"
    );
}

/// EXE-005 criterion 7 (#228, OQ1): a script refused by the type check
/// gets `type_error`, a model-facing code with its catalog entry and
/// example (errors.md gains it).
#[test]
fn exe_005_type_error_is_a_model_facing_code() {
    assert!(
        ErrorCode::ALL
            .iter()
            .any(|code| code.as_str() == "type_error"),
        "no `type_error` in ErrorCode"
    );
    assert!(
        catalog()
            .iter()
            .any(|(code, examples)| code == "type_error" && !examples.is_empty()),
        "errors.md has no `### type_error` section with an example"
    );
}
