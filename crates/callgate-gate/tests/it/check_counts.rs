//! The documents give the three counts of the check for protected paths as
//! the constants have them (GAT-002, #846), so a count set again leaves no
//! document behind.

use std::path::Path;

use callgate_gate::protected::{FIRST_COUNT, SECOND_COUNT, THIRD_COUNT};

/// `number` as the documents write it: `2,500,000`.
fn written(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

#[test]
fn gat_002_846_the_documents_give_the_counts_the_gate_has() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let [first, second, third] = [FIRST_COUNT, SECOND_COUNT, THIRD_COUNT].map(written);
    assert_eq!(written(2_500_000), "2,500,000");
    for (file, said) in [
        (
            "architecture/gate.md",
            format!("up to {first} units** (`FIRST_COUNT`)"),
        ),
        (
            "architecture/gate.md",
            format!("**Past {second} units** (`SECOND_COUNT`"),
        ),
        (
            "architecture/gate.md",
            format!("**Past {third} units the call is refused** (`THIRD_COUNT`"),
        ),
        (
            "architecture/overview.md",
            format!("its first count, {first} units,"),
        ),
        ("architecture/overview.md", format!("its second, {second},")),
        (
            "reference/errors.md",
            format!("Past {third} units it refuses the call"),
        ),
    ] {
        let text = std::fs::read_to_string(docs.join(file)).expect("a document");
        assert!(
            text.contains(&said),
            "docs/{file} does not say \"{said}\": write the count as the constant has it"
        );
    }
}
