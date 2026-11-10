//! #261, the GAT-003 follow-ups from the architect's third review of #240.
//!
//! - **Ruling 2 (amends R1.1): numbers compare exactly.** `int`, `uint` and
//!   `double` are one number type. A double equals an int or uint only when
//!   it is finite and integral, lies in that type's range, and is the same
//!   integer; the orderings compare exact values too. This holds for `==`,
//!   `!=`, `in` and the orderings, at every depth. (cel 0.15 compares an int
//!   with a double as `i as f64`, so `args.id == 1234567890123456789` held
//!   for `1.2345678901234568e18`, which is 1234567890123456768.)
//! - **Ruling 4: only the parser's operator names are reserved.** A
//!   function name starting with `_` that is not one of
//!   `cel::common::ast::operators` is refused at load.
//! - **Ruling 5: gate.md says what `== null` is,** and that numbers compare
//!   exactly.
//!
//! Each comparison is the `when` of one allow rule, so a condition that
//! holds allows, and one that does not (or errors) leaves the default deny.

use callgate_policy::{Policy, Verdict};
use serde_json::{Value, json};

use crate::support::{call, evaluate, rule};

fn holds(when: &str, args: Value) -> bool {
    let rules = vec![rule("r", Verdict::Allow, &["svc.*"], Some(when))];
    evaluate(rules, &call("svc.get", args.clone())).verdict == Verdict::Allow
}

#[test]
fn gat_003_an_int_and_a_double_are_equal_only_as_the_same_integer() {
    let mut wrong = Vec::new();
    for (when, args, expected) in [
        // 2^53 + 1 has no double; 9007199254740992.0 is 2^53.
        (
            "args.x == 9007199254740993",
            json!({"x": 9007199254740992.0}),
            false,
        ),
        (
            "args.x != 9007199254740993",
            json!({"x": 9007199254740992.0}),
            true,
        ),
        (
            "args.x == 9007199254740992",
            json!({"x": 9007199254740992.0}),
            true,
        ),
        // 1.2345678901234568e18 is exactly 1234567890123456768.
        (
            "args.id == 1234567890123456789",
            json!({"id": 1.2345678901234568e18}),
            false,
        ),
        (
            "args.id == 1234567890123456768",
            json!({"id": 1.2345678901234568e18}),
            true,
        ),
        // u64::MAX against 2^64, which no uint holds.
        (
            "args.x == 18446744073709551615u",
            json!({"x": 1.8446744073709552e19}),
            false,
        ),
        (
            "args.x == 18446744073709551615u",
            json!({"x": 18446744073709551615u64}),
            true,
        ),
        (
            "args.x == 18446744073709551615u",
            json!({"x": 18446744073709551615.0}),
            false,
        ),
        // A double outside int's range is no int.
        (
            "args.x == 9223372036854775807",
            json!({"x": 2f64.powi(63)}),
            false,
        ),
        // Not integral.
        ("args.x == 1", json!({"x": 1.5}), false),
        // -0.0 is the integer 0.
        ("args.x == 0", json!({"x": -0.0}), true),
        ("args.x == 0u", json!({"x": -0.0}), true),
    ] {
        if holds(when, args.clone()) != expected {
            wrong.push(format!("{when} with {args}: expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn gat_003_nan_and_the_infinities_equal_no_int() {
    let mut wrong = Vec::new();
    for value in [
        "double(\"NaN\")",
        "double(\"Infinity\")",
        "double(\"-Infinity\")",
    ] {
        for int in [
            "0",
            "-1",
            "9223372036854775807",
            "-9223372036854775808",
            "0u",
            "18446744073709551615u",
        ] {
            for (op, expected) in [("==", false), ("!=", true)] {
                let when = format!("{value} {op} {int}");
                if holds(&when, json!({})) != expected {
                    wrong.push(format!("{when}: expected {expected}"));
                }
            }
        }
    }
    // Orderings: the infinities lie past every int, and NaN is ordered
    // against nothing.
    for (when, expected) in [
        ("double(\"Infinity\") > 9223372036854775807", true),
        ("double(\"Infinity\") > 18446744073709551615u", true),
        ("double(\"-Infinity\") < -9223372036854775808", true),
        ("double(\"NaN\") < 0", false),
        ("double(\"NaN\") >= 0", false),
        ("double(\"NaN\") > -9223372036854775808", false),
    ] {
        if holds(when, json!({})) != expected {
            wrong.push(format!("{when}: expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn gat_003_in_compares_numbers_exactly() {
    let mut wrong = Vec::new();
    for (when, args, expected) in [
        (
            "args.id in [1234567890123456789]",
            json!({"id": 1.2345678901234568e18}),
            false,
        ),
        (
            "args.id in [1, 1234567890123456768]",
            json!({"id": 1.2345678901234568e18}),
            true,
        ),
        (
            "9007199254740993 in args.ids",
            json!({"ids": [9007199254740992.0]}),
            false,
        ),
        ("0 in args.ids", json!({"ids": [-0.0]}), true),
        (
            "18446744073709551615u in args.ids",
            json!({"ids": [1.8446744073709552e19]}),
            false,
        ),
        // At depth: a list holding a list.
        (
            "[1234567890123456789] in args.lists",
            json!({"lists": [[1.2345678901234568e18]]}),
            false,
        ),
        (
            "args.meta == {\"id\": 1234567890123456789}",
            json!({"meta": {"id": 1.2345678901234568e18}}),
            false,
        ),
    ] {
        if holds(when, args.clone()) != expected {
            wrong.push(format!("{when} with {args}: expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn gat_003_orderings_compare_numbers_exactly_near_two_to_the_63() {
    // The double 2^63 is one past i64::MAX. Read
    // as `i as f64`, i64::MAX is also 2^63, so these come out wrong.
    let two_63 = json!({"x": 2f64.powi(63)});
    let mut wrong = Vec::new();
    for (when, expected) in [
        ("args.x > 9223372036854775807", true),
        ("args.x <= 9223372036854775807", false),
        ("args.x >= 9223372036854775807", true),
        ("args.x < 9223372036854775807", false),
        ("9223372036854775807 < args.x", true),
        ("args.x < 9223372036854775808u", false),
        ("args.x <= 9223372036854775808u", true),
    ] {
        if holds(when, two_63.clone()) != expected {
            wrong.push(format!("{when} with {two_63}: expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn gat_003_only_the_parsers_operator_names_are_reserved() {
    for when in [
        r#"_typed_equals(args.x, "a")"#,
        "_anything(1)",
        "_x(args.y)",
    ] {
        let error = Policy::new(vec![rule("r", Verdict::Allow, &["svc.*"], Some(when))])
            .err()
            .unwrap_or_else(|| panic!("{when} loads"));
        assert!(error.to_string().contains('_'), "{when}: {error}");
    }
    // The parser's own operators still compile: `_==_` and friends are
    // what the surface syntax becomes.
    assert!(
        Policy::new(vec![rule(
            "r",
            Verdict::Allow,
            &["svc.*"],
            Some(r#"args.x == "a" && !(args.y < 2) || "b" in args.tags"#),
        )])
        .is_ok()
    );
}

#[test]
fn gat_003_gate_md_says_what_a_null_test_is_and_that_numbers_compare_exactly() {
    let gate = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/gate.md"),
    )
    .expect("gate.md");
    let paragraph = gate
        .lines()
        .find(|line| line.contains("**Comparisons are typed"))
        .expect("gate.md's typed comparisons");
    assert!(
        !paragraph.contains("a presence test"),
        "gate.md still calls `== null` a presence test: a missing key is an error"
    );
    for words in ["a missing key", "has()", "exactly", "different lengths"] {
        assert!(
            paragraph.contains(words),
            "gate.md's typed comparisons do not say `{words}`"
        );
    }
}
