//! Canonical arguments (docs/architecture/data.md, "Canonical arguments"):
//! RFC 8785 (JCS), except that an integer of any size is written as its exact
//! decimal digits.
//!
//! - Object keys are sorted by their UTF-16 code units (RFC 8785, 3.2.3).
//! - Strings are escaped as ECMAScript's `JSON.stringify` does, which is what
//!   serde_json writes: `"` `\` and control characters only.
//! - A number written without a fraction or exponent is an integer and keeps
//!   its digits exactly (`serde_json`'s `arbitrary_precision` keeps them for
//!   integers beyond 64 bits). Other numbers are formatted as ECMAScript
//!   formats an IEEE-754 double (`1.0` → `1`, `1e2` → `100`, `1e21` → `1e+21`).

use serde_json::{Number, Value};

/// The canonical JSON text of `value`.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(n, out),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(item, out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push_str(&serde_json::to_string(s).expect("a string always serializes"));
}

fn write_number(n: &Number, out: &mut String) {
    let text = n.to_string();
    if let Some(digits) = integer_digits(&text) {
        out.push_str(digits);
        return;
    }
    match text.parse::<f64>() {
        Ok(f) if f.is_finite() => out.push_str(&ecmascript_number(f)),
        // Not representable as a double: keep the text, which is still exact.
        _ => out.push_str(&text),
    }
}

/// Whether `value` compares exactly through [`canonical_json`] (N5 of the
/// re-check of #289 at `ca1ab657`, which replaces R9's rule): anything but
/// a number, an integer literal, or a number whose text is exactly what
/// [`canonical_json`] writes for it. Any other number (`1.50`, `100.0`,
/// `1e3`, `9007199254740993.0`) reads as a double that another text shares,
/// and its raw text is what goes downstream, so it equals nothing a grant
/// names, on either side; the call asks. That covers the 2^53 case with no
/// threshold.
pub fn compares_exactly(value: &Value) -> bool {
    let Value::Number(number) = value else {
        return true;
    };
    let text = number.to_string();
    integer_digits(&text).is_some() || canonical_json(value) == text
}

/// The digits of an integer literal (`-?(0|[1-9][0-9]*)`), with `-0` as `0`.
fn integer_digits(text: &str) -> Option<&str> {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let well_formed = !unsigned.is_empty()
        && unsigned.bytes().all(|b| b.is_ascii_digit())
        && (unsigned == "0" || !unsigned.starts_with('0'));
    if !well_formed {
        return None;
    }
    Some(if unsigned == "0" { "0" } else { text })
}

/// `Number.prototype.toString()` for a finite double (ECMA-262, 7.1.12.1),
/// from Rust's shortest round-trip digits.
fn ecmascript_number(f: f64) -> String {
    if f == 0.0 {
        return "0".to_owned();
    }
    let sign = if f < 0.0 { "-" } else { "" };
    // `{:e}` gives the shortest digits that round-trip, as `d.ddde<exp>`.
    let scientific = format!("{:e}", f.abs());
    let (mantissa, exponent) = scientific
        .split_once('e')
        .expect("`{:e}` always has an exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let exponent: i32 = exponent.parse().expect("`{:e}` exponent is an integer");
    let k = i32::try_from(digits.len()).expect("a double has at most 17 digits");
    let n = exponent + 1; // the position of the decimal point
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        let (int, frac) = digits.split_at(n as usize);
        format!("{int}.{frac}")
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let (first, rest) = digits.split_at(1);
        let rest = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        let sign = if n - 1 < 0 { '-' } else { '+' };
        format!("{first}{rest}e{sign}{}", (n - 1).abs())
    };
    format!("{sign}{body}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gat_001_ecmascript_number_formatting() {
        for (value, expected) in [
            (1.0, "1"),
            (100.0, "100"),
            (450.5, "450.5"),
            (0.1, "0.1"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (1.5e-7, "1.5e-7"),
            (1e21, "1e+21"),
            (1.2345e21, "1.2345e+21"),
            (1e20, "100000000000000000000"),
            (-2.5, "-2.5"),
            (0.0, "0"),
            (-0.0, "0"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
        ] {
            assert_eq!(ecmascript_number(value), expected, "{value}");
        }
    }

    #[test]
    fn gat_001_canonical_json_sorts_keys_by_utf16() {
        // U+FF61 sorts after U+1F600 in UTF-8 bytes, but before it in UTF-16
        // (the emoji is a surrogate pair starting 0xD83D).
        let value = json!({"\u{1F600}": 1, "\u{FF61}": 2, "a": 3, "": 4});
        assert_eq!(
            canonical_json(&value),
            "{\"\":4,\"a\":3,\"\u{1F600}\":1,\"\u{FF61}\":2}"
        );
    }

    #[test]
    fn gat_001_canonical_json_matches_the_worked_example() {
        let value: Value = serde_json::from_str(
            r#"{"reason": "duplicate charge", "order_id": 1234567890123456789, "notify": true, "amount": 450.5}"#,
        )
        .expect("json");
        assert_eq!(
            canonical_json(&value),
            r#"{"amount":450.5,"notify":true,"order_id":1234567890123456789,"reason":"duplicate charge"}"#
        );
    }

    #[test]
    fn gat_001_strings_are_escaped_as_json_stringify_does() {
        let value = json!(["\u{0}\u{1f}\"\\/\u{7f}é\n"]);
        assert_eq!(
            canonical_json(&value),
            "[\"\\u0000\\u001f\\\"\\\\/\u{7f}é\\n\"]"
        );
    }
}
