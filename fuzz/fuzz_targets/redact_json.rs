//! fuzzes: callgate_secrets::PlainNumber
//!
//! CRD-003 (#290; B3 of the architect's review of #293): the redactor reads
//! numbers a server, a model or a script controls, as written and by value
//! (`PlainNumber`). The input is an all-digit secret (its leading digits, 4
//! to 32 of them), then JSON. For any input:
//!
//! - `PlainNumber::parse` takes the whole input text without a panic, and
//!   takes only what JSON takes as a number;
//! - `redact_json` is deterministic, and a second pass changes nothing;
//! - no number left in the output holds the secret as written, nor, when
//!   the secret has at least 4 significant digits, by value;
//! - a top-level number left a number is unchanged.
#![no_main]

use callgate_secrets::{
    MIN_SIGNIFICANT_DIGITS, PlainNumber, Redactor, SecretName, SecretString,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Number, Value};

fn numbers<'a>(value: &'a Value, out: &mut Vec<&'a Number>) {
    match value {
        Value::Number(n) => out.push(n),
        Value::Array(items) => items.iter().for_each(|v| numbers(v, out)),
        Value::Object(map) => map.values().for_each(|v| numbers(v, out)),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    // The parser on its own: what it takes, JSON takes as a number.
    if let Ok(text) = std::str::from_utf8(data)
        && PlainNumber::parse(text, 32).is_some()
    {
        assert!(
            matches!(serde_json::from_str::<Value>(text), Ok(Value::Number(_))),
            "{text:?} parsed as a number but is not one"
        );
    }

    let digits = data.iter().take_while(|b| b.is_ascii_digit()).count().min(32);
    if digits < 4 {
        return;
    }
    let secret = std::str::from_utf8(&data[..digits]).expect("digits");
    let Ok(value) = serde_json::from_slice::<Value>(&data[digits..]) else {
        return;
    };
    let redactor = Redactor::new([(
        SecretName::parse("pin").expect("name"),
        SecretString::from(secret.to_owned()),
    )]);
    let once = redactor.redact_json(&value);
    assert_eq!(once, redactor.redact_json(&value), "not deterministic");
    assert_eq!(once, redactor.redact_json(&once), "a second pass changed it");
    let significant = secret.trim_start_matches('0');
    let mut out = Vec::new();
    numbers(&once, &mut out);
    for n in out {
        let text = n.to_string();
        assert!(!text.contains(secret), "{text} holds {secret}");
        assert!(!redactor.number_holds_secret(n), "{text} holds {secret}");
        if significant.len() >= MIN_SIGNIFICANT_DIGITS {
            let plain = PlainNumber::parse(&text, significant.len()).expect("a number");
            assert!(
                !plain.digits().contains(significant),
                "{text}'s value holds {significant}"
            );
        }
    }
    if let (Value::Number(a), Value::Number(b)) = (&value, &once) {
        assert_eq!(a.to_string(), b.to_string());
    }
});
