//! Values between the sandbox protocol (JSON) and the interpreter (Monty).
//!
//! Only JSON crosses the boundary (runtime.md, "Sandbox protocol"): tool
//! arguments and the script's final value leave the interpreter as JSON, and
//! tool results enter it as JSON. Python values JSON has no form for (a set,
//! a function, a non-finite float) leave as their `repr()`.

use monty_types::{MontyObject, ObjectRef};
use serde_json::{Map, Number, Value};

/// Deepest nesting converted; deeper values become their `repr()`, so a
/// self-referencing or very deep structure cannot exhaust the stack.
const MAX_DEPTH: usize = 64;

/// `value` as a Monty object.
pub(crate) fn to_monty(value: &Value) -> MontyObject {
    match value {
        Value::Null => MontyObject::none(),
        Value::Bool(b) => MontyObject::bool(*b),
        Value::Number(n) => number(n),
        Value::String(s) => MontyObject::string(s.clone()),
        Value::Array(items) => MontyObject::list(items.iter().map(to_monty)),
        Value::Object(map) => MontyObject::dict(
            map.iter()
                .map(|(k, v)| (MontyObject::string(k.clone()), to_monty(v))),
        ),
    }
}

/// A JSON number as an `int` (of any size) or a `float`.
fn number(n: &Number) -> MontyObject {
    if let Some(i) = n.as_i64() {
        return MontyObject::int(i);
    }
    let text = n.to_string();
    let digits = text.strip_prefix('-').unwrap_or(&text);
    if !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && let Ok(big) = text.parse::<num_bigint::BigInt>()
    {
        return MontyObject::bigint(big);
    }
    MontyObject::float(n.as_f64().unwrap_or(f64::NAN))
}

/// `object` as JSON.
pub(crate) fn to_json(object: ObjectRef<'_>) -> Value {
    to_json_at(object, 0)
}

fn to_json_at(object: ObjectRef<'_>, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return Value::String(object.py_repr());
    }
    match object.type_name() {
        "NoneType" => Value::Null,
        "bool" => object.as_bool().map_or(Value::Null, Value::Bool),
        "int" => match object.as_int() {
            Some(i) => Value::from(i),
            // A big integer keeps its digits (serde_json with arbitrary
            // precision).
            None => object
                .py_repr()
                .parse::<Number>()
                .map_or_else(|_| Value::String(object.py_repr()), Value::Number),
        },
        "float" => object
            .as_float()
            .and_then(Number::from_f64)
            .map_or_else(|| Value::String(object.py_repr()), Value::Number),
        "str" => object.as_str().map_or_else(
            || Value::String(object.py_repr()),
            |s| Value::String(s.to_owned()),
        ),
        "list" | "tuple" => match object.items() {
            Some(items) => Value::Array(
                items
                    .into_iter()
                    .map(|i| to_json_at(i, depth + 1))
                    .collect(),
            ),
            None => Value::String(object.py_repr()),
        },
        "dict" => match object.pairs() {
            Some(pairs) => {
                let mut map = Map::new();
                for (key, value) in pairs {
                    let key = match key.as_str() {
                        Some(text) if key.type_name() == "str" => text.to_owned(),
                        _ => key.py_repr(),
                    };
                    map.insert(key, to_json_at(value, depth + 1));
                }
                Value::Object(map)
            }
            None => Value::String(object.py_repr()),
        },
        _ => Value::String(object.py_repr()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn exe_002_json_round_trips_through_the_interpreter() {
        for value in [
            json!(null),
            json!(true),
            json!(14),
            json!(-3),
            json!(1.5),
            json!("text"),
            json!([1, "a", null]),
            json!({"a": [1, 2], "b": {"c": false}}),
        ] {
            assert_eq!(to_json(to_monty(&value).as_ref()), value, "{value}");
        }
    }

    #[test]
    fn exe_002_values_json_cannot_hold_leave_as_repr() {
        let set = MontyObject::set([MontyObject::int(1)]);
        assert_eq!(to_json(set.as_ref()), json!("{1}"));
        let nan = MontyObject::float(f64::NAN);
        assert_eq!(to_json(nan.as_ref()), json!("nan"));
    }
}
