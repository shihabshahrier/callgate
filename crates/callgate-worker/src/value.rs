//! Values between the sandbox protocol (JSON) and the interpreter (Monty).
//!
//! Only JSON crosses the boundary (runtime.md, "Sandbox protocol"): tool
//! arguments and the script's final value leave the interpreter as JSON, and
//! tool results enter it as JSON. A tool argument JSON has no form for (a
//! set, bytes, a function, a non-finite float) is refused ([`json_form`],
//! #113); in the final value, such a value leaves as its `repr()`.

use callgate_proto::MAX_VALUE_DEPTH;
use callgate_proto::private_key::private_name;
use monty_types::{MontyObject, ObjectRef};
use serde_json::{Map, Number, Value};

/// Whether `object`, `depth` lists, tuples and dicts deep, is a list, tuple
/// or dict that would nest past [`MAX_VALUE_DEPTH`] (#788): the host reads
/// no deeper value. It also bounds the walk, so a self-referencing or very
/// deep structure cannot exhaust the stack.
fn too_deep(object: ObjectRef<'_>, depth: usize) -> bool {
    depth >= MAX_VALUE_DEPTH && matches!(object.type_name(), "list" | "tuple" | "dict")
}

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

/// `object` as JSON, if it has a JSON form: `None`, a `bool`, an `int`, a
/// finite `float`, a `str`, and lists, tuples and dicts with `str` keys of
/// those, nested at most [`MAX_VALUE_DEPTH`] levels. Otherwise what it is,
/// for a message: its type, or why it has no form.
pub(crate) fn json_form(object: ObjectRef<'_>) -> Result<Value, String> {
    json_form_at(object, 0)
}

fn json_form_at(object: ObjectRef<'_>, depth: usize) -> Result<Value, String> {
    if too_deep(object, depth) {
        return Err(format!("nested deeper than {MAX_VALUE_DEPTH} levels"));
    }
    let type_name = object.type_name();
    let no_form = || Err(format!("a {type_name}"));
    match type_name {
        "NoneType" | "bool" | "int" | "str" => Ok(to_json_at(object, depth)),
        "float" => match object.as_float() {
            Some(n) if n.is_finite() => Number::from_f64(n)
                .map(Value::Number)
                .ok_or_else(|| "a float JSON cannot hold".to_owned()),
            Some(_) => Err(format!("{} (not a finite number)", object.py_repr())),
            None => no_form(),
        },
        "list" | "tuple" => match object.items() {
            Some(items) => items
                .into_iter()
                .map(|item| json_form_at(item, depth + 1))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            None => no_form(),
        },
        "dict" => match object.pairs() {
            Some(pairs) => {
                let mut map = Map::new();
                for (key, value) in pairs {
                    let Some(key) = key.as_str().filter(|_| key.type_name() == "str") else {
                        return Err(format!("a dict with a {} key", key.type_name()));
                    };
                    // The host refuses it: it can read it back as another
                    // value than this dict (#588).
                    if let Some(name) = private_name(key) {
                        return Err(format!("a dict with the key '{name}'"));
                    }
                    map.insert(key.to_owned(), json_form_at(value, depth + 1)?);
                }
                Ok(Value::Object(map))
            }
            None => no_form(),
        },
        _ => no_form(),
    }
}

/// `object` as JSON, nested at most [`MAX_VALUE_DEPTH`] levels: a list,
/// tuple or dict that would nest deeper is its `repr()`, as a value JSON
/// cannot hold is.
pub(crate) fn to_json(object: ObjectRef<'_>) -> Value {
    to_json_at(object, 0)
}

fn to_json_at(object: ObjectRef<'_>, depth: usize) -> Value {
    if too_deep(object, depth) {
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
                    // As a dict the host would refuse the message (#588).
                    if private_name(&key).is_some() {
                        return Value::String(object.py_repr());
                    }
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
    fn gat_002_only_values_with_a_json_form_are_arguments() {
        for value in [
            json!(null),
            json!(true),
            json!(-3),
            json!(1.5),
            json!("text"),
            json!([1, "a", null]),
            json!({"a": [1, 2], "b": {"c": false}}),
        ] {
            assert_eq!(
                json_form(to_monty(&value).as_ref()),
                Ok(value.clone()),
                "{value}"
            );
        }
        let refused = |object: MontyObject, says: &str| {
            let error = json_form(object.as_ref()).expect_err("accepted");
            assert!(error.contains(says), "{error}");
        };
        refused(MontyObject::float(f64::NAN), "nan");
        refused(MontyObject::float(f64::INFINITY), "inf");
        refused(MontyObject::set([MontyObject::int(1)]), "a set");
        refused(MontyObject::list(vec![MontyObject::set([])]), "a set");
        refused(MontyObject::bytes(b"x".to_vec()), "a bytes");
        let mut deep = MontyObject::list(vec![]);
        for _ in 0..70 {
            deep = MontyObject::list(vec![deep]);
        }
        refused(deep, "nested deeper");
    }

    /// `inner` inside `levels` lists.
    fn listed(levels: usize, inner: MontyObject) -> MontyObject {
        (0..levels).fold(inner, |object, _| MontyObject::list(vec![object]))
    }

    /// #788: an argument may nest [`MAX_VALUE_DEPTH`] levels, counted as
    /// the host counts them, an empty list or dict included, and no more.
    #[test]
    fn exe_001_an_argument_nests_at_most_the_value_limit() {
        let at = listed(MAX_VALUE_DEPTH, MontyObject::int(0));
        let form = json_form(at.as_ref()).expect("at the limit");
        assert_eq!(callgate_proto::value_depth(&form), MAX_VALUE_DEPTH);
        let at_empty = listed(MAX_VALUE_DEPTH - 1, MontyObject::dict([]));
        assert!(json_form(at_empty.as_ref()).is_ok());
        let limit = MAX_VALUE_DEPTH.to_string();
        for over in [
            listed(MAX_VALUE_DEPTH + 1, MontyObject::int(0)),
            listed(MAX_VALUE_DEPTH, MontyObject::list(vec![])),
            listed(MAX_VALUE_DEPTH, MontyObject::dict([])),
        ] {
            let refused = json_form(over.as_ref()).expect_err("past the limit");
            assert!(refused.contains(&limit), "{refused}");
        }
    }

    /// #788: a final value's parts past [`MAX_VALUE_DEPTH`] leave as their
    /// `repr()`, so a `done` is never past the protocol's limit.
    #[test]
    fn exe_001_a_final_values_parts_past_the_value_limit_leave_as_their_repr() {
        let at = listed(MAX_VALUE_DEPTH, MontyObject::int(0));
        let whole = to_json(at.as_ref());
        assert_eq!(callgate_proto::value_depth(&whole), MAX_VALUE_DEPTH);
        assert_eq!(whole, json_form(at.as_ref()).expect("at the limit"));
        for (deeper, repr) in [(1, "[0]"), (4, "[[[[0]]]]")] {
            let over = listed(MAX_VALUE_DEPTH + deeper, MontyObject::int(0));
            let written = to_json(over.as_ref());
            let mut expected = json!(repr);
            for _ in 0..MAX_VALUE_DEPTH {
                expected = json!([expected]);
            }
            assert_eq!(written, expected, "{deeper} past");
        }
        let empty = listed(MAX_VALUE_DEPTH, MontyObject::list(vec![]));
        assert_eq!(
            callgate_proto::value_depth(&to_json(empty.as_ref())),
            MAX_VALUE_DEPTH
        );
    }

    #[test]
    fn exe_002_values_json_cannot_hold_leave_as_repr() {
        let set = MontyObject::set([MontyObject::int(1)]);
        assert_eq!(to_json(set.as_ref()), json!("{1}"));
        let nan = MontyObject::float(f64::NAN);
        assert_eq!(to_json(nan.as_ref()), json!("nan"));
    }

    /// #588, criterion 3: a dict with serde_json's own key for a number has
    /// no JSON form, at any place, since the host would read it as a number
    /// or not at all.
    #[test]
    fn gat_002_a_dict_with_the_number_key_is_no_argument() {
        const KEY: &str = "$serde_json::private::Number";
        let dict = |pairs: &[(&str, &str)]| {
            MontyObject::dict(pairs.iter().map(|(key, value)| {
                (
                    MontyObject::string((*key).to_owned()),
                    MontyObject::string((*value).to_owned()),
                )
            }))
        };
        for pairs in [
            &[(KEY, "12")][..],
            &[(KEY, "x"), ("a", "1")],
            &[("a", "1"), (KEY, "x")],
        ] {
            for object in [dict(pairs), MontyObject::list(vec![dict(pairs)])] {
                let refused = json_form(object.as_ref()).expect_err("accepted");
                assert!(refused.contains(KEY), "{refused}");
            }
        }
        // As a value it is text like any other.
        let text = dict(&[("a", KEY)]);
        assert_eq!(json_form(text.as_ref()), Ok(json!({"a": KEY})));
    }

    /// In the final value, such a dict leaves as its `repr()`, as every
    /// value JSON cannot hold does.
    #[test]
    fn exe_002_a_final_dict_with_the_number_key_leaves_as_its_repr() {
        const KEY: &str = "$serde_json::private::Number";
        let bad = MontyObject::dict([(
            MontyObject::string(KEY.to_owned()),
            MontyObject::string("12".to_owned()),
        )]);
        let repr = json!(format!("{{'{KEY}': '12'}}"));
        assert_eq!(to_json(bad.as_ref()), repr);
        let held = MontyObject::list(vec![MontyObject::int(1), bad]);
        assert_eq!(to_json(held.as_ref()), json!([1, repr]));
    }
}
