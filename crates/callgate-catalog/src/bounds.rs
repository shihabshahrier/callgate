//! The bound on a server's schema, checked before it is compiled (#334; R1
//! of the review of #338). A tool's `inputSchema` and `outputSchema` are
//! its server's text (threat model A1, A2), and `jsonschema` compiles and
//! validates them by recursion, so a schema that nests or chains deep
//! enough overflows the thread's stack, which aborts `serve`: no `Result`
//! and no `catch_unwind` stops it.
//!
//! The bound reads no keyword and resolves no reference: it counts the
//! schema's containers, every JSON object and array in the document,
//! wherever they are (inside `default`, `examples` or `enum` too), and
//! refuses a schema with more than [`MAX_SCHEMA_CONTAINERS`]. `jsonschema`
//! compiles a node at most once along one path and cuts a cycle when it
//! meets a node again, so compiling nests at most as deep as the node
//! count (plus its bundled meta-schemas, a constant), however the
//! references resolve. Reading references a second way, as an earlier
//! bound did, misses every form the library resolves and the walk does
//! not. The schema threads' stack is sized for a schema at this bound
//! (`SCHEMA_STACK_BYTES`), and validation is bounded by the value's depth
//! times this count (`MAX_VALIDATION_COST`).
//!
//! Two blind counts follow, for what the library compiles at a cost per
//! item rather than per node (#340, the architect's ruling of 05:06). Each
//! reads no structure, so a string where no schema keyword is counts too,
//! which errs the safe way:
//! - **patterns:** every string under a key named `pattern`, and every key
//!   of an object under a key named `patternProperties`; at most
//!   [`MAX_SCHEMA_PATTERNS`]. Each compiles within 256 KiB
//!   ([`callgate_schema::MAX_PATTERN_BYTES`]), so the worst schema within
//!   both bounds compiles in about 0.3 s and 125 MiB;
//! - **embedded ids:** every string under a key named `$id` or `id`; at
//!   most [`MAX_SCHEMA_IDS`]. The library resolves them in time and memory
//!   quadratic in their number. A property named `id` has an object under
//!   it, so it is not one.
//!
//! A schema past either is refused with a reason a server author can act
//! on, before the schema worker (#347) would be killed on it.
//!
//! An alias loop (`d0 = {"$ref": d1}`, `d1 = {"$ref": d0}`) is not refused
//! on its own: `jsonschema` compiles it to a schema that accepts anything,
//! and it cannot crash. The nesting depth is serde_json's limit on what
//! callgate parses (128).

use std::fmt;

use serde_json::Value;

/// Most objects and arrays a schema may hold, the root included.
pub const MAX_SCHEMA_CONTAINERS: usize = 4_096;

/// Most patterns a schema may hold: `pattern` strings and
/// `patternProperties` keys, wherever they are (#340).
pub const MAX_SCHEMA_PATTERNS: usize = 256;

/// Most embedded ids a schema may hold: `$id` and `id` strings, wherever
/// they are (#340).
pub const MAX_SCHEMA_IDS: usize = 256;

/// The bound a schema passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverBound {
    /// It holds more than [`MAX_SCHEMA_CONTAINERS`] objects and arrays:
    /// how many were counted before the count stopped, one past the bound.
    Containers(usize),
    /// It holds more than [`MAX_SCHEMA_PATTERNS`] patterns: how many.
    Patterns(usize),
    /// It holds more than [`MAX_SCHEMA_IDS`] embedded ids: how many.
    Ids(usize),
}

impl fmt::Display for OverBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Containers(_) => write!(
                f,
                "it holds more than {MAX_SCHEMA_CONTAINERS} objects and arrays, the most \
                 callgate compiles"
            ),
            Self::Patterns(count) => write!(
                f,
                "it holds {count} patterns (`pattern` strings and `patternProperties` keys, \
                 wherever they are), more than the {MAX_SCHEMA_PATTERNS} callgate compiles"
            ),
            Self::Ids(count) => write!(
                f,
                "it holds {count} embedded ids (`$id` and `id` strings, wherever they are), \
                 more than the {MAX_SCHEMA_IDS} callgate compiles"
            ),
        }
    }
}

// The bound reads every schema a server sends: fuzzed by `schema_paths`,
// through compiling and checking too (R6 of the review of #338).
impl callgate_proto::UntrustedParser for OverBound {}

/// Whether `schema` is within [`MAX_SCHEMA_CONTAINERS`], then within
/// [`MAX_SCHEMA_PATTERNS`] and [`MAX_SCHEMA_IDS`]: passes without
/// recursion, the first stopping once its bound is passed, so the second
/// walks at most that many containers.
pub fn check_bounds(schema: &Value) -> Result<(), OverBound> {
    match count_containers(schema, MAX_SCHEMA_CONTAINERS) {
        count if count > MAX_SCHEMA_CONTAINERS => return Err(OverBound::Containers(count)),
        _ => {}
    }
    let (patterns, ids) = count_patterns_and_ids(schema);
    if patterns > MAX_SCHEMA_PATTERNS {
        return Err(OverBound::Patterns(patterns));
    }
    if ids > MAX_SCHEMA_IDS {
        return Err(OverBound::Ids(ids));
    }
    Ok(())
}

/// The patterns and the embedded ids in `value`, counted reading no
/// structure (#340): every string under a key `pattern`, every key of an
/// object under a key `patternProperties`, and every string under a key
/// `$id` or `id`, wherever they are.
pub(crate) fn count_patterns_and_ids(value: &Value) -> (usize, usize) {
    let (mut patterns, mut ids) = (0, 0);
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(map) => {
                for (key, inner) in map {
                    match (key.as_str(), inner) {
                        ("pattern", Value::String(_)) => patterns += 1,
                        ("patternProperties", Value::Object(keys)) => patterns += keys.len(),
                        ("$id" | "id", Value::String(_)) => ids += 1,
                        _ => {}
                    }
                }
                pending.extend(map.values().filter(|v| v.is_object() || v.is_array()));
            }
            Value::Array(items) => {
                pending.extend(items.iter().filter(|v| v.is_object() || v.is_array()));
            }
            _ => {}
        }
    }
    (patterns, ids)
}

/// The objects and arrays in `value`, itself included, counted until the
/// count passes `stop`.
pub(crate) fn count_containers(value: &Value, stop: usize) -> usize {
    let mut count = 0;
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(map) => {
                count += 1;
                pending.extend(map.values().filter(|v| v.is_object() || v.is_array()));
            }
            Value::Array(items) => {
                count += 1;
                pending.extend(items.iter().filter(|v| v.is_object() || v.is_array()));
            }
            _ => {}
        }
        if count > stop {
            break;
        }
    }
    count
}

/// How deep `value` nests: 0 for a scalar, 1 for an object or array of
/// scalars, one more for each container around another. One pass, without
/// recursion.
pub(crate) fn value_depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(value, 1)];
    while let Some((value, depth)) = pending.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match value {
            Value::Object(map) => Box::new(map.values()),
            Value::Array(items) => Box::new(items.iter()),
            _ => continue,
        };
        deepest = deepest.max(depth);
        pending.extend(children.map(|child| (child, depth + 1)));
    }
    deepest
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// R1 of the review of #338: every object and array counts, wherever it
    /// is, and no keyword or reference is read.
    #[test]
    fn gat_002_the_bound_counts_every_container() {
        assert_eq!(count_containers(&json!(true), usize::MAX), 0);
        assert_eq!(count_containers(&json!({}), usize::MAX), 1);
        let schema = json!({
            "type": "object",
            "default": {"a": [1, {"b": []}]},
            "enum": [[], {}],
            "$ref": "#/$defs/nowhere",
        });
        // The root, `default` and what it holds (4), `enum` and its two.
        assert_eq!(count_containers(&schema, usize::MAX), 8);
        // Counting stops once past `stop`.
        assert_eq!(count_containers(&schema, 2), 3);
    }

    #[test]
    fn gat_002_a_schema_over_4096_containers_is_refused_and_says_so() {
        let at: Vec<Value> = (0..MAX_SCHEMA_CONTAINERS - 1).map(|_| json!({})).collect();
        assert_eq!(check_bounds(&Value::Array(at.clone())), Ok(()));
        let mut over = at;
        over.push(json!([]));
        let refused = check_bounds(&Value::Array(over)).expect_err("over");
        assert_eq!(refused, OverBound::Containers(MAX_SCHEMA_CONTAINERS + 1));
        assert!(
            refused.to_string().contains("4096 objects and arrays"),
            "{refused}"
        );
    }

    #[test]
    fn gat_002_a_values_depth_counts_its_containers() {
        assert_eq!(value_depth(&json!("x")), 0);
        assert_eq!(value_depth(&json!({})), 1);
        assert_eq!(value_depth(&json!({"a": [1, {"b": []}]})), 4);
        let mut deep = json!(1);
        for _ in 0..128 {
            deep = json!([deep]);
        }
        assert_eq!(value_depth(&deep), 128);
    }
}
