//! A call's arguments against its tool's `inputSchema` (#113, GAT-002):
//! checked on the host before the gate, on every path, so `{}`, wrong types
//! and extra keys never reach a server.
//!
//! - Schemas compile as `jsonschema` reads them: draft 2020-12 unless their
//!   `$schema` names another, with no reference fetched, linear-time
//!   patterns and format assertions off.
//! - A schema that does not compile fails every call to its tool: the check
//!   fails closed and is never skipped.
//! - Compiled schemas are cached by the SHA-256 of their JSON, so a tool's
//!   schema compiles once per listing that changes it, in a cache bounded by
//!   entries and by the objects and arrays of the schemas it keeps compiled
//!   (`SchemaCache`). A compile that fails inside callgate (a panic) is not
//!   cached.
//! - Compiling and checking run on the schema threads (`compile.rs`), and
//!   arguments nested so deep that checking them could pass the threads'
//!   stack ([`MAX_VALIDATION_COST`](crate::MAX_VALIDATION_COST)) are refused before they are checked.
//! - An error names the JSON pointer of the first problem and what was
//!   expected, with the value itself masked, and quotes at most
//!   [`MAX_VALUE_CHARS`] characters of it, escaped.

use std::sync::{Arc, Mutex};

use serde_json::{Map, Value};

use callgate_proto::text::{Redact, redact_and_cut_chars};

use crate::compile::{
    CompileError, Formats, SchemaCache, compile, key_of, on_schema_thread, within_cost,
};

/// Most characters of a value an error quotes.
pub const MAX_VALUE_CHARS: usize = 100;

/// Longest error message, in characters; an unexpected key's name is the
/// caller's and could be long.
const MAX_MESSAGE_CHARS: usize = 400;

/// Why a call's arguments were refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgumentsError {
    /// The arguments do not match the schema.
    Invalid {
        /// The JSON pointer of the first problem (`""` for the arguments as
        /// a whole).
        pointer: String,
        /// What was wrong and what was expected, the value masked.
        message: String,
        /// The start of the value, as JSON, at most [`MAX_VALUE_CHARS`].
        value: String,
    },
    /// The tool's schema does not compile, so no call to it is made.
    SchemaInvalid {
        /// Why, as `jsonschema` says it, bounded.
        reason: String,
    },
    /// The arguments nest so deep that checking them against this schema
    /// is past [`MAX_VALIDATION_COST`](crate::MAX_VALIDATION_COST) (R3 of the review of #338): their
    /// depth times the schema's containers.
    TooDeep {
        /// How deep the arguments nest.
        depth: usize,
        /// The schema's objects and arrays.
        containers: usize,
    },
}

/// Compiled input schemas, by the hash of their JSON.
#[derive(Default)]
pub struct InputSchemas {
    compiled: Mutex<SchemaCache<Arc<Compiled>>>,
}

impl std::fmt::Debug for InputSchemas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputSchemas").finish_non_exhaustive()
    }
}

enum Compiled {
    Valid(crate::compile::Compiled),
    /// Why it does not compile, as the validator said it: the server's
    /// schema may be quoted, so it is redacted and cut when it is shown.
    Invalid(String),
}

impl InputSchemas {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks `arguments` against `schema`.
    pub fn check(
        &self,
        schema: &Map<String, Value>,
        arguments: &Value,
    ) -> Result<(), ArgumentsError> {
        self.check_redacted(schema, arguments, None)
    }

    /// [`check`](Self::check), with what the error quotes (the server's
    /// schema, the caller's value) redacted with `redact` before it is cut
    /// (CRD-003, #146).
    pub fn check_redacted(
        &self,
        schema: &Map<String, Value>,
        arguments: &Value,
        redact: Option<&dyn Redact>,
    ) -> Result<(), ArgumentsError> {
        let schema = Value::Object(schema.clone());
        let compiled = self.compiled(&schema);
        let compiled = match compiled.as_ref() {
            Compiled::Valid(compiled) => compiled,
            Compiled::Invalid(reason) => {
                return Err(ArgumentsError::SchemaInvalid {
                    reason: bounded(reason, MAX_MESSAGE_CHARS, redact),
                });
            }
        };
        if let Err(depth) = within_cost(arguments, compiled.containers) {
            return Err(ArgumentsError::TooDeep {
                depth,
                containers: compiled.containers,
            });
        }
        // Checked on a schema thread: the first problem, as text.
        let validator = compiled.validator.clone();
        let arguments = arguments.clone();
        let first = on_schema_thread(move || {
            validator.iter_errors(&arguments).next().map(|error| {
                (
                    error.instance_path().to_string(),
                    error.masked_with("the value").to_string(),
                    error.instance().to_string(),
                )
            })
        })
        .map_err(|reason| ArgumentsError::SchemaInvalid { reason })?;
        let Some((pointer, message, value)) = first else {
            return Ok(());
        };
        Err(ArgumentsError::Invalid {
            pointer,
            message: bounded(&message, MAX_MESSAGE_CHARS, redact),
            value: bounded(&value, MAX_VALUE_CHARS, redact),
        })
    }

    fn compiled(&self, schema: &Value) -> Arc<Compiled> {
        let key = key_of(schema);
        let mut cache = self
            .compiled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(compiled) = cache.get(&key) {
            return compiled;
        }
        // Bounded first, then compiled on a schema thread (#334). A failure
        // inside callgate is answered, and not kept (finding 8 of the review
        // of #338).
        let compiled = Arc::new(match compile(schema, Formats::Off) {
            Ok(compiled) => Compiled::Valid(compiled),
            Err(CompileError::Schema(reason)) => Compiled::Invalid(reason),
            Err(CompileError::Callgate(reason)) => return Arc::new(Compiled::Invalid(reason)),
        });
        let containers = match compiled.as_ref() {
            Compiled::Valid(valid) => valid.containers,
            Compiled::Invalid(_) => 0,
        };
        cache.insert(key, compiled.clone(), containers);
        compiled
    }
}

/// `text` redacted with `redact`, its control characters escaped, then cut
/// at `max` characters with `…`, the start of a secret at the cut dropped.
fn bounded(text: &str, max: usize, redact: Option<&dyn Redact>) -> String {
    let text = match redact {
        Some(redact) => redact.redact(text),
        None => text.to_owned(),
    };
    let escaped: String = text
        .chars()
        .flat_map(|c| {
            let shown: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            shown
        })
        .collect();
    redact_and_cut_chars(&escaped, max, "…", redact)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn find() -> Map<String, Value> {
        let Value::Object(schema) = json!({
            "type": "object",
            "properties": {
                "name": {"type": "string", "maxLength": 10},
                "count": {"type": "integer"},
                "when": {"type": "string", "format": "date"},
                "tags": {"type": "array", "items": {"type": "string"}}
            },
            "required": ["name"],
            "additionalProperties": false
        }) else {
            unreachable!()
        };
        schema
    }

    fn invalid(arguments: Value) -> (String, String, String) {
        match InputSchemas::new().check(&find(), &arguments) {
            Err(ArgumentsError::Invalid {
                pointer,
                message,
                value,
            }) => (pointer, message, value),
            other => panic!("{arguments}: {other:?}"),
        }
    }

    #[test]
    fn gat_002_arguments_are_checked_against_the_input_schema() {
        let schemas = InputSchemas::new();
        assert_eq!(
            schemas.check(&find(), &json!({"name": "x", "count": 3})),
            Ok(())
        );
        // Formats are not asserted.
        assert_eq!(
            schemas.check(&find(), &json!({"name": "x", "when": "soon"})),
            Ok(())
        );

        let (pointer, message, _) = invalid(json!({}));
        assert_eq!(pointer, "");
        assert!(message.contains("\"name\""), "{message}");
        let (pointer, _, value) = invalid(json!({"name": 5}));
        assert_eq!((pointer.as_str(), value.as_str()), ("/name", "5"));
        let (_, message, _) = invalid(json!({"name": "x", "extra": 1}));
        assert!(message.contains("extra"), "{message}");
        assert_eq!(invalid(json!({"name": "x", "count": 3.5})).0, "/count");
        assert_eq!(invalid(json!({"name": "x", "tags": ["a", 2]})).0, "/tags/1");
    }

    #[test]
    fn gat_002_an_error_quotes_at_most_100_characters_of_the_value() {
        let (pointer, message, value) = invalid(json!({"name": "Q".repeat(500)}));
        assert_eq!(pointer, "/name");
        assert!(
            !message.contains("QQ"),
            "the message holds the value: {message}"
        );
        assert_eq!(value.chars().count(), MAX_VALUE_CHARS);
        assert!(value.ends_with('…'), "{value}");
        let (_, _, value) = invalid(json!({"name": "a\u{1b}[31m\nbcdefghijk"}));
        assert!(!value.chars().any(char::is_control), "{value}");
    }

    #[test]
    fn gat_002_a_schema_that_does_not_compile_fails_every_check() {
        let Value::Object(broken) =
            json!({"type": "object", "properties": {"x": {"type": "not-a-type"}}})
        else {
            unreachable!()
        };
        let schemas = InputSchemas::new();
        for arguments in [json!({}), json!({"x": 1})] {
            assert!(
                matches!(
                    schemas.check(&broken, &arguments),
                    Err(ArgumentsError::SchemaInvalid { .. })
                ),
                "{arguments}"
            );
        }
        // A reference elsewhere is never fetched: it does not compile.
        let Value::Object(remote) = json!({"$ref": "https://example.com/schema.json"}) else {
            unreachable!()
        };
        assert!(matches!(
            schemas.check(&remote, &json!({})),
            Err(ArgumentsError::SchemaInvalid { .. })
        ));
    }

    #[test]
    fn gat_002_a_schema_compiles_once() {
        let schemas = InputSchemas::new();
        for _ in 0..3 {
            assert_eq!(schemas.check(&find(), &json!({"name": "x"})), Ok(()));
        }
        assert_eq!(schemas.compiled.lock().expect("cache").len(), 1);
    }
}
