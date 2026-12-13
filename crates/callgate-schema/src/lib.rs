//! The schema worker (#347, ADR-019): `serve` never runs the schema
//! library on a server's schema in its own process. A schema worker is a
//! child, confined as a script's worker is (no files, no network, an empty
//! environment, no secret), that compiles a tool's JSON Schema and checks a
//! call's arguments or a result against it. Whatever the library does with
//! a hostile schema or value (overflow its stack, loop, allocate, panic,
//! abort) happens to a process that holds nothing, which the host kills
//! past its limits and replaces.
//!
//! [`Schemas`] is the work itself, in process: the worker runs it on what
//! the host sends, and the crate's tests run it directly. [`worker`] is the
//! child's loop around it.

use std::collections::HashMap;
use std::sync::Arc;

use callgate_proto::schema::{CheckPath, Problem, SchemaAnswer, cut_schema_text};
use serde_json::Value;

pub mod worker;

/// Largest compiled `pattern` regex a schema may use.
pub const MAX_PATTERN_BYTES: usize = 1024 * 1024;

/// Most compiled schemas one worker keeps before it starts again.
pub const MAX_CACHED: usize = 4096;

/// Most objects and arrays the schemas one worker keeps compiled may hold
/// together before it starts again: a compiled schema takes 0.3 to 2.2 MiB
/// for each schema at the host's bound of 4,096 containers, so this keeps
/// the cache near 150 MiB, inside the worker's 512 MiB.
pub const MAX_CACHED_CONTAINERS: usize = 262_144;

/// One compiled schema.
struct Kept {
    validator: Arc<jsonschema::Validator>,
}

/// The schemas one worker has compiled, by the hash the host gave each,
/// bounded in entries and in containers: past either it starts again, and
/// a schema dropped that way is compiled again on the host's next
/// `compile`, to the same verdict.
#[derive(Default)]
pub struct Schemas {
    kept: HashMap<String, Kept>,
    containers: usize,
}

impl Schemas {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Answers one request.
    pub fn answer(&mut self, request: callgate_proto::schema::SchemaRequest) -> SchemaAnswer {
        use callgate_proto::schema::SchemaRequest;
        match request {
            SchemaRequest::Compile {
                id,
                hash,
                schema,
                formats,
            } => match self.compile(&hash, &schema, formats) {
                Ok(()) => SchemaAnswer::Compiled { id },
                Err(reason) => SchemaAnswer::Refused {
                    id,
                    reason: cut_schema_text(&reason),
                },
            },
            SchemaRequest::Check {
                id,
                hash,
                value,
                path,
            } => match self.check(&hash, &value, path) {
                Checked::Valid => SchemaAnswer::Valid { id },
                Checked::Invalid(problem) => SchemaAnswer::Invalid { id, problem },
                Checked::Unknown => SchemaAnswer::Unknown { id, hash },
            },
        }
    }

    /// Compiles `schema` (JSON text) and keeps it under `hash`: `Err` holds
    /// the library's reason when the schema does not compile, its own fault.
    /// `formats` decides whether `format` asserts (a result's output schema)
    /// or not (a call's arguments).
    pub fn compile(&mut self, hash: &str, schema: &str, formats: bool) -> Result<(), String> {
        let schema: Value = serde_json::from_str(schema)
            .map_err(|error| format!("the schema is not JSON: {error}"))?;
        let mut options = jsonschema::options().with_pattern_options(
            jsonschema::PatternOptions::regex().size_limit(MAX_PATTERN_BYTES),
        );
        if !formats {
            options = options.should_validate_formats(false);
        }
        let validator = options.build(&schema).map_err(|error| error.to_string())?;
        let containers = containers(&schema);
        if self.kept.len() >= MAX_CACHED
            || self.containers.saturating_add(containers) > MAX_CACHED_CONTAINERS
        {
            self.kept.clear();
            self.containers = 0;
        }
        if self
            .kept
            .insert(
                hash.to_owned(),
                Kept {
                    validator: Arc::new(validator),
                },
            )
            .is_none()
        {
            self.containers = self.containers.saturating_add(containers);
        }
        Ok(())
    }

    /// Checks `value` (JSON text) against the schema kept under `hash`, for
    /// `path`: on the arguments path the first problem, where it is and the
    /// library's message with the value masked; on the result path whether
    /// it is valid, nothing more.
    pub fn check(&self, hash: &str, value: &str, path: CheckPath) -> Checked {
        let Some(kept) = self.kept.get(hash) else {
            return Checked::Unknown;
        };
        let value: Value = match serde_json::from_str(value) {
            Ok(value) => value,
            Err(error) => {
                return Checked::Invalid(Some(Problem {
                    pointer: String::new(),
                    message: cut_schema_text(&format!("the value is not JSON: {error}")),
                }));
            }
        };
        match path {
            CheckPath::Arguments => match kept.validator.iter_errors(&value).next() {
                None => Checked::Valid,
                Some(error) => Checked::Invalid(Some(Problem {
                    pointer: cut_schema_text(&error.instance_path().to_string()),
                    message: cut_schema_text(&error.masked_with("the value").to_string()),
                })),
            },
            CheckPath::Result => {
                if kept.validator.is_valid(&value) {
                    Checked::Valid
                } else {
                    Checked::Invalid(None)
                }
            }
        }
    }

    /// How many schemas it keeps.
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    /// Whether it keeps none.
    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }
}

/// A check's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// The value is valid.
    Valid,
    /// It is not: the first problem on the arguments path, `None` on the
    /// result path.
    Invalid(Option<Problem>),
    /// No schema is kept under that hash.
    Unknown,
}

/// The objects and arrays in `value`, itself included, counted without
/// recursion.
fn containers(value: &Value) -> usize {
    let mut count = 0;
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(map) => {
                count += 1;
                pending.extend(map.values());
            }
            Value::Array(items) => {
                count += 1;
                pending.extend(items);
            }
            _ => {}
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use callgate_proto::schema::SchemaRequest;
    use serde_json::json;

    use super::*;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn schemas_with(schema: &Value, formats: bool) -> Schemas {
        let mut schemas = Schemas::new();
        schemas
            .compile(HASH, &schema.to_string(), formats)
            .expect("compiles");
        schemas
    }

    #[test]
    fn gat_002_a_check_answers_the_first_problem_on_the_arguments_path() {
        let schemas = schemas_with(
            &json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}),
            false,
        );
        assert_eq!(
            schemas.check(HASH, r#"{"n":1}"#, CheckPath::Arguments),
            Checked::Valid
        );
        let Checked::Invalid(Some(problem)) =
            schemas.check(HASH, r#"{"n":"x"}"#, CheckPath::Arguments)
        else {
            panic!("not invalid with a problem");
        };
        assert_eq!(problem.pointer, "/n");
        assert!(problem.message.contains("the value"), "{}", problem.message);
        assert!(
            !problem.message.contains("\"x\""),
            "the value was not masked"
        );
        assert_eq!(
            schemas.check(HASH, r#"{"n":"x"}"#, CheckPath::Result),
            Checked::Invalid(None)
        );
    }

    #[test]
    fn gat_002_a_schema_not_kept_is_unknown_and_one_that_does_not_compile_is_refused() {
        let mut schemas = Schemas::new();
        assert_eq!(
            schemas.check(HASH, "{}", CheckPath::Arguments),
            Checked::Unknown
        );
        let refused = schemas.answer(SchemaRequest::Compile {
            id: 7,
            hash: HASH.into(),
            schema: r#"{"type":"not-a-type"}"#.into(),
            formats: false,
        });
        assert!(
            matches!(refused, SchemaAnswer::Refused { id: 7, .. }),
            "{refused:?}"
        );
        assert!(schemas.is_empty());
        let answer = schemas.answer(SchemaRequest::Check {
            id: 8,
            hash: HASH.into(),
            value: "{}".into(),
            path: CheckPath::Arguments,
        });
        assert_eq!(
            answer,
            SchemaAnswer::Unknown {
                id: 8,
                hash: HASH.into()
            }
        );
    }

    /// `formats` keeps the draft's default (draft-07 asserts `format`;
    /// 2020-12 only annotates), and off never asserts: as the host had it.
    #[test]
    fn gat_002_formats_assert_only_when_asked() {
        let schema = json!({"$schema": "http://json-schema.org/draft-07/schema#",
                            "type": "string", "format": "email"});
        let off = schemas_with(&schema, false);
        let on = schemas_with(&schema, true);
        assert_eq!(off.check(HASH, r#""x""#, CheckPath::Result), Checked::Valid);
        assert_eq!(
            on.check(HASH, r#""x""#, CheckPath::Result),
            Checked::Invalid(None)
        );
    }

    #[test]
    fn gat_002_the_cache_starts_again_past_its_bound() {
        let mut schemas = Schemas::new();
        for n in 0..MAX_CACHED {
            schemas
                .compile(&format!("{n:064x}"), r#"{"type":"object"}"#, false)
                .expect("compiles");
        }
        assert_eq!(schemas.len(), MAX_CACHED);
        schemas
            .compile(HASH, r#"{"type":"object"}"#, false)
            .expect("compiles");
        assert_eq!(schemas.len(), 1);
    }
}
