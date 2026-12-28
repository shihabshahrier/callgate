//! The schema worker (#347, ADR-019): `serve` never runs the schema
//! library on a server's schema in its own process. A schema worker is a
//! child, confined as a script's worker is (no files, no network, an empty
//! environment, no secret), that compiles a tool's JSON Schema and checks a
//! call's arguments or a result against it. Whatever the library does with
//! a hostile schema or value (overflow its stack, loop, allocate, panic,
//! abort) happens to a process that holds no key, no credential, no file
//! and no network, only the schemas and the values it was sent (the
//! arguments and results it checks), which the host kills past its limits
//! and replaces.
//!
//! [`Schemas`] is the work itself, in process: the worker runs it on what
//! the host sends, and the crate's tests run it directly. [`worker`] is the
//! child's loop around it.

use std::collections::HashMap;
use std::sync::Arc;

use callgate_proto::schema::{
    CheckFuture, CheckPath, Failure, Problem, SchemaAnswer, SchemaCheck, SchemaOutcome,
    cut_schema_text,
};
use serde_json::Value;

pub mod held;
pub mod worker;

/// This crate's tests count what they hold, as the worker does, so the
/// cache's bound is tested as it runs ([`held`]).
#[cfg(test)]
#[global_allocator]
static COUNTED: held::Counted = held::Counted;

/// Largest compiled `pattern` regex a schema may use (input or output),
/// and the most its lazy DFA may cache: 256 KiB (#340, the architect's
/// ruling of 05:06, point 3). Every realistic pattern measured compiles at
/// half that; 256 of the largest that fit compile in about 0.3 s and
/// 125 MiB.
pub const MAX_PATTERN_BYTES: usize = 256 * 1024;

/// Most compiled schemas one worker keeps before it starts again.
pub const MAX_CACHED: usize = 4096;

/// Most bytes the schemas one worker keeps may hold before it starts again
/// (point 14 of #347; F3 of the review of #372): half of the worker's 512
/// MiB, so a compile or a check always has at least the other half. It is
/// measured, not estimated: what the worker holds past what it held when it
/// started ([`held`]), which counts the schemas' strings and the regex
/// caches their checks have grown, and is read before each compile.
pub const MAX_CACHED_BYTES: usize = 256 * 1024 * 1024;

/// One compiled schema.
struct Kept {
    validator: Arc<jsonschema::Validator>,
}

/// The schemas one worker has compiled, by the hash the host gave each,
/// bounded in entries ([`MAX_CACHED`]) and in bytes held
/// ([`MAX_CACHED_BYTES`]): past either it starts again before the next
/// compile, and a schema dropped that way is compiled again on the host's
/// next `compile`, to the same verdict.
pub struct Schemas {
    /// By hash and whether `format` asserts (F1 of the review of #372).
    kept: HashMap<(String, bool), Kept>,
    /// What the process held when the set was made.
    baseline: usize,
    /// Most bytes held past `baseline` before it starts again.
    cache_bytes: usize,
    /// Whether it is still past `cache_bytes` after it started again:
    /// something the cache does not own holds it, so each compile's answer
    /// says it is spent, and the host retires the worker (A2 of the
    /// architect's note on #372; item 1 of the re-check).
    spent: bool,
}

impl Default for Schemas {
    fn default() -> Self {
        Self::with_cache_bytes(MAX_CACHED_BYTES)
    }
}

impl Schemas {
    /// An empty set, bounded at [`MAX_CACHED_BYTES`].
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty set that starts again once the process holds more than
    /// `cache_bytes` past what it holds now ([`held`]; unbounded where
    /// the counting allocator is not installed).
    pub fn with_cache_bytes(cache_bytes: usize) -> Self {
        Self {
            kept: HashMap::new(),
            baseline: held::held(),
            cache_bytes,
            spent: false,
        }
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
            } => {
                let compiled = self.compile(&hash, &schema, formats);
                // Spent by this compile, or an earlier one: the host retires
                // it (item 1 of the architect's re-check on #372).
                let spent = self.spent;
                match compiled {
                    Ok(()) => SchemaAnswer::Compiled { id, spent },
                    Err(reason) => SchemaAnswer::Refused {
                        id,
                        reason: cut_schema_text(&reason),
                        spent,
                    },
                }
            }
            SchemaRequest::Check {
                id,
                hash,
                formats,
                value,
                path,
            } => match self.check(&hash, formats, &value, path) {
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
        // Before anything is built: what the kept schemas, and the caches
        // their checks have grown, hold now.
        if self.kept.len() >= MAX_CACHED
            || held::held().saturating_sub(self.baseline) > self.cache_bytes
        {
            self.kept.clear();
            // Still past the bound with nothing kept: a leak, or a cache that
            // outlives its validator, would make every later compile clear
            // the cache. The answer says the worker is spent, and the host
            // retires it (A2).
            if held::held().saturating_sub(self.baseline) > self.cache_bytes {
                self.spent = true;
            }
        }
        let schema = parse(schema).map_err(|error| format!("the schema is not JSON: {error}"))?;
        let mut options = jsonschema::options().with_pattern_options(
            jsonschema::PatternOptions::regex()
                .size_limit(MAX_PATTERN_BYTES)
                .dfa_size_limit(MAX_PATTERN_BYTES),
        );
        if !formats {
            options = options.should_validate_formats(false);
        }
        let validator = options.build(&schema).map_err(|error| error.to_string())?;
        self.kept.insert(
            (hash.to_owned(), formats),
            Kept {
                validator: Arc::new(validator),
            },
        );
        Ok(())
    }

    /// Checks `value` (JSON text) against the schema kept under `hash`, for
    /// `path`: on the arguments path the first problem, where it is and the
    /// library's message with the value masked; on the result path whether
    /// it is valid, nothing more.
    pub fn check(&self, hash: &str, formats: bool, value: &str, path: CheckPath) -> Checked {
        let Some(kept) = self.kept.get(&(hash.to_owned(), formats)) else {
            return Checked::Unknown;
        };
        let value = match parse(value) {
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

    /// Whether the worker is spent (A2): it was still past its cache's
    /// bound after starting the cache again. Each compile's answer says so,
    /// and the host retires it.
    pub fn spent(&self) -> bool {
        self.spent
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

/// [`Schemas`] behind the host's [`SchemaCheck`], in this process: for
/// tests, fuzzing and the differential test of criterion 9 on #347, never
/// for a server's schema in `serve` (whose checks go to a schema worker).
/// It answers as a worker would: `unknown` is followed by a compile and the
/// check again.
#[derive(Debug, Default)]
pub struct InProcess(std::sync::Mutex<Schemas>);

impl std::fmt::Debug for Schemas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Schemas")
            .field("kept", &self.kept.len())
            .finish()
    }
}

impl InProcess {
    /// An empty one.
    pub fn new() -> Self {
        Self::default()
    }

    /// What a check finds, at once, worked on a thread with the worker's
    /// stack ([`worker::STACK_BYTES`]), as the worker would: the library
    /// recurses.
    pub fn outcome(
        &self,
        hash: &str,
        schema: &str,
        formats: bool,
        value: &str,
        path: CheckPath,
    ) -> SchemaOutcome {
        let failed = |what: String| SchemaOutcome::CheckFailed(Failure { limit: false, what });
        std::thread::scope(|scope| {
            match std::thread::Builder::new()
                .stack_size(usize::try_from(worker::STACK_BYTES).unwrap_or(usize::MAX))
                .spawn_scoped(scope, || {
                    self.outcome_here(hash, schema, formats, value, path)
                }) {
                Ok(thread) => thread
                    .join()
                    .unwrap_or_else(|_| failed("the check panicked".into())),
                Err(error) => failed(format!("no thread to check on: {error}")),
            }
        })
    }

    /// [`outcome`](Self::outcome), on this thread.
    fn outcome_here(
        &self,
        hash: &str,
        schema: &str,
        formats: bool,
        value: &str,
        path: CheckPath,
    ) -> SchemaOutcome {
        let mut schemas = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut checked = schemas.check(hash, formats, value, path);
        if checked == Checked::Unknown {
            if let Err(reason) = schemas.compile(hash, schema, formats) {
                return SchemaOutcome::Refused(cut_schema_text(&reason));
            }
            checked = schemas.check(hash, formats, value, path);
        }
        match checked {
            Checked::Valid => SchemaOutcome::Valid,
            Checked::Invalid(problem) => SchemaOutcome::Invalid(problem),
            Checked::Unknown => SchemaOutcome::CheckFailed(Failure {
                limit: false,
                what: "the schema was not kept".into(),
            }),
        }
    }
}

impl SchemaCheck for InProcess {
    fn check<'a>(
        &'a self,
        hash: &'a str,
        schema: &'a str,
        formats: bool,
        value: &'a str,
        path: CheckPath,
    ) -> CheckFuture<'a> {
        let outcome = self.outcome(hash, schema, formats, value, path);
        Box::pin(std::future::ready(outcome))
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

/// `text` as JSON, as deep as it nests: the host bounds the depth of what
/// it sends (a schema by its containers, a value by the validation budget,
/// at most 65,536 levels), and the worker's stack holds it (R3 of the
/// review of #338 checks a value 128 deep, past serde_json's default).
fn parse(text: &str) -> serde_json::Result<Value> {
    let mut parser = serde_json::Deserializer::from_str(text);
    parser.disable_recursion_limit();
    let value = serde::Deserialize::deserialize(&mut parser)?;
    parser.end()?;
    Ok(value)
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
            schemas.check(HASH, false, r#"{"n":1}"#, CheckPath::Arguments),
            Checked::Valid
        );
        let Checked::Invalid(Some(problem)) =
            schemas.check(HASH, false, r#"{"n":"x"}"#, CheckPath::Arguments)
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
            schemas.check(HASH, false, r#"{"n":"x"}"#, CheckPath::Result),
            Checked::Invalid(None)
        );
    }

    #[test]
    fn gat_002_a_schema_not_kept_is_unknown_and_one_that_does_not_compile_is_refused() {
        let mut schemas = Schemas::new();
        assert_eq!(
            schemas.check(HASH, false, "{}", CheckPath::Arguments),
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
            formats: false,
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
        assert_eq!(
            off.check(HASH, false, r#""x""#, CheckPath::Result),
            Checked::Valid
        );
        assert_eq!(
            on.check(HASH, true, r#""x""#, CheckPath::Result),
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

/// Point 14 of #347 (F3 of the review of #372): the cache is bounded in
/// bytes held, measured by the counting allocator these tests run with.
#[cfg(test)]
mod cache_tests {
    use serde_json::json;

    use super::*;

    /// A schema whose `enum` of 20,000 short strings holds about 2 MiB
    /// compiled, in two containers.
    fn large(n: usize) -> String {
        let items: Vec<String> = (0..20_000).map(|i| format!("s{n}-{i:05}")).collect();
        json!({"enum": items}).to_string()
    }

    fn hash(n: usize) -> String {
        format!("{n:064x}")
    }

    fn verdicts(schemas: &Schemas, n: usize) -> (Checked, Checked) {
        let good = json!(format!("s{n}-00001")).to_string();
        (
            schemas.check(&hash(n), false, &good, CheckPath::Result),
            schemas.check(&hash(n), false, r#""other""#, CheckPath::Result),
        )
    }

    #[test]
    fn gat_002_the_cache_starts_again_past_its_bytes_and_a_dropped_schema_compiles_again() {
        let mut schemas = Schemas::with_cache_bytes(8 << 20);
        schemas
            .compile(&hash(0), &large(0), false)
            .expect("compiles");
        let first = verdicts(&schemas, 0);
        assert_eq!(first, (Checked::Valid, Checked::Invalid(None)));
        let mut most = schemas.len();
        let mut dropped = false;
        for n in 1..12 {
            let before = schemas.len();
            schemas
                .compile(&hash(n), &large(n), false)
                .expect("compiles");
            dropped |= schemas.len() <= before;
            most = most.max(schemas.len());
        }
        assert!(dropped, "never started again: {} kept", schemas.len());
        assert!(most < 12, "kept {most} schemas of about 2 MiB under 8 MiB");
        // The first was dropped: it is compiled again, to the same verdicts.
        assert_eq!(
            schemas.check(&hash(0), false, r#""other""#, CheckPath::Result),
            Checked::Unknown
        );
        schemas
            .compile(&hash(0), &large(0), false)
            .expect("compiles");
        assert_eq!(verdicts(&schemas, 0), first);
    }

    /// A2 of the architect's note on #372: a worker still past its cache's
    /// bound once it has started the cache again holds memory the cache
    /// does not own, so it is spent. Under the bound it is not.
    #[test]
    fn gat_002_a_worker_still_past_its_bound_after_a_clear_is_spent() {
        let mut schemas = Schemas::with_cache_bytes(4 << 20);
        schemas
            .compile(&hash(1), &large(1), false)
            .expect("compiles");
        assert!(!schemas.spent());
        // Held outside the cache, past the bound.
        let leak = vec![1u8; 8 << 20];
        schemas
            .compile(&hash(2), &large(2), false)
            .expect("compiles");
        assert!(schemas.spent(), "past the bound with nothing kept");
        drop(leak);
    }

    /// Item 1 of the architect's re-check on #372: the compile that leaves
    /// a worker spent says so in its answer, `compiled` or `refused`, and
    /// so does every compile after it; a compile under the bound does not.
    #[test]
    fn gat_002_a_spent_workers_compile_answers_say_so() {
        use callgate_proto::schema::SchemaRequest;
        let compile = |id: u64, schema: &str| SchemaRequest::Compile {
            id,
            hash: hash(usize::try_from(id).expect("small")),
            schema: schema.to_owned(),
            formats: false,
        };
        let mut under = Schemas::with_cache_bytes(MAX_CACHED_BYTES);
        assert_eq!(
            under.answer(compile(1, r#"{"type":"string"}"#)),
            SchemaAnswer::Compiled {
                id: 1,
                spent: false
            }
        );
        let mut past = Schemas::with_cache_bytes(4 << 20);
        // Held outside the cache, past the bound.
        let leak = vec![1u8; 8 << 20];
        assert_eq!(
            past.answer(compile(2, r#"{"type":"string"}"#)),
            SchemaAnswer::Compiled { id: 2, spent: true }
        );
        let refused = past.answer(compile(3, r#"{"type":"not-a-type"}"#));
        assert!(
            matches!(
                refused,
                SchemaAnswer::Refused {
                    id: 3,
                    spent: true,
                    ..
                }
            ),
            "{refused:?}"
        );
        drop(leak);
    }
}
