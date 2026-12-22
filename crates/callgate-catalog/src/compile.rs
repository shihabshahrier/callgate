//! Schema work (#334; R2 and R3 of the review of #338). A tool's schemas
//! are its server's text, and `jsonschema` compiles and validates them by
//! recursion. So all of it, compiling, checking a call's arguments and
//! checking a result, runs on a few long-lived threads with a fixed, large
//! stack ([`SCHEMA_STACK_BYTES`]), never on the caller's (tokio's worker
//! threads have 2 MiB):
//!
//! - a schema is within [`MAX_SCHEMA_CONTAINERS`] before it compiles
//!   ([`check_bounds`]), so compiling nests at most that deep;
//! - a value is validated only when its depth times the schema's container
//!   count is within [`MAX_VALIDATION_COST`], so validating nests at most
//!   that deep;
//! - the stack is at least twice what the deepest schema and value within
//!   those bounds need in a debug build; it is reserved, not committed, so
//!   its size costs nothing until used. Measured in a debug build (the
//!   least stack each needs, at the bound): compiling a chain of `$ref`s
//!   at 4,096 containers needs 95 KiB bare and 21.6 MiB with each hop
//!   inside 30 `allOf` and `unevaluatedProperties: false`, `#` and `/#`
//!   references alike. Checking a call's arguments is the deepest: a ring
//!   of definitions whose every hop is wrapped 58 times in
//!   `{"oneOf": [<next>, false]}`, against arguments 16 deep ending in a
//!   scalar that fails, needs 79.5 MiB at a cost of 63,728, linear at
//!   about 1.3 KiB per unit, so about 82 MiB at the budget (F1 of the
//!   re-review of #338). Checking a result of that shape (`is_valid`)
//!   needs 7.9 MiB; `oneOf` with a second branch that is a schema object
//!   51.1 MiB, `anyOf` 18.6 MiB, and `not`, `allOf` and `if` about 160
//!   bytes per unit. 256 MiB is 3.1 times the deepest;
//! - a job that panics answers that job alone (the thread goes on), and
//!   the failure is never cached: only a schema's own error is.
//!
//! Every pattern compiles with the linear `regex` engine and its size
//! limit, and no reference is ever fetched (the `jsonschema` build has no
//! retrieval). `serve` starts the threads ([`start_schema_threads`]) and
//! does not start without them; anything else starts them on first use.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Sender, channel, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::bounds::{MAX_SCHEMA_CONTAINERS, check_bounds, count_containers, value_depth};
use crate::normalize::MAX_PATTERN_BYTES;

/// The stack of each schema thread: at least twice, and 3.1 times, the
/// deepest work measured within the bounds in a debug build, checking a
/// call's arguments against a ring of `oneOf` wrappers (see the module's
/// docs).
pub const SCHEMA_STACK_BYTES: usize = 256 * 1024 * 1024;

/// Most validation work one value may take: its depth times its schema's
/// containers. It lets a schema of 512 containers check a value 128 deep
/// (R3 of the review of #338 asks for 256), and one at the bound of 4,096
/// a value 16 deep.
pub const MAX_VALIDATION_COST: u64 = 65_536;

/// How many schema threads run.
const SCHEMA_THREADS: usize = 2;

/// Most compiled schemas one cache keeps before it starts again.
pub(crate) const MAX_CACHED: usize = 4096;

/// Most objects and arrays the schemas one cache keeps compiled may hold
/// together before it starts again (ruling on F2b of the re-review of
/// #338). A compiled schema takes 0.3 to 2.2 MiB of memory for each schema
/// at the bound, so this keeps a cache near 150 MiB, where 4,096 schemas at
/// the bound would hold 8 to 10 GB.
pub(crate) const MAX_CACHED_CONTAINERS: usize = 262_144;

/// A cache of schemas by [`key_of`], bounded twice: at most [`MAX_CACHED`]
/// entries, and at most [`MAX_CACHED_CONTAINERS`] objects and arrays in the
/// schemas it keeps compiled (an entry for a schema that does not compile
/// holds no compiled schema, and weighs nothing). An entry that would pass
/// either bound empties the cache first, so it starts again; a schema
/// dropped that way compiles again, to the same verdict, when it is next
/// used.
pub(crate) struct SchemaCache<V> {
    entries: HashMap<[u8; 32], V>,
    containers: usize,
}

impl<V> Default for SchemaCache<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            containers: 0,
        }
    }
}

impl<V: Clone> SchemaCache<V> {
    /// The entry for `key`, if the cache keeps one.
    pub(crate) fn get(&self, key: &[u8; 32]) -> Option<V> {
        self.entries.get(key).cloned()
    }

    /// Keeps `value` for `key`, a compiled schema of `containers` objects
    /// and arrays (0 for one that does not compile), starting again first
    /// when either bound would be passed.
    pub(crate) fn insert(&mut self, key: [u8; 32], value: V, containers: usize) {
        // Two threads compiled the same schema: it is kept, and counted,
        // once, and passes no bound it did not pass already.
        if let Some(kept) = self.entries.get_mut(&key) {
            *kept = value;
            return;
        }
        if self.entries.len() >= MAX_CACHED
            || self.containers.saturating_add(containers) > MAX_CACHED_CONTAINERS
        {
            self.entries.clear();
            self.containers = 0;
        }
        self.entries.insert(key, value);
        self.containers = self.containers.saturating_add(containers);
    }

    /// How many entries it keeps.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// What a job that failed inside callgate answers.
pub(crate) const FAILED: &str = "checking it failed inside callgate";

/// Whether `format` asserts: off for a call's arguments, the draft's
/// default for a result's output schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Formats {
    Off,
    Default,
}

/// A job for a schema thread.
type Job = Box<dyn FnOnce() + Send>;

/// The schema threads' queue.
struct Pool(Mutex<Sender<Job>>);

static POOL: OnceLock<Result<Pool, String>> = OnceLock::new();

/// Starts the schema threads, once: `serve` calls it as it starts, and
/// does not start when it fails.
pub fn start_schema_threads() -> Result<(), String> {
    pool().map(|_| ())
}

fn pool() -> Result<&'static Pool, String> {
    POOL.get_or_init(start).as_ref().map_err(Clone::clone)
}

fn start() -> Result<Pool, String> {
    let (jobs, queue) = channel::<Job>();
    let queue = Arc::new(Mutex::new(queue));
    for n in 0..SCHEMA_THREADS {
        let queue = queue.clone();
        std::thread::Builder::new()
            .name(format!("callgate-schema-{n}"))
            .stack_size(SCHEMA_STACK_BYTES)
            .spawn(move || {
                loop {
                    let next = queue
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .recv();
                    match next {
                        Ok(job) => job(),
                        Err(_) => return,
                    }
                }
            })
            .map_err(|error| {
                format!("callgate could not start the threads that check schemas: {error}")
            })?;
    }
    Ok(Pool(Mutex::new(jobs)))
}

/// `work`'s answer, from a schema thread; an error when it panicked, or
/// the threads cannot run it. The caller waits: the work is what it would
/// do itself, on a stack that fits it.
pub(crate) fn on_schema_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    let pool = pool()?;
    let (answer, answered) = sync_channel(1);
    let job: Job = Box::new(move || {
        let _ = answer.send(catch_unwind(AssertUnwindSafe(work)));
    });
    pool.0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .send(job)
        .map_err(|_| FAILED.to_owned())?;
    match answered.recv() {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) | Err(_) => Err(FAILED.to_owned()),
    }
}

/// A schema compiled, and its container count.
pub(crate) struct Compiled {
    pub(crate) validator: Arc<jsonschema::Validator>,
    pub(crate) containers: usize,
}

/// Why a schema did not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompileError {
    /// The schema's own fault, its bound or the validator's error: kept.
    Schema(String),
    /// callgate's: a schema thread that cannot run it, or a panic. Never
    /// kept, so the next call tries again (finding 8 of the review of
    /// #338).
    Callgate(String),
}

/// Test hooks, by schema key: how many compile jobs ran, and which
/// schemas' next job panics (the architect's ruling on #338: the cache's
/// seams are tested inside the crate).
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Mutex, OnceLock};

    fn compiled() -> &'static Mutex<HashMap<[u8; 32], usize>> {
        static COMPILED: OnceLock<Mutex<HashMap<[u8; 32], usize>>> = OnceLock::new();
        COMPILED.get_or_init(Mutex::default)
    }

    fn panicking() -> &'static Mutex<HashSet<[u8; 32]>> {
        static PANICKING: OnceLock<Mutex<HashSet<[u8; 32]>>> = OnceLock::new();
        PANICKING.get_or_init(Mutex::default)
    }

    /// How many compile jobs ran for the schema of `key`.
    pub(crate) fn compiles(key: &[u8; 32]) -> usize {
        compiled()
            .lock()
            .expect("hook")
            .get(key)
            .copied()
            .unwrap_or(0)
    }

    /// Makes the next compile job of the schema of `key` panic.
    pub(crate) fn panic_next(key: [u8; 32]) {
        panicking().lock().expect("hook").insert(key);
    }

    /// Run by each compile job: counts it, and panics when asked.
    pub(crate) fn job(key: &[u8; 32]) {
        *compiled().lock().expect("hook").entry(*key).or_default() += 1;
        if panicking().lock().expect("hook").remove(key) {
            panic!("a compile job made to fail");
        }
    }
}

/// `schema` compiled on a schema thread, or why it does not compile.
pub(crate) fn compile(schema: &Value, formats: Formats) -> Result<Compiled, CompileError> {
    check_bounds(schema).map_err(|over| CompileError::Schema(over.to_string()))?;
    let containers = count_containers(schema, MAX_SCHEMA_CONTAINERS);
    #[cfg(test)]
    let key = key_of(schema);
    let schema = schema.clone();
    let built = on_schema_thread(move || {
        #[cfg(test)]
        hooks::job(&key);
        let mut options = jsonschema::options().with_pattern_options(
            jsonschema::PatternOptions::regex()
                .size_limit(MAX_PATTERN_BYTES)
                .dfa_size_limit(MAX_PATTERN_BYTES),
        );
        if formats == Formats::Off {
            options = options.should_validate_formats(false);
        }
        options.build(&schema).map_err(|error| error.to_string())
    })
    .map_err(CompileError::Callgate)?;
    let validator = built.map_err(CompileError::Schema)?;
    Ok(Compiled {
        validator: Arc::new(validator),
        containers,
    })
}

/// Whether validating `value` against a schema of `containers` is within
/// [`MAX_VALIDATION_COST`]: `Err` holds the value's depth when it is not.
pub(crate) fn within_cost(value: &Value, containers: usize) -> Result<(), usize> {
    let depth = value_depth(value);
    let cost = u64::try_from(depth.max(1))
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(containers).unwrap_or(u64::MAX));
    if cost > MAX_VALIDATION_COST {
        Err(depth)
    } else {
        Ok(())
    }
}

/// A schema's key in a cache: the SHA-256 of its JSON.
pub(crate) fn key_of(schema: &Value) -> [u8; 32] {
    Sha256::digest(schema.to_string().as_bytes()).into()
}

/// Compiled output schemas by [`key_of`]; `None` for one that does not
/// compile by its own fault.
type Cache = SchemaCache<Option<Arc<Compiled>>>;

/// Output schemas, compiled once each: a result is checked against its
/// tool's output schema on every call (TYP-003), so compiling stays off
/// that path after the first. A failure that is callgate's is not kept.
pub(crate) fn output_validator(schema: &Value) -> Option<Arc<Compiled>> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Cache::default()));
    let key = key_of(schema);
    if let Some(compiled) = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&key)
    {
        return compiled;
    }
    let compiled = match compile(schema, Formats::Default) {
        Ok(compiled) => Some(Arc::new(compiled)),
        Err(CompileError::Schema(_)) => None,
        Err(CompileError::Callgate(_)) => return None,
    };
    let containers = compiled.as_ref().map_or(0, |c| c.containers);
    cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key, compiled.clone(), containers);
    compiled
}

/// Whether `instance` is valid against output schema `schema`: compiled
/// (once), within [`MAX_VALIDATION_COST`], and checked on a schema thread.
/// Anything else vouches for nothing.
pub(crate) fn output_valid(schema: &Value, instance: &Value) -> bool {
    let Some(compiled) = output_validator(schema) else {
        return false;
    };
    if within_cost(instance, compiled.containers).is_err() {
        return false;
    }
    let validator = compiled.validator.clone();
    let instance = instance.clone();
    on_schema_thread(move || validator.is_valid(&instance)).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, json};

    use super::*;

    /// A chain of `$ref`s at the bound, each hop inside `levels` `allOf`,
    /// written with `prefix` (`#`, or `/#`, which the library resolves in
    /// the document too), `unevaluatedProperties: false` at the root.
    fn chain_at_the_bound(levels: usize, prefix: &str) -> Value {
        let per = 2 * levels + 1;
        let n = (MAX_SCHEMA_CONTAINERS - 3) / per;
        let mut defs = Map::new();
        for i in 0..n {
            let mut def = if i + 1 == n {
                json!({"type": "object"})
            } else {
                json!({"$ref": format!("{prefix}/$defs/a{}", i + 1)})
            };
            for _ in 0..levels {
                def = json!({"allOf": [def]});
            }
            defs.insert(format!("a{i}"), def);
        }
        let schema = json!({
            "$defs": defs,
            "$ref": format!("{prefix}/$defs/a0"),
            "unevaluatedProperties": false,
        });
        assert!(count_containers(&schema, usize::MAX) <= MAX_SCHEMA_CONTAINERS);
        schema
    }

    /// R2 of the review of #338: the deepest chains measured at the bound
    /// compile on the schema threads, through plain and `/#` references.
    #[test]
    fn gat_002_a_chain_at_the_bound_compiles_on_the_schema_threads() {
        for (levels, prefix) in [(0, "#"), (1, "#"), (30, "#"), (5, "/#")] {
            let schema = chain_at_the_bound(levels, prefix);
            let compiled = compile(&schema, Formats::Off)
                .unwrap_or_else(|error| panic!("{levels} {prefix}: {error:?}"));
            assert!(compiled.containers <= MAX_SCHEMA_CONTAINERS);
        }
    }

    /// R3: a ring through `properties.c`, each hop inside `oneOf`, the
    /// deepest validation measured, is checked at the budget on the schema
    /// threads; one level more is past it, and not checked.
    #[test]
    fn gat_002_validation_at_the_budget_runs_and_past_it_is_refused() {
        let mut hop = json!({"$ref": "#/$defs/r0"});
        for _ in 0..255 {
            hop = json!({"oneOf": [hop, {"type": "string"}]});
        }
        let schema = json!({
            "$defs": {"r0": {"type": "object", "properties": {"c": hop}}},
            "$ref": "#/$defs/r0",
        });
        let compiled = compile(&schema, Formats::Off).expect("compiles");
        let at = usize::try_from(MAX_VALIDATION_COST).expect("small") / compiled.containers;
        let nested = |depth: usize| {
            let mut value = json!(1);
            for _ in 1..depth {
                value = json!({"c": value});
            }
            json!({"c": value})
        };
        assert_eq!(within_cost(&nested(at), compiled.containers), Ok(()));
        assert_eq!(
            within_cost(&nested(at + 1), compiled.containers),
            Err(at + 1)
        );
        let validator = compiled.validator.clone();
        let value = nested(at);
        on_schema_thread(move || validator.is_valid(&value)).expect("checked");
    }

    /// A schema of its own for one test: the hooks count by schema.
    fn own_schema(test: &str) -> Value {
        json!({"title": test, "type": "object", "properties": {"n": {"type": "integer"}}})
    }

    /// The ruling on #338: an output schema compiles once; a second check
    /// of the same schema compiles nothing.
    #[test]
    fn gat_002_the_output_cache_keeps_a_compiled_schema() {
        let schema = own_schema("the output cache keeps it");
        assert!(output_valid(&schema, &json!({"n": 1})));
        assert!(!output_valid(&schema, &json!({"n": "x"})));
        assert_eq!(hooks::compiles(&key_of(&schema)), 1);
    }

    /// The ruling on #338 (finding 8): a compile job that panics vouches
    /// for nothing and is not kept, so the next check compiles again; the
    /// same holds for an input schema.
    #[test]
    fn gat_002_a_compile_that_panics_is_not_cached() {
        let schema = own_schema("a panic is not kept");
        let key = key_of(&schema);
        hooks::panic_next(key);
        assert!(
            !output_valid(&schema, &json!({"n": 1})),
            "a failed compile vouched"
        );
        assert!(
            output_valid(&schema, &json!({"n": 1})),
            "the failure was kept"
        );
        assert_eq!(hooks::compiles(&key), 2);

        let schema = own_schema("an input schema's panic is not kept");
        let Value::Object(object) = schema.clone() else {
            unreachable!()
        };
        let key = key_of(&schema);
        let schemas = crate::InputSchemas::new();
        hooks::panic_next(key);
        assert!(matches!(
            schemas.check(&object, &json!({"n": 1})),
            Err(crate::ArgumentsError::SchemaInvalid { .. })
        ));
        assert_eq!(schemas.check(&object, &json!({"n": 1})), Ok(()));
        assert_eq!(schemas.check(&object, &json!({"n": 2})), Ok(()));
        assert_eq!(hooks::compiles(&key), 2, "compiled again once, then kept");
    }

    /// Finding 8: a job that panics answers that job, and the threads go on.
    #[test]
    fn gat_002_a_panic_answers_its_job_alone() {
        assert_eq!(
            on_schema_thread(|| -> u8 { panic!("a job that fails") }),
            Err(FAILED.to_owned())
        );
        assert_eq!(on_schema_thread(|| 7), Ok(7));
    }

    /// F1 of the re-review of #338: the deepest work measured within the
    /// bounds is a ring whose hops are each wrapped 58 times in
    /// `{"oneOf": [<next>, false]}`, checked as the arguments check does
    /// (`iter_errors`) against a value 16 deep whose leaf fails: about
    /// 82 MiB of stack at the budget, linear in the cost. At a quarter of the
    /// budget it fits in an eighth of `SCHEMA_STACK_BYTES`, so the whole
    /// budget fits in half of it: R2's "at least twice" (an abort here is a
    /// stack too small for its margin).
    #[test]
    fn gat_002_the_deepest_work_at_a_quarter_of_the_budget_fits_an_eighth_of_the_stack() {
        let hop = |next: usize| {
            let mut hop = json!({"$ref": format!("#/$defs/d{next}")});
            for _ in 0..58 {
                hop = json!({"oneOf": [hop, false]});
            }
            hop
        };
        let each = count_containers(&hop(1), usize::MAX);
        let quarter = usize::try_from(MAX_VALIDATION_COST / 4).expect("cost") / 16;
        let hops = ((quarter - 5) / each).max(1);
        let mut defs = Map::new();
        for i in 0..hops {
            defs.insert(format!("d{i}"), hop(i + 1));
        }
        defs.insert(
            format!("d{hops}"),
            json!({"type": "object", "properties": {"c": {"$ref": "#/$defs/d0"}}}),
        );
        let schema = json!({"type": "object", "$defs": defs, "$ref": "#/$defs/d0"});
        let mut value = json!(1);
        for _ in 0..16 {
            value = json!({"c": value});
        }
        let containers = count_containers(&schema, usize::MAX);
        let cost = u64::try_from(containers * value_depth(&value)).expect("cost");
        assert!(
            cost <= MAX_VALIDATION_COST / 4 && cost > MAX_VALIDATION_COST / 5,
            "{cost}"
        );
        let (first, valid) = std::thread::Builder::new()
            .stack_size(SCHEMA_STACK_BYTES / 8)
            .spawn(move || {
                let validator = jsonschema::options()
                    .should_validate_formats(false)
                    .build(&schema)
                    .expect("compiles");
                let first = validator.iter_errors(&value).next().map(|e| e.to_string());
                (first, validator.is_valid(&value))
            })
            .expect("spawn")
            .join()
            .expect("the check on an eighth of the stack");
        assert!(
            first.is_some() && !valid,
            "the leaf did not fail: {first:?}"
        );
    }

    /// `n` distinct schemas of 4,001 containers each, which `{}` fails.
    fn sized(what: &str, n: usize) -> Vec<Value> {
        (0..n)
            .map(|i| {
                let properties: Map<String, Value> =
                    (0..3998).map(|p| (format!("p{p}"), json!({}))).collect();
                json!({"title": format!("{what} {i}"), "type": "object",
                       "properties": properties, "required": ["p0"]})
            })
            .collect()
    }

    #[test]
    fn gat_002_a_schema_cache_counts_each_schema_once_and_failures_as_nothing() {
        // F2b of the re-review of #338: the sum is of the schemas the cache
        // keeps compiled. The same key kept twice (two threads compiled it)
        // counts once, and an entry for a schema that does not compile
        // holds nothing compiled.
        let mut cache: SchemaCache<u8> = SchemaCache::default();
        let per = MAX_CACHED_CONTAINERS / 4;
        for key in 0..4u8 {
            cache.insert([key; 32], 0, per);
        }
        // Full to the sum: one schema kept again neither empties it nor
        // counts twice.
        cache.insert([0; 32], 1, per);
        assert_eq!(cache.len(), 4, "kept again, it started again");
        assert_eq!(cache.get(&[0; 32]), Some(1), "the later value is kept");
        assert_eq!(cache.get(&[3; 32]), Some(0));
        // At the sum exactly: an entry that weighs nothing still fits, so
        // nothing was counted twice.
        for key in 4..=200u8 {
            cache.insert([key; 32], 0, 0);
        }
        assert_eq!(
            cache.len(),
            201,
            "counted twice, or a failure weighed something"
        );
        cache.insert([201; 32], 0, 1);
        assert_eq!(cache.len(), 1, "it did not start again past the sum");
        assert_eq!(cache.get(&[201; 32]), Some(0));
        assert_eq!(cache.get(&[0; 32]), None);
        let mut cache: SchemaCache<u8> = SchemaCache::default();
        for key in 0..MAX_CACHED {
            let key = u16::try_from(key).expect("fits").to_be_bytes();
            let mut full = [0u8; 32];
            full[..2].copy_from_slice(&key);
            cache.insert(full, 0, 0);
        }
        assert_eq!(cache.len(), MAX_CACHED);
        cache.insert([0xff; 32], 0, 0);
        assert_eq!(cache.len(), 1, "it did not start again past the entries");
    }

    /// F2b of the re-review of #338 (ruled): each schema cache is bounded by
    /// the sum of its entries' containers, at most 262,144, starting again
    /// past it, as well as by entries. 70 schemas of 4,001 containers
    /// (280,070) pass the sum, so the first is dropped and compiles again,
    /// with the same verdict; the last, added after the cache started
    /// again, is kept. On the output path and the input path.
    #[test]
    fn gat_002_a_schema_cache_holds_at_most_262144_containers() {
        let schemas = sized("the output cache's sum", 70);
        assert_eq!(count_containers(&schemas[0], usize::MAX), 4001);
        for schema in &schemas {
            assert!(!output_valid(schema, &json!({})));
        }
        assert!(!output_valid(&schemas[0], &json!({})), "the same verdict");
        assert_eq!(
            hooks::compiles(&key_of(&schemas[0])),
            2,
            "the output cache kept a schema past 262,144 containers"
        );
        assert!(!output_valid(&schemas[69], &json!({})));
        assert_eq!(
            hooks::compiles(&key_of(&schemas[69])),
            1,
            "the last was dropped"
        );

        let schemas = sized("the input cache's sum", 70);
        let checker = crate::InputSchemas::new();
        let check = |schema: &Value| {
            let Value::Object(object) = schema.clone() else {
                unreachable!()
            };
            checker.check(&object, &json!({}))
        };
        for schema in &schemas {
            assert!(matches!(
                check(schema),
                Err(crate::ArgumentsError::Invalid { .. })
            ));
        }
        assert!(matches!(
            check(&schemas[0]),
            Err(crate::ArgumentsError::Invalid { .. })
        ));
        assert_eq!(
            hooks::compiles(&key_of(&schemas[0])),
            2,
            "the input cache kept a schema past 262,144 containers"
        );
        assert!(matches!(
            check(&schemas[69]),
            Err(crate::ArgumentsError::Invalid { .. })
        ));
        assert_eq!(
            hooks::compiles(&key_of(&schemas[69])),
            1,
            "the last was dropped"
        );
    }
}
