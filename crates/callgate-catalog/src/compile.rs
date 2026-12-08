//! Compiling a server's schema (#334, ruling 2 on #334). A tool's schemas
//! are its server's text: each is checked against its structural bounds
//! first ([`check_bounds`]), then compiled on a thread of its own with a
//! fixed stack of [`COMPILE_STACK_BYTES`], never on the caller's (tokio's
//! worker threads have 2 MiB), so the margin above the bounds does not
//! depend on the build profile or the runtime. Every pattern compiles with
//! the linear `regex` engine and its size limit, and no reference is ever
//! fetched (the `jsonschema` build has no retrieval).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::bounds::check_bounds;
use crate::normalize::MAX_PATTERN_BYTES;

/// The stack a schema compiles on.
pub const COMPILE_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Most compiled schemas one cache keeps before it starts again.
pub(crate) const MAX_CACHED: usize = 4096;

/// Whether `format` asserts: off for a call's arguments, the draft's
/// default for a result's output schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Formats {
    Off,
    Default,
}

/// `schema` compiled, or why it does not compile: a bound it passes, or
/// the validator's own error.
pub(crate) fn compile(schema: &Value, formats: Formats) -> Result<jsonschema::Validator, String> {
    check_bounds(schema).map_err(|over| over.to_string())?;
    let schema = schema.clone();
    let compiler = std::thread::Builder::new()
        .name("callgate-schema".to_owned())
        .stack_size(COMPILE_STACK_BYTES)
        .spawn(move || {
            let mut options = jsonschema::options().with_pattern_options(
                jsonschema::PatternOptions::regex().size_limit(MAX_PATTERN_BYTES),
            );
            if formats == Formats::Off {
                options = options.should_validate_formats(false);
            }
            options.build(&schema).map_err(|error| error.to_string())
        })
        .map_err(|error| {
            format!("callgate could not start the thread that compiles schemas: {error}")
        })?;
    compiler
        .join()
        .unwrap_or_else(|_| Err("compiling it failed inside callgate".to_owned()))
}

/// A schema's key in a cache: the SHA-256 of its JSON.
pub(crate) fn key_of(schema: &Value) -> [u8; 32] {
    Sha256::digest(schema.to_string().as_bytes()).into()
}

/// Compiled output schemas by [`key_of`]; `None` for one that does not
/// compile.
type Compiled = HashMap<[u8; 32], Option<Arc<jsonschema::Validator>>>;

/// Output schemas, compiled once each: a result is checked against its
/// tool's output schema on every call (TYP-003), so compiling stays off
/// that path after the first.
pub(crate) fn output_validator(schema: &Value) -> Option<Arc<jsonschema::Validator>> {
    static CACHE: OnceLock<Mutex<Compiled>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = key_of(schema);
    if let Some(compiled) = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&key)
    {
        return compiled.clone();
    }
    let compiled = compile(schema, Formats::Default).ok().map(Arc::new);
    let mut cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if cache.len() >= MAX_CACHED {
        cache.clear();
    }
    cache.insert(key, compiled.clone());
    compiled
}
