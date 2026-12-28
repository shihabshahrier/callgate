//! How the host has a server's schema compiled and a value checked against
//! it (#347, ADR-019): never in its own process. A [`SchemaCheck`] does
//! the work elsewhere: in `serve`, a pool of confined schema workers
//! (`callgate_exec::SchemaPool`). The catalog keeps what is cheap and its
//! own: the bounds checked before anything is sent ([`check_bounds`](crate::check_bounds)),
//! the validation budget ([`MAX_VALIDATION_COST`]), the schema's key
//! ([`schema_hash`]), and what a refusal says.
//!
//! What a schema worker answers is untrusted (it read a hostile schema):
//! its messages and reasons are redacted, escaped and cut before anyone
//! sees them, and a pointer is only used to read the caller's own value.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;
use sha2::{Digest, Sha256};

pub use callgate_proto::schema::{
    CheckFuture, CheckPath, Failure, Problem, SchemaCheck, SchemaOutcome,
};

use crate::bounds::value_depth;

/// Most validation work one value may take: its depth times its schema's
/// containers. It lets a schema of 512 containers check a value 128 deep
/// (R3 of the review of #338 asks for 256), and one at the bound of 4,096
/// a value 16 deep. A value past it is refused (arguments) or not vouched
/// for (a result) before anything is sent: a refusal with a reason is
/// better than a worker killed at its limit.
pub const MAX_VALIDATION_COST: u64 = 65_536;

/// Most refused schemas one cache remembers before it starts again.
const MAX_REFUSED: usize = 4096;

/// A schema's key: the SHA-256 of its JSON text, in lowercase hex.
pub fn schema_hash(schema: &Value) -> String {
    let digest: [u8; 32] = Sha256::digest(schema.to_string().as_bytes()).into();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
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

/// Schemas refused for their own fault or for a limit, by [`schema_hash`],
/// so a broken or hostile schema is not sent again on every call. Bounded:
/// past [`MAX_REFUSED`] it starts again. A failure that is not the
/// schema's (a worker killed from outside) is never kept.
#[derive(Debug, Default)]
pub(crate) struct Refusals(Mutex<HashMap<String, String>>);

impl Refusals {
    /// Why the schema of `hash` was refused, if it was.
    pub(crate) fn get(&self, hash: &str) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(hash)
            .cloned()
    }

    /// Remembers that the schema of `hash` is refused, and why.
    pub(crate) fn insert(&self, hash: String, reason: String) {
        let mut kept = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if kept.len() >= MAX_REFUSED && !kept.contains_key(&hash) {
            kept.clear();
        }
        kept.insert(hash, reason);
    }
}
