//! The policy in force: what one decision is made under (GAT-009; gate.md,
//! "Reload").
//!
//! One value holds everything a decision reads that the operator's files
//! say: the rules and budgets, the `[[label]]` entries with `[label_kinds]`,
//! the servers whose annotations are trusted, and the protected paths. A
//! decision takes one value and reads all of it from that value, so it is
//! never decided by the rules of one policy and the labels of another, and
//! its `policy_hash` is that value's. The gate keeps no value of its own:
//! each decision is given one. `serve` swaps the value it gives on a reload,
//! outside any evaluation, so the gate still reads no clock and no file.

use std::collections::BTreeSet;
use std::sync::Arc;

use callgate_policy::Policy;
use callgate_policy::labels::Labels;

use crate::{Digest32, PolicyHash, ProtectedPaths};

/// The policy in force: the rules and budgets, the labels with their kinds,
/// the trusted servers and the protected paths, and the hash of all of them
/// but the protected paths.
#[derive(Debug, Clone)]
pub struct InForce {
    policy: Policy,
    labels: Labels,
    trusted: BTreeSet<String>,
    protected: Arc<ProtectedPaths>,
    hash: PolicyHash,
    generation: u64,
}

impl InForce {
    /// The value of `policy`, `labels` (with their `[label_kinds]`) and the
    /// servers whose annotations are `trusted`, protecting no path, of
    /// generation 0.
    ///
    /// Its hash covers everything the value decides with (Q3 of the ruling
    /// on #697): the policy's canonical text, the labels' and the trusted
    /// servers. A value with no label entry, no declared kind and no
    /// trusted server hashes as its policy alone did before labels were
    /// covered, so those hashes stay as they were recorded.
    pub fn new(policy: Policy, labels: Labels, trusted: BTreeSet<String>) -> InForce {
        let text = match labels.canonical() {
            None if trusted.is_empty() => policy.canonical(),
            labelled => serde_json::json!({
                "policy": policy.canonical_json(),
                "labels": labelled,
                "trusted": trusted,
            })
            .to_string(),
        };
        InForce {
            hash: PolicyHash(Digest32::of(text.as_bytes())),
            policy,
            labels,
            trusted,
            protected: Arc::new(ProtectedPaths::default()),
            generation: 0,
        }
    }

    /// The value of `policy` alone: no label entry, no declared kind, no
    /// trusted server.
    pub fn of(policy: Policy) -> InForce {
        InForce::new(policy, Labels::default(), BTreeSet::new())
    }

    /// The value, refusing calls that name `paths` (#297). The paths are not
    /// in the hash: they follow from where the files are, not from what
    /// they say.
    #[must_use]
    pub fn protecting(mut self, paths: ProtectedPaths) -> InForce {
        self.protected = Arc::new(paths);
        self
    }

    /// The value, numbered `generation`: `serve`'s count of the values it
    /// has put in force, which its log names. Not in the hash.
    #[must_use]
    pub fn numbered(mut self, generation: u64) -> InForce {
        self.generation = generation;
        self
    }

    /// The rules and budgets.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The `[[label]]` entries, with their `[label_kinds]`.
    pub fn labels(&self) -> &Labels {
        &self.labels
    }

    /// The servers whose tools' annotations are trusted (GAT-003).
    pub fn trusted(&self) -> &BTreeSet<String> {
        &self.trusted
    }

    /// The paths no call may name.
    pub fn protected(&self) -> &Arc<ProtectedPaths> {
        &self.protected
    }

    /// The hash every decision made under this value records.
    pub fn hash(&self) -> PolicyHash {
        self.hash
    }

    /// `serve`'s number for this value.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}
