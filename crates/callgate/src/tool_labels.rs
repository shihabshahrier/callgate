//! A tool's labels as the gate decides with them (GAT-003; gate.md, "Where
//! labels come from"): the operator's `[[label]]` entries, else the
//! annotations of a server the operator trusts, else the pessimistic
//! default. `serve` resolves every call's labels here before the gate
//! decides, and `callgate tools` shows the same.

use std::collections::BTreeSet;

use callgate_policy::labels::{Hints, Labels, Resolved};
use rmcp::model::Tool;

/// The compiled `[[label]]` entries, and the servers whose annotations
/// count. With none, every tool has the pessimistic default.
#[derive(Debug, Clone, Default)]
pub(crate) struct ToolLabels {
    labels: Labels,
    trusted: BTreeSet<String>,
}

impl ToolLabels {
    /// `labels`, with the annotations of the `trusted` servers counting.
    pub(crate) fn new(labels: Labels, trusted: BTreeSet<String>) -> Self {
        Self { labels, trusted }
    }

    /// `server`'s `tool`, as its last listing gave it. Its annotations count
    /// only when the operator trusts `server` (threat-model invariant I5).
    pub(crate) fn resolve(&self, server: &str, tool: &Tool) -> Resolved {
        let name = format!("{server}.{}", tool.name);
        let hints = tool.annotations.as_ref().map(|hints| Hints {
            read_only: hints.read_only_hint,
            destructive: hints.destructive_hint,
            open_world: hints.open_world_hint,
        });
        self.labels
            .resolve(&name, self.trusted.contains(server), hints)
    }
}
