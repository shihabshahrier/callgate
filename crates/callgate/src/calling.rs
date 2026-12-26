//! Per-tool calling modes (EXP-004; interface.md, "Modes"; rulings on
//! #227). `[expose] code_only` and `direct_only` are lists of tool
//! patterns, and every other tool is `both`:
//!
//! - a code-only tool is callable only from scripts: it is in no direct
//!   listing (passthrough's `tools/list`, `hybrid`'s direct tools), and a
//!   direct call to it (`call_tool`, passthrough, `hybrid`) is refused before
//!   the gate with `not_callable_directly`;
//! - a direct-only tool is callable only directly: its stub stays, marked
//!   "direct only", and a script's call to it is refused before the gate
//!   with `not_callable_from_code`, which the script sees as
//!   `PermissionError`.
//!
//! A stub states a tool's mode in a docstring paragraph of its own, after
//! the description, and a `signature` line in a tag after the first
//! sentence. The description stays as the server wrote it, and so does the
//! text search indexes.
//!
//! `[expose] direct` names the tools `hybrid` lists directly, besides the
//! meta-tools; a code-only tool is never among them. Modes come only from
//! the operator's config, never from a server's tool definition (OQ4: a
//! server's `allowed_callers` is never read).

use callgate_catalog::Note;
use callgate_policy::ToolPattern;

/// How a tool may be called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallingMode {
    /// Directly and from scripts.
    Both,
    /// From scripts only.
    CodeOnly,
    /// Directly only.
    DirectOnly,
}

impl CallingMode {
    /// The mode as `callgate tools` shows it: `both`, `code_only` or
    /// `direct_only`.
    pub fn as_str(self) -> &'static str {
        match self {
            CallingMode::Both => "both",
            CallingMode::CodeOnly => "code_only",
            CallingMode::DirectOnly => "direct_only",
        }
    }

    /// What a tool's stub and `signature` line say of the mode, so a
    /// script's writer sees it; nothing for `both`.
    pub(crate) fn note(self) -> Option<Note> {
        let (sentence, tag) = match self {
            CallingMode::Both => return None,
            CallingMode::CodeOnly => (
                "Calling mode: code only. Call it from a script, not directly.",
                "code only",
            ),
            CallingMode::DirectOnly => (
                "Calling mode: direct only. A script cannot call it; call it with `call_tool`.",
                "direct only",
            ),
        };
        Some(Note {
            sentence: sentence.to_owned(),
            tag: tag.to_owned(),
            observed: None,
            // The stub's mark, which the worker's hint reads (B2 of the
            // architect's review of #251).
            direct_only: matches!(self, CallingMode::DirectOnly),
        })
    }
}

/// `[expose] code_only`, `direct_only` and `direct`, as patterns.
#[derive(Debug, Clone, Default)]
pub struct CallingModes {
    code_only: Vec<ToolPattern>,
    direct_only: Vec<ToolPattern>,
    direct: Vec<ToolPattern>,
}

impl CallingModes {
    /// The modes from the patterns of `code_only`, `direct_only` and
    /// `direct`, which `check` accepted; a pattern that does not parse is
    /// left out.
    pub fn new(code_only: &[String], direct_only: &[String], direct: &[String]) -> Self {
        let parse = |patterns: &[String]| {
            patterns
                .iter()
                .filter_map(|pattern| ToolPattern::parse(pattern).ok())
                .collect()
        };
        Self {
            code_only: parse(code_only),
            direct_only: parse(direct_only),
            direct: parse(direct),
        }
    }

    /// The mode of `tool` (`server.tool`). `check` refuses patterns of both
    /// lists that some tool matches, so at most one list matches.
    pub fn mode(&self, tool: &str) -> CallingMode {
        if self.code_only.iter().any(|pattern| pattern.matches(tool)) {
            CallingMode::CodeOnly
        } else if self.direct_only.iter().any(|pattern| pattern.matches(tool)) {
            CallingMode::DirectOnly
        } else {
            CallingMode::Both
        }
    }

    /// Whether a direct listing may show `tool`: any but a code-only tool,
    /// and in `hybrid`, only those `[expose] direct` names.
    pub(crate) fn listed_directly(&self, tool: &str, hybrid: bool) -> bool {
        self.mode(tool) != CallingMode::CodeOnly && (!hybrid || self.named_direct(tool))
    }

    /// Whether `[expose] direct` names `tool`.
    pub(crate) fn named_direct(&self, tool: &str) -> bool {
        self.direct.iter().any(|pattern| pattern.matches(tool))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modes() -> CallingModes {
        CallingModes::new(
            &["svc.secret".into(), "db.*".into()],
            &["svc.ping".into()],
            &["svc.*".into()],
        )
    }

    #[test]
    fn exp_004_each_tool_has_one_mode_and_both_is_the_default() {
        let modes = modes();
        assert_eq!(modes.mode("svc.secret"), CallingMode::CodeOnly);
        assert_eq!(modes.mode("db.drop"), CallingMode::CodeOnly);
        assert_eq!(modes.mode("svc.ping"), CallingMode::DirectOnly);
        assert_eq!(modes.mode("svc.other"), CallingMode::Both);
        assert_eq!(
            CallingModes::default().mode("svc.secret"),
            CallingMode::Both
        );
    }

    #[test]
    fn exp_004_direct_listings_never_show_a_code_only_tool() {
        let modes = modes();
        assert!(modes.listed_directly("svc.ping", false));
        assert!(modes.listed_directly("other.x", false));
        assert!(!modes.listed_directly("svc.secret", false));
        // `hybrid`: only what `direct` names, a code-only tool never.
        assert!(modes.listed_directly("svc.ping", true));
        assert!(!modes.listed_directly("other.x", true));
        assert!(!modes.listed_directly("svc.secret", true));
    }
}
