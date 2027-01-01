//! The codes of the CLI's `--json` failures (DX-001, decision on #108): the
//! `code` of `{"error": {"code", "message"}}`. They are the CLI's own, for
//! scripts and operators, and apart from the model-facing catalog
//! (docs/reference/errors.md): none is one of its codes.
//! docs/reference/cli.md lists them per command.

/// Shared: the config is not valid.
pub(crate) const CONFIG_INVALID: &str = "config_invalid";
/// Shared: a file or directory callgate needs cannot be read, or one of its
/// own files cannot be written.
pub(crate) const IO_ERROR: &str = "io_error";
/// Shared: the store's format is newer than this callgate reads (#531).
pub(crate) const STORE_NEWER: &str = "store_newer";
/// Shared: another process held the store's write lock for longer than the
/// command waits, and nothing in it was changed (#638).
pub(crate) const STORE_BUSY: &str = "store_busy";
/// Shared: Ctrl-C or SIGTERM stopped the command, which cleaned up first
/// (`doctor`; `serve` exits 0 on them).
pub(crate) const INTERRUPTED: &str = "interrupted";

/// `init`: no client server to import.
pub(crate) const NOTHING_TO_IMPORT: &str = "nothing_to_import";
/// `init`: the config it would write exists.
pub(crate) const CONFIG_EXISTS: &str = "config_exists";
/// `init`, and the secret store: a secret is missing (from the `env` or
/// `file` store, for `init`).
pub(crate) const SECRET_MISSING: &str = "secret_missing";
/// `init`: a client file could not be backed up, changed or restored.
pub(crate) const FILE_CHANGED: &str = "file_changed";
/// `init`: a client file's servers changed since `init` read them.
pub(crate) const SERVERS_CHANGED: &str = "servers_changed";
/// `init`: a client's server entry cannot be imported as it is.
pub(crate) const INVALID_SERVER: &str = "invalid_server";
/// `init`: a client file, or its backup, is not JSON callgate can use.
pub(crate) const INVALID_CLIENT_FILE: &str = "invalid_client_file";
/// `init --undo`: no `init` changed a client file here.
pub(crate) const NOTHING_TO_UNDO: &str = "nothing_to_undo";

/// `doctor`: a check failed.
pub(crate) const CHECKS_FAILED: &str = "checks_failed";

/// `runs`: no journal is at the path, or none is known.
pub(crate) const JOURNAL_MISSING: &str = "journal_missing";
/// `runs show`: no run starts with the id.
pub(crate) const RUN_NOT_FOUND: &str = "run_not_found";
/// `grants revoke`: no live grant has the id (APP-004).
pub(crate) const UNKNOWN_GRANT: &str = "unknown_grant";
/// `runs show`: several runs start with the prefix.
pub(crate) const AMBIGUOUS_RUN: &str = "ambiguous_run";

/// `tools list`, `tools show`: a server could not list its tools.
pub(crate) const LISTING_FAILED: &str = "listing_failed";
/// `tools list`, `tools search`, `tools show`: a server's tool listing went
/// over a limit in `[limits]` or the bound on one message (#162).
pub(crate) const LISTING_TOO_LARGE: &str = "listing_too_large";
/// `tools show`: no server the config names lists the tool; `tools diff`,
/// `tools accept`: no pending or pinned tool has the name.
pub(crate) const NO_SUCH_TOOL: &str = "no_such_tool";
/// `tools show`: `[servers]` excludes the tool's server (CON-006).
pub(crate) const NOT_ALLOWED: &str = "not_allowed";
/// `tools show`: the tool is quarantined (CON-004).
pub(crate) const QUARANTINED: &str = "quarantined";
/// `tools`: `callgate.lock` does not parse (CON-004).
pub(crate) const LOCK_INVALID: &str = "lock_invalid";
/// `tools accept`: the tool is pinned as it was last listed.
pub(crate) const NOT_QUARANTINED: &str = "not_quarantined";
/// `tools accept --hash`: the pending pin is not the one given.
pub(crate) const STALE_PIN: &str = "stale_pin";
/// `tools accept`: the listed definition held a loaded secret's value.
pub(crate) const HOLDS_SECRET: &str = "holds_secret";

/// `replay`: the run ran no script, a direct or passthrough call (JRN-005,
/// OQ2 on #222).
pub(crate) const NOT_A_SCRIPT_RUN: &str = "not_a_script_run";
/// `replay`: the journal kept the run's script cut, at its first
/// `MAX_SCRIPT_BYTES` (64 KiB since #580, 1 MiB before).
pub(crate) const SCRIPT_TRUNCATED: &str = "script_truncated";
/// `replay`: the journal kept the run's script redacted.
pub(crate) const SCRIPT_REDACTED: &str = "script_redacted";
/// `replay`: a call's outcome, or the run's stubs, is not recorded (item 4
/// on #222).
pub(crate) const RESULTS_MISSING: &str = "results_missing";
/// `replay`: a recorded row does not open, or the run's journal does not
/// verify (item 4 on #222).
pub(crate) const RESULTS_UNREADABLE: &str = "results_unreadable";
/// `replay`: the run has no end in the journal, so there is no output to
/// compare (F4 of the review of #277).
pub(crate) const RUN_NOT_FINISHED: &str = "run_not_finished";
/// `replay`: the run's end kept no output (F4 of the review of #277).
pub(crate) const OUTPUT_MISSING: &str = "output_missing";
/// `replay`: the journal kept the run's output redacted (F2 of the review
/// of #277).
pub(crate) const OUTPUT_REDACTED: &str = "output_redacted";

/// `policy test`: a fixture's decision is not the one it expects (GAT-008).
pub(crate) const FIXTURES_FAILED: &str = "fixtures_failed";
/// `policy test`, `policy explain`: the fixture or call file cannot be
/// parsed, or names a label the policy does not have (GAT-008).
pub(crate) const FIXTURE_INVALID: &str = "fixture_invalid";

/// `bench`: the benchmark harness is not where it was looked for (#40).
pub(crate) const HARNESS_NOT_FOUND: &str = "harness_not_found";
/// `bench`: `uv`, which runs the harness, is not on `PATH` (#40).
pub(crate) const UV_NOT_FOUND: &str = "uv_not_found";

/// `secrets`: a value was given on the command line.
pub(crate) const VALUE_ON_COMMAND_LINE: &str = "value_on_command_line";
/// `secrets set`: the value read is empty.
pub(crate) const EMPTY_VALUE: &str = "empty_value";
/// `secrets set`: the value could not be read.
pub(crate) const UNREADABLE_VALUE: &str = "unreadable_value";

/// The secret store's own (`SecretError::code`), which `secrets` and
/// `init` pass on.
#[cfg(test)]
pub(crate) const STORE: &[&str] = &[
    "invalid_name",
    SECRET_MISSING,
    "value_too_short",
    "read_only",
    "insecure_file",
    "invalid_file",
    "unreadable_file",
    "invalid_entry",
    "backend_unavailable",
];

/// Every code a command can fail with, each once.
#[cfg(test)]
pub(crate) const ALL: &[&str] = &[
    CONFIG_INVALID,
    IO_ERROR,
    STORE_NEWER,
    STORE_BUSY,
    NOTHING_TO_IMPORT,
    CONFIG_EXISTS,
    FILE_CHANGED,
    SERVERS_CHANGED,
    INVALID_SERVER,
    INVALID_CLIENT_FILE,
    NOTHING_TO_UNDO,
    CHECKS_FAILED,
    JOURNAL_MISSING,
    RUN_NOT_FOUND,
    UNKNOWN_GRANT,
    AMBIGUOUS_RUN,
    INTERRUPTED,
    LISTING_FAILED,
    LISTING_TOO_LARGE,
    NO_SUCH_TOOL,
    NOT_ALLOWED,
    QUARANTINED,
    LOCK_INVALID,
    NOT_QUARANTINED,
    STALE_PIN,
    HOLDS_SECRET,
    FIXTURES_FAILED,
    FIXTURE_INVALID,
    HARNESS_NOT_FOUND,
    UV_NOT_FOUND,
    NOT_A_SCRIPT_RUN,
    SCRIPT_TRUNCATED,
    SCRIPT_REDACTED,
    RESULTS_MISSING,
    RESULTS_UNREADABLE,
    RUN_NOT_FINISHED,
    OUTPUT_MISSING,
    OUTPUT_REDACTED,
    // `approvals`' own (`callgate::terminal::Refusal`, APP-005): no request
    // has the id, it is decided already, its row cannot be read, the answer
    // is refused.
    "unknown_approval",
    "approval_decided",
    "approval_unreadable",
    "invalid_answer",
    VALUE_ON_COMMAND_LINE,
    EMPTY_VALUE,
    UNREADABLE_VALUE,
    "invalid_name",
    SECRET_MISSING,
    "value_too_short",
    "read_only",
    "insecure_file",
    "invalid_file",
    "unreadable_file",
    "invalid_entry",
    "backend_unavailable",
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use callgate_proto::errors::ErrorCode;

    use super::*;

    /// Decision on #108: a CLI code never collides with a model-facing one,
    /// but for the four approval answer codes (APP-005, the architect's
    /// ruling of 2026-11-11 on #217, and `approval_unreadable` of #588): what happened to an answer has one
    /// name in every channel, the CLI's and the MCP channel's tool results
    /// alike.
    #[test]
    fn dx_001_cli_codes_are_apart_from_the_model_catalog() {
        const ANSWER_CODES: [&str; 4] = [
            "invalid_answer",
            "approval_decided",
            "unknown_approval",
            "approval_unreadable",
        ];
        let model: BTreeSet<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
        let shared: Vec<&&str> = ALL
            .iter()
            .filter(|code| model.contains(**code) && !ANSWER_CODES.contains(code))
            .collect();
        assert!(shared.is_empty(), "model-facing codes: {shared:?}");
    }

    /// The codes docs/reference/cli.md's failure tables list: each word in
    /// backticks in the first cell of the rows of a table whose header's
    /// first cell is `Code`.
    fn documented() -> BTreeSet<String> {
        let cli = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
        )
        .expect("cli.md");
        let mut codes = BTreeSet::new();
        let mut in_codes = false;
        for line in cli.lines() {
            if !line.starts_with('|') {
                in_codes = false;
                continue;
            }
            let first = line.trim_start_matches('|').split('|').next().unwrap_or("");
            if first.trim() == "Code" {
                in_codes = true;
                continue;
            }
            if in_codes {
                codes.extend(first.split('`').skip(1).step_by(2).map(str::to_owned));
            }
        }
        codes
    }

    /// Every code is documented, and every documented code is one a command
    /// can fail with (#130).
    #[test]
    fn dx_001_cli_codes_and_cli_md_list_the_same_codes() {
        let documented = documented();
        let all: BTreeSet<String> = ALL.iter().map(|code| (*code).to_owned()).collect();
        let undocumented: Vec<&String> = all.difference(&documented).collect();
        assert!(undocumented.is_empty(), "not in cli.md: {undocumented:?}");
        let unknown: Vec<&String> = documented.difference(&all).collect();
        assert!(
            unknown.is_empty(),
            "in cli.md, not in codes::ALL: {unknown:?}"
        );
    }

    #[test]
    fn dx_001_cli_codes_are_snake_case_listed_once_and_cover_the_store() {
        let mut seen = BTreeSet::new();
        for code in ALL {
            assert!(
                !code.is_empty() && code.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{code}"
            );
            assert!(seen.insert(*code), "{code} is listed twice");
        }
        for code in STORE {
            assert!(seen.contains(code), "the store's {code} is not in ALL");
        }
    }
}
