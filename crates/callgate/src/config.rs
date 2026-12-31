//! `callgate.toml`: strict validation of the configuration file
//! (docs/architecture/interface.md, "Configuration", and the policy keys in
//! docs/architecture/gate.md, "Policy file").
//!
//! [`check`] reads only the config and the files it includes: it resolves no
//! secrets, starts no servers and opens no connections. Unknown keys are errors, input
//! is limited to [`MAX_CONFIG_BYTES`], and every problem is reported with its
//! position, the key it concerns and, where one exists, a hint.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};

use std::time::Duration;

use callgate_mcp::ServerConfig;

use crate::passthrough::SEPARATOR as PASSTHROUGH_SEPARATOR;
use crate::prompts::Prompt;
use callgate_policy::budgets::{self, Budget, BudgetLimit, BudgetScope};
use callgate_policy::labels::{self, LabelRule, Labels};
use callgate_policy::presets;
use callgate_policy::{
    LabelTested, Needs, Policy, Rule, Verdict, check_tool_pattern, pattern_names_server,
};
use callgate_secrets::SecretName;
use toml::Spanned;
use toml::de::{DeTable, DeValue};

/// Largest config file accepted, in bytes (1 MiB).
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Most characters of a `[server.<name>]` name, all ASCII. It is in every
/// tool name of the server, which a plan request repeats for each of its
/// sites (#407).
const MAX_SERVER_NAME: usize = 64;

/// Most files a config may include.
pub const MAX_INCLUDES: usize = 32;

/// The only config format version so far.
pub const CONFIG_VERSION: i64 = 1;

/// Verdicts a rule can give (docs/architecture/gate.md, "Concepts").
pub const VERDICTS: &[&str] = &["allow", "ask", "deny"];

const TOP_LEVEL_KEYS: &[&str] = &[
    "version",
    "include",
    "server",
    "servers",
    "expose",
    "execute",
    "label",
    "label_kinds",
    "policy",
    "rule",
    "budget",
    "taint",
    "limits",
    "approvals",
    "journal",
    "telemetry",
    "secrets",
];
const SECRETS_KEYS: &[&str] = &["backend", "file"];
/// `[[budget]]` keys (GAT-007, rulings on #211).
const BUDGET_KEYS: &[&str] = &["id", "scope", "tools", "max_calls", "per"];
/// `[secrets] backend` (CRD-001, #32); `keychain` is the default.
pub const SECRET_BACKENDS: &[&str] = &["keychain", "env", "file"];
const SERVER_KEYS: &[&str] = &[
    "command",
    "args",
    "env",
    "env_inherit",
    "url",
    "auth",
    "headers",
    "trust_annotations",
    "timeout",
    "concurrency",
    "listing_ttl_min",
];
/// Bounds of `[server.<name>] concurrency` (CON-003, #18).
const SERVER_CONCURRENCY_RANGE: (i64, i64) = (1, 256);
/// Headers that callgate or the MCP transport sets itself (#17), in lower case.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "mcp-session-id",
    "mcp-protocol-version",
    "origin",
];
/// Headers the telemetry exporter sets itself (JRN-006, #252), in lower
/// case: the protobuf's `content-type`, and the HTTP client's framing.
const TELEMETRY_RESERVED_HEADERS: &[&str] =
    &["content-type", "host", "content-length", "connection"];
const EXPOSE_KEYS: &[&str] = &["mode", "direct", "code_only", "direct_only", "prompt"];
/// `[expose] mode` (interface.md, "Modes"); `code` is the default.
const EXPOSE_MODES: &[&str] = &["code", "passthrough", "hybrid"];
const EXECUTE_KEYS: &[&str] = &["language", "tier", "limits", "output_store_mb", "pool_size"];
/// Bounds of `[execute] pool_size`, in workers (APP-006; ruling 7 on #218).
const POOL_SIZE_RANGE: (i64, i64) = (1, 256);
/// `[execute] tier` (interface.md); Tier 0 is the only one so far (#182).
const EXECUTE_TIERS: &[&str] = &["auto", "0", "1", "2"];
/// `[execute] tier` when the config sets none.
const DEFAULT_TIER: &str = "auto";
/// `[execute] language`: Python is the only one (#182).
const EXECUTE_LANGUAGES: &[&str] = &["python"];
/// `[execute] language` when the config sets none.
const DEFAULT_LANGUAGE: &str = "python";
/// `output_store_mb` in [execute] (interface.md, "Kept outputs"; decision
/// on #109): most MiB of outputs kept for all sessions together.
const OUTPUT_STORE_MB_MAX: i64 = 4096;
/// `[execute.limits]` (runtime.md, "Limits"; EXE-003), each from 1 to its
/// hard maximum.
pub(crate) const EXECUTE_LIMITS: &[(&str, i64)] = &[
    ("wall_ms", 600_000),
    ("cpu_ms", 600_000),
    // The script worker reads the same bound (#584).
    ("memory_mb", callgate_proto::MAX_MEMORY_MB as i64),
    ("output_kb", 1024),
    ("recursion", 10_000),
];
const EXECUTE_LIMITS_KEYS: &[&str] = &["wall_ms", "cpu_ms", "memory_mb", "output_kb", "recursion"];

/// What a config that sets `cpu_ms` is told where nothing `holds` it (#601):
/// CPU time is limited on Linux only (EXE-003; #603).
fn cpu_limit_unheld(holds: bool) -> Option<&'static str> {
    (!holds).then_some(
        "`cpu_ms` in [execute.limits] has no effect on this platform: CPU time is limited on \
         Linux only, and `wall_ms` is what stops a run here",
    )
}
/// Keys that live elsewhere: where they are reported, the key, and where it
/// belongs. Each setting has one home, so two copies cannot disagree.
const MOVED_KEYS: &[(&str, &str, &str)] = &[(
    "in [execute.limits]",
    "calls",
    "the per-run call limit is `calls_per_run` in [limits] (gate.md); move it there",
)];
/// Names scripts use for callgate's own modules, and what for, so no server
/// may take them (scripts name each server by its identifier).
const RESERVED_MODULES: &[(&str, &str)] = &[
    (
        "callgate",
        "callgate's own functions, such as `callgate.read_output`",
    ),
    (
        "tools",
        "the module that holds every server, `tools.<server>`",
    ),
];
const POLICY_KEYS: &[&str] = &["presets"];
const LABEL_KEYS: &[&str] = &["tools", "add", "when"];
const LABEL_KINDS_KEYS: &[&str] = &["sources", "sinks"];
/// What an included file may contain (interface.md, "Included files").
const INCLUDED_KEYS: &[&str] = &["label", "label_kinds", "rule"];
const TAINT_KEYS: &[&str] = &["conversation_ttl"];

/// A duration setting: `<n><unit>` with no leading zero, within a range.
struct DurationRule {
    /// Whether `ms` is a unit (not for long settings such as a TTL).
    millis: bool,
    /// Inclusive bounds, in milliseconds.
    min_ms: u64,
    max_ms: u64,
    /// The bounds as messages write them.
    range: &'static str,
    /// A valid setting, for hints.
    example: &'static str,
}

/// A key `check` accepts that has no effect in this phase (the ruling on
/// #177): it loads with one warning naming the requirement that gives it
/// its effect, and config.md marks its row "Not in effect yet". A test
/// holds the two together.
#[derive(Debug, Clone, Copy)]
pub struct NotInEffect {
    /// Its table, as `[<table>]` names it: `server.<name>` for every
    /// server, and empty for a top-level key.
    pub table: &'static str,
    /// The key in that table.
    pub key: &'static str,
    /// The values that have no effect yet; every value when empty.
    pub values: &'static [&'static str],
    /// The requirement that gives it its effect (requirements.md).
    pub requirement: &'static str,
    /// That requirement's phase (requirements.md).
    pub phase: u8,
}

/// The last clause of the warning for a key accepted ahead of its phase.
const LATER_PHASES: &str = "it is accepted so configs written for later phases still load";

/// A key accepted ahead of its phase (the ruling on #177).
const fn later(
    table: &'static str,
    key: &'static str,
    values: &'static [&'static str],
    requirement: &'static str,
    phase: u8,
) -> NotInEffect {
    NotInEffect {
        table,
        key,
        values,
        requirement,
        phase,
    }
}

/// Every key, or value, that has no effect yet, each warned for by
/// [`Checker::not_in_effect`].
pub const NOT_IN_EFFECT: &[NotInEffect] = &[
    later("execute", "tier", &["1"], "EXE-008", 5),
    later("execute", "tier", &["2"], "EXE-011", 5),
];

/// `[taint] conversation_ttl`: 1 minute to 30 days.
const CONVERSATION_TTL: DurationRule = DurationRule {
    millis: false,
    min_ms: 60 * 1000,
    max_ms: 30 * 24 * 60 * 60 * 1000,
    range: "1m to 30d",
    example: "conversation_ttl = \"24h\"",
};

/// `[approvals] timeout`: 1 second to 30 days, as other long settings
/// without `ms` (the ruling on #177).
const APPROVAL_TIMEOUT: DurationRule = DurationRule {
    millis: false,
    min_ms: 1000,
    max_ms: 30 * 24 * 60 * 60 * 1000,
    range: "1s to 30d",
    example: "timeout = \"10m\"",
};

/// `[limits] listing_ttl_max`: 1 minute to 7 days, no `ms` (CON-005; ruling
/// 1 on #225): the longest a server's listing is kept.
const LISTING_TTL_MAX: DurationRule = DurationRule {
    millis: false,
    min_ms: 60 * 1000,
    max_ms: 7 * 24 * 60 * 60 * 1000,
    range: "1m to 7d",
    example: "listing_ttl_max = \"24h\"",
};

/// `[server.<name>] listing_ttl_min`: 1 second to 7 days, no `ms`, and at
/// most `[limits] listing_ttl_max` (CON-005; the ruling on #490): the
/// shortest a server's listing is kept, whatever its `ttlMs` says.
const LISTING_TTL_MIN: DurationRule = DurationRule {
    millis: false,
    min_ms: 1000,
    max_ms: 7 * 24 * 60 * 60 * 1000,
    range: "1s to 7d",
    example: "listing_ttl_min = \"10m\"",
};

/// `[limits] listing_ttl_max` when it is not set.
pub const DEFAULT_LISTING_TTL_MAX: Duration = Duration::from_secs(24 * 60 * 60);

/// `[approvals] short_wait`: 0 seconds to 5 minutes, no `ms` (APP-006;
/// ruling 1 on #214).
const SHORT_WAIT: DurationRule = DurationRule {
    millis: false,
    min_ms: 0,
    max_ms: 5 * 60 * 1000,
    range: "0s to 5m",
    example: "short_wait = \"30s\"",
};

/// `[journal] write_timeout`: 1 second to 10 minutes (data.md, "Journal").
const WRITE_TIMEOUT: DurationRule = DurationRule {
    millis: true,
    min_ms: 1000,
    max_ms: 10 * 60 * 1000,
    range: "1s to 10m",
    example: "write_timeout = \"30s\"",
};

/// `[server.<name>] timeout`: 1 second to 30 minutes (CON-003, #18).
const SERVER_TIMEOUT: DurationRule = DurationRule {
    millis: true,
    min_ms: 1000,
    max_ms: 30 * 60 * 1000,
    range: "1s to 30m",
    example: "timeout = \"60s\"",
};

/// The labels callgate knows (gate.md, "Concepts"). Any other label must be
/// declared in `[label_kinds]` as a source or a sink.
pub const BUILT_IN_LABELS: &[&str] = &[
    "untrusted",
    "private",
    "write",
    "egress",
    "public",
    "destructive",
];
const RULE_KEYS: &[&str] = &["id", "tools", "when", "verdict", "reason"];
const LIMITS_KEYS: &[&str] = &[
    "calls_per_run",
    "denials_per_run",
    "denials_per_conversation",
    "listing_mb",
    "listing_tools",
    "tool_description_kb",
    "tool_schema_kb",
    "listing_ttl_max",
    "result_kb",
    "run_results_mb",
];
/// The listing limits in `[limits]` (#162) and their largest values; each
/// is at least 1.
const LISTING_LIMITS: [(&str, i64); 4] = [
    ("listing_mb", 256),
    ("listing_tools", 10_000),
    ("tool_description_kb", 1_024),
    ("tool_schema_kb", 1_024),
];
/// The size limits on tool results in `[limits]` (DAT-002; rulings on
/// #231) and their largest values; each is at least 1.
const SIZE_LIMITS: [(&str, i64); 2] = [("result_kb", 16_384), ("run_results_mb", 1_024)];
/// Bounds of the denial limits in `[limits]` (APP-008).
const DENIALS_RANGE: (i64, i64) = (1, 1000);
const APPROVALS_KEYS: &[&str] = &["channels", "timeout", "short_wait", "callback"];
/// The keys of `[approvals.callback]`, each required (APP-005; interface.md,
/// "Approval callback").
const CALLBACK_KEYS: &[&str] = &["url", "listen", "secret"];
/// The channels of later phases, which `check` refuses until then (ruling
/// 3 on #217).
const LATER_CHANNELS: &[(&str, &str)] = &[("webhook", "Phase 4"), ("web", "Phase 5")];
/// `[approvals] timeout` when it is not set (gate.md, "Channels").
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// `[taint] conversation_ttl` when unset (GAT-005): a conversation's taint
/// lasts 24 hours with no activity.
pub const DEFAULT_CONVERSATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// `[limits] denials_per_conversation` when not set (APP-008).
pub const DEFAULT_DENIALS_PER_CONVERSATION: u32 = 5;

/// `[approvals] short_wait` when it is not set (gate.md, "Suspension").
pub const DEFAULT_SHORT_WAIT: Duration = Duration::from_secs(30);

const JOURNAL_KEYS: &[&str] = &[
    "store",
    "redact",
    "queue_capacity",
    "write_timeout",
    "durability",
    "record_results",
];
/// Bounds of `[journal] queue_capacity`, in records (data.md, "Journal").
const QUEUE_CAPACITY_RANGE: (i64, i64) = (100, 1_000_000);
const TELEMETRY_KEYS: &[&str] = &["otlp_endpoint", "headers"];
/// `[servers]`: the allow and deny lists (CON-006), and when the servers
/// begin to load (CON-001).
const SERVERS_KEYS: &[&str] = &["allow", "deny", "load"];

/// `[servers] load` (CON-001, #485): when `serve` begins to start and list
/// its servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ServerLoad {
    /// As `serve` starts, all at once, in the background (the default).
    #[default]
    Start,
    /// At the first call that needs a server's tools, as before #485.
    FirstUse,
}

impl ServerLoad {
    /// Every value, as `[servers] load` names them.
    pub const ALL: &[ServerLoad] = &[ServerLoad::Start, ServerLoad::FirstUse];

    /// `start` or `first_use`.
    pub fn as_str(self) -> &'static str {
        match self {
            ServerLoad::Start => "start",
            ServerLoad::FirstUse => "first_use",
        }
    }

    /// The value `name` names, if any.
    pub fn parse(name: &str) -> Option<ServerLoad> {
        Self::ALL.iter().copied().find(|load| load.as_str() == name)
    }
}
/// The kinds of a `[servers]` entry; each entry has exactly one.
const SERVER_ENTRY_KINDS: &[&str] = &["name", "command", "url"];

/// What a valid config contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Downstream servers in `[server.*]`.
    pub servers: usize,
    /// `[[rule]]` entries in the main file and every included file: the
    /// operator's own, never a preset's.
    pub rules: usize,
    /// The presets `[policy] presets` names, in the order written (GAT-006;
    /// F3 of the review of #286).
    pub presets: Vec<String>,
    /// Problems that do not make the config invalid, such as a rule whose
    /// condition reads taint, which evaluates fail-closed until taint
    /// arrives.
    pub warnings: Vec<Diagnostic>,
    /// The files the main file includes, as their paths were resolved, in
    /// include order: the policy files a call may not name (#297).
    pub included: Vec<PathBuf>,
}

/// A 1-based line and column (in characters) in the config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// Line number, from 1.
    pub line: usize,
    /// Column in characters, from 1.
    pub column: usize,
}

/// One problem in a config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// The included file the problem is in; `None` for the main file.
    pub file: Option<PathBuf>,
    /// Where the problem is; `None` when it concerns the whole file.
    pub position: Option<Position>,
    /// What is wrong, naming the key and, where it is not a credential, the value.
    pub message: String,
    /// How to fix it, when there is a likely fix.
    pub hint: Option<String>,
}

/// Where a config was found, by [`discover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// `--config <path>` on the command line.
    Flag,
    /// The `CALLGATE_CONFIG` environment variable.
    Environment,
    /// `./callgate.toml` in the current directory.
    CurrentDirectory,
    /// `callgate/callgate.toml` in the user's config directory.
    UserDirectory,
}

/// Finds the config file in DX-001's order, first found wins:
/// `--config <path>` (`flag`), `CALLGATE_CONFIG`, `./callgate.toml`, then
/// `callgate.toml` in the user's config directory: `$XDG_CONFIG_HOME/callgate`
/// or `~/.config/callgate` on Linux and other Unix systems,
/// `~/Library/Application Support/callgate` on macOS, `%APPDATA%\callgate`
/// on Windows.
///
/// A path given by the flag or the variable is used as given, whether or not
/// it exists, so a typo is reported rather than skipped. `Err` lists the
/// places looked at when no config was found. A place that cannot be looked
/// at (a directory this user may not enter) is taken as the config's, so
/// that reading it names the file and the system's error, rather than
/// skipped as if nothing were there (#692).
pub fn discover(flag: Option<&Path>) -> Result<(PathBuf, ConfigSource), Vec<PathBuf>> {
    discover_with(
        flag,
        &|name| std::env::var_os(name),
        Path::new("."),
        &|path| match fs::metadata(path) {
            Ok(found) => found.is_file(),
            Err(error) => !matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ),
        },
    )
}

/// [`discover`] with the environment, the current directory and the file
/// test given, for tests.
fn discover_with(
    flag: Option<&Path>,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    current_dir: &Path,
    exists: &dyn Fn(&Path) -> bool,
) -> Result<(PathBuf, ConfigSource), Vec<PathBuf>> {
    if let Some(path) = flag {
        return Ok((path.to_path_buf(), ConfigSource::Flag));
    }
    if let Some(path) = env("CALLGATE_CONFIG").filter(|value| !value.is_empty()) {
        return Ok((PathBuf::from(path), ConfigSource::Environment));
    }
    let mut looked = Vec::new();
    let local = current_dir.join("callgate.toml");
    if exists(&local) {
        return Ok((local, ConfigSource::CurrentDirectory));
    }
    looked.push(local);
    if let Some(dir) = user_config_dir(env) {
        let user = dir.join("callgate").join("callgate.toml");
        if exists(&user) {
            return Ok((user, ConfigSource::UserDirectory));
        }
        looked.push(user);
    }
    Err(looked)
}

/// callgate's own directory in the user's config directory (`callgate/`),
/// where `init` puts the config and the `file` backend keeps its secrets.
pub fn own_config_dir() -> Option<PathBuf> {
    user_config_dir(&|name| std::env::var_os(name)).map(|dir| dir.join("callgate"))
}

/// The user's config directory, as the platform defines it, with the
/// environment `env`. Public for the tests of the `callgate` command, which
/// place files where it looks (#601).
#[doc(hidden)]
pub fn user_config_dir(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let set = |name: &str| {
        env(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        set("APPDATA")
    } else if cfg!(target_os = "macos") {
        set("HOME").map(|home| home.join("Library").join("Application Support"))
    } else {
        set("XDG_CONFIG_HOME").or_else(|| set("HOME").map(|home| home.join(".config")))
    }
}

/// The `[secrets]` section (CRD-001, #32), with its defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretsSettings {
    /// `keychain` (the default), `env` or `file` ([`SECRET_BACKENDS`]).
    pub backend: String,
    /// The `file` backend's file: `file`, with a leading `~/` meaning the
    /// home directory, or `callgate/secrets.toml` in the user config
    /// directory.
    pub file: Option<PathBuf>,
    /// The user data directory, where the `keychain` backend keeps its names
    /// index; `None` when no home directory is known.
    pub data_dir: Option<PathBuf>,
}

/// The `[secrets]` settings of `bytes`, a config [`check`] accepted. Missing
/// keys take their defaults.
pub fn secrets_settings(bytes: &[u8]) -> SecretsSettings {
    let env = |name: &str| std::env::var_os(name);
    let table = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| DeTable::parse(text).ok());
    let section = table
        .as_ref()
        .and_then(|root| root.get_ref().get("secrets"))
        .and_then(|value| value.get_ref().as_table());
    let text = |key: &str| {
        section
            .and_then(|s| s.get(key))
            .and_then(|v| v.get_ref().as_str())
            .map(str::to_owned)
    };
    let home = home_dir(&env);
    let file = match text("file") {
        Some(path) => match (path.strip_prefix("~/"), &home) {
            (Some(rest), Some(home)) => Some(home.join(rest)),
            _ => Some(PathBuf::from(path)),
        },
        None => user_config_dir(&env).map(|dir| dir.join("callgate").join("secrets.toml")),
    };
    SecretsSettings {
        backend: text("backend").unwrap_or_else(|| "keychain".to_owned()),
        file,
        data_dir: user_data_dir(&env),
    }
}

/// The built-in presets `[policy] presets` may name (gate.md, "Presets";
/// GAT-006). Their rules load beside the config's own.
pub const PRESETS: &[&str] = &callgate_policy::presets::NAMES;

/// What separates a preset from its rule in a preset rule id; reserved, so
/// no `[[rule]]` id may contain it (ruling 3 on #210).
const PRESET_ID_SEPARATOR: char = callgate_policy::presets::ID_SEPARATOR;

/// The presets `[policy] presets` names, in order; none when the file
/// does not parse or names none.
pub fn presets(bytes: &[u8]) -> Vec<String> {
    let table = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| DeTable::parse(text).ok());
    table
        .as_ref()
        .and_then(|root| root.get_ref().get("policy"))
        .and_then(|value| value.get_ref().as_table())
        .and_then(|policy| policy.get("presets"))
        .and_then(|value| value.get_ref().as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get_ref().as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// The home directory, from this process's environment: `HOME`, or
/// `USERPROFILE` on Windows.
pub fn home() -> Option<PathBuf> {
    home_dir(&|name| std::env::var_os(name))
}

/// The home directory: `HOME`, or `USERPROFILE` on Windows.
fn home_dir(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    env("HOME")
        .or_else(|| env("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The SQLite journal a `store` URL (`sqlite:<path>`) names: a leading `~/`
/// is the home directory, and a relative path is relative to `base`.
/// `None` when it is not `sqlite:<path>`.
fn store_path(
    store: &str,
    base: &Path,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let path = store
        .strip_prefix("sqlite:")
        .filter(|path| !path.is_empty())?;
    Some(match (path.strip_prefix("~/"), home_dir(env)) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => {
            let path = PathBuf::from(path);
            if path.is_relative() {
                base.join(path)
            } else {
                path
            }
        }
    })
}

/// `callgate/callgate-journal.db` in the user data directory: the journal
/// when the config names none (`callgate/journal.db` before ruling (a) on
/// #309; [`crate::journal_store::migrate`] moves one).
fn default_journal(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    user_data_dir(env).map(|dir| {
        dir.join("callgate")
            .join(crate::journal_store::DEFAULT_NAME)
    })
}

/// The journal `store` names (`[journal] store`, or `callgate runs --store`):
/// `sqlite:<path>`, where a leading `~/` is the home directory and a
/// relative path is relative to `base`. `None` when it is not
/// `sqlite:<path>`.
pub fn journal_path(store: &str, base: &Path) -> Option<PathBuf> {
    store_path(store, base, &|name| std::env::var_os(name))
}

/// The journal when no config names one: `callgate/callgate-journal.db` in
/// the user data directory, if that is known.
pub fn default_journal_path() -> Option<PathBuf> {
    default_journal(&|name| std::env::var_os(name))
}

/// `text` as a duration with a unit, as config values take them: `500ms`,
/// `30s`, `10m`, `1h` or `2d`.
pub fn parse_duration(text: &str) -> Option<Duration> {
    duration_ms(text, true).map(Duration::from_millis)
}

/// The user data directory: `%APPDATA%` (or the roaming profile under the
/// home directory) on Windows, `~/Library/Application Support` on macOS, and
/// `$XDG_DATA_HOME` or `~/.local/share` elsewhere. Public for the tests of
/// the `callgate` command, as [`user_config_dir`] is.
#[doc(hidden)]
pub fn user_data_dir(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    let set = |name: &str| {
        env(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if cfg!(windows) {
        set("APPDATA")
            .or_else(|| set("USERPROFILE").map(|home| home.join("AppData").join("Roaming")))
    } else if cfg!(target_os = "macos") {
        set("HOME").map(|home| home.join("Library").join("Application Support"))
    } else {
        set("XDG_DATA_HOME").or_else(|| set("HOME").map(|home| home.join(".local").join("share")))
    }
}

/// Reads at most [`MAX_CONFIG_BYTES`] + 1 bytes of the regular file `path`.
///
/// Anything else is refused before it is opened: opening a named pipe that
/// nobody writes to blocks forever, and a device such as `/dev/zero` never
/// ends. The bound also covers a file that grows while it is read.
pub fn read_config(path: &Path) -> io::Result<Vec<u8>> {
    read_file(path, MAX_CONFIG_BYTES)
}

/// Reads at most `max` + 1 bytes of the regular file `path`, as
/// [`read_config`] reads the config (the lock is read this way too, with its
/// own bound).
pub(crate) fn read_file(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file (a directory, pipe or device)",
        ));
    }
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Validates the config file `main`, given its contents, and the files it
/// includes (read with [`read_config`]).
///
/// Returns every problem found, ordered by file and position, or a summary of
/// a valid config.
pub fn check(main: &Path, bytes: &[u8]) -> Result<Summary, Vec<Diagnostic>> {
    check_with(main, bytes, &mut |path: &Path| read_config(path))
}

/// [`check`], reading included files with `read`, which should read no more
/// than [`MAX_CONFIG_BYTES`] + 1 bytes.
pub fn check_with(
    main: &Path,
    bytes: &[u8],
    read: &mut dyn FnMut(&Path) -> io::Result<Vec<u8>>,
) -> Result<Summary, Vec<Diagnostic>> {
    analyze(main, bytes, read).map(|(summary, _, _)| summary)
}

/// [`check_with`], and the policy the gate compiles from every `[[rule]]`.
fn analyze(
    main: &Path,
    bytes: &[u8],
    read: &mut dyn FnMut(&Path) -> io::Result<Vec<u8>>,
) -> Result<(Summary, Policy, Labels), Vec<Diagnostic>> {
    let source = decode(bytes).map_err(|d| vec![d])?;
    let root = DeTable::parse(source).map_err(|err| vec![syntax_error(source, &err)])?;
    let mut checker = Checker::new(source, main.display().to_string());

    let included = checker.includes(root.get_ref(), main, read);
    let mut parsed = Vec::new();
    for (order, path, text) in &included {
        match DeTable::parse(text) {
            Ok(table) => parsed.push((*order, path, text, table)),
            Err(err) => {
                let mut diagnostic = syntax_error(text, &err);
                diagnostic.file = Some(path.clone());
                checker.push(*order, diagnostic);
            }
        }
    }

    // Custom labels may be declared in any file and used in any other, so
    // every [label_kinds] is read before any [[label]].
    if let Some(kinds) = root.get_ref().get("label_kinds") {
        checker.label_kinds(kinds);
    }
    for (order, path, text, table) in &parsed {
        checker.enter(text, Some((*path).clone()), *order);
        if let Some(kinds) = table.get_ref().get("label_kinds") {
            checker.label_kinds(kinds);
        }
    }

    // Then every file in include order, after the main file.
    checker.enter(source, None, 0);
    let mut summary = checker.root(root.get_ref());
    for (order, path, text, table) in &parsed {
        checker.enter(text, Some((*path).clone()), *order);
        summary.rules += checker.included_file(table.get_ref());
    }
    checker.policy();
    checker.budget_server_warnings();
    checker.ask_without_channel();
    let warnings = checker.take_warnings();
    let policy = checker.compiled.take().unwrap_or_default();
    let labels = checker.compiled_labels.take().unwrap_or_default();
    let presets = checker
        .presets
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    checker.finish().map(|()| {
        (
            Summary {
                warnings,
                presets,
                included: included.iter().map(|(_, path, _)| path.clone()).collect(),
                ..summary
            },
            policy,
            labels,
        )
    })
}

/// How `callgate serve` shows tools to a client (`[expose] mode`,
/// interface.md "Modes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposeMode {
    /// `search_tools`, `call_tool` and `execute_code` (the default).
    Code,
    /// Every downstream tool, namespaced `server__tool` (EXP-003).
    Passthrough,
    /// Code mode plus the `[expose] direct` tools.
    Hybrid,
}

impl ExposeMode {
    /// `code`, `passthrough` or `hybrid`, as `[expose] mode` names it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Passthrough => "passthrough",
            Self::Hybrid => "hybrid",
        }
    }
}

/// `[execute.limits]` (runtime.md, "Limits"; EXE-003). Each is from 1 to
/// its hard maximum when set; `None` keeps the executor's default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecuteLimits {
    /// Wall time of a run, tool calls included, in milliseconds.
    pub wall_ms: Option<u64>,
    /// CPU time of a run, in milliseconds.
    pub cpu_ms: Option<u64>,
    /// Interpreter memory, in MiB.
    pub memory_mb: Option<u64>,
    /// Output returned to the model, in KB.
    pub output_kb: Option<u64>,
    /// Deepest call stack.
    pub recursion: Option<u32>,
}

/// The `[journal]` section, with what is not set left to the journal's
/// defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalSettings {
    /// The SQLite database: the path of `store = "sqlite:<path>"`, where a
    /// leading `~/` is the home directory and a relative path is relative to
    /// the main config file's directory; by default
    /// `callgate/callgate-journal.db` in the user data directory. `None` when neither is known.
    pub path: Option<PathBuf>,
    /// `redact`: argument paths kept out of the journal.
    pub redact: Vec<String>,
    /// `queue_capacity`, in records.
    pub queue_capacity: Option<usize>,
    /// `write_timeout`.
    pub write_timeout: Option<Duration>,
    /// `durability`: `process` (the default) or `fsync`.
    pub durability: callgate_journal::Durability,
    /// `record_results`: record every code-mode run's results, not only
    /// when approvals are in use (JRN-004; data.md, "Recorded results").
    pub record_results: bool,
}

/// `[telemetry]` with an endpoint (JRN-006; data.md, "Telemetry").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetrySettings {
    /// `otlp_endpoint`: spans go to `<endpoint>/v1/traces`.
    pub endpoint: String,
    /// `headers`: each name, and its literal value or `secret:<name>`.
    pub headers: Vec<(String, String)>,
}

/// A config that [`check`] accepts, ready for `callgate serve`: what passes
/// `check` is exactly what loads.
#[derive(Debug)]
pub struct Loaded {
    /// The downstream servers, in the order the file lists them.
    pub servers: Vec<ServerConfig>,
    /// Every `[[rule]]`, of the main file and the included ones, and the
    /// rules of each preset `[policy] presets` names (GAT-006), compiled.
    pub policy: Policy,
    /// The presets `[policy] presets` names, in order (GAT-006).
    pub presets: Vec<String>,
    /// Every `[[label]]`, of the main file and the included ones, compiled
    /// with the kinds `[label_kinds]` declares (GAT-003): each call's labels
    /// are resolved with them before the gate decides.
    pub labels: Labels,
    /// The servers with `trust_annotations = true`, whose MCP annotations
    /// give their tools' labels when no operator entry does.
    pub trusted_servers: BTreeSet<String>,
    /// `[expose] mode`.
    pub expose: ExposeMode,
    /// `[expose] prompt` (DX-004): what the model is told of code mode.
    pub prompt: Prompt,
    /// `[journal]`.
    pub journal: JournalSettings,
    /// `[execute.limits]`: what is not set keeps the executor's default.
    pub execute_limits: ExecuteLimits,
    /// `pool_size` in `[execute]`: the warm workers; one per CPU when unset
    /// (APP-006).
    pub pool_size: Option<usize>,
    /// `output_store_mb` in `[execute]`: most MiB of outputs kept for all
    /// sessions together; `None` keeps the default, 256.
    pub output_store_mb: Option<u64>,
    /// `[execute] language`, or `python`, the only one (#182).
    pub language: String,
    /// `[execute] tier`, or `auto`; Tier 0 is the only one in effect (#182).
    pub tier: String,
    /// `calls_per_run` in `[limits]`: most tool calls one run may make.
    pub calls_per_run: Option<u64>,
    /// `denials_per_run` in `[limits]`: the denied call that ends a run
    /// (APP-008); `None` is no limit.
    pub denials_per_run: Option<u64>,
    /// `denials_per_conversation` in `[limits]`: the count of a
    /// conversation's denials past which it refuses every direct call and
    /// new script (APP-008); [`DEFAULT_DENIALS_PER_CONVERSATION`] when not
    /// set.
    pub denials_per_conversation: u32,
    /// What one server's tool listing may hold: `listing_mb`,
    /// `listing_tools`, `tool_description_kb` and `tool_schema_kb` in
    /// `[limits]`, each its default when not set (#162).
    pub listing: callgate_mcp::ListingLimits,
    /// `listing_ttl_max` in `[limits]`: the longest a server's listing is
    /// kept, `ttlMs` or not (CON-005).
    pub listing_ttl_max: Duration,
    /// `listing_ttl_min` of each server that sets it, by name: its listing
    /// is kept at least that long, whatever its `ttlMs` (CON-005, #490).
    pub listing_ttl_min: BTreeMap<String, Duration>,
    /// `result_kb` in `[limits]`: most KiB of one direct or passthrough
    /// result the client gets (DAT-002); `None` keeps the default, 64.
    pub result_kb: Option<u64>,
    /// `run_results_mb` in `[limits]`: most MiB all of a script's tool
    /// results may add up to (DAT-002); `None` keeps the default, 64.
    pub run_results_mb: Option<u64>,
    /// `[secrets]`.
    pub secrets: SecretsSettings,
    /// Whether a server setting, or a `[telemetry]` header, refers to a
    /// `secret:<name>`.
    pub uses_secrets: bool,
    /// `[telemetry]`, when `otlp_endpoint` is set (JRN-006).
    pub telemetry: Option<TelemetrySettings>,
    /// `[servers]`: which servers may start (CON-006).
    pub server_lists: std::sync::Arc<callgate_mcp::ServerLists>,
    /// `[servers] load`: when `serve` begins to load its servers (CON-001).
    pub server_load: ServerLoad,
    /// `[expose] code_only`, `direct_only` and `direct` (EXP-004).
    pub calling_modes: crate::calling::CallingModes,
    /// `[approvals]` (APP-005).
    pub approvals: ApprovalSettings,
    /// `[taint] conversation_ttl` (GAT-005): how long a conversation's taint
    /// lasts with no activity.
    pub conversation_ttl: Duration,
    /// `callgate.lock`, next to the main config file: the pins of the
    /// servers' tools (CON-004).
    pub lock_path: PathBuf,
    /// The files the main file includes, in include order (#297).
    pub included: Vec<PathBuf>,
    /// The main config file, as it was given.
    pub path: PathBuf,
    /// The bytes it was loaded from: the main file's, then each included
    /// file's that was read, in the order they were read. `serve` watches
    /// them for a change of policy (GAT-009).
    pub sources: Vec<(PathBuf, Vec<u8>)>,
    /// What `check` would warn about.
    pub warnings: Vec<Diagnostic>,
}

impl Loaded {
    /// Whether approvals are in use: the policy can ask and `[approvals]
    /// channels` names a channel (ruling 2 on #215). Static, so `serve`,
    /// `doctor` and `check` agree without a listing (ruling 3 on #221).
    pub fn approvals_in_use(&self) -> bool {
        self.policy.can_ask() && !self.approvals.channels.is_empty()
    }

    /// Whether `serve` keeps the store of runs suspended for approval
    /// (APP-006): once `[approvals] channels` names a channel, whether or
    /// not the policy can ask now. A run stored while the policy asked is
    /// then resumed after a change that stops it asking, and gets the new
    /// verdict (Q4 on #280, which amends ruling 2 on #215 for this case).
    /// In every mode: a direct or passthrough call that waits past the
    /// short wait is stored as a one-call run, and the same call resumes it
    /// (#390, where the architect ruled one rule for every mode). Static,
    /// as [`approvals_in_use`](Self::approvals_in_use) is.
    pub fn keeps_suspended_runs(&self) -> bool {
        !self.approvals.channels.is_empty()
    }

    /// Whether `serve` offers `resume_run` (APP-006): where it keeps
    /// stored runs ([`keeps_suspended_runs`](Self::keeps_suspended_runs)),
    /// except in passthrough, which offers no meta-tools; there the same
    /// call resumes its one-call run (#390), and a script's run stored by
    /// another mode cannot be resumed.
    pub fn offers_resume_run(&self) -> bool {
        self.expose != ExposeMode::Passthrough && self.keeps_suspended_runs()
    }

    /// Whether `serve` needs the approval binding key,
    /// `callgate.approval-key`: when approvals are in use, or it keeps
    /// suspended runs, whose requests it reads; so a config without either
    /// starts with the secrets it has today (#206 ruling 4). `doctor` checks
    /// the key by the same rule.
    pub fn needs_approval_key(&self) -> bool {
        self.approvals_in_use() || self.keeps_suspended_runs()
    }

    /// Whether `serve` needs the resume key, `callgate.resume-key`, which
    /// signs the `requestState` that resumes a suspended run: by the
    /// approval key's rule (OQ3 on #218). `doctor` checks it by the same
    /// rule.
    pub fn needs_resume_key(&self) -> bool {
        self.needs_approval_key()
    }

    /// Whether results are recorded (data.md, "Recorded results"): only for
    /// code-mode runs, so only when `[expose] mode` offers `execute_code`,
    /// and then when `[approvals] channels` names a channel or `[journal]
    /// record_results` is set (rulings 2 on #221). Whatever the policy says:
    /// a reload can make it ask while a run goes on, and a run stored then
    /// resumes from the results of the calls it made before (Q4 (a) of the
    /// ruling on #697's design note). Static, as
    /// [`keeps_suspended_runs`](Self::keeps_suspended_runs) is.
    pub fn records_results(&self) -> bool {
        self.expose != ExposeMode::Passthrough
            && (self.keeps_suspended_runs() || self.journal.record_results)
    }

    /// Whether `serve` needs the result key, `callgate.result-key`: when
    /// results are recorded, or it keeps suspended runs, which are sealed
    /// under it with their results; so a config with neither starts with
    /// the secrets it has today (#206 ruling 4). `doctor` checks the key by
    /// the same rule.
    pub fn needs_result_key(&self) -> bool {
        self.records_results() || self.keeps_suspended_runs()
    }

    /// The most bytes `callgate.lock` may hold (CON-004; #243 review): every
    /// server's whole listing within its `listing_mb` cap, four times over
    /// for the lock's indented JSON, and 1 MiB for the pins and keys. A
    /// longer file, like a pipe or a device, is refused, so reading the lock
    /// never hangs or runs without end.
    pub fn lock_bound(&self) -> usize {
        self.servers
            .len()
            .max(1)
            .saturating_mul(self.listing.listing_bytes)
            .saturating_mul(4)
            .saturating_add(MAX_CONFIG_BYTES)
    }

    /// Whether `serve` needs the journal MAC key: when redaction can apply,
    /// that is, `[journal] redact` is set or a server refers to a secret
    /// (data.md, "Journal"). `doctor` checks the key by the same rule.
    pub fn needs_journal_mac(&self) -> bool {
        !self.journal.redact.is_empty() || self.uses_secrets
    }
}

/// `[approvals]`, as `check` accepted it (APP-005; gate.md, "Channels").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalSettings {
    /// `channels`: `terminal`, `mcp` and `callback`, in the order written;
    /// none means every ask is `approval_unavailable` at once.
    pub channels: Vec<String>,
    /// `timeout`: how long a request waits for an answer, 10 minutes by
    /// default.
    pub timeout: Duration,
    /// `short_wait`: how long a run waiting for an answer keeps its worker
    /// before it is suspended, 30 seconds by default (APP-006).
    pub short_wait: Duration,
    /// `[approvals.callback]`, when set.
    pub callback: Option<CallbackSettings>,
}

/// `[approvals.callback]` (interface.md, "Approval callback"): where
/// requests go, where answers come, and the secret both are signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackSettings {
    /// `url`: `http` or `https` to a literal loopback address.
    pub url: String,
    /// `listen`: the loopback address and port answers come to.
    pub listen: std::net::SocketAddr,
    /// `secret`: the secret the HMAC key is read from.
    pub secret: SecretName,
}

/// The values `serve` applies for the settings that have a default in
/// code, each default applied here once (#197): `serve` builds its script
/// limits, its kept outputs and its journal from it, and [`effective`]
/// shows it. A server's own defaults are applied as its [`ServerConfig`] is
/// built, and read back from it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Resolved {
    /// `[execute.limits]`, and `calls_per_run` and `denials_per_run` in
    /// `[limits]`.
    pub(crate) script: crate::script::ScriptLimits,
    /// `[execute] output_store_mb`.
    pub(crate) output_store_mb: u64,
    /// `[journal] queue_capacity`.
    pub(crate) queue_capacity: usize,
    /// `[journal] write_timeout`.
    pub(crate) write_timeout: Duration,
    /// `[limits] result_kb` and `run_results_mb` (DAT-002).
    pub(crate) sizes: crate::sizes::SizeLimits,
}

/// `loaded` with every default applied ([`Resolved`]).
pub(crate) fn resolve(loaded: &Loaded) -> Resolved {
    let sizes = crate::sizes::SizeLimits::from_config(loaded.result_kb, loaded.run_results_mb);
    Resolved {
        script: crate::script::ScriptLimits {
            run_results_mb: sizes.run_results_mb,
            ..crate::script::ScriptLimits::from_config(
                &loaded.execute_limits,
                loaded.calls_per_run,
                loaded.denials_per_run,
            )
        },
        output_store_mb: loaded
            .output_store_mb
            .unwrap_or(crate::outputs::DEFAULT_STORE_MB),
        queue_capacity: loaded
            .journal
            .queue_capacity
            .unwrap_or(callgate_journal::DEFAULT_QUEUE_CAPACITY),
        write_timeout: loaded
            .journal
            .write_timeout
            .unwrap_or(callgate_journal::DEFAULT_WRITE_TIMEOUT),
        sizes,
    }
}

/// The value in effect for every key that has a default in code (#197),
/// keyed by its path in docs/reference/config.md (`execute.limits.wall_ms`,
/// `server.<name>.timeout`), each as TOML text in config.md's notation
/// (`30000`, `"60s"`, `"process"`, `[]`). What a config sets is shown as
/// set, but an `env` or header value only by name: `secret:<name>`, or
/// `set` for a literal (#199). It comes from [`resolve`] and each server's [`ServerConfig`], which
/// `serve` builds from, so no default is copied here.
pub fn effective(loaded: &Loaded) -> BTreeMap<String, String> {
    let resolved = resolve(loaded);
    let mut map = BTreeMap::new();
    for server in &loaded.servers {
        let name = server.name();
        let configured = server.configured();
        let key = |key: &str| format!("server.{name}.{key}");
        map.insert(key("args"), toml_array(configured.args));
        map.insert(key("env"), toml_names(configured.env));
        map.insert(key("env_inherit"), toml_array(configured.env_inherit));
        map.insert(key("headers"), toml_names(configured.headers));
        map.insert(
            key("trust_annotations"),
            loaded.trusted_servers.contains(name).to_string(),
        );
        map.insert(key("timeout"), toml_duration(configured.timeout));
        map.insert(key("concurrency"), configured.concurrency.to_string());
    }
    map.insert(
        "label_kinds.sources".into(),
        toml_array(&loaded.labels.declared(labels::Kind::Source)),
    );
    map.insert(
        "label_kinds.sinks".into(),
        toml_array(&loaded.labels.declared(labels::Kind::Sink)),
    );
    map.insert("expose.mode".into(), toml_text(loaded.expose.as_str()));
    map.insert("expose.prompt".into(), toml_text(loaded.prompt.as_str()));
    map.insert("policy.presets".into(), toml_array(&loaded.presets));
    map.insert("execute.language".into(), toml_text(&loaded.language));
    map.insert("execute.tier".into(), toml_text(&loaded.tier));
    map.insert(
        "execute.output_store_mb".into(),
        resolved.output_store_mb.to_string(),
    );
    let script = resolved.script;
    for (key, value) in [
        ("wall_ms", script.wall_ms),
        ("cpu_ms", script.cpu_ms),
        ("memory_mb", script.memory_mb),
        ("output_kb", script.output_kb),
        ("recursion", u64::from(script.recursion)),
    ] {
        map.insert(format!("execute.limits.{key}"), value.to_string());
    }
    map.insert(
        "limits.calls_per_run".into(),
        script.calls_per_run.to_string(),
    );
    map.insert(
        "limits.denials_per_conversation".into(),
        loaded.denials_per_conversation.to_string(),
    );
    map.insert(
        "limits.result_kb".into(),
        resolved.sizes.result_kb.to_string(),
    );
    map.insert(
        "limits.run_results_mb".into(),
        resolved.sizes.run_results_mb.to_string(),
    );
    let listing = &loaded.listing;
    for (key, value) in [
        ("listing_mb", listing.listing_bytes / 1_048_576),
        ("listing_tools", listing.tools),
        ("tool_description_kb", listing.description_bytes / 1_024),
        ("tool_schema_kb", listing.schema_bytes / 1_024),
    ] {
        map.insert(format!("limits.{key}"), value.to_string());
    }
    map.insert(
        "limits.listing_ttl_max".into(),
        toml_duration(loaded.listing_ttl_max),
    );
    let approvals = &loaded.approvals;
    map.insert("approvals.channels".into(), toml_array(&approvals.channels));
    map.insert("approvals.timeout".into(), toml_duration(approvals.timeout));
    map.insert(
        "approvals.short_wait".into(),
        toml_duration(approvals.short_wait),
    );
    map.insert(
        "taint.conversation_ttl".into(),
        toml_duration(loaded.conversation_ttl),
    );
    if let Some(callback) = &approvals.callback {
        // The URL is the operator's own, to loopback, with no credential:
        // `check` refuses one with a user name or password.
        map.insert("approvals.callback.url".into(), toml_text(&callback.url));
        map.insert(
            "approvals.callback.listen".into(),
            toml_text(&callback.listen.to_string()),
        );
        map.insert(
            "approvals.callback.secret".into(),
            toml_text(&format!("secret:{}", callback.secret)),
        );
    }
    if let Some(path) = &loaded.journal.path {
        map.insert(
            "journal.store".into(),
            toml_text(&format!("sqlite:{}", path.display())),
        );
    }
    let redact: Vec<String> = loaded.journal.redact.clone();
    map.insert("journal.redact".into(), toml_array(&redact));
    map.insert(
        "journal.queue_capacity".into(),
        resolved.queue_capacity.to_string(),
    );
    map.insert(
        "journal.write_timeout".into(),
        toml_duration(resolved.write_timeout),
    );
    map.insert(
        "journal.durability".into(),
        toml_text(loaded.journal.durability.as_str()),
    );
    map.insert(
        "journal.record_results".into(),
        loaded.journal.record_results.to_string(),
    );
    // `[telemetry]` (JRN-006): the endpoint when set; header names, and a
    // secret's reference, never a literal value.
    if let Some(telemetry) = &loaded.telemetry {
        map.insert(
            "telemetry.otlp_endpoint".into(),
            toml_text(&telemetry.endpoint),
        );
    }
    map.insert(
        "telemetry.headers".into(),
        toml_names(loaded.telemetry.as_ref().map_or(&[][..], |t| &t.headers)),
    );
    // `[servers]` (CON-006): each entry as an inline table.
    let entries = |list: &[callgate_mcp::ServerEntry]| {
        let shown: Vec<String> = list
            .iter()
            .map(|entry| format!("{{ {} = {} }}", entry.kind(), toml_text(&entry.value())))
            .collect();
        format!("[{}]", shown.join(", "))
    };
    if let Some(allow) = loaded.server_lists.allow() {
        map.insert("servers.allow".into(), entries(allow));
    }
    map.insert("servers.deny".into(), entries(loaded.server_lists.deny()));
    map.insert(
        "servers.load".into(),
        toml_text(loaded.server_load.as_str()),
    );
    map.insert("secrets.backend".into(), toml_text(&loaded.secrets.backend));
    if let Some(file) = &loaded.secrets.file {
        map.insert(
            "secrets.file".into(),
            toml_text(&file.display().to_string()),
        );
    }
    map
}

/// `text` as a TOML basic string.
fn toml_text(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `items` as a TOML array of strings.
fn toml_array(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|item| toml_text(item)).collect();
    format!("[{}]", items.join(", "))
}

/// `pairs` (`env` or `headers`) as a TOML inline table, each key quoted,
/// each value by name only (#199): a `secret:<name>` reference as it is,
/// any other value as `set`, since it may be a credential written in the
/// config.
fn toml_names(pairs: &[(String, String)]) -> String {
    if pairs.is_empty() {
        return "{}".into();
    }
    let pairs: Vec<String> = pairs
        .iter()
        .map(|(key, value)| {
            let shown = if value.starts_with("secret:") {
                value.as_str()
            } else {
                "set"
            };
            format!("{} = {}", toml_text(key), toml_text(shown))
        })
        .collect();
    format!("{{ {} }}", pairs.join(", "))
}

/// `duration` as a config duration: whole seconds when it is, else
/// milliseconds.
fn toml_duration(duration: Duration) -> String {
    let ms = duration.as_millis();
    if ms.is_multiple_of(1000) {
        toml_text(&format!("{}s", ms / 1000))
    } else {
        toml_text(&format!("{ms}ms"))
    }
}

/// Checks `bytes`, the config at `main`, and loads it.
pub fn load(main: &Path, bytes: &[u8]) -> Result<Loaded, Vec<Diagnostic>> {
    load_with(main, bytes, &mut |path| read_config(path))
}

/// [`load`], reading included files with `read`.
pub fn load_with(
    main: &Path,
    bytes: &[u8],
    read: &mut dyn FnMut(&Path) -> io::Result<Vec<u8>>,
) -> Result<Loaded, Vec<Diagnostic>> {
    let mut sources = vec![(main.to_path_buf(), bytes.to_vec())];
    let mut recording = |path: &Path| {
        let read = read(path);
        if let Ok(bytes) = &read {
            sources.push((path.to_path_buf(), bytes.clone()));
        }
        read
    };
    let (summary, policy, labels) = analyze(main, bytes, &mut recording)?;
    // `analyze` accepted the file, so every value below has its checked type.
    let source = decode(bytes).map_err(|d| vec![d])?;
    let root = DeTable::parse(source).map_err(|err| vec![syntax_error(source, &err)])?;
    let root = root.get_ref();
    fn table<'a, 'i>(parent: &'a DeTable<'i>, key: &str) -> Option<&'a DeTable<'i>> {
        parent.get(key).and_then(|value| value.get_ref().as_table())
    }
    fn text(parent: &DeTable<'_>, key: &str) -> Option<String> {
        parent
            .get(key)
            .and_then(|value| value.get_ref().as_str())
            .map(str::to_owned)
    }
    fn strings(parent: &DeTable<'_>, key: &str) -> Vec<String> {
        parent
            .get(key)
            .and_then(|value| value.get_ref().as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get_ref().as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }
    fn number(parent: &DeTable<'_>, key: &str) -> Option<i64> {
        match parent.get(key).map(|value| value.get_ref()) {
            Some(DeValue::Integer(i)) => integer(i),
            _ => None,
        }
    }
    fn duration(parent: &DeTable<'_>, key: &str) -> Option<Duration> {
        text(parent, key)
            .and_then(|t| duration_ms(&t, true))
            .map(Duration::from_millis)
    }

    let env = |name: &str| std::env::var_os(name);
    let mut uses_secrets = false;
    let mut servers = Vec::new();
    let mut trusted_servers = BTreeSet::new();
    let mut listing_ttl_min = BTreeMap::new();
    if let Some(entries) = table(root, "server") {
        // A table iterates by key; the file's order is the order of the spans.
        let mut entries: Vec<_> = entries.iter().collect();
        entries.sort_by_key(|(name, _)| name.span().start);
        for (name, entry) in entries {
            let Some(entry) = entry.get_ref().as_table() else {
                continue;
            };
            let name = name.get_ref().to_string();
            if matches!(
                entry.get("trust_annotations").map(|v| v.get_ref()),
                Some(DeValue::Boolean(true))
            ) {
                trusted_servers.insert(name.clone());
            }
            let mut server = if let Some(command) = text(entry, "command") {
                let mut server = ServerConfig::stdio(&name, command)
                    .args(strings(entry, "args"))
                    .env_inherit(strings(entry, "env_inherit"));
                if let Some(vars) = table(entry, "env") {
                    for (key, value) in vars.iter() {
                        if let Some(value) = value.get_ref().as_str() {
                            uses_secrets |= value.starts_with("secret:");
                            server = server.env(key.get_ref().to_string(), value);
                        }
                    }
                }
                server
            } else if let Some(url) = text(entry, "url") {
                let mut server = ServerConfig::http(&name, url);
                if let Some(auth) = text(entry, "auth") {
                    uses_secrets |= auth.starts_with("secret:");
                    server = server.auth(auth);
                }
                if let Some(headers) = table(entry, "headers") {
                    for (header, value) in headers.iter() {
                        if let Some(value) = value.get_ref().as_str() {
                            uses_secrets |= value.starts_with("secret:");
                            server = server.header(header.get_ref().to_string(), value);
                        }
                    }
                }
                server
            } else {
                continue;
            };
            if let Some(timeout) = duration(entry, "timeout") {
                server = server.timeout(timeout);
            }
            if let Some(shortest) = duration(entry, "listing_ttl_min") {
                listing_ttl_min.insert(name.clone(), shortest);
            }
            if let Some(limit) = number(entry, "concurrency").and_then(|n| usize::try_from(n).ok())
            {
                server = server.concurrency(limit);
            }
            servers.push(server);
        }
    }

    let expose = match table(root, "expose")
        .and_then(|t| text(t, "mode"))
        .as_deref()
    {
        Some("passthrough") => ExposeMode::Passthrough,
        Some("hybrid") => ExposeMode::Hybrid,
        _ => ExposeMode::Code,
    };
    let prompt = table(root, "expose")
        .and_then(|t| text(t, "prompt"))
        .and_then(|name| Prompt::named(&name))
        .unwrap_or_default();
    let calling_modes = {
        let expose = table(root, "expose");
        let patterns = |key: &str| expose.map(|t| strings(t, key)).unwrap_or_default();
        crate::calling::CallingModes::new(
            &patterns("code_only"),
            &patterns("direct_only"),
            &patterns("direct"),
        )
    };
    let section = table(root, "journal");
    let store = section.and_then(|t| text(t, "store"));
    let path = match store.as_deref() {
        Some(store) => store_path(store, main.parent().unwrap_or(Path::new("")), &env),
        None => default_journal(&env),
    };
    let journal = JournalSettings {
        path,
        redact: section.map(|t| strings(t, "redact")).unwrap_or_default(),
        queue_capacity: section
            .and_then(|t| number(t, "queue_capacity"))
            .and_then(|n| usize::try_from(n).ok()),
        write_timeout: section.and_then(|t| duration(t, "write_timeout")),
        durability: section
            .and_then(|t| text(t, "durability"))
            .and_then(|name| callgate_journal::Durability::parse(&name))
            .unwrap_or_default(),
        record_results: section.is_some_and(|t| {
            matches!(
                t.get("record_results").map(|v| v.get_ref()),
                Some(DeValue::Boolean(true))
            )
        }),
    };
    // `[telemetry]` (JRN-006): on only with an endpoint.
    let telemetry = table(root, "telemetry").and_then(|t| {
        let endpoint = text(t, "otlp_endpoint").filter(|e| !e.is_empty())?;
        let headers = table(t, "headers")
            .map(|headers| {
                headers
                    .iter()
                    .filter_map(|(name, value)| {
                        Some((
                            name.get_ref().to_string(),
                            value.get_ref().as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(TelemetrySettings { endpoint, headers })
    });
    let limits = table(root, "execute").and_then(|t| table(t, "limits"));
    let limit = |key: &str| {
        limits
            .and_then(|t| number(t, key))
            .and_then(|n| u64::try_from(n).ok())
    };
    let execute_limits = ExecuteLimits {
        wall_ms: limit("wall_ms"),
        cpu_ms: limit("cpu_ms"),
        memory_mb: limit("memory_mb"),
        output_kb: limit("output_kb"),
        recursion: limit("recursion").and_then(|n| u32::try_from(n).ok()),
    };
    let output_store_mb = table(root, "execute")
        .and_then(|t| number(t, "output_store_mb"))
        .and_then(|n| u64::try_from(n).ok());
    let pool_size = table(root, "execute")
        .and_then(|t| number(t, "pool_size"))
        .and_then(|n| usize::try_from(n).ok());
    let calls_per_run = table(root, "limits")
        .and_then(|t| number(t, "calls_per_run"))
        .and_then(|n| u64::try_from(n).ok());
    let denials_per_run = table(root, "limits")
        .and_then(|t| number(t, "denials_per_run"))
        .and_then(|n| u64::try_from(n).ok());
    let denials_per_conversation = table(root, "limits")
        .and_then(|t| number(t, "denials_per_conversation"))
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(DEFAULT_DENIALS_PER_CONVERSATION);
    let size_limit = |key: &str| {
        table(root, "limits")
            .and_then(|t| number(t, key))
            .and_then(|n| u64::try_from(n).ok())
    };
    let listing_key = |key: &str, default: usize| {
        table(root, "limits")
            .and_then(|t| number(t, key))
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(default)
    };
    let defaults = callgate_mcp::ListingLimits::DEFAULT;
    let listing = callgate_mcp::ListingLimits::from_keys(
        listing_key("listing_mb", defaults.listing_bytes / 1_048_576),
        listing_key("listing_tools", defaults.tools),
        listing_key("tool_description_kb", defaults.description_bytes / 1_024),
        listing_key("tool_schema_kb", defaults.schema_bytes / 1_024),
    );
    Ok(Loaded {
        servers,
        policy,
        presets: presets(bytes),
        labels,
        trusted_servers,
        expose,
        prompt,
        journal,
        execute_limits,
        output_store_mb,
        pool_size,
        language: table(root, "execute")
            .and_then(|t| text(t, "language"))
            .unwrap_or_else(|| DEFAULT_LANGUAGE.to_owned()),
        tier: table(root, "execute")
            .and_then(|t| text(t, "tier"))
            .unwrap_or_else(|| DEFAULT_TIER.to_owned()),
        calls_per_run,
        denials_per_run,
        denials_per_conversation,
        listing,
        listing_ttl_max: table(root, "limits")
            .and_then(|t| duration(t, "listing_ttl_max"))
            .unwrap_or(DEFAULT_LISTING_TTL_MAX),
        listing_ttl_min,
        result_kb: size_limit("result_kb"),
        run_results_mb: size_limit("run_results_mb"),
        secrets: secrets_settings(bytes),
        uses_secrets: uses_secrets
            || telemetry
                .as_ref()
                .is_some_and(|t| t.headers.iter().any(|(_, v)| v.starts_with("secret:"))),
        telemetry,
        calling_modes,
        conversation_ttl: table(root, "taint")
            .and_then(|t| duration(t, "conversation_ttl"))
            .unwrap_or(DEFAULT_CONVERSATION_TTL),
        approvals: ApprovalSettings {
            channels: table(root, "approvals")
                .map(|t| strings(t, "channels"))
                .unwrap_or_default(),
            timeout: table(root, "approvals")
                .and_then(|t| duration(t, "timeout"))
                .unwrap_or(DEFAULT_APPROVAL_TIMEOUT),
            short_wait: table(root, "approvals")
                .and_then(|t| text(t, "short_wait"))
                .and_then(|value| zero_or_duration_ms(&value, &SHORT_WAIT))
                .map_or(DEFAULT_SHORT_WAIT, Duration::from_millis),
            callback: table(root, "approvals")
                .and_then(|t| table(t, "callback"))
                .and_then(|t| {
                    let listen = crate::approvals::listen_address(&text(t, "listen")?).ok()?;
                    let secret = text(t, "secret")?;
                    let secret = SecretName::parse(secret.strip_prefix("secret:")?).ok()?;
                    Some(CallbackSettings {
                        url: text(t, "url")?,
                        listen,
                        secret,
                    })
                }),
        },
        lock_path: main
            .parent()
            .unwrap_or(Path::new(""))
            .join(callgate_catalog::lock::LOCK_FILE),
        server_lists: std::sync::Arc::new(server_lists(root)),
        server_load: root
            .get("servers")
            .and_then(|v| v.get_ref().as_table())
            .and_then(|t| text(t, "load"))
            .and_then(|name| ServerLoad::parse(&name))
            .unwrap_or_default(),
        warnings: summary.warnings,
        included: summary.included,
        path: main.to_path_buf(),
        sources,
    })
}

/// Whether `endpoint` may receive spans (ruling 1 on #223): `https://` to
/// any host, `http://` only to a loopback address; why not when it may not.
///
/// It is parsed with the exporter's own `Url` (finding 6 of the review of
/// #252), so what passes is exactly what loads: a URL the exporter cannot
/// parse, user info, a query or a fragment (where `/v1/traces` would land)
/// are refused, and the loopback rule applies to the host the exporter
/// would connect to. That host must also be written as itself, a literal
/// address, not as a decimal or short form that `Url` reads as one.
#[cfg(feature = "telemetry")]
pub(crate) fn otlp_endpoint(endpoint: &str) -> Result<(), &'static str> {
    use reqwest::Url;

    let not_a_url = "must be an `https://` URL, or `http://` to a loopback address";
    // Lower case only, as written; `Url` would also take `HTTP://`, and
    // drop surrounding spaces and inner tabs and newlines.
    let (secure, rest) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(not_a_url);
    };
    if endpoint
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("must be a URL with a host and no user info");
    }
    let url = Url::parse(endpoint).map_err(|_| not_a_url)?;
    if !url.username().is_empty() || url.password().is_some() || url.host().is_none() {
        return Err("must be a URL with a host and no user info");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(
            "must have no query (`?`) or fragment (`#`): spans go to `<endpoint>/v1/traces`",
        );
    }
    if secure {
        return Ok(());
    }
    // The host the exporter connects to: an IPv6 address in brackets.
    let host = url.host_str().unwrap_or_default();
    let written = rest.starts_with(host);
    let address = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let loopback = address
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| address.is_loopback());
    if written && loopback {
        Ok(())
    } else {
        Err("sends spans in the clear: `http://` is only for a loopback address")
    }
}

/// Without the `telemetry` feature a set endpoint is refused before this
/// is asked.
#[cfg(not(feature = "telemetry"))]
pub(crate) fn otlp_endpoint(_endpoint: &str) -> Result<(), &'static str> {
    Ok(())
}

/// `[servers]`' lists in `root`, which `check` accepted (CON-006): an
/// entry it would refuse is left out.
fn server_lists(root: &DeTable<'_>) -> callgate_mcp::ServerLists {
    let Some(table) = root.get("servers").and_then(|v| v.get_ref().as_table()) else {
        return callgate_mcp::ServerLists::default();
    };
    let entries = |key: &str| -> Option<Vec<callgate_mcp::ServerEntry>> {
        let items = table.get(key)?.get_ref().as_array()?;
        Some(
            items
                .iter()
                .filter_map(|item| {
                    let entry = item.get_ref().as_table()?;
                    let (kind, value) = entry.iter().next()?;
                    let text = value.get_ref().as_str()?;
                    match kind.get_ref().as_ref() {
                        "name" => callgate_mcp::ServerEntry::name(text).ok(),
                        "command" => callgate_mcp::ServerEntry::command(text).ok(),
                        "url" => callgate_mcp::ServerEntry::url(text).ok(),
                        _ => None,
                    }
                })
                .collect(),
        )
    };
    callgate_mcp::ServerLists::new(entries("allow"), entries("deny").unwrap_or_default())
}

/// The file as text: within the size limit, not empty, valid UTF-8.
fn decode(bytes: &[u8]) -> Result<&str, Diagnostic> {
    let whole_file = |message: String, hint: String| Diagnostic {
        file: None,
        position: None,
        message,
        hint: Some(hint),
    };
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(whole_file(
            format!("the file is larger than the 1 MiB limit ({MAX_CONFIG_BYTES} bytes)"),
            "a callgate.toml is a few kilobytes; check that this is the right file".into(),
        ));
    }
    if bytes.is_empty() {
        return Err(whole_file(
            "the file is empty".into(),
            format!("a config starts with `version = {CONFIG_VERSION}`"),
        ));
    }
    std::str::from_utf8(bytes).map_err(|err| {
        let at = err.valid_up_to();
        Diagnostic {
            file: None,
            position: Some(position(bytes, at)),
            message: format!("the file is not valid UTF-8 (byte 0x{:02X})", bytes[at]),
            hint: Some("save the file as UTF-8".into()),
        }
    })
}

/// The position of byte `offset`; `bytes[..offset]` must be valid UTF-8.
pub(crate) fn position(bytes: &[u8], offset: usize) -> Position {
    let before = std::str::from_utf8(&bytes[..offset]).unwrap_or_default();
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    Position {
        line: before.matches('\n').count() + 1,
        column: before[line_start..].chars().count() + 1,
    }
}

fn syntax_error(source: &str, err: &toml::de::Error) -> Diagnostic {
    let span = err.span();
    let mut message = err.message().trim().replace('\n', "; ");
    let mut hint = None;
    if message == "duplicate key" {
        if let Some(key) = span.as_ref().and_then(|s| source.get(s.clone())) {
            message = format!("duplicate key `{}`", key.trim_matches('"'));
        }
        hint = Some("each table and key may appear only once; rename or merge them".into());
    }
    Diagnostic {
        file: None,
        position: span.map(|s| position(source.as_bytes(), s.start.min(source.len()))),
        message: format!("invalid TOML: {message}"),
        hint,
    }
}

type Value<'i> = Spanned<DeValue<'i>>;

struct Checker {
    /// The file being checked: its text, and `None` for the main file.
    source: String,
    file: Option<PathBuf>,
    /// The main file's path as given, for messages that point into it.
    main_name: String,
    /// The file's place: 0 for the main file, then include order.
    order: usize,
    diagnostics: Vec<(usize, Diagnostic)>,
    /// State merged across files: where each rule id is first defined.
    rule_ids: HashMap<String, String>,
    /// Each declared custom label: its kind, its file and where it is declared.
    label_kinds: HashMap<String, (&'static str, Option<PathBuf>, String)>,
    /// Each tool pattern given labels by an entry without `when`: the
    /// entry (numbered across files) and where.
    operator_labels: Vec<(String, usize, String)>,
    /// `[[label]]` entries seen so far, across files.
    label_entries: usize,
    /// Every complete `[[label]]`, across files, for the label resolver.
    label_rules: Vec<LabelRule>,
    /// Every complete `[[rule]]`, across files, for the gate's compiler.
    policy_rules: Vec<Rule>,
    /// The presets `[policy] presets` names, each once, in order (GAT-006).
    presets: Vec<&'static str>,
    /// Every complete `[[budget]]`, for the gate's compiler (GAT-007).
    budgets: Vec<Budget>,
    /// Every valid `[server.*]` name, for the budget-pattern warning.
    server_names: Vec<String>,
    /// Each budget tool pattern, checked against the servers once every file
    /// is read: its file order, file, position, budget and text.
    budget_patterns: Vec<(usize, Option<PathBuf>, Position, String, String)>,
    /// Where each budget id is first defined.
    budget_ids: HashMap<String, String>,
    /// The compiled policy, once [`Checker::policy`] has built it.
    compiled: Option<Policy>,
    /// The compiled labels, once [`Checker::policy`] has built them.
    compiled_labels: Option<Labels>,
    /// Warnings, by file order like the errors.
    warnings: Vec<(usize, Diagnostic)>,
    /// The first rule whose verdict is `ask`, in file order.
    first_ask: Option<FirstAsk>,
    /// The first loaded preset that can ask, for the same warning when no
    /// rule of the config asks (ruling on #213).
    first_preset_ask: Option<FirstAsk>,
    /// Whether `[approvals] channels` names a channel.
    channels_listed: bool,
}

/// Where the first `ask` rule is, for the warning when no channel is listed.
struct FirstAsk {
    order: usize,
    file: Option<PathBuf>,
    position: Position,
    ctx: String,
}

impl Checker {
    fn new(main_source: &str, main_name: String) -> Self {
        Self {
            source: main_source.to_owned(),
            file: None,
            main_name,
            order: 0,
            diagnostics: Vec::new(),
            rule_ids: HashMap::new(),
            label_kinds: HashMap::new(),
            operator_labels: Vec::new(),
            label_entries: 0,
            label_rules: Vec::new(),
            policy_rules: Vec::new(),
            presets: Vec::new(),
            budgets: Vec::new(),
            server_names: Vec::new(),
            budget_patterns: Vec::new(),
            budget_ids: HashMap::new(),
            compiled: None,
            compiled_labels: None,
            warnings: Vec::new(),
            first_ask: None,
            first_preset_ask: None,
            channels_listed: false,
        }
    }

    /// Continues in another file (`None` for the main file).
    fn enter(&mut self, source: &str, file: Option<PathBuf>, order: usize) {
        source.clone_into(&mut self.source);
        self.file = file;
        self.order = order;
    }

    fn push(&mut self, order: usize, diagnostic: Diagnostic) {
        self.diagnostics.push((order, diagnostic));
    }

    /// `file:line:column` of `span` in the current file, for messages.
    fn location(&self, span: &Range<usize>) -> String {
        let at = position(self.source.as_bytes(), span.start);
        let name = match &self.file {
            Some(file) => file.display().to_string(),
            None => self.main_name.clone(),
        };
        format!("{name}:{}:{}", at.line, at.column)
    }

    /// The diagnostics in file order, then by position.
    /// The warnings, ordered by file and position.
    fn take_warnings(&mut self) -> Vec<Diagnostic> {
        let mut warnings = std::mem::take(&mut self.warnings);
        warnings.sort_by_key(|(order, d)| (*order, d.position.map(|p| (p.line, p.column))));
        warnings.into_iter().map(|(_, d)| d).collect()
    }

    fn finish(self) -> Result<(), Vec<Diagnostic>> {
        if self.diagnostics.is_empty() {
            return Ok(());
        }
        let mut diagnostics = self.diagnostics;
        diagnostics.sort_by_key(|(order, d)| (*order, d.position.map(|p| (p.line, p.column))));
        Err(diagnostics.into_iter().map(|(_, d)| d).collect())
    }

    fn error(&mut self, span: Option<Range<usize>>, message: String, hint: Option<String>) {
        let position = span.map(|s| position(self.source.as_bytes(), s.start));
        let diagnostic = Diagnostic {
            file: self.file.clone(),
            position,
            message,
            hint,
        };
        self.diagnostics.push((self.order, diagnostic));
    }

    /// Reads the files the main file includes, in order, as `(order, path,
    /// text)`. Problems with the list itself are reported in the main file.
    fn includes(
        &mut self,
        root: &DeTable<'_>,
        main: &Path,
        read: &mut dyn FnMut(&Path) -> io::Result<Vec<u8>>,
    ) -> Vec<(usize, PathBuf, String)> {
        let mut loaded = Vec::new();
        let Some(value) = root.get("include") else {
            return loaded;
        };
        let Some(items) = self.array_of(value, "`include`", "an array of paths") else {
            return loaded;
        };
        if items.len() > MAX_INCLUDES {
            self.error(
                Some(value.span()),
                format!(
                    "`include` lists {} files; at most {MAX_INCLUDES} are allowed",
                    items.len()
                ),
                Some("merge some of the included files".into()),
            );
        }
        let base = main.parent().unwrap_or(Path::new(""));
        let main_identity = fs::canonicalize(main).ok();
        let mut seen = HashSet::new();
        for (index, item) in items.iter().take(MAX_INCLUDES).enumerate() {
            let Some(entry) = self.string(item, "each entry of `include`") else {
                continue;
            };
            if entry.is_empty() {
                self.error(
                    Some(item.span()),
                    "an entry of `include` is empty".into(),
                    None,
                );
                continue;
            }
            let path = base.join(entry);
            let shown = path.display().to_string();
            // Two spellings of one file (`a.toml`, `./a.toml`) are the same file.
            let identity = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if main_identity.as_ref() == Some(&identity) {
                self.error(
                    Some(item.span()),
                    format!("`include` lists the main file itself (`{shown}`)"),
                    Some("included files hold only [[label]], [label_kinds] and [[rule]]".into()),
                );
                continue;
            }
            if !seen.insert(identity) {
                self.error(
                    Some(item.span()),
                    format!("`{shown}` is included more than once"),
                    Some("list each file once".into()),
                );
                continue;
            }
            let bytes = match read(&path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.error(
                        Some(item.span()),
                        format!("cannot read the included file `{shown}`: {err}"),
                        None,
                    );
                    continue;
                }
            };
            let order = index + 1;
            if bytes.is_empty() {
                loaded.push((order, path, String::new()));
                continue;
            }
            match decode(&bytes) {
                Ok(text) => loaded.push((order, path, text.to_owned())),
                Err(mut diagnostic) => {
                    diagnostic.file = Some(path);
                    self.push(order, diagnostic);
                }
            }
        }
        loaded
    }

    /// An included file: only [[label]], [label_kinds] (read earlier) and
    /// [[rule]]. Returns its number of rules.
    fn included_file(&mut self, root: &DeTable<'_>) -> usize {
        for key in root.keys() {
            if !INCLUDED_KEYS.contains(&key.get_ref().as_ref()) {
                self.error(
                    Some(key.span()),
                    format!("`{}` is not allowed in an included file", key.get_ref()),
                    Some(
                        "an included file contains only [[label]], [label_kinds] and [[rule]]; \
                         `version`, `include`, servers and settings belong in the main file"
                            .into(),
                    ),
                );
            }
        }
        if let Some(value) = root.get("label") {
            self.labels(value);
        }
        self.not_in_effect(root, true);
        root.get("rule").map_or(0, |value| self.rules(value))
    }

    fn root(&mut self, root: &DeTable<'_>) -> Summary {
        self.unknown_keys(root, "at the top level", TOP_LEVEL_KEYS);

        match root.get("version") {
            None => self.error(
                None,
                "missing key `version`".into(),
                Some(format!(
                    "add `version = {CONFIG_VERSION}` at the top of the file"
                )),
            ),
            Some(value) => self.version(value, "`version`"),
        }

        let mut summary = Summary {
            servers: 0,
            rules: 0,
            presets: Vec::new(),
            warnings: Vec::new(),
            included: Vec::new(),
        };
        if let Some(servers) = root.get("server") {
            summary.servers = self.servers(servers, Self::listing_ttl_max(root));
        }
        if let Some(value) = root.get("expose")
            && let Some(table) = self.table(value, "`expose`")
        {
            self.unknown_keys(table, "in [expose]", EXPOSE_KEYS);
            if let Some(mode) = table.get("mode")
                && let Some(text) = self.string(mode, "`mode` in [expose]")
                && !EXPOSE_MODES.contains(&text)
            {
                self.error(
                    Some(mode.span()),
                    format!("unknown mode `{text}` in [expose]"),
                    Some(format!("`mode` is {}", either(EXPOSE_MODES))),
                );
            }
            if let Some(prompt) = table.get("prompt") {
                self.prompt(
                    prompt,
                    table.get("mode").and_then(|mode| mode.get_ref().as_str()),
                );
            }
            for key in ["direct", "code_only", "direct_only"] {
                if let Some(patterns) = table.get(key) {
                    self.tool_patterns(patterns, &format!("`{key}` in [expose]"));
                }
            }
            // EXP-004, ruling 1 on #227: no tool may have two modes, and a
            // code-only tool is never one `hybrid` lists directly.
            self.mode_conflicts(table, "code_only", "direct_only");
            self.mode_conflicts(table, "direct", "code_only");
        }
        if let Some(value) = root.get("execute") {
            self.execute(value);
        }
        if let Some(value) = root.get("label") {
            self.labels(value);
        }
        if let Some(value) = root.get("policy")
            && let Some(table) = self.table(value, "`policy`")
        {
            self.unknown_keys(table, "in [policy]", POLICY_KEYS);
            if let Some(presets) = table.get("presets") {
                self.presets(presets);
            }
        }
        if let Some(value) = root.get("rule") {
            summary.rules = self.rules(value);
        }
        if let Some(value) = root.get("budget") {
            self.budgets(value);
        }
        if let Some(value) = root.get("taint")
            && let Some(table) = self.table(value, "`taint`")
        {
            self.unknown_keys(table, "in [taint]", TAINT_KEYS);
            if let Some(ttl) = table.get("conversation_ttl") {
                self.bounded_duration(ttl, "`conversation_ttl` in [taint]", &CONVERSATION_TTL);
            }
        }
        if let Some(value) = root.get("limits")
            && let Some(table) = self.table(value, "`limits`")
        {
            self.unknown_keys(table, "in [limits]", LIMITS_KEYS);
            if let Some(v) = table.get("calls_per_run") {
                self.count(v, "`calls_per_run` in [limits]", 0);
            }
            for key in ["denials_per_run", "denials_per_conversation"] {
                if let Some(v) = table.get(key) {
                    let (min, max) = DENIALS_RANGE;
                    self.bounded(v, &format!("`{key}` in [limits]"), min, max);
                }
            }
            for (key, max) in LISTING_LIMITS.iter().chain(SIZE_LIMITS.iter()) {
                if let Some(v) = table.get(*key) {
                    self.bounded(v, &format!("`{key}` in [limits]"), 1, *max);
                }
            }
            if let Some(v) = table.get("listing_ttl_max") {
                self.bounded_duration(v, "`listing_ttl_max` in [limits]", &LISTING_TTL_MAX);
            }
        }
        if let Some(value) = root.get("approvals")
            && let Some(table) = self.table(value, "`approvals`")
        {
            self.unknown_keys(table, "in [approvals]", APPROVALS_KEYS);
            let channels = table
                .get("channels")
                .map(|channels| self.channels(channels))
                .unwrap_or_default();
            self.channels_listed = !channels.is_empty();
            if let Some(timeout) = table.get("timeout") {
                self.bounded_duration(timeout, "`timeout` in [approvals]", &APPROVAL_TIMEOUT);
            }
            if let Some(short_wait) = table.get("short_wait") {
                self.bounded_duration(short_wait, "`short_wait` in [approvals]", &SHORT_WAIT);
            }
            match table.get("callback") {
                Some(callback) => self.callback(callback),
                None if channels.iter().any(|c| c == "callback") => self.error(
                    table.get("channels").map(Value::span),
                    "`channels` in [approvals] lists `callback`, and there is no \
                     [approvals.callback] table"
                        .into(),
                    Some(
                        "add [approvals.callback] with `url`, `listen` and `secret` \
                         (interface.md, \"Approval callback\")"
                            .into(),
                    ),
                ),
                None => {}
            }
        }
        if let Some(value) = root.get("journal")
            && let Some(table) = self.table(value, "`journal`")
        {
            self.unknown_keys(table, "in [journal]", JOURNAL_KEYS);
            if let Some((store, span)) = self.optional_string(table, "store", "[journal]")
                && store.strip_prefix("sqlite:").is_none_or(str::is_empty)
            {
                self.error(
                    Some(span),
                    format!("`store` in [journal] must be `sqlite:<path>`, not `{store}`"),
                    Some(
                        "for example `store = \"sqlite:~/.local/share/callgate/callgate-journal.db\"`"
                            .into(),
                    ),
                );
            }
            if let Some(redact) = table.get("redact") {
                self.strings(redact, "`redact` in [journal]");
            }
            if let Some(v) = table.get("queue_capacity") {
                let (min, max) = QUEUE_CAPACITY_RANGE;
                self.bounded(v, "`queue_capacity` in [journal]", min, max);
            }
            if let Some(v) = table.get("write_timeout") {
                self.bounded_duration(v, "`write_timeout` in [journal]", &WRITE_TIMEOUT);
            }
            if let Some(v) = table.get("record_results")
                && !matches!(v.get_ref(), DeValue::Boolean(_))
            {
                self.wrong_type(v, "`record_results` in [journal]", "a boolean");
            }
            if let Some(v) = table.get("durability")
                && let Some(text) = self.string(v, "`durability` in [journal]")
                && callgate_journal::Durability::parse(text).is_none()
            {
                let names: Vec<&str> = callgate_journal::Durability::ALL
                    .iter()
                    .map(|d| d.as_str())
                    .collect();
                self.error(
                    Some(v.span()),
                    format!("unknown durability `{text}` in [journal]"),
                    Some(format!(
                        "`durability` is {}: `process` survives a crash of callgate, `fsync` \
                         also a power loss, at a disk sync per decision",
                        either(&names)
                    )),
                );
            }
        }
        if let Some(value) = root.get("servers")
            && let Some(table) = self.table(value, "`servers`")
        {
            let errors = self.diagnostics.len();
            // `[servers.<name>]` is a server written in the wrong table.
            let mut misplaced = false;
            for (key, value) in table.iter() {
                let name = key.get_ref();
                if !SERVERS_KEYS.contains(&name.as_ref()) && value.get_ref().as_table().is_some() {
                    misplaced = true;
                    self.error(
                        Some(key.span()),
                        format!(
                            "`[servers.{name}]` is not a server: [servers] holds only `allow` \
                             and `deny`, and each server is `[server.<name>]`"
                        ),
                        Some(format!("did you mean `[server.{name}]`?")),
                    );
                }
            }
            if !misplaced {
                self.unknown_keys(table, "in [servers]", SERVERS_KEYS);
            }
            if let Some(v) = table.get("load")
                && let Some(text) = self.string(v, "`load` in [servers]")
                && ServerLoad::parse(text).is_none()
            {
                let names: Vec<&str> = ServerLoad::ALL.iter().map(|l| l.as_str()).collect();
                self.error(
                    Some(v.span()),
                    format!("unknown load `{text}` in [servers]"),
                    Some(format!(
                        "`load` is {}: `start` starts and lists every server once `serve`'s \
                         start is done, `first_use` only when a call first needs it",
                        either(&names)
                    )),
                );
            }
            let allow = table
                .get("allow")
                .map(|list| self.server_entries(list, "allow"));
            let deny = table
                .get("deny")
                .map(|list| self.server_entries(list, "deny"));
            // Only lists with no error say which servers they exclude.
            if self.diagnostics.len() == errors {
                let lists = std::sync::Arc::new(callgate_mcp::ServerLists::new(
                    allow.map(|entries| entries.into_iter().flatten().collect()),
                    deny.into_iter().flatten().flatten().collect(),
                ));
                self.excluded_servers(root, &lists);
            }
        }
        if let Some(value) = root.get("telemetry")
            && let Some(table) = self.table(value, "`telemetry`")
        {
            self.unknown_keys(table, "in [telemetry]", TELEMETRY_KEYS);
            // Ruling 1 on #223: `https` to any host, `http` only to a
            // loopback address, since spans carry tool names and run ids.
            if let Some(endpoint) = table.get("otlp_endpoint")
                && let Some(text) = self.string(endpoint, "`otlp_endpoint` in [telemetry]")
                && !text.is_empty()
                && !cfg!(feature = "telemetry")
            {
                // A key that would do nothing (OQ1 on #223).
                self.error(
                    Some(endpoint.span()),
                    "`otlp_endpoint` in [telemetry] is set, but this callgate was built without \
                     the `telemetry` feature"
                        .into(),
                    Some("leave it empty, or use a build with the `telemetry` feature".into()),
                );
            } else if let Some(endpoint) = table.get("otlp_endpoint")
                && let Some(text) = endpoint.get_ref().as_str()
                && !text.is_empty()
                && let Err(why) = otlp_endpoint(text)
            {
                self.error(
                    Some(endpoint.span()),
                    format!("`otlp_endpoint` in [telemetry] {why}, not `{text}`"),
                    Some(
                        "use `https://<host>[:<port>]`, or `http://` to a loopback address such \
                         as `http://127.0.0.1:4318`"
                            .into(),
                    ),
                );
            }
            if let Some(headers) = table.get("headers") {
                self.telemetry_headers(headers);
            }
        }
        if let Some(value) = root.get("secrets")
            && let Some(table) = self.table(value, "`secrets`")
        {
            self.unknown_keys(table, "in [secrets]", SECRETS_KEYS);
            if let Some(backend) = table.get("backend")
                && let Some(text) = self.string(backend, "`backend` in [secrets]")
                && !SECRET_BACKENDS.contains(&text)
            {
                self.error(
                    Some(backend.span()),
                    format!("unknown secrets backend `{text}` in [secrets]"),
                    Some(format!("`backend` is one of {}", list(SECRET_BACKENDS))),
                );
            }
            self.optional_string(table, "file", "[secrets]");
        }
        self.not_in_effect(root, false);
        summary
    }

    /// One warning for each key, or value, of [`NOT_IN_EFFECT`] that `root`
    /// sets (the ruling on #177), or each of its `values` when it lists some.
    /// An empty string is off, not a setting. An included file holds only
    /// labels and rules, so it is checked for the top-level keys only.
    fn not_in_effect(&mut self, root: &DeTable<'_>, included: bool) {
        for entry in NOT_IN_EFFECT {
            if included && !entry.table.is_empty() {
                continue;
            }
            // Each setting of the key: what the warning names, and where.
            let mut found: Vec<(String, Range<usize>)> = Vec::new();
            if entry.table.is_empty() {
                if let Some((key, value)) = root.iter().find(|(key, _)| key.get_ref() == entry.key)
                {
                    let named = if value.get_ref().as_array().is_some() {
                        format!("`[[{}]]`", entry.key)
                    } else {
                        format!("`[{}]`", entry.key)
                    };
                    found.push((named, key.span()));
                }
            } else if let Some(servers) = entry.table.strip_suffix(".<name>") {
                let servers = root
                    .get(servers)
                    .and_then(|table| table.get_ref().as_table())
                    .into_iter()
                    .flat_map(|table| table.iter());
                for (name, server) in servers {
                    if let Some(value) = server.get_ref().as_table().and_then(|t| t.get(entry.key))
                        && (entry.values.is_empty()
                            || scalar_text(value.get_ref())
                                .is_some_and(|text| entry.values.contains(&text.as_str())))
                    {
                        found.push((
                            format!("`{}` in [server.{}]", entry.key, name.get_ref()),
                            value.span(),
                        ));
                    }
                }
            } else if let Some(value) = root
                .get(entry.table)
                .and_then(|table| table.get_ref().as_table())
                .and_then(|table| table.get(entry.key))
            {
                let setting = match value.get_ref().as_str() {
                    Some("") => continue,
                    _ if entry.values.is_empty() => {
                        format!("`{}` in [{}]", entry.key, entry.table)
                    }
                    Some(text) if entry.values.contains(&text) => {
                        format!("`{} = {text:?}` in [{}]", entry.key, entry.table)
                    }
                    _ => continue,
                };
                found.push((setting, value.span()));
            }
            for (setting, span) in found {
                let diagnostic = Diagnostic {
                    file: self.file.clone(),
                    position: Some(position(self.source.as_bytes(), span.start)),
                    message: format!(
                        "{setting} has no effect until {} (Phase {}); {LATER_PHASES}",
                        entry.requirement, entry.phase
                    ),
                    hint: None,
                };
                self.warnings.push((self.order, diagnostic));
            }
        }
    }

    /// `[expose] prompt` (DX-004): a variant this build takes. One that is
    /// not measured is refused, except by a build for prompt rounds, which
    /// warns; so does the key in a mode that lists no meta-tool.
    fn prompt(&mut self, value: &Value<'_>, mode: Option<&str>) {
        let Some(name) = self.string(value, "`prompt` in [expose]") else {
            return;
        };
        let names = Prompt::ALL.map(Prompt::as_str);
        let Some(prompt) = Prompt::named(name) else {
            self.error(
                Some(value.span()),
                format!("unknown prompt `{name}` in [expose]"),
                Some(format!("`prompt` is {}", either(&names))),
            );
            return;
        };
        let mut notes = Vec::new();
        match prompt.taken(crate::prompts::TAKES_UNMEASURED) {
            Ok(note) => notes.extend(note),
            Err((message, hint)) => self.error(Some(value.span()), message, Some(hint)),
        }
        if mode == Some(ExposeMode::Passthrough.as_str()) {
            notes.push(
                "`prompt` in [expose] does nothing in `passthrough` mode, which lists none of \
                 callgate's own tools"
                    .to_owned(),
            );
        }
        for message in notes {
            let diagnostic = Diagnostic {
                file: self.file.clone(),
                position: Some(position(self.source.as_bytes(), value.span().start)),
                message,
                hint: None,
            };
            self.warnings.push((self.order, diagnostic));
        }
    }

    // --- sections ------------------------------------------------------------------

    /// `[server.<name>] listing_ttl_min`: in its range, and not above
    /// `[limits] listing_ttl_max`, the default when not set (`None`: that
    /// one is not valid, and is reported where it is).
    fn listing_ttl_min(&mut self, value: &Value<'_>, ctx: &str, listing_ttl_max: Option<u64>) {
        self.bounded_duration(
            value,
            &format!("`listing_ttl_min` in {ctx}"),
            &LISTING_TTL_MIN,
        );
        let shortest = value
            .get_ref()
            .as_str()
            .and_then(|text| zero_or_duration_ms(text, &LISTING_TTL_MIN))
            .filter(|ms| (LISTING_TTL_MIN.min_ms..=LISTING_TTL_MIN.max_ms).contains(ms));
        if let (Some(shortest), Some(longest)) = (shortest, listing_ttl_max)
            && shortest > longest
        {
            self.error(
                Some(value.span()),
                format!(
                    "`listing_ttl_min` in {ctx} is longer than `listing_ttl_max` in [limits], \
                     which is {}",
                    toml_duration(Duration::from_millis(longest))
                ),
                Some("lower `listing_ttl_min`, or raise `listing_ttl_max`".into()),
            );
        }
    }

    /// `[limits] listing_ttl_max` of `root` in milliseconds, or its default;
    /// `None` when it is set and not valid.
    fn listing_ttl_max(root: &DeTable<'_>) -> Option<u64> {
        let limits = root
            .get("limits")
            .and_then(|limits| limits.get_ref().as_table());
        let Some(value) = limits.and_then(|limits| limits.get("listing_ttl_max")) else {
            return u64::try_from(DEFAULT_LISTING_TTL_MAX.as_millis()).ok();
        };
        value
            .get_ref()
            .as_str()
            .and_then(|text| zero_or_duration_ms(text, &LISTING_TTL_MAX))
            .filter(|ms| (LISTING_TTL_MAX.min_ms..=LISTING_TTL_MAX.max_ms).contains(ms))
    }

    fn servers(&mut self, value: &Value<'_>, listing_ttl_max: Option<u64>) -> usize {
        let Some(servers) = self.table(value, "`server`") else {
            return 0;
        };
        let refusals = self.script_names(servers);
        for (name, server) in servers.iter() {
            if is_name(name.get_ref()) {
                self.server_names.push(name.get_ref().to_string());
            }
            let ctx = format!("[server.{}]", name.get_ref());
            let own = refusals
                .get(name.get_ref() as &str)
                .and_then(|refused| {
                    refused
                        .iter()
                        .find(|r| !matches!(r, ServerNameRefusal::SameIdentifier { .. }))
                })
                .cloned();
            match own {
                Some(ServerNameRefusal::Characters) => self.error(
                    Some(name.span()),
                    format!("invalid server name `{}`", name.get_ref()),
                    Some("server names use letters, digits, `_` and `-`".into()),
                ),
                Some(ServerNameRefusal::TooLong) => self.error(
                    Some(name.span()),
                    format!(
                        "server name `{}` is longer than {MAX_SERVER_NAME} characters",
                        name.get_ref()
                    ),
                    Some("rename the server: its name is in every tool name it has".into()),
                ),
                // Passthrough names tools `<server>__<tool>` and splits at the
                // first `__`.
                Some(ServerNameRefusal::Separator) => self.error(
                    Some(name.span()),
                    format!(
                        "server name `{}` contains `{PASSTHROUGH_SEPARATOR}`, which passthrough \
                         mode uses between the server and the tool",
                        name.get_ref()
                    ),
                    Some("rename the server, for example with a single `_` or a `-`".into()),
                ),
                Some(ServerNameRefusal::Reserved { module, what }) => self.error(
                    Some(name.span()),
                    format!(
                        "server name `{}` is reserved: in scripts, `{module}` is {what}",
                        name.get_ref()
                    ),
                    Some("rename the server".into()),
                ),
                Some(ServerNameRefusal::SameIdentifier { .. }) | None => {}
            }
            let Some(table) = self.table(server, &format!("`server.{}`", name.get_ref())) else {
                continue;
            };
            self.unknown_keys(table, &format!("in {ctx}"), SERVER_KEYS);

            let command = self.optional_string(table, "command", &ctx);
            let url = self.optional_string(table, "url", &ctx);
            if let Some((url, span)) = &url {
                // Messages never repeat the URL: it may carry a credential.
                let rest = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"));
                let authority = rest.map(|r| r.split(['/', '?', '#']).next().unwrap_or_default());
                match authority {
                    None | Some("") => self.error(
                        Some(span.clone()),
                        format!("`url` in {ctx} must be an http:// or https:// URL"),
                        None,
                    ),
                    Some(authority) if authority.contains('@') => self.error(
                        Some(span.clone()),
                        format!("`url` in {ctx} contains a user name or password"),
                        Some(
                            "keep credentials out of the config: use `auth = \"secret:<name>\"`"
                                .into(),
                        ),
                    ),
                    Some(_) => {}
                }
            }
            match (&command, &url) {
                (None, None) => self.error(
                    Some(server.span()),
                    format!(
                        "server `{}` has neither `command` nor `url`",
                        name.get_ref()
                    ),
                    Some("set `command` for a stdio server or `url` for an HTTP server".into()),
                ),
                (Some(_), Some((_, span))) => self.error(
                    Some(span.clone()),
                    format!("server `{}` has both `command` and `url`", name.get_ref()),
                    Some("a server is either stdio (`command`) or HTTP (`url`), not both".into()),
                ),
                _ => {}
            }
            if let Some(timeout) = table.get("timeout") {
                self.bounded_duration(timeout, &format!("`timeout` in {ctx}"), &SERVER_TIMEOUT);
            }
            if let Some(shortest) = table.get("listing_ttl_min") {
                self.listing_ttl_min(shortest, &ctx, listing_ttl_max);
            }
            if let Some(concurrency) = table.get("concurrency") {
                let (min, max) = SERVER_CONCURRENCY_RANGE;
                self.bounded(concurrency, &format!("`concurrency` in {ctx}"), min, max);
            }
            if let Some(args) = table.get("args") {
                self.strings(args, &format!("`args` in {ctx}"));
            }
            if let Some(env) = table.get("env") {
                self.env(env, &ctx);
            }
            if let Some(inherit) = table.get("env_inherit") {
                if url.is_some() {
                    // The dispatcher refuses it too.
                    self.error(
                        Some(inherit.span()),
                        format!("`env_inherit` in {ctx} applies to stdio servers"),
                        None,
                    );
                } else {
                    self.env_inherit(inherit, &ctx);
                }
            }
            if let Some(auth) = table.get("auth") {
                if command.is_some() {
                    // The dispatcher refuses it too (#31: what passes check connects).
                    self.error(
                        Some(auth.span()),
                        format!("`auth` in {ctx} applies to HTTP servers"),
                        Some("give a stdio server its secrets through `env`".into()),
                    );
                } else {
                    self.auth(auth, &ctx);
                }
            }
            if let Some(headers) = table.get("headers") {
                if command.is_some() {
                    self.error(
                        Some(headers.span()),
                        format!("`headers` in {ctx} applies to HTTP servers"),
                        Some("give a stdio server its secrets through `env`".into()),
                    );
                } else {
                    self.headers(headers, &ctx, table.get("auth").is_some());
                }
            }
            if let Some((url, _)) = &url
                && cleartext_to_another_host(url)
            {
                for key in ["auth", "headers"] {
                    if let Some(value) = table.get(key) {
                        self.error(
                            Some(value.span()),
                            format!(
                                "`{key}` in {ctx} sends a credential, and `url` is `http://` to \
                                 a host that is not loopback"
                            ),
                            Some(
                                "use `https://`, or `http://` only to a loopback address \
                                 (`localhost`, 127.0.0.0/8 or `::1`)"
                                    .into(),
                            ),
                        );
                    }
                }
            }
            if let Some(trust) = table.get("trust_annotations")
                && !matches!(trust.get_ref(), DeValue::Boolean(_))
            {
                self.wrong_type(trust, &format!("`trust_annotations` in {ctx}"), "a boolean");
            }
        }
        servers.len()
    }

    fn env(&mut self, value: &Value<'_>, ctx: &str) {
        let Some(env) = self.table(value, &format!("`env` in {ctx}")) else {
            return;
        };
        for (name, value) in env.iter() {
            if !is_env_name(name.get_ref()) {
                self.error(
                    Some(name.span()),
                    format!(
                        "invalid environment variable name `{}` in {ctx}",
                        name.get_ref()
                    ),
                    Some("use letters, digits and `_`, not starting with a digit".into()),
                );
            }
            let what = format!("`env.{}` in {ctx}", name.get_ref());
            if let Some(text) = self.string(value, &what) {
                self.secret_reference(text, value.span(), &what);
            }
        }
    }

    /// `env_inherit`: names of callgate's variables a stdio server also gets
    /// (#114). Names only; never callgate's own `CALLGATE_*`.
    fn env_inherit(&mut self, value: &Value<'_>, ctx: &str) {
        let what = format!("`env_inherit` in {ctx}");
        let Some(items) = self.array_of(value, &what, "an array of variable names") else {
            return;
        };
        for item in items {
            let Some(name) = self.string(item, &format!("each entry of {what}")) else {
                continue;
            };
            if name.starts_with("CALLGATE_") {
                self.error(
                    Some(item.span()),
                    format!("{what} names `{name}`, one of callgate's own variables"),
                    Some(
                        "callgate never passes `CALLGATE_*` to a server; give the server what it \
                         needs through `env`"
                            .into(),
                    ),
                );
            } else if !callgate_mcp::inheritable(name) {
                self.error(
                    Some(item.span()),
                    format!("{what} names `{name}`, which is not an environment variable name"),
                    Some(
                        "use upper-case letters, digits and `_`, not starting with a digit \
                         (`[A-Z_][A-Z0-9_]*`)"
                            .into(),
                    ),
                );
            }
        }
    }

    fn auth(&mut self, value: &Value<'_>, ctx: &str) {
        let what = format!("`auth` in {ctx}");
        let Some(auth) = self.string(value, &what) else {
            return;
        };
        if auth.starts_with("secret:") {
            self.secret_reference(auth, value.span(), &what);
        } else if auth == "oauth" {
            // The dispatcher refuses it, so a config with it never starts (#181).
            self.error(
                Some(value.span()),
                format!(
                    "{what}: `oauth` is not available yet; OAuth arrives with CRD-004 (Phase 4)"
                ),
                Some(
                    "for a bearer token, store it and use `secret:<name>`, for example \
                     `auth = \"secret:linear-token\"`"
                        .into(),
                ),
            );
        } else {
            // The value is not repeated: it may be a credential pasted by mistake.
            self.error(
                Some(value.span()),
                format!("{what} must be `secret:<name>`"),
                Some(
                    "never put a credential in the config; store it and use `secret:<name>`".into(),
                ),
            );
        }
    }

    /// A `secret:<name>` reference is checked for form only, never resolved.
    /// A `secret:<name>` reference, checked with the secret store's own
    /// name rule (`SecretName::parse`).
    /// `headers` of an HTTP server (#17): HTTP-token names, compared without
    /// case, each `secret:<name>`; none that callgate or the protocol sets,
    /// and no `Authorization` next to `auth`. Values are never repeated.
    fn headers(&mut self, value: &Value<'_>, ctx: &str, has_auth: bool) {
        let what = format!("`headers` in {ctx}");
        let Some(headers) = self.table(value, &what) else {
            return;
        };
        let mut seen = std::collections::BTreeSet::new();
        for (name, value) in headers.iter() {
            let header = name.get_ref();
            let lower = header.to_ascii_lowercase();
            if !is_http_token(header) {
                self.error(
                    Some(name.span()),
                    format!("`{header}` in {what} is not an HTTP header name"),
                    Some("header names use letters, digits and !#$%&'*+-.^_`|~".into()),
                );
                continue;
            }
            if RESERVED_HEADERS.contains(&lower.as_str()) {
                self.error(
                    Some(name.span()),
                    format!("{what} cannot set `{header}`: callgate or the MCP transport sets it"),
                    None,
                );
                continue;
            }
            if lower == "authorization" && has_auth {
                self.error(
                    Some(name.span()),
                    format!("{what} sets `{header}`, which `auth` already sets"),
                    Some(
                        "keep one of them: `auth = \"secret:<name>\"` sends a bearer token".into(),
                    ),
                );
                continue;
            }
            if !seen.insert(lower.clone()) {
                self.error(
                    Some(name.span()),
                    format!("{what} sets `{lower}` twice (header names are compared without case)"),
                    None,
                );
                continue;
            }
            let item = format!("`headers.{header}` in {ctx}");
            let Some(text) = self.string(value, &item) else {
                continue;
            };
            if text.starts_with("secret:") {
                self.secret_reference(text, value.span(), &item);
            } else {
                // Not repeated: a header value is most likely a credential.
                self.error(
                    Some(value.span()),
                    format!("{item} must be `secret:<name>`"),
                    Some(
                        "headers carry credentials, so the value lives in the secret store: \
                         `callgate secrets set <name>`, then `secret:<name>`"
                            .into(),
                    ),
                );
            }
        }
    }

    /// `[approvals] channels`: each a channel of Phase 2, once (ruling 3 on
    /// #217). The valid names, in order.
    fn channels(&mut self, value: &Value<'_>) -> Vec<String> {
        let Some(items) = self.array_of(value, "`channels` in [approvals]", "an array of strings")
        else {
            return Vec::new();
        };
        let mut channels: Vec<String> = Vec::new();
        for item in items {
            let Some(name) = self.string(item, "each entry of `channels` in [approvals]") else {
                continue;
            };
            if let Some((_, phase)) = LATER_CHANNELS.iter().find(|(later, _)| *later == name) {
                self.error(
                    Some(item.span()),
                    format!("the `{name}` approval channel comes in {phase}"),
                    Some(format!(
                        "use one of {} until then",
                        list(crate::approvals::CHANNELS)
                    )),
                );
            } else if !crate::approvals::CHANNELS.contains(&name) {
                self.error(
                    Some(item.span()),
                    format!("unknown approval channel `{name}` in [approvals]"),
                    Some(format!(
                        "`channels` lists {}",
                        list(crate::approvals::CHANNELS)
                    )),
                );
            } else if channels.iter().any(|seen| seen == name) {
                self.error(
                    Some(item.span()),
                    format!("`{name}` is listed twice in `channels` in [approvals]"),
                    None,
                );
            } else {
                channels.push(name.to_owned());
            }
        }
        channels
    }

    /// `[approvals.callback]`: `url`, a loopback literal; `listen`, a
    /// loopback address and port; `secret`, a `secret:<name>` reference
    /// (interface.md, "Approval callback"; gate.md, "Channels").
    fn callback(&mut self, value: &Value<'_>) {
        let Some(table) = self.table(value, "`callback` in [approvals]") else {
            return;
        };
        self.unknown_keys(table, "in [approvals.callback]", CALLBACK_KEYS);
        for key in CALLBACK_KEYS {
            if !table.contains_key(*key) {
                self.error(
                    Some(value.span()),
                    format!("[approvals.callback] has no `{key}`"),
                    Some(
                        "[approvals.callback] needs `url`, `listen` and `secret` (interface.md, \
                         \"Approval callback\")"
                            .into(),
                    ),
                );
            }
        }
        if let Some((url, span)) = self.optional_string(table, "url", "[approvals.callback]")
            && let Err((message, hint)) = crate::approvals::callback_url(&url)
        {
            // Never repeated: a query may carry a token.
            self.error(
                Some(span),
                format!("`url` in [approvals.callback] {message}"),
                hint,
            );
        }
        if let Some((listen, span)) = self.optional_string(table, "listen", "[approvals.callback]")
            && let Err((message, hint)) = crate::approvals::listen_address(&listen)
        {
            self.error(
                Some(span),
                format!("`listen` in [approvals.callback] {message}"),
                hint,
            );
        }
        if let Some((secret, span)) = self.optional_string(table, "secret", "[approvals.callback]")
        {
            if secret.starts_with("secret:") {
                self.secret_reference(&secret, span, "`secret` in [approvals.callback]");
            } else {
                // The value itself is never repeated: it may be the secret.
                self.error(
                    Some(span),
                    "`secret` in [approvals.callback] must be a `secret:<name>` reference, \
                     not a value"
                        .into(),
                    Some(
                        "store the value with `callgate secrets set <name>` and write \
                         `secret = \"secret:<name>\"`"
                            .into(),
                    ),
                );
            }
        }
    }

    /// `headers` in `[telemetry]` (ruling 4 on #223): HTTP-token names,
    /// none the exporter sets itself and none twice, each value a literal
    /// with no line break, or `secret:<name>`.
    fn telemetry_headers(&mut self, value: &Value<'_>) {
        let what = "`headers` in [telemetry]";
        let Some(headers) = self.table(value, what) else {
            return;
        };
        let mut seen = std::collections::BTreeSet::new();
        for (name, value) in headers.iter() {
            let header = name.get_ref();
            let lower = header.to_ascii_lowercase();
            if !is_http_token(header) {
                self.error(
                    Some(name.span()),
                    format!("`{header}` in {what} is not an HTTP header name"),
                    Some("header names use letters, digits and !#$%&'*+-.^_`|~".into()),
                );
                continue;
            }
            if TELEMETRY_RESERVED_HEADERS.contains(&lower.as_str()) {
                self.error(
                    Some(name.span()),
                    format!("{what} cannot set `{header}`: the exporter sets it"),
                    None,
                );
                continue;
            }
            if !seen.insert(lower.clone()) {
                self.error(
                    Some(name.span()),
                    format!("{what} sets `{lower}` twice (header names are compared without case)"),
                    None,
                );
                continue;
            }
            let item = format!("`headers.{header}` in [telemetry]");
            let Some(text) = self.string(value, &item) else {
                continue;
            };
            if text.starts_with("secret:") {
                self.secret_reference(text, value.span(), &item);
            } else if text.chars().any(char::is_control) {
                self.error(
                    Some(value.span()),
                    format!("{item} holds a control character, such as a line break"),
                    None,
                );
            }
        }
    }

    /// The warning when the policy can ask and `[approvals] channels`
    /// names no channel (gate.md, "Channels"): every ask is then
    /// `approval_unavailable` at once. At the first asking rule's verdict,
    /// else at the first asking preset's name (ruling on #213).
    fn ask_without_channel(&mut self) {
        if self.channels_listed {
            return;
        }
        let Some(ask) = self
            .first_ask
            .take()
            .or_else(|| self.first_preset_ask.take())
        else {
            return;
        };
        let diagnostic = Diagnostic {
            file: ask.file,
            position: Some(ask.position),
            message: format!(
                "{} asks for approval, and `channels` in [approvals] names no channel: every \
                 ask is refused at once with `approval_unavailable`",
                ask.ctx
            ),
            hint: Some(
                "list a channel in [approvals], for example `channels = [\"mcp\", \"terminal\"]`"
                    .into(),
            ),
        };
        self.warnings.push((ask.order, diagnostic));
    }

    fn secret_reference(&mut self, text: &str, span: Range<usize>, what: &str) {
        if let Some(name) = text.strip_prefix("secret:")
            && let Err(error) = SecretName::parse(name)
        {
            self.error(
                Some(span),
                format!("{what}: invalid secret reference `{text}`: {error}"),
                Some("write `secret:<name>`, for example `secret:github-readonly`".into()),
            );
        }
    }

    fn execute(&mut self, value: &Value<'_>) {
        let Some(table) = self.table(value, "`execute`") else {
            return;
        };
        self.unknown_keys(table, "in [execute]", EXECUTE_KEYS);
        self.one_of(table, "language", "[execute]", EXECUTE_LANGUAGES);
        match table.get("tier") {
            Some(tier) if !tier.get_ref().is_str() => {
                let found = tier.get_ref().type_str();
                self.error(
                    Some(tier.span()),
                    format!(
                        "`tier` in [execute] must be a string, found {} {found}",
                        article(found)
                    ),
                    Some("quote it: `tier = \"auto\"`, `\"0\"`, `\"1\"` or `\"2\"`".into()),
                );
            }
            _ => {
                self.one_of(table, "tier", "[execute]", EXECUTE_TIERS);
            }
        }
        if let Some(value) = table.get("output_store_mb") {
            self.bounded(
                value,
                "`output_store_mb` in [execute]",
                1,
                OUTPUT_STORE_MB_MAX,
            );
        }
        if let Some(value) = table.get("pool_size") {
            let (min, max) = POOL_SIZE_RANGE;
            self.bounded(value, "`pool_size` in [execute]", min, max);
        }
        if let Some(limits) = table.get("limits")
            && let Some(limits) = self.table(limits, "`limits` in [execute]")
        {
            self.unknown_keys(limits, "in [execute.limits]", EXECUTE_LIMITS_KEYS);
            for (key, max) in EXECUTE_LIMITS {
                if let Some(v) = limits.get(*key) {
                    self.bounded(v, &format!("`{key}` in [execute.limits]"), 1, *max);
                }
            }
            if let Some(v) = limits.get("cpu_ms")
                && let Some(message) = cpu_limit_unheld(cfg!(target_os = "linux"))
            {
                let diagnostic = Diagnostic {
                    file: self.file.clone(),
                    position: Some(position(self.source.as_bytes(), v.span().start)),
                    message: message.into(),
                    hint: Some("set `wall_ms`, which bounds a run on every platform".into()),
                };
                self.warnings.push((self.order, diagnostic));
            }
        }
    }

    /// The servers' names checked by [`server_name_refusals`], in file
    /// order, and each name's refusals. Scripts name each server by its
    /// Python identifier (interface.md, "Naming"), so two servers with the
    /// same identifier (`a-b` and `a_b`) are refused in every mode, as `__`
    /// is: one could not be called. The later one, in file order, is
    /// reported here, naming both; a name's own fault is reported by
    /// [`Checker::servers`].
    fn script_names(&mut self, servers: &DeTable<'_>) -> HashMap<String, Vec<ServerNameRefusal>> {
        let mut names: Vec<_> = servers.iter().map(|(name, _)| name).collect();
        names.sort_by_key(|name| name.span().start);
        let texts: Vec<&str> = names.iter().map(|name| name.get_ref() as &str).collect();
        let refusals = server_name_refusals(&texts);
        for (name, refused) in names.iter().zip(&refusals) {
            for refusal in refused {
                if let ServerNameRefusal::SameIdentifier { first, identifier } = refusal {
                    self.error(
                        Some(name.span()),
                        format!(
                            "servers `{first}` and `{}` are both `{identifier}` in scripts, so \
                             one of them could not be called",
                            name.get_ref()
                        ),
                        Some("rename one of them".into()),
                    );
                }
            }
        }
        texts
            .into_iter()
            .map(str::to_string)
            .zip(refusals)
            .collect()
    }

    /// `[[label]]` entries (gate.md, "Where labels come from"): `tools` and `add`
    /// are required, `when` is an optional condition that `check` does not evaluate.
    fn labels(&mut self, value: &Value<'_>) {
        if value.get_ref().is_table() {
            self.error(
                Some(value.span()),
                "labels are `[[label]]` entries, not a `[label]` table".into(),
                Some(
                    "write one `[[label]]` per group of tools, with \
                     `tools = [\"server.tool\"]` and `add = [\"label\"]`"
                        .into(),
                ),
            );
            return;
        }
        let Some(entries) = self.array(value, "`label`") else {
            return;
        };
        for (index, entry) in entries.iter().enumerate() {
            let ctx = format!("[[label]] number {}", index + 1);
            let Some(table) = self.table(entry, &ctx) else {
                continue;
            };
            let number = self.label_entries;
            self.label_entries += 1;
            self.unknown_keys(table, &format!("in {ctx}"), LABEL_KEYS);
            let errors_before = self.diagnostics.len();

            match table.get("tools") {
                None => self.error(
                    Some(entry.span()),
                    format!("{ctx} has no `tools`"),
                    Some("add `tools = [\"server.tool\"]`, the tools these labels apply to".into()),
                ),
                Some(tools) => {
                    let what = format!("`tools` in {ctx}");
                    self.non_empty(tools, &what, "name at least one tool pattern");
                    self.tool_patterns(tools, &what);
                    if !table.contains_key("when") {
                        self.operator_label_patterns(tools, number);
                    }
                }
            }
            match table.get("add") {
                None => self.error(
                    Some(entry.span()),
                    format!("{ctx} has no `add`"),
                    Some("add `add = [\"label\"]`, the labels these tools get".into()),
                ),
                Some(add) => {
                    let what = format!("`add` in {ctx}");
                    // `add = []` without `when` says "these tools have no labels";
                    // a conditional entry must add something (#10, third addendum).
                    if table.contains_key("when")
                        && add.get_ref().as_array().is_some_and(|a| a.is_empty())
                    {
                        self.error(
                            Some(add.span()),
                            format!(
                                "{what} is empty, but an entry with `when` must add at least \
                                 one label"
                            ),
                            Some(
                                "name the labels the condition adds, or leave out `when` to \
                                 say these tools have no labels"
                                    .into(),
                            ),
                        );
                    }
                    for (label, span) in self.label_names(add, &what) {
                        if !BUILT_IN_LABELS.contains(&label.as_str())
                            && !self.label_kinds.contains_key(&label)
                        {
                            self.undeclared_label(&label, span, &what);
                        }
                    }
                }
            }
            let strings = |key: &str| -> Vec<String> {
                table
                    .get(key)
                    .and_then(|v| v.get_ref().as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.get_ref().as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let mut rule = LabelRule::new(strings("tools"), strings("add"));
            if let Some((when, span)) = self.optional_string(table, "when", &ctx) {
                if when.trim().is_empty() {
                    self.error(
                        Some(span),
                        format!("`when` in {ctx} is empty"),
                        Some("leave `when` out to label the tools on every call".into()),
                    );
                } else {
                    // The label resolver's own compiler (GAT-003): a label's
                    // condition is a rule's, without labels or taint.
                    let one = LabelRule::new(["*"], ["untrusted"]).when(when.clone());
                    if let Err(error) = Labels::new(vec![one]) {
                        self.error(Some(span), format!("{ctx}: {}", error.message), None);
                    }
                    rule = rule.when(when);
                }
            }
            // An entry with no problem goes to the resolver with the others,
            // once every file is read.
            if self.diagnostics.len() == errors_before {
                self.label_rules.push(rule);
            }
        }
    }

    /// The well-formed label names in `value`, with their spans; reports the rest.
    fn label_names(&mut self, value: &Value<'_>, what: &str) -> Vec<(String, Range<usize>)> {
        let Some(items) = self.array_of(value, what, "an array of strings") else {
            return Vec::new();
        };
        let mut names = Vec::new();
        for item in items {
            let Some(label) = self.string(item, &format!("each entry of {what}")) else {
                continue;
            };
            if is_label_name(label) {
                names.push((label.to_owned(), item.span()));
            } else {
                self.error(
                    Some(item.span()),
                    format!("invalid label name `{label}` in {what}"),
                    Some(
                        "a label name starts with a lowercase letter, then up to 31 lowercase \
                         letters, digits, `_` or `-`"
                            .into(),
                    ),
                );
            }
        }
        names
    }

    fn undeclared_label(&mut self, label: &str, span: Range<usize>, what: &str) {
        let hint = match closest(label, BUILT_IN_LABELS) {
            Some(built_in) => format!(
                "did you mean the built-in label `{built_in}`? A custom label must be \
                 declared in [label_kinds]"
            ),
            None => format!(
                "declare it under [label_kinds]: `sources = [\"{label}\"]` for data a tool \
                 returns, or `sinks = [\"{label}\"]` for what a call does"
            ),
        };
        self.error(
            Some(span),
            format!("custom label `{label}` in {what} is not declared in [label_kinds]"),
            Some(hint),
        );
    }

    /// An entry without `when` sets a tool's operator labels, so each tool
    /// pattern may have only one such entry across the merged config.
    fn operator_label_patterns(&mut self, tools: &Value<'_>, entry: usize) {
        let Some(items) = tools.get_ref().as_array() else {
            return;
        };
        for item in items.iter() {
            let Some(pattern) = item.get_ref().as_str() else {
                continue;
            };
            if check_tool_pattern(pattern).is_err() {
                continue;
            }
            let here = self.location(&item.span());
            // An exact repeat, or a pattern as specific that can match the
            // same tool: neither would win (#40, answer 6).
            let tie = self
                .operator_labels
                .iter()
                .find(|(first, other, _)| *other != entry && labels::patterns_tie(first, pattern))
                .map(|(first, _, at)| (first.clone(), at.clone()));
            match tie {
                Some((first, at)) => {
                    let message = labels::tie_message(pattern, &first);
                    self.error(
                        Some(item.span()),
                        format!("{message} (the other entry is at {at})"),
                        Some(
                            "give a tool one most specific entry without `when`: merge the \
                             two, make one pattern more specific (an exact `server.tool` beats \
                             `server.*`, which beats `*`), or add `when` to one of them"
                                .into(),
                        ),
                    );
                }
                None => self.operator_labels.push((pattern.to_owned(), entry, here)),
            }
        }
    }

    /// `[label_kinds]`: custom labels declared as `sources` or `sinks`, merged
    /// across the main file and its included files.
    fn label_kinds(&mut self, value: &Value<'_>) {
        let Some(table) = self.table(value, "`label_kinds`") else {
            return;
        };
        self.unknown_keys(table, "in [label_kinds]", LABEL_KINDS_KEYS);
        for kind in LABEL_KINDS_KEYS {
            let Some(list) = table.get(*kind) else {
                continue;
            };
            let what = format!("`{kind}` in [label_kinds]");
            let mut seen = HashSet::new();
            for (label, span) in self.label_names(list, &what) {
                if BUILT_IN_LABELS.contains(&label.as_str()) {
                    self.error(
                        Some(span),
                        format!("`{label}` in {what} is a built-in label"),
                        Some(
                            "declare only custom labels; the built-in ones already have a kind"
                                .into(),
                        ),
                    );
                } else if !seen.insert(label.clone()) {
                    self.error(
                        Some(span),
                        format!("duplicate label `{label}` in {what}"),
                        Some("list each label once".into()),
                    );
                } else if let Some((other, file, at)) = self.label_kinds.get(&label).cloned() {
                    if file == self.file {
                        self.error(
                            Some(span),
                            format!(
                                "`{label}` is declared in both `{other}` and `{kind}` in \
                                 [label_kinds]"
                            ),
                            Some(
                                "a label is either a source (data a tool returns) or a sink \
                                 (what a call does)"
                                    .into(),
                            ),
                        );
                    } else {
                        self.error(
                            Some(span),
                            format!("`{label}` is already declared in [label_kinds] at {at}"),
                            Some("declare each custom label once, in one file".into()),
                        );
                    }
                } else {
                    let at = self.location(&span);
                    self.label_kinds
                        .insert(label, (kind, self.file.clone(), at));
                }
            }
        }
    }

    /// An error when `value` is an empty array.
    fn non_empty(&mut self, value: &Value<'_>, what: &str, hint: &str) {
        if value.get_ref().as_array().is_some_and(|a| a.is_empty()) {
            self.error(
                Some(value.span()),
                format!("{what} is empty"),
                Some(hint.to_owned()),
            );
        }
    }

    fn rules(&mut self, value: &Value<'_>) -> usize {
        let Some(rules) = self.array(value, "`rule`") else {
            return 0;
        };
        for (index, rule) in rules.iter().enumerate() {
            let number = index + 1;
            let Some(table) = self.table(rule, &format!("[[rule]] number {number}")) else {
                continue;
            };
            let ctx = match table.get("id").and_then(|v| v.get_ref().as_str()) {
                Some(id) => format!("[[rule]] `{id}`"),
                None => format!("[[rule]] number {number}"),
            };
            self.unknown_keys(table, &format!("in {ctx}"), RULE_KEYS);
            let errors_before = self.diagnostics.len();

            let id = self.optional_string(table, "id", &ctx);
            match id.clone() {
                None if !table.contains_key("id") => self.error(
                    Some(rule.span()),
                    format!("{ctx} has no `id`"),
                    Some("give every rule a unique `id`; decisions record it".into()),
                ),
                // Ruling 3 on #210: `/` is reserved for preset rule ids
                // (`<preset>/<rule>`), whether or not a preset is loaded, so
                // a preset added later never collides with an operator's rule.
                Some((id, span)) if id.contains(PRESET_ID_SEPARATOR) => {
                    let message = format!(
                        "rule id `{id}` contains `{PRESET_ID_SEPARATOR}`, which is reserved for \
                         the rule ids of presets (`<preset>{PRESET_ID_SEPARATOR}<rule>`)"
                    );
                    let hint = "use another character, such as `-`";
                    self.error(Some(span), message, Some(hint.into()));
                }
                Some((id, span)) => match self.rule_ids.get(&id) {
                    Some(first) => {
                        let first = first.clone();
                        self.error(
                            Some(span),
                            format!("duplicate rule id `{id}`; it is first defined at {first}"),
                            Some(
                                "rule ids must be unique across the config and its included \
                                 files"
                                    .into(),
                            ),
                        );
                    }
                    None => {
                        let at = self.location(&span);
                        self.rule_ids.insert(id, at);
                    }
                },
                _ => {}
            }
            if let Some(tools) = table.get("tools") {
                let what = format!("`tools` in {ctx}");
                if let Some(items) = self.array(tools, &what)
                    && items.is_empty()
                {
                    self.error(
                        Some(tools.span()),
                        format!("{what} is empty, so the rule matches no tool"),
                        Some("leave `tools` out to match every tool".into()),
                    );
                }
                self.tool_patterns(tools, &what);
            }
            let when = self.optional_string(table, "when", &ctx);
            // `matches()` patterns that set the `i` flag (#150).
            let mut case_insensitive = Vec::new();
            // Labels the condition tests the absence of (R2 on #207).
            let mut absent: Vec<String> = Vec::new();
            // Every label test's literal (#261, ruling 1).
            let mut tested: Vec<LabelTested> = Vec::new();
            if let Some((when, span)) = &when {
                if when.trim().is_empty() {
                    self.error(
                        Some(span.clone()),
                        format!("`when` in {ctx} is empty"),
                        Some("leave `when` out to match every call".into()),
                    );
                } else {
                    // The gate's own compiler (#31): CEL syntax, variables,
                    // functions, `matches()` patterns.
                    match Policy::new(vec![Rule::new("check", Verdict::Allow).when(when)]) {
                        Err(error) => {
                            self.error(
                                Some(span.clone()),
                                format!("{ctx}: {}", error.message),
                                None,
                            );
                        }
                        Ok(policy) => {
                            if policy.needs("check").is_some_and(Needs::any) {
                                self.fail_closed_warning(span.clone(), &ctx);
                            }
                            case_insensitive = policy.case_insensitive_patterns("check").to_vec();
                            absent = policy.labels_tested_absent("check").to_vec();
                            tested = policy.labels_tested("check").to_vec();
                        }
                    }
                }
            }
            let reason = self.optional_string(table, "reason", &ctx);
            let mut verdict = None;
            match table.get("verdict") {
                None => self.error(
                    Some(rule.span()),
                    format!("{ctx} has no `verdict`"),
                    Some(format!("add a `verdict`: one of {}", list(VERDICTS))),
                ),
                Some(value) => {
                    let what = format!("`verdict` in {ctx}");
                    if let Some(text) = self.string(value, &what) {
                        verdict = parse_verdict(text);
                        if verdict == Some(Verdict::Ask) && self.first_ask.is_none() {
                            self.first_ask = Some(FirstAsk {
                                order: self.order,
                                file: self.file.clone(),
                                position: position(self.source.as_bytes(), value.span().start),
                                ctx: ctx.clone(),
                            });
                        }
                        if verdict.is_none() {
                            self.error(
                                Some(value.span()),
                                format!("unknown verdict `{text}` in {ctx}"),
                                Some(format!("`verdict` is one of {}", list(VERDICTS))),
                            );
                        }
                    }
                }
            }
            // #261, ruling 1: a label test no tool can ever satisfy (a typo, a
            // look-alike letter, or a label of the other kind) is refused,
            // whatever the verdict: a deny on it would silently never apply.
            let mut impossible = HashSet::new();
            if let Some((_, span)) = &when {
                for test in &tested {
                    if !self.label_possible(test) {
                        self.impossible_label_test(span.clone(), &ctx, test);
                        impossible.insert(test.label.clone());
                    }
                }
            }
            // R2 on #207: no default gives a custom label, so an allow rule
            // on its absence allows every tool the entries miss.
            if let (Some(Verdict::Allow), Some((_, span))) = (verdict, &when) {
                for label in absent.iter().filter(|label| {
                    !BUILT_IN_LABELS.contains(&label.as_str()) && !impossible.contains(*label)
                }) {
                    self.custom_label_absent_warning(span.clone(), &ctx, label);
                }
            }
            // Any verdict: under a negation, a deny rule bounds an allowed
            // set too (#150 review).
            if let (false, Some((_, span))) = (case_insensitive.is_empty(), &when) {
                self.case_insensitive_warning(span.clone(), &ctx, &case_insensitive);
            }
            // A rule with no problem so far goes to the gate's compiler
            // with the others, once every file is read.
            if self.diagnostics.len() == errors_before
                && let (Some((id, _)), Some(verdict)) = (id, verdict)
            {
                let mut rule = Rule::new(id, verdict);
                if let Some(tools) = table.get("tools").and_then(|t| t.get_ref().as_array()) {
                    rule = rule.tools(tools.iter().filter_map(|t| t.get_ref().as_str()));
                }
                if let Some((when, _)) = when {
                    rule = rule.when(when);
                }
                if let Some((reason, _)) = reason {
                    rule = rule.reason(reason);
                }
                self.policy_rules.push(rule);
            }
        }
        rules.len()
    }

    /// `[policy] presets`: each entry names a preset callgate has (#149),
    /// once (ruling 4 on #210: the second occurrence is the error, as a
    /// duplicate rule id would be). [`Checker::policy`] loads their rules
    /// beside the config's own (GAT-006).
    fn presets(&mut self, value: &Value<'_>) {
        let what = "`presets` in [policy]";
        let Some(items) = self.array_of(value, what, "an array of strings") else {
            return;
        };
        // Where each preset is first named.
        let mut first: Vec<(&'static str, String)> = Vec::new();
        for item in items {
            let DeValue::String(name) = item.get_ref() else {
                self.wrong_type(item, &format!("each entry of {what}"), "a string");
                continue;
            };
            let Some(&known) = PRESETS.iter().find(|known| **known == name.as_ref()) else {
                self.error(
                    Some(item.span()),
                    format!("unknown preset `{name}` in [policy]"),
                    Some(format!("callgate's presets are {}", list(PRESETS))),
                );
                continue;
            };
            if let Some((_, at)) = first.iter().find(|(named, _)| *named == known) {
                let message = format!(
                    "preset `{known}` is named twice in [policy]; it is first named at {at}"
                );
                self.error(
                    Some(item.span()),
                    message,
                    Some(
                        "name each preset once: its rules would be loaded twice, and rule ids \
                         are unique"
                            .into(),
                    ),
                );
                continue;
            }
            first.push((known, self.location(&item.span())));
            self.presets.push(known);
            // The ruling on #213: a preset that can ask warns, as an operator's
            // `ask` rule does, when no channel is listed. Once: at the
            // config's own first `ask` rule when it has one, else at the first
            // asking preset's name. `read-only` never asks.
            let asks = presets::rules(known)
                .unwrap_or_default()
                .iter()
                .any(|rule| rule.verdict == Verdict::Ask);
            if asks && self.first_preset_ask.is_none() {
                self.first_preset_ask = Some(FirstAsk {
                    order: self.order,
                    file: self.file.clone(),
                    position: position(self.source.as_bytes(), item.span().start),
                    ctx: format!("preset `{known}` in [policy]"),
                });
            }
        }
    }

    /// Ruling 8 on #260: a typo in a rule's tool fails closed, but one in a
    /// budget's fails open (the budget counts nothing), so `check` warns when
    /// the server part of a budget's tool pattern names no `[server.*]`.
    fn budget_server_warnings(&mut self) {
        for (order, file, at, ctx, pattern) in std::mem::take(&mut self.budget_patterns) {
            if check_tool_pattern(&pattern).is_err()
                || self
                    .server_names
                    .iter()
                    .any(|server| pattern_names_server(&pattern, server))
            {
                continue;
            }
            let diagnostic = Diagnostic {
                file,
                position: Some(at),
                message: format!(
                    "`{pattern}` in {ctx} names no [server.*] in this config, so the budget \
                     counts no call through it: a typo in a budget lets every call through"
                ),
                hint: Some(
                    "use a server name from your [server.*] tables, or `*` for every tool".into(),
                ),
            };
            self.warnings.push((order, diagnostic));
        }
    }

    /// Warns that rule `ctx`, whose condition is at `span`, has `matches()`
    /// patterns that fold case by Unicode's rules (#150).
    fn case_insensitive_warning(&mut self, span: Range<usize>, ctx: &str, patterns: &[String]) {
        let quoted: Vec<String> = patterns.iter().map(|p| format!("`{p}`")).collect();
        let diagnostic = Diagnostic {
            file: self.file.clone(),
            position: Some(position(self.source.as_bytes(), span.start)),
            message: format!(
                "{ctx} has a `matches()` pattern that sets the `i` flag ({}): `(?i)` folds case \
                 by Unicode's rules, so `k` also matches `K` (U+212A) and `s` matches `ſ`. That \
                 widens what the pattern matches: in an allow rule, or under a negation \
                 (`!….matches(…)`) in any rule, it widens what is allowed",
                quoted.join(", ")
            ),
            hint: Some(
                "to bound an allowed set exactly, write the cases out with classes, such as \
                 `[Ss][Hh][Oo][Pp]` (gate.md, \"Expression context\")"
                    .into(),
            ),
        };
        self.warnings.push((self.order, diagnostic));
    }

    /// An allow rule that reads a custom label negated (R2 on #207).
    /// Whether a tool can carry `test.label` in the list it is tested in:
    /// a built-in label of that kind, or one declared in `[label_kinds]` as
    /// that kind (#261, ruling 1).
    fn label_possible(&self, test: &LabelTested) -> bool {
        let (built_in, kind) = Self::label_kind(test.sinks);
        built_in.contains(&test.label.as_str())
            || self
                .label_kinds
                .get(&test.label)
                .is_some_and(|(declared, _, _)| *declared == kind)
    }

    /// The built-in labels of a list's kind, and its `[label_kinds]` key.
    fn label_kind(sinks: bool) -> (&'static [&'static str], &'static str) {
        if sinks {
            (&labels::BUILT_IN_SINKS, "sinks")
        } else {
            (&labels::BUILT_IN_SOURCES, "sources")
        }
    }

    /// The error for a label test that can never be true (#261, ruling 1):
    /// it names the rule, the literal, and the nearest label of the right
    /// kind.
    fn impossible_label_test(&mut self, span: Range<usize>, ctx: &str, test: &LabelTested) {
        let (built_in, kind) = Self::label_kind(test.sinks);
        let other = if test.sinks { "sources" } else { "sinks" };
        let mut candidates: Vec<&str> = built_in.to_vec();
        let mut declared: Vec<&str> = self
            .label_kinds
            .iter()
            .filter(|(_, (k, _, _))| *k == kind)
            .map(|(label, _)| label.as_str())
            .collect();
        declared.sort_unstable();
        candidates.extend(declared);
        let label = &test.label;
        let other_kind = labels::BUILT_IN_SOURCES
            .iter()
            .chain(labels::BUILT_IN_SINKS.iter())
            .any(|l| l == label)
            || self.label_kinds.contains_key(label);
        let why = if other_kind {
            format!("`{label}` is one of the {other}, never one of the {kind}")
        } else {
            format!("`{label}` is neither a built-in label nor declared in [label_kinds]")
        };
        let hint = match closest(label, &candidates) {
            Some(nearest) => format!("did you mean `{nearest}`, one of the {kind}?"),
            None if other_kind => format!("test it in `tool.{other}`"),
            None => format!(
                "declare it under [label_kinds] as `{kind} = [\"{label}\"]`, or test a label \
                 tools carry: one of {}",
                list(&candidates)
            ),
        };
        self.error(
            Some(span),
            format!(
                "{ctx} tests `\"{label}\" in tool.{kind}`, which can never be true: {why}, so \
                 no tool carries it there"
            ),
            Some(hint),
        );
    }

    fn custom_label_absent_warning(&mut self, span: Range<usize>, ctx: &str, label: &str) {
        let diagnostic = Diagnostic {
            file: self.file.clone(),
            position: Some(position(self.source.as_bytes(), span.start)),
            message: format!(
                "{ctx} allows a call when the custom label `{label}` is absent, but no default \
                 gives a custom label: every tool your `[[label]]` entries do not label \
                 `{label}` is allowed"
            ),
            hint: Some(format!(
                "label every tool that has `{label}` with an entry, or deny on \
                 `\"{label}\" in tool.sources` (or `tool.sinks`) instead"
            )),
        };
        self.warnings.push((self.order, diagnostic));
    }

    /// The entries of `[servers]`' `key` list, each checked: `None` for one
    /// refused, at its place.
    fn server_entries(
        &mut self,
        list: &Value<'_>,
        key: &str,
    ) -> Vec<Option<callgate_mcp::ServerEntry>> {
        let what = format!("`{key}` in [servers]");
        let Some(items) = self.array_of(list, &what, "an array of inline tables") else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        for item in items {
            let Some(entry) = self.table(item, &format!("each entry of {what}")) else {
                entries.push(None);
                continue;
            };
            let kinds: Vec<(&str, &Value<'_>)> = entry
                .iter()
                .map(|(name, value)| (name.get_ref().as_ref(), value))
                .collect();
            let known: Vec<&(&str, &Value<'_>)> = kinds
                .iter()
                .filter(|(name, _)| SERVER_ENTRY_KINDS.contains(name))
                .collect();
            if kinds.len() != 1 || known.len() != 1 {
                self.error(
                    Some(item.span()),
                    format!(
                        "each entry of {what} has exactly one of `name`, `command` and `url`, \
                         found {}",
                        if kinds.is_empty() {
                            "none".to_owned()
                        } else {
                            kinds
                                .iter()
                                .map(|(name, _)| format!("`{name}`"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    ),
                    Some(
                        "write one entry per kind, such as `{ name = \"github*\" }` or \
                         `{ command = \"/usr/bin/npx\" }`"
                            .into(),
                    ),
                );
                entries.push(None);
                continue;
            }
            let (kind, value) = *known[0];
            let Some(text) = self.string(value, &format!("`{kind}` of an entry of {what}")) else {
                entries.push(None);
                continue;
            };
            let parsed = match kind {
                "name" => callgate_mcp::ServerEntry::name(text),
                "command" => callgate_mcp::ServerEntry::command(text),
                _ => callgate_mcp::ServerEntry::url(text),
            };
            match parsed {
                Ok(entry) => entries.push(Some(entry)),
                Err(message) => {
                    self.error(Some(value.span()), format!("{message}, in {what}"), None);
                    entries.push(None);
                }
            }
        }
        entries
    }

    /// Warns, for each configured server `lists` exclude, that it is never
    /// started (CON-006).
    fn excluded_servers(
        &mut self,
        root: &DeTable<'_>,
        lists: &std::sync::Arc<callgate_mcp::ServerLists>,
    ) {
        let Some(DeValue::Table(servers)) = root.get("server").map(|v| v.get_ref()) else {
            return;
        };
        let path = std::env::var_os("PATH");
        for (name, entry) in servers.iter() {
            let Some(table) = entry.get_ref().as_table() else {
                continue;
            };
            let name = name.get_ref().to_string();
            let text = |table: &DeTable<'_>, key: &str| {
                table
                    .get(key)
                    .and_then(|v| v.get_ref().as_str())
                    .map(str::to_owned)
            };
            let server = if let Some(command) = text(table, "command") {
                let mut server = callgate_mcp::ServerConfig::stdio(&name, command);
                if let Some(vars) = table.get("env").and_then(|v| v.get_ref().as_table())
                    && let Some(value) = text(vars, "PATH")
                {
                    server = server.env("PATH", value);
                }
                server
            } else if let Some(url) = text(table, "url") {
                callgate_mcp::ServerConfig::http(&name, url)
            } else {
                continue;
            };
            if let callgate_mcp::Admission::Excluded { reason, .. } =
                lists.admit(server, path.as_deref())
            {
                let diagnostic = Diagnostic {
                    file: self.file.clone(),
                    position: Some(position(self.source.as_bytes(), entry.span().start)),
                    message: format!(
                        "server `{name}` is excluded: {reason}, so callgate never starts it"
                    ),
                    hint: Some(
                        "change [servers] to allow it, or remove the server if it is not wanted"
                            .into(),
                    ),
                };
                self.warnings.push((self.order, diagnostic));
            }
        }
    }

    /// Warns that the condition at `span` calls `seen()` on something that
    /// holds no taint, so the gate evaluates it fail-closed (#31). Run and
    /// conversation taint are tracked (GAT-004, GAT-005).
    fn fail_closed_warning(&mut self, span: Range<usize>, ctx: &str) {
        let diagnostic = Diagnostic {
            file: self.file.clone(),
            position: Some(position(self.source.as_bytes(), span.start)),
            message: format!(
                "{ctx} calls `seen()` on something other than `run` or `conv`, which holds no \
                 taint: the condition is evaluated fail-closed"
            ),
            hint: Some("fail-closed: false for an allow rule, true for an ask or deny rule".into()),
        };
        self.warnings.push((self.order, diagnostic));
    }

    /// Compiles every rule together with the gate's `Policy::new`, so a
    /// config `check` accepts is one the gate loads (#31). Each rule already
    /// compiled on its own; this catches anything only the whole set shows.
    /// `[[budget]]` (GAT-007, rulings on #211): a required, unique `id`; a
    /// `scope` of `run`, `user` or `tool`; optional `tools` patterns (none:
    /// every tool); and one limit of the scope's shape: `max_calls` for
    /// `run`, `per` (`"<N>/<unit>"`) for `user` and `tool`.
    fn budgets(&mut self, value: &Value<'_>) {
        let Some(entries) = self.array(value, "`budget`") else {
            return;
        };
        for (index, entry) in entries.iter().enumerate() {
            let number = index + 1;
            let Some(table) = self.table(entry, &format!("[[budget]] number {number}")) else {
                continue;
            };
            let ctx = match table.get("id").and_then(|v| v.get_ref().as_str()) {
                Some(id) => format!("[[budget]] `{id}`"),
                None => format!("[[budget]] number {number}"),
            };
            self.unknown_keys(table, &format!("in {ctx}"), BUDGET_KEYS);
            let errors_before = self.diagnostics.len();
            let id = self.optional_string(table, "id", &ctx);
            match &id {
                None if !table.contains_key("id") => self.error(
                    Some(entry.span()),
                    format!("{ctx} has no `id`"),
                    Some("give every budget a unique `id`; a refusal names it".into()),
                ),
                Some((id, span)) => match self.budget_ids.get(id).cloned() {
                    Some(first) => self.error(
                        Some(span.clone()),
                        format!("duplicate budget id `{id}`; it is first defined at {first}"),
                        Some("budget ids must be unique".into()),
                    ),
                    None => {
                        let at = self.location(span);
                        self.budget_ids.insert(id.clone(), at);
                    }
                },
                _ => {}
            }
            let scope = match table.get("scope") {
                None => {
                    self.error(
                        Some(entry.span()),
                        format!("{ctx} has no `scope`"),
                        Some("`scope` is one of `run`, `user` or `tool`".into()),
                    );
                    None
                }
                Some(value) => match self.string(value, &format!("`scope` in {ctx}")) {
                    None => None,
                    Some(text) => {
                        let scope = BudgetScope::parse(text);
                        if scope.is_none() {
                            self.error(
                                Some(value.span()),
                                format!("unknown `scope` {text:?} in {ctx}"),
                                Some("`scope` is one of `run`, `user` or `tool`".into()),
                            );
                        }
                        scope
                    }
                },
            };
            let mut tools = Vec::new();
            if let Some(value) = table.get("tools") {
                let what = format!("`tools` in {ctx}");
                if let Some(items) = self.array(value, &what) {
                    if items.is_empty() {
                        self.error(
                            Some(value.span()),
                            format!("{what} is empty, so the budget counts no call"),
                            Some("leave `tools` out to count every tool".into()),
                        );
                    }
                    tools = items
                        .iter()
                        .filter_map(|item| item.get_ref().as_str().map(str::to_owned))
                        .collect();
                    for item in items.iter() {
                        if let Some(text) = item.get_ref().as_str() {
                            self.budget_patterns.push((
                                self.order,
                                self.file.clone(),
                                position(self.source.as_bytes(), item.span().start),
                                ctx.clone(),
                                text.to_owned(),
                            ));
                        }
                    }
                }
                self.tool_patterns(value, &what);
            }
            let limit = self.budget_limit(entry, table, &ctx, scope);
            if self.diagnostics.len() == errors_before
                && let (Some((id, _)), Some(scope), Some(limit)) = (id, scope, limit)
            {
                match Budget::new(id, scope, tools, limit) {
                    Ok(budget) => self.budgets.push(budget),
                    Err(why) => self.error(Some(entry.span()), format!("{ctx}: {why}"), None),
                }
            }
        }
    }

    /// The limit of a `[[budget]]`: `max_calls` for a `run` budget, `per`
    /// for a `user` or `tool` one, and never both (rulings 2 and 3 on #211).
    fn budget_limit(
        &mut self,
        entry: &Value<'_>,
        table: &DeTable<'_>,
        ctx: &str,
        scope: Option<BudgetScope>,
    ) -> Option<BudgetLimit> {
        let max_calls = table.get("max_calls");
        let per = table.get("per");
        let wants_per = matches!(scope, Some(BudgetScope::User | BudgetScope::Tool));
        let wants_max = matches!(scope, Some(BudgetScope::Run));
        let shape = |scope: BudgetScope| {
            if scope == BudgetScope::Run {
                "a `run` budget takes `max_calls`, the calls one run may make".to_owned()
            } else {
                format!(
                    "a `{}` budget takes `per`, a rate such as \"100/h\"",
                    scope.as_str()
                )
            }
        };
        match (max_calls, per) {
            (None, None) => {
                if let Some(scope) = scope {
                    let key = if wants_per { "per" } else { "max_calls" };
                    self.error(
                        Some(entry.span()),
                        format!("{ctx} has no `{key}`"),
                        Some(shape(scope)),
                    );
                }
                None
            }
            (Some(_), Some(per)) => {
                self.error(
                    Some(per.span()),
                    format!("{ctx} has both `max_calls` and `per`; one budget is one limit"),
                    Some("write two budgets for two limits".into()),
                );
                None
            }
            (Some(max), None) => {
                if wants_per {
                    self.error(
                        Some(max.span()),
                        format!("`max_calls` in {ctx} is for `run` budgets only"),
                        scope.map(shape),
                    );
                    return None;
                }
                let what = format!("`max_calls` in {ctx}");
                let before = self.diagnostics.len();
                self.bounded(max, &what, 1, budgets::MAX_CALLS as i64);
                if self.diagnostics.len() != before {
                    return None;
                }
                match max.get_ref() {
                    DeValue::Integer(i) => integer(i)
                        .and_then(|n| u64::try_from(n).ok())
                        .map(BudgetLimit::MaxCalls),
                    _ => None,
                }
            }
            (None, Some(per)) => {
                if wants_max {
                    self.error(
                        Some(per.span()),
                        format!("`per` in {ctx} is for `user` and `tool` budgets only"),
                        scope.map(shape),
                    );
                    return None;
                }
                let text = self.string(per, &format!("`per` in {ctx}"))?;
                match budgets::parse_rate(text) {
                    Ok((calls, seconds)) => Some(BudgetLimit::Per { calls, seconds }),
                    Err(why) => {
                        self.error(Some(per.span()), format!("`per` in {ctx}: {why}"), None);
                        None
                    }
                }
            }
        }
    }

    fn policy(&mut self) {
        if !self.diagnostics.is_empty() {
            return;
        }
        let budgets = std::mem::take(&mut self.budgets);
        // GAT-006: each named preset's rules, beside the config's own.
        // Their ids contain `/`, which no operator rule id may, so they
        // never collide with the config's rules.
        let mut rules = std::mem::take(&mut self.policy_rules);
        for name in &self.presets {
            let sources = presets::rules(name).unwrap_or_default();
            rules.extend(sources.iter().map(presets::RuleSource::rule));
        }
        match Policy::new(rules).and_then(|policy| policy.with_budgets(budgets)) {
            Ok(policy) => self.compiled = Some(policy),
            Err(error) => self.policy_error(&error),
        }
        // Each entry was checked on its own, ties included; this catches
        // anything only the whole set shows.
        match Labels::new(std::mem::take(&mut self.label_rules)) {
            Ok(labels) => {
                let declared = |kind: &str| {
                    self.label_kinds
                        .iter()
                        .filter(|(_, (declared, _, _))| *declared == kind)
                        .map(|(label, _)| label.clone())
                        .collect::<Vec<_>>()
                };
                let (sources, sinks) = (declared("sources"), declared("sinks"));
                self.compiled_labels = Some(labels.with_kinds(sources, sinks));
            }
            Err(error) => self.push(
                0,
                Diagnostic {
                    file: None,
                    position: None,
                    message: format!("the labels cannot be loaded: {error}"),
                    hint: None,
                },
            ),
        }
    }

    fn policy_error(&mut self, error: &callgate_policy::PolicyError) {
        {
            let at = self
                .rule_ids
                .get(&error.rule)
                .map(|at| format!(" (at {at})"))
                .unwrap_or_default();
            let diagnostic = Diagnostic {
                file: None,
                position: None,
                message: format!("the gate cannot load the policy{at}: {error}"),
                hint: None,
            };
            self.push(0, diagnostic);
        }
    }

    // --- values --------------------------------------------------------------------

    fn version(&mut self, value: &Value<'_>, what: &str) {
        match value.get_ref() {
            DeValue::Integer(i) if integer(i) == Some(CONFIG_VERSION) => {}
            DeValue::Integer(_) => self.error(
                Some(value.span()),
                format!("unsupported {what} {}", &self.source[value.span()]),
                Some(format!("this callgate reads version {CONFIG_VERSION}")),
            ),
            _ => self.wrong_type(value, what, "an integer"),
        }
    }

    /// Refuses each pattern of `[expose] first` that some tool name matches
    /// together with a pattern of `second`, naming both (EXP-004).
    fn mode_conflicts(&mut self, table: &DeTable<'_>, first: &str, second: &str) {
        let patterns = |key: &str| -> Vec<(String, Range<usize>)> {
            table
                .get(key)
                .and_then(|v| v.get_ref().as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| {
                            let text = item.get_ref().as_str()?;
                            check_tool_pattern(text).ok()?;
                            Some((text.to_owned(), item.span()))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let others = patterns(second);
        for (pattern, span) in patterns(first) {
            for (other, _) in &others {
                if callgate_policy::labels::patterns_overlap(&pattern, other) {
                    let why = if first == "direct" {
                        format!(
                            "`{pattern}` in `direct` and `{other}` in `code_only` can match the \
                             same tool, which `hybrid` would list directly though it is code only"
                        )
                    } else {
                        format!(
                            "`{pattern}` in `{first}` and `{other}` in `{second}` can match the \
                             same tool, which would have two calling modes"
                        )
                    };
                    self.error(
                        Some(span.clone()),
                        format!("{why} (in [expose])"),
                        Some("narrow one of the patterns so that no tool name matches both".into()),
                    );
                }
            }
        }
    }

    fn tool_patterns(&mut self, value: &Value<'_>, what: &str) {
        let Some(items) = self.array(value, what) else {
            return;
        };
        for item in items {
            if let Some(pattern) = self.string(item, what)
                && let Err(why) = check_tool_pattern(pattern)
            {
                self.error(
                    Some(item.span()),
                    pattern_message(pattern, &format!("in {what}"), why),
                    Some(TOOL_PATTERN_HINT.into()),
                );
            }
        }
    }

    /// A duration string such as `30s` within `rule`'s range.
    fn bounded_duration(&mut self, value: &Value<'_>, what: &str, rule: &DurationRule) {
        let Some(text) = value.get_ref().as_str() else {
            let found = value.get_ref().type_str();
            self.error(
                Some(value.span()),
                format!("{what} must be a string, found {} {found}", article(found)),
                Some(format!("quote it, with a unit: `{}`", rule.example)),
            );
            return;
        };
        let units = if rule.millis {
            "`ms`, `s`, `m`, `h` or `d`"
        } else {
            "`s`, `m`, `h` or `d`"
        };
        match zero_or_duration_ms(text, rule) {
            None => self.error(
                Some(value.span()),
                format!(
                    "{what} must be a positive whole number with a unit ({units}), found `{text}`"
                ),
                Some(format!("for example `{}`", rule.example)),
            ),
            Some(ms) if !(rule.min_ms..=rule.max_ms).contains(&ms) => self.error(
                Some(value.span()),
                format!(
                    "{what} is `{text}`, outside the allowed range of {}",
                    rule.range
                ),
                None,
            ),
            Some(_) => {}
        }
    }

    fn count(&mut self, value: &Value<'_>, what: &str, min: i64) {
        match value.get_ref() {
            DeValue::Integer(i) if integer(i).is_some_and(|n| n >= min) => {}
            DeValue::Integer(_) => self.error(
                Some(value.span()),
                format!(
                    "{what} must be at least {min}, found {}",
                    &self.source[value.span()]
                ),
                None,
            ),
            _ => self.wrong_type(value, what, "an integer"),
        }
    }

    /// An integer from `min` to `max`, inclusive.
    fn bounded(&mut self, value: &Value<'_>, what: &str, min: i64, max: i64) {
        match value.get_ref() {
            DeValue::Integer(i) if integer(i).is_some_and(|n| (min..=max).contains(&n)) => {}
            DeValue::Integer(_) => self.error(
                Some(value.span()),
                format!(
                    "{what} must be from {min} to {max}, found {}",
                    &self.source[value.span()]
                ),
                None,
            ),
            _ => self.wrong_type(value, what, &format!("an integer from {min} to {max}")),
        }
    }

    fn strings(&mut self, value: &Value<'_>, what: &str) {
        let Some(items) = self.array_of(value, what, "an array of strings") else {
            return;
        };
        for item in items {
            if !matches!(item.get_ref(), DeValue::String(_)) {
                self.wrong_type(item, &format!("each entry of {what}"), "a string");
            }
        }
    }

    fn optional_string(
        &mut self,
        table: &DeTable<'_>,
        key: &str,
        ctx: &str,
    ) -> Option<(String, Range<usize>)> {
        let value = table.get(key)?;
        let text = self.string(value, &format!("`{key}` in {ctx}"))?;
        if text.is_empty() && key != "otlp_endpoint" {
            self.error(
                Some(value.span()),
                format!("`{key}` in {ctx} is empty"),
                None,
            );
        }
        Some((text.to_owned(), value.span()))
    }

    /// `key` in `ctx`, if set: a string that is one of `values` (#182).
    fn one_of(&mut self, table: &DeTable<'_>, key: &str, ctx: &str, values: &[&str]) {
        let Some(value) = table.get(key) else {
            return;
        };
        if let Some(text) = self.string(value, &format!("`{key}` in {ctx}"))
            && !values.contains(&text)
        {
            self.error(
                Some(value.span()),
                format!("unknown `{key}` {text:?} in {ctx}"),
                Some(format!("`{key}` is one of {}", list(values))),
            );
        }
    }

    fn string<'v>(&mut self, value: &'v Value<'_>, what: &str) -> Option<&'v str> {
        let text = value.get_ref().as_str();
        if text.is_none() {
            self.wrong_type(value, what, "a string");
        }
        text
    }

    fn array<'v, 'i>(&mut self, value: &'v Value<'i>, what: &str) -> Option<&'v [Value<'i>]> {
        self.array_of(value, what, "an array")
    }

    fn array_of<'v, 'i>(
        &mut self,
        value: &'v Value<'i>,
        what: &str,
        expected: &str,
    ) -> Option<&'v [Value<'i>]> {
        let items = value.get_ref().as_array().map(|a| &a[..]);
        if items.is_none() {
            self.wrong_type(value, what, expected);
        }
        items
    }

    fn table<'v, 'i>(&mut self, value: &'v Value<'i>, what: &str) -> Option<&'v DeTable<'i>> {
        let table = value.get_ref().as_table();
        if table.is_none() {
            self.wrong_type(value, what, "a table");
        }
        table
    }

    fn wrong_type(&mut self, value: &Value<'_>, what: &str, expected: &str) {
        let found = value.get_ref().type_str();
        let hint = (expected.starts_with("an array") && found == "string")
            .then(|| "put the value in square brackets to make it an array".to_owned());
        self.error(
            Some(value.span()),
            format!(
                "{what} must be {expected}, found {} {found}",
                article(found)
            ),
            hint,
        );
    }

    fn unknown_keys(&mut self, table: &DeTable<'_>, ctx: &str, known: &[&str]) {
        for (key, value) in table.iter() {
            let name = key.get_ref();
            if known.contains(&name.as_ref()) {
                continue;
            }
            let moved = MOVED_KEYS
                .iter()
                .find(|(place, key, _)| *place == ctx && *key == name.as_ref())
                .map(|(_, _, hint)| *hint);
            let hint = match (moved, closest(name, known)) {
                _ if name == "version" => {
                    "the file has one `version`, at the top level; sections have none".to_owned()
                }
                // #149: one way to write an exception.
                _ if name == "unless" && known == RULE_KEYS => "a rule has no `unless`: write \
                     the negation in `when`, such as `when = '!(args.owner == \"acme\")'` \
                     (gate.md, \"Policy file\")"
                    .to_owned(),
                (Some(hint), _) => hint.to_owned(),
                (None, Some(close)) => {
                    format!("did you mean `{close}`? Known keys: {}", list(known))
                }
                (None, None) => format!("known keys: {}", list(known)),
            };
            let kind = if value.get_ref().is_table() {
                "table"
            } else {
                "key"
            };
            self.error(
                Some(key.span()),
                format!("unknown {kind} `{name}` {ctx}"),
                Some(hint),
            );
        }
    }
}

// --- grammar ---------------------------------------------------------------------------

const TOOL_PATTERN_HINT: &str = "a tool pattern is `*` or `<server>.<tool>`, using letters, \
     digits, `_` and `-` (and `.` in the tool part), with `*` as the only wildcard";

fn pattern_message(pattern: &str, place: &str, why: &str) -> String {
    if pattern.is_empty() {
        format!("empty tool pattern {place}")
    } else {
        format!("invalid tool pattern `{pattern}` {place}: {why}")
    }
}

/// `^[a-z][a-z0-9_-]{0,31}$` (the six built-in labels and custom ones).
fn is_label_name(name: &str) -> bool {
    name.len() <= 32
        && name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Why the config refuses a server's name (interface.md, "Naming").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerNameRefusal {
    /// Empty, or a character other than a letter, a digit, `_` or `-`.
    Characters,
    /// Longer than 64 characters (`MAX_SERVER_NAME`).
    TooLong,
    /// It holds `__`, which passthrough puts between a server and its tool:
    /// refused in every mode, so that switching the mode never changes what
    /// a config means (#74).
    Separator,
    /// Its identifier in scripts is one of callgate's own modules.
    Reserved {
        /// The module.
        module: &'static str,
        /// What the module is, as the message says it.
        what: &'static str,
    },
    /// An earlier server has the same identifier in scripts (`a-b` and
    /// `a_b`), so one of them could not be called.
    SameIdentifier {
        /// The earlier server's name.
        first: String,
        /// The identifier both have.
        identifier: String,
    },
}

/// What the config refuses of `names`, the servers' names in file order:
/// for each name, why, in the order the config reports it (an earlier
/// server with the same identifier, then the name's own fault, the first of
/// [`ServerNameRefusal::Characters`], [`ServerNameRefusal::TooLong`],
/// [`ServerNameRefusal::Separator`] and [`ServerNameRefusal::Reserved`]);
/// empty for a name it takes. The config's check of server names, and the
/// one `fuzz/fuzz_targets/stub_sections.rs` uses to leave out what `serve`
/// refuses, so the two cannot differ (H11 of the Phase 2 gate, 8179914587
/// on #206).
pub fn server_name_refusals(names: &[&str]) -> Vec<Vec<ServerNameRefusal>> {
    let mut seen: HashMap<String, &str> = HashMap::new();
    names
        .iter()
        .map(|&name| {
            let mut refused = Vec::new();
            // Scripts name each server by its Python identifier: two with
            // the same one are refused in every mode, as `__` is.
            if is_name(name) {
                let identifier = callgate_proto::python::identifier(name);
                match seen.get(&identifier) {
                    Some(first) => refused.push(ServerNameRefusal::SameIdentifier {
                        first: (*first).to_string(),
                        identifier,
                    }),
                    None => {
                        seen.insert(identifier, name);
                    }
                }
            }
            let own = if !is_name(name) {
                Some(ServerNameRefusal::Characters)
            } else if name.len() > MAX_SERVER_NAME {
                Some(ServerNameRefusal::TooLong)
            } else if name.contains(PASSTHROUGH_SEPARATOR) {
                Some(ServerNameRefusal::Separator)
            } else {
                RESERVED_MODULES
                    .iter()
                    .find(|(module, _)| callgate_proto::python::identifier(name) == *module)
                    .map(|&(module, what)| ServerNameRefusal::Reserved { module, what })
            };
            refused.extend(own);
            refused
        })
        .collect()
}

/// An HTTP header name: a non-empty token (RFC 9110, section 5.6.2).
fn is_http_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
}

/// Whether `url` is `http://` to a host other than `localhost`, 127.0.0.0/8
/// or `::1`, so a credential sent there would cross the network unencrypted.
/// The dispatcher refuses the same URLs for `auth` and `headers`.
fn cleartext_to_another_host(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host_port.split(':').next().unwrap_or_default(),
    };
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    !loopback
}

fn is_env_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Milliseconds in `^[1-9][0-9]*(ms|s|m|h|d)$`, where `ms` counts only when
/// `millis` is set; `None` when the text does not match (or is too large to
/// count).
fn duration_ms(text: &str, millis: bool) -> Option<u64> {
    let (digits, scale) = if let Some(digits) = text.strip_suffix("ms") {
        if !millis {
            return None;
        }
        (digits, 1)
    } else {
        let scale = match text.chars().last()? {
            's' => 1000,
            'm' => 60 * 1000,
            'h' => 60 * 60 * 1000,
            'd' => 24 * 60 * 60 * 1000,
            _ => return None,
        };
        (&text[..text.len() - 1], scale)
    };
    if !digits.starts_with(|c: char| ('1'..='9').contains(&c))
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(scale)
}

/// [`duration_ms`] for a key whose bounds start at zero (`[approvals]
/// short_wait`), which also takes zero: `"0"` and a unit. Every other key
/// refuses zero, as the parser does.
fn zero_or_duration_ms(text: &str, rule: &DurationRule) -> Option<u64> {
    let zero = rule.min_ms == 0
        && text
            .strip_prefix('0')
            .is_some_and(|unit| ["s", "m", "h", "d"].contains(&unit));
    if zero {
        Some(0)
    } else {
        duration_ms(text, rule.millis)
    }
}

/// `allow`, `ask` or `deny` ([`VERDICTS`]).
fn parse_verdict(text: &str) -> Option<Verdict> {
    match text {
        "allow" => Some(Verdict::Allow),
        "ask" => Some(Verdict::Ask),
        "deny" => Some(Verdict::Deny),
        _ => None,
    }
}

fn integer(value: &toml::de::DeInteger<'_>) -> Option<i64> {
    i64::from_str_radix(value.as_str(), value.radix()).ok()
}

fn article(word: &str) -> &'static str {
    if word.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    }
}

/// `items` quoted as a choice: "`a`", "`a` or `b`", "`a`, `b` or `c`".
fn either(items: &[&str]) -> String {
    let quoted: Vec<String> = items.iter().map(|item| format!("`{item}`")).collect();
    match quoted.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => quoted.concat(),
    }
}

/// A string's or a boolean's text (`"true"`, `"false"`), to compare with a
/// [`NotInEffect`]'s `values`.
fn scalar_text(value: &DeValue<'_>) -> Option<String> {
    match value {
        DeValue::String(text) => Some(text.to_string()),
        DeValue::Boolean(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn list(items: &[&str]) -> String {
    items
        .iter()
        .map(|item| format!("`{item}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The known key closest to `name`, if it is a plausible typo.
fn closest<'k>(name: &str, known: &[&'k str]) -> Option<&'k str> {
    known
        .iter()
        .map(|k| (edit_distance(name, k), *k))
        .filter(|(d, k)| *d <= 2.min(k.len() / 2).max(1))
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitute = previous + usize::from(ca != *cb);
            previous = row[j + 1];
            row[j + 1] = substitute.min(row[j] + 1).min(previous + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Finding 6 of the review of #252: `check` parses the endpoint as the
    /// exporter does, so what passes is exactly what loads.
    #[cfg(feature = "telemetry")]
    #[test]
    fn jrn_006_check_parses_the_endpoint_as_the_exporter_does() {
        for good in [
            "http://127.0.0.1:4318",
            "http://127.0.0.1:4318/otel/",
            "http://[::1]:4318",
            "https://collector.example:4318/v1",
        ] {
            assert_eq!(otlp_endpoint(good), Ok(()), "{good}");
        }
        for bad in [
            "http://[::1]evil.com",
            "http://127.0.0.1:4318/v1?x#y",
            "http://127.0.0.1:4318/v1#y",
            "https://collector.example/v1?token=x",
            "http://user@127.0.0.1:4318",
            "http://127.0.0.1:4318@evil.com",
            "https://user:pass@collector.example",
            "http://2130706433:4318",
            "http://127.1:4318",
            "http://[::ffff:127.0.0.1]:4318",
            "HTTP://127.0.0.1:4318",
            "http://localhost:4318",
            "http://10.0.0.5:4318",
            "http:// 127.0.0.1:4318",
            "http://127.0.0.1:4318\t",
            "http://",
        ] {
            assert!(otlp_endpoint(bad).is_err(), "{bad} passed");
        }
    }

    /// The ruling on #199: `effective` shows an `env` or header value by
    /// name only: a `secret:<name>` reference as it is, any other value as
    /// `set`, never the value itself, which may be a credential written in
    /// the config.
    #[test]
    fn dx_001_effective_shows_env_and_header_values_by_name_only() {
        let loaded = loaded(
            "version = 1\n\n[server.svc]\ncommand = \"svc\"\n\
             env = { LITERAL = \"tok-CANARY-effective\", TOKEN = \"secret:svc-token\" }\n\n\
             [server.web]\nurl = \"https://web.example/mcp\"\n\
             headers = { \"X-Api-Key\" = \"secret:web-key\" }\n",
        );

        let effective = effective(&loaded);

        let env = &effective["server.svc.env"];
        assert!(!env.contains("CANARY"), "a literal value is shown: {env}");
        assert!(env.contains(r#""LITERAL" = "set""#), "{env}");
        assert!(env.contains(r#""TOKEN" = "secret:svc-token""#), "{env}");
        let headers = &effective["server.web.headers"];
        assert!(
            headers.contains(r#""X-Api-Key" = "secret:web-key""#),
            "{headers}"
        );
        for (key, value) in &effective {
            assert!(
                !value.contains("CANARY"),
                "{key} shows a literal value: {value}"
            );
        }
    }

    /// The ruling on #177: one table, [`NOT_IN_EFFECT`], drives both the
    /// warnings and config.md's "Not in effect yet" rows, so they cannot
    /// drift. Each marked row is a key of the table, under its table's
    /// heading, and names the requirement and phase its warning names; every
    /// key of the table has such a row.
    #[test]
    fn dx_001_config_md_marks_the_keys_not_in_effect_yet() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md");
        let text = std::fs::read_to_string(&path).expect("config.md");
        assert!(
            !text.contains("**No effect yet**"),
            "config.md still marks a row the old way, \"**No effect yet**\""
        );
        let mut heading = "";
        let mut marked = Vec::new();
        for line in text.lines() {
            if let Some(name) = line.strip_prefix("## ") {
                heading = name.trim();
            } else if let Some(cell) = line.strip_prefix("| `")
                && let Some((key, _)) = cell.split_once("` |")
                && line.contains("**Not in effect yet**")
            {
                marked.push((heading.to_owned(), key.to_owned(), line.to_owned()));
            }
        }
        // A top-level key (`[[label]]`, `[label_kinds]`) is a row of "Top level".
        let heading_of = |table: &str| {
            if table.is_empty() {
                "Top level".to_owned()
            } else {
                format!("`[{table}]`")
            }
        };
        let mut wrong = Vec::new();
        for entry in NOT_IN_EFFECT {
            let heading = heading_of(entry.table);
            match marked
                .iter()
                .find(|(h, key, _)| *h == heading && key == entry.key)
            {
                None => wrong.push(format!(
                    "{heading} `{}`: no \"**Not in effect yet**\" row",
                    entry.key
                )),
                Some((_, _, row)) => {
                    let phase = format!("Phase {}", entry.phase);
                    if !row.contains(entry.requirement) || !row.contains(&phase) {
                        wrong.push(format!(
                            "{heading} `{}`: the row does not name {} ({phase}): {row}",
                            entry.key, entry.requirement
                        ));
                    }
                }
            }
        }
        for (heading, key, _) in &marked {
            if !NOT_IN_EFFECT
                .iter()
                .any(|entry| heading_of(entry.table) == *heading && entry.key == key)
            {
                wrong.push(format!(
                    "{heading} `{key}` is marked \"Not in effect yet\", but `check` gives it \
                     no warning"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// #177: docs/reference/config.md gives every key the checker accepts,
    /// each under its table, and no key it refuses. A key added to a table
    /// without a row there, or a row for a key that is gone, fails here.
    #[test]
    fn dx_001_config_md_gives_every_key() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md");
        let text = std::fs::read_to_string(&path).expect("config.md");
        let tables: [(&str, &[&str]); 17] = [
            ("Top level", TOP_LEVEL_KEYS),
            ("`[server.<name>]`", SERVER_KEYS),
            ("`[servers]`", SERVERS_KEYS),
            ("`[expose]`", EXPOSE_KEYS),
            ("`[execute]`", EXECUTE_KEYS),
            ("`[execute.limits]`", EXECUTE_LIMITS_KEYS),
            ("`[[label]]`", LABEL_KEYS),
            ("`[label_kinds]`", LABEL_KINDS_KEYS),
            ("`[policy]`", POLICY_KEYS),
            ("`[[rule]]`", RULE_KEYS),
            ("`[taint]`", TAINT_KEYS),
            ("`[limits]`", LIMITS_KEYS),
            ("`[approvals]`", APPROVALS_KEYS),
            ("`[approvals.callback]`", CALLBACK_KEYS),
            ("`[journal]`", JOURNAL_KEYS),
            ("`[telemetry]`", TELEMETRY_KEYS),
            ("`[secrets]`", SECRETS_KEYS),
        ];
        // Each `## <table>` section's rows: the key in the first cell.
        let mut sections: Vec<(String, Vec<String>)> = Vec::new();
        for line in text.lines() {
            if let Some(heading) = line.strip_prefix("## ") {
                sections.push((heading.trim().to_owned(), Vec::new()));
            } else if let Some((_, rows)) = sections.last_mut()
                && let Some(cell) = line.strip_prefix("| `")
                && let Some((key, _)) = cell.split_once("` |")
            {
                rows.push(key.to_owned());
            }
        }
        let mut wrong = Vec::new();
        for (heading, keys) in tables {
            let Some((_, rows)) = sections.iter().find(|(name, _)| name == heading) else {
                wrong.push(format!("no `## {heading}` section"));
                continue;
            };
            for key in keys {
                if !rows.iter().any(|row| row == key) {
                    wrong.push(format!("{heading}: `{key}` has no row"));
                }
            }
            for row in rows {
                if !keys.contains(&row.as_str()) {
                    wrong.push(format!(
                        "{heading}: `{row}` is not a key the checker accepts"
                    ));
                }
            }
        }
        // Every bound the checker enforces is the one the rows give.
        for (key, max) in EXECUTE_LIMITS
            .iter()
            .chain(LISTING_LIMITS.iter())
            .chain(SIZE_LIMITS.iter())
        {
            let row = text
                .lines()
                .find(|line| line.starts_with(&format!("| `{key}` |")))
                .unwrap_or_default();
            let max = max.to_string();
            let grouped = if max.len() > 3 {
                format!("{},{}", &max[..max.len() - 3], &max[max.len() - 3..])
            } else {
                max.clone()
            };
            if !row.contains(&format!("1 to {max}")) && !row.contains(&format!("1 to {grouped}")) {
                wrong.push(format!(
                    "`{key}`: its row does not give `1 to {grouped}`: {row}"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// DX-001's discovery order, first found wins.
    #[test]
    fn dx_001_config_discovery_order() {
        let home = Path::new("/home/u");
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| std::ffi::OsString::from(value))
            }
        };
        let only = |existing: &'static [&'static str]| {
            move |path: &Path| existing.iter().any(|e| Path::new(e) == path)
        };
        let user = if cfg!(windows) {
            PathBuf::from("C:/Users/u/AppData/Roaming/callgate/callgate.toml")
        } else if cfg!(target_os = "macos") {
            home.join("Library/Application Support/callgate/callgate.toml")
        } else {
            home.join(".config/callgate/callgate.toml")
        };
        let vars: &[(&str, &str)] = &[
            ("HOME", "/home/u"),
            ("APPDATA", "C:/Users/u/AppData/Roaming"),
            ("CALLGATE_CONFIG", "/etc/callgate.toml"),
        ];
        let no_var: &[(&str, &str)] = &[
            ("HOME", "/home/u"),
            ("APPDATA", "C:/Users/u/AppData/Roaming"),
        ];
        let cwd = Path::new("/work");
        let everything = |path: &Path| path == cwd.join("callgate.toml") || path == user;

        // The flag wins, even over a variable and files that exist.
        let found = discover_with(Some(Path::new("x.toml")), &env(vars), cwd, &everything);
        assert_eq!(found, Ok((PathBuf::from("x.toml"), ConfigSource::Flag)));
        // Then the variable, used as given.
        let found = discover_with(None, &env(vars), cwd, &everything);
        assert_eq!(
            found,
            Ok((
                PathBuf::from("/etc/callgate.toml"),
                ConfigSource::Environment
            ))
        );
        // Then ./callgate.toml.
        let found = discover_with(None, &env(no_var), cwd, &everything);
        assert_eq!(
            found,
            Ok((cwd.join("callgate.toml"), ConfigSource::CurrentDirectory))
        );
        // Then the user's config directory.
        let user_only = |path: &Path| path == user;
        let found = discover_with(None, &env(no_var), cwd, &user_only);
        assert_eq!(found, Ok((user.clone(), ConfigSource::UserDirectory)));
        // Nothing found: the places looked at, in order.
        let found = discover_with(None, &env(no_var), cwd, &only(&[]));
        assert_eq!(found, Err(vec![cwd.join("callgate.toml"), user.clone()]));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn dx_001_config_discovery_honours_xdg_config_home() {
        let env = |name: &str| match name {
            "HOME" => Some("/home/u".into()),
            "XDG_CONFIG_HOME" => Some("/xdg".into()),
            _ => None,
        };
        let found = discover_with(None, &env, Path::new("/w"), &|p: &Path| {
            p == Path::new("/xdg/callgate/callgate.toml")
        });
        assert_eq!(
            found,
            Ok((
                PathBuf::from("/xdg/callgate/callgate.toml"),
                ConfigSource::UserDirectory
            ))
        );
    }

    /// Whether the gate loads the `[[rule]]` entries of `text` as a policy:
    /// read naively (every field as written), then `Policy::new`.
    fn gate_loads(text: &str) -> bool {
        let Ok(root) = DeTable::parse(text) else {
            return false;
        };
        let Some(entries) = root.get_ref().get("rule") else {
            return Policy::new(Vec::new()).is_ok();
        };
        let Some(entries) = entries.get_ref().as_array() else {
            return false;
        };
        let mut rules = Vec::new();
        for entry in entries {
            let Some(table) = entry.get_ref().as_table() else {
                return false;
            };
            let text = |key: &str| table.get(key).and_then(|v| v.get_ref().as_str());
            let (Some(id), Some(verdict)) = (text("id"), text("verdict").and_then(parse_verdict))
            else {
                return false;
            };
            let mut rule = Rule::new(id, verdict);
            if let Some(tools) = table.get("tools") {
                let Some(tools) = tools.get_ref().as_array() else {
                    return false;
                };
                let Some(tools) = tools
                    .iter()
                    .map(|t| t.get_ref().as_str())
                    .collect::<Option<Vec<_>>>()
                else {
                    return false;
                };
                rule = rule.tools(tools);
            }
            if let Some(when) = text("when") {
                rule = rule.when(when);
            }
            rules.push(rule);
        }
        Policy::new(rules).is_ok()
    }

    fn check_accepts(text: &str) -> bool {
        check(Path::new("callgate.toml"), text.as_bytes()).is_ok()
    }

    /// #31: one validator. For every `callgate check` fixture, a config that
    /// `check` accepts loads in the gate, and a policy the gate refuses is
    /// refused by `check`.
    #[test]
    fn gat_002_check_and_the_gate_agree_on_every_fixture() {
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../callgate-cli/tests/fixtures/check");
        let mut seen = 0;
        for kind in ["valid", "invalid"] {
            for entry in fs::read_dir(fixtures.join(kind)).expect("the fixtures directory") {
                let path = entry.expect("an entry").path();
                if path.extension().is_none_or(|e| e != "toml") {
                    continue;
                }
                let text = fs::read_to_string(&path).expect("a UTF-8 fixture");
                let (checked, loaded) = (check_accepts(&text), gate_loads(&text));
                assert!(
                    !checked || loaded,
                    "check accepts {path:?}, the gate refuses it"
                );
                assert!(
                    loaded || !checked,
                    "the gate refuses {path:?}, check accepts it"
                );
                seen += 1;
            }
        }
        assert!(seen >= 20, "only {seen} fixtures found");
    }

    /// #150: a rule whose `matches()` pattern sets the `i` flag is valid,
    /// with a warning that names the rule and the pattern, whatever its
    /// verdict (under a negation, a deny rule bounds an allowed set too); a
    /// pattern without the flag gets none.
    #[test]
    fn gat_002_a_case_insensitive_pattern_warns_in_any_rule() {
        let config = |verdict: &str, pattern: &str| {
            format!(
                "version = 1\n\n[[rule]]\nid = \"shop\"\ntools = [\"shop.*\"]\nwhen = 'args.host.matches(\"{pattern}\")'\nverdict = \"{verdict}\"\n"
            )
        };
        for pattern in ["(?i)^shop\\\\.test$", "^(?i:shop)\\\\.test$", "(?i)a(?-i)b"] {
            let text = config("allow", pattern);
            let summary = check(Path::new("callgate.toml"), text.as_bytes()).expect("valid");
            assert_eq!(
                summary.warnings.len(),
                1,
                "{pattern}: {:?}",
                summary.warnings
            );
            let warning = &summary.warnings[0].message;
            assert!(
                warning.contains("[[rule]] `shop`") && warning.contains("`i` flag"),
                "{warning}"
            );
            assert_eq!(summary.warnings[0].position.map(|p| p.line), Some(6));
            for verdict in ["deny", "ask"] {
                let text = config(verdict, pattern);
                let summary = check(Path::new("callgate.toml"), text.as_bytes()).expect("valid");
                // An ask with no approval channel also warns (APP-005).
                let flagged = summary
                    .warnings
                    .iter()
                    .filter(|w| w.message.contains("`i` flag"))
                    .count();
                assert_eq!(flagged, 1, "{verdict} {pattern}");
                assert_eq!(
                    summary.warnings.len(),
                    1 + usize::from(verdict == "ask"),
                    "{verdict} {pattern}: {:?}",
                    summary.warnings
                );
            }
        }
        for pattern in ["^shop\\\\.test$", "(?-i)shop", "(?m)^shop$", "[(]?i[)]"] {
            let text = config("allow", pattern);
            let summary = check(Path::new("callgate.toml"), text.as_bytes()).expect("valid");
            assert!(
                summary.warnings.is_empty(),
                "{pattern}: {:?}",
                summary.warnings
            );
        }
    }

    /// GAT-003 (#40, answer 6): two `when`-less entries whose patterns are
    /// equally specific and can match the same tool are an error at the
    /// second; a more specific one is not. A label's `when` compiles with
    /// the resolver's compiler, at its position.
    #[test]
    fn gat_003_check_refuses_label_ties_and_bad_label_conditions() {
        let config =
            |entries: &str| format!("version = 1\n\n[server.svc]\ncommand = \"svc\"\n\n{entries}");
        let tie = config(
            "[[label]]\ntools = [\"svc.read*\"]\nadd = [\"write\"]\n\n[[label]]\ntools = [\"svc.*_doc\"]\nadd = []\n",
        );
        let errors = check(Path::new("callgate.toml"), tie.as_bytes()).expect_err("a tie");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].position.map(|p| p.line), Some(11), "{errors:?}");
        assert!(errors[0].message.contains("equally specific"), "{errors:?}");

        let specific = config(
            "[[label]]\ntools = [\"svc.*\"]\nadd = [\"write\"]\n\n[[label]]\ntools = [\"svc.read_doc\"]\nadd = []\n",
        );
        let loaded = load(Path::new("callgate.toml"), specific.as_bytes()).expect("loads");
        let resolved = loaded.labels.resolve("svc.read_doc", false, None);
        assert!(resolved.labels().is_empty());

        for (when, needle) in [
            (r#""write" in tool.sinks"#, "reads labels"),
            ("args.owner ==", "invalid condition"),
        ] {
            let text = config(&format!(
                "[[label]]\ntools = [\"svc.x\"]\nadd = [\"private\"]\nwhen = '{when}'\n"
            ));
            let errors = check(Path::new("callgate.toml"), text.as_bytes()).expect_err(when);
            assert_eq!(errors[0].position.map(|p| p.line), Some(9), "{errors:?}");
            assert!(errors[0].message.contains(needle), "{when}: {errors:?}");
        }
    }

    /// GAT-003: a server's `trust_annotations` is what the resolver gets.
    #[test]
    fn gat_003_trusted_servers_are_loaded() {
        let text = "version = 1\n\n[server.a]\ncommand = \"a\"\ntrust_annotations = true\n\n[server.b]\ncommand = \"b\"\ntrust_annotations = false\n\n[server.c]\ncommand = \"c\"\n";
        let loaded = load(Path::new("callgate.toml"), text.as_bytes()).expect("loads");
        assert_eq!(loaded.trusted_servers.iter().collect::<Vec<_>>(), ["a"]);
    }

    /// #163: `check` warns for every condition the gate evaluates
    /// fail-closed, `run.seen` read as a field included, from the gate's
    /// own analysis; tracked reads get no warning. Labels are tracked since
    /// GAT-003 (criterion 7).
    #[test]
    fn gat_002_check_warns_for_every_fail_closed_condition() {
        let config = |when: &str| {
            format!(
                "version = 1\n\n[[rule]]\nid = \"r\"\ntools = [\"*\"]\nwhen = '{when}'\nverdict = \"deny\"\n"
            )
        };
        // What is left fail-closed: `seen()` on anything but `run` and
        // `conv`. Run taint is tracked since GAT-004 (#208 criterion 8) and
        // conversation taint since GAT-005 (#209, criterion 13), so their
        // conditions give no warning.
        for when in [r#"args.seen("pii")"#, r#"tool.seen("pii")"#] {
            let text = config(when);
            let summary = check(Path::new("callgate.toml"), text.as_bytes()).expect("valid");
            assert_eq!(summary.warnings.len(), 1, "{when}: {:?}", summary.warnings);
            assert!(
                summary.warnings[0].message.contains("fail-closed"),
                "{when}: {:?}",
                summary.warnings
            );
        }
        for when in [
            "run.calls > 3",
            r#"tool.name == "x""#,
            r#""write" in tool.sinks"#,
            "has(tool.sources)",
            r#""pii" in run.seen"#,
            "run.seen.size() > 0",
            "has(run.seen)",
            r#"run.seen("pii")"#,
            r#""pii" in conv.seen"#,
            "conv.seen.size() > 0",
            "has(conv.seen)",
            r#"conv.seen("pii")"#,
        ] {
            let text = config(when);
            let summary = check(Path::new("callgate.toml"), text.as_bytes()).expect("valid");
            assert!(
                summary.warnings.is_empty(),
                "{when}: {:?}",
                summary.warnings
            );
        }
    }

    /// GAT-007, ruling 8 on #260: a typo in a rule fails closed, but a typo in
    /// a budget fails open, so `check` warns when the server part of a
    /// budget's tool pattern names no `[server.*]`. `*`, and a server part
    /// whose `*` matches a server, give no warning.
    #[test]
    fn gat_007_check_warns_for_a_budget_that_names_no_server() {
        let warnings = |tools: &str| {
            let text = format!(
                "version = 1\n\n[server.github]\ncommand = \"gh-mcp\"\n\n\
                 [[budget]]\nid = \"b\"\nscope = \"run\"\ntools = [{tools}]\nmax_calls = 3\n"
            );
            check(Path::new("callgate.toml"), text.as_bytes())
                .expect("valid")
                .warnings
        };
        for tools in [r#""gihtub.*""#, r#""github.*", "gitlab.create_issue""#] {
            let found = warnings(tools);
            assert_eq!(found.len(), 1, "{tools}: {found:?}");
            assert!(
                found[0].message.contains("no [server.") && found[0].message.contains("[[budget]]"),
                "{tools}: {found:?}"
            );
            assert_eq!(found[0].position.map(|p| p.line), Some(9), "{tools}");
        }
        for tools in [r#""*""#, r#""github.*""#, r#""git*.list_issues""#] {
            let found = warnings(tools);
            assert!(found.is_empty(), "{tools}: {found:?}");
        }
    }

    /// #601: a limit that a config sets and that does nothing on this platform
    /// is said once, at its line; on Linux it holds, and nothing is said.
    #[test]
    fn exe_003_check_warns_for_a_cpu_limit_that_nothing_holds() {
        let warnings = |limits: &str| {
            let text = format!("version = 1\n\n[execute.limits]\n{limits}\n");
            check(Path::new("callgate.toml"), text.as_bytes())
                .expect("valid")
                .warnings
        };
        assert_eq!(warnings("wall_ms = 1000"), []);
        let found = warnings("cpu_ms = 1000");
        if cfg!(target_os = "linux") {
            assert_eq!(found, []);
        } else {
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].position.map(|p| p.line), Some(4), "{found:?}");
        }
        assert_eq!(cpu_limit_unheld(true), None);
        let said = cpu_limit_unheld(false).expect("a warning");
        assert!(
            said.contains("cpu_ms") && said.contains("wall_ms"),
            "{said}"
        );
    }

    /// R2 on #207: no default gives a custom label, so `check` warns when an
    /// allow rule reads one negated. A built-in label (which the pessimistic
    /// default covers), a deny rule, or a label read as present gives no
    /// warning, and two negations cancel.
    #[test]
    fn gat_003_check_warns_for_an_allow_on_a_custom_labels_absence() {
        let config = |verdict: &str, when: &str| {
            format!(
                "version = 1\n\n[label_kinds]\nsources = [\"finance\"]\n\n\
                 [[rule]]\nid = \"r\"\nwhen = '{when}'\nverdict = \"{verdict}\"\n"
            )
        };
        let warnings = |verdict: &str, when: &str| {
            let text = config(verdict, when);
            check(Path::new("callgate.toml"), text.as_bytes())
                .expect("valid")
                .warnings
        };
        for when in [
            r#"!("finance" in tool.sources)"#,
            r#"args.x == 1 && !("finance" in tool.sources)"#,
            r#"!("finance" in tool["sources"])"#,
            // Fix 6 of the re-review of #240: other ways to read it negated.
            r#"("finance" in tool.sources) == false"#,
            r#"false == ("finance" in tool.sources)"#,
            r#"("finance" in tool.sources) != true"#,
            r#"!(("finance" in tool.sources) == true)"#,
            r#"("finance" in tool.sources) == args.flag"#,
            r#""finance" in tool.sources ? args.x == 1 : true"#,
            r#""finance" in tool.sources ? false : args.x == 1"#,
            r#"!("finance" in tool.sources ? true : false)"#,
        ] {
            let found = warnings("allow", when);
            assert_eq!(found.len(), 1, "{when}: {found:?}");
            assert!(found[0].message.contains("`finance`"), "{found:?}");
        }
        for (verdict, when) in [
            ("deny", r#"!("finance" in tool.sources)"#),
            ("allow", r#""finance" in tool.sources"#),
            ("allow", r#"!!("finance" in tool.sources)"#),
            ("allow", r#"!("private" in tool.sources)"#),
            ("allow", r#"("finance" in tool.sources) == true"#),
            ("allow", r#"("finance" in tool.sources) != false"#),
            ("allow", r#"!(("finance" in tool.sources) == false)"#),
            (
                "allow",
                r#""finance" in tool.sources ? args.x == 1 : false"#,
            ),
            ("allow", r#"!("finance" in tool.sources ? false : true)"#),
            ("deny", r#""finance" in tool.sources ? false : true"#),
        ] {
            let found = warnings(verdict, when);
            assert!(found.is_empty(), "{verdict} {when}: {found:?}");
        }
    }

    /// #31: a config that differs only in one rule is accepted by `check`
    /// exactly when the gate loads that rule.
    #[test]
    fn gat_002_check_accepts_exactly_the_rules_the_gate_loads() {
        let config = |tools: &str, when: &str| {
            format!(
                "version = 1\n\n[[rule]]\nid = \"r\"\ntools = [{tools}]\nwhen = '{when}'\nverdict = \"allow\"\n"
            )
        };
        let conditions = [
            "args.owner == \"acme\"",
            "tool.sinks.size() == 0",
            "\"public\" in tool.sinks && caller == \"code\"",
            "run.calls < 10",
            "args.url.matches(\"^https://[a-z.]+/\")",
            "matches(args.url, \"^https://\")",
            "now() > 0",
            "args.list.exists(x, x == 1)",
            "unknown.field == 1",
            "args.url.matches(args.pattern)",
            "args.url.matches(\"(\")",
            "run.seen(\"untrusted\")",
            "args.owner ==",
        ];
        for when in conditions {
            let text = config("\"github.*\"", when);
            assert_eq!(check_accepts(&text), gate_loads(&text), "when = {when}");
        }
        for tools in [
            "\"*\"",
            "\"github.*\"",
            "\"*.delete_*\"",
            "\"github.[x\"",
            "\"x.\"",
            "\".x\"",
            "\"github\"",
        ] {
            let text = config(tools, "true");
            assert_eq!(check_accepts(&text), gate_loads(&text), "tools = [{tools}]");
        }
    }

    #[test]
    fn dx_001_tool_patterns() {
        for ok in ["*", "github.*", "github.get_issue", "*.delete_*", "a-b.c.d"] {
            assert_eq!(check_tool_pattern(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "github",
            ".x",
            "x.",
            "github.[issues",
            "git hub.x",
            "github.get issue",
        ] {
            assert!(check_tool_pattern(bad).is_err(), "{bad}");
        }
        assert_eq!(check_tool_pattern("github."), Err("the tool part is empty"));
        assert_eq!(check_tool_pattern(".x"), Err("the server part is empty"));
    }

    #[test]
    fn dx_001_label_names() {
        let longest = format!("a{}", "b".repeat(31));
        for ok in ["untrusted", "finance", "a", "team_ops-2", longest.as_str()] {
            assert!(is_label_name(ok), "{ok}");
        }
        let too_long = format!("a{}", "b".repeat(32));
        for bad in [
            "",
            "Private",
            "1st",
            "_x",
            "-x",
            "dot.ted",
            "é",
            too_long.as_str(),
        ] {
            assert!(!is_label_name(bad), "{bad}");
        }
    }

    #[test]
    fn dx_001_durations() {
        for ok in ["10m", "30s", "1h", "250ms", "2d"] {
            assert!(duration_ms(ok, true).is_some(), "{ok}");
        }
        for bad in ["", "m", "10", "10 m", "1.5h", "-1s", "10min"] {
            assert!(duration_ms(bad, true).is_none(), "{bad}");
        }
    }

    #[test]
    fn dx_001_duration_ms() {
        assert_eq!(duration_ms("60s", false), Some(60_000));
        assert_eq!(duration_ms("24h", false), Some(86_400_000));
        assert_eq!(duration_ms("30d", false), Some(CONVERSATION_TTL.max_ms));
        assert_eq!(duration_ms("1500ms", true), Some(1_500));
        assert_eq!(duration_ms("10m", true), Some(WRITE_TIMEOUT.max_ms));
        // `ms` is a unit only where the setting allows it.
        assert_eq!(duration_ms("1500ms", false), None);
        for bad in [
            "", "h", "ms", "0h", "0ms", "01h", "24", "1w", "24H", "-1h", "1.5h", "24 h", "é",
        ] {
            for millis in [false, true] {
                assert_eq!(duration_ms(bad, millis), None, "{bad}");
            }
        }
        // Too large to count is not a match, never a wrap-around.
        assert_eq!(duration_ms("99999999999999999999d", true), None);
        assert_eq!(duration_ms("999999999999999d", true), None);
    }

    #[test]
    fn dx_001_include_reads_through_the_given_reader() {
        let main = b"version = 1\ninclude = [\"rules.toml\"]\n";
        let mut asked = Vec::new();
        let mut read = |path: &Path| {
            asked.push(path.to_path_buf());
            Ok(b"[[rule]]\nid = \"r\"\nverdict = \"maybe\"\n".to_vec())
        };

        let errors = check_with(Path::new("conf/callgate.toml"), main, &mut read)
            .expect_err("the included rule is invalid");

        assert_eq!(asked, [PathBuf::from("conf/rules.toml")]);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].file, Some(PathBuf::from("conf/rules.toml")));
        assert_eq!(
            errors[0].position,
            Some(Position {
                line: 3,
                column: 11
            })
        );
    }

    #[test]
    fn dx_001_typo_hints() {
        assert_eq!(closest("arg", SERVER_KEYS), Some("args"));
        assert_eq!(closest("sever", TOP_LEVEL_KEYS), Some("server"));
        assert_eq!(closest("comand", SERVER_KEYS), Some("command"));
        assert_eq!(closest("zzz", SERVER_KEYS), None);
    }

    fn loaded(text: &str) -> Loaded {
        load_with(
            Path::new("/conf/callgate.toml"),
            text.as_bytes(),
            &mut |path| {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    path.display().to_string(),
                ))
            },
        )
        .unwrap_or_else(|problems| panic!("{problems:?}"))
    }

    fn problems(text: &str) -> Vec<String> {
        check(Path::new("callgate.toml"), text.as_bytes())
            .expect_err("invalid")
            .into_iter()
            .map(|d| d.message)
            .collect()
    }

    /// What passes `check` loads: servers with their settings, the mode,
    /// the journal, and whether any setting needs the secret store.
    #[test]
    fn crd_002_env_inherit_names_variables_a_stdio_server_also_gets() {
        let loaded = loaded(
            "version = 1\n\n[server.svc]\ncommand = \"svc\"\nenv_inherit = [\"HTTPS_PROXY\", \"NO_PROXY\"]\n",
        );
        let expected = ServerConfig::stdio("svc", "svc").env_inherit(["HTTPS_PROXY", "NO_PROXY"]);
        assert_eq!(format!("{:?}", loaded.servers[0]), format!("{expected:?}"));

        let refused = |entry: &str, says: &str| {
            let text = format!(
                "version = 1\n\n[server.svc]\n{entry}\nenv_inherit = [\"OK_NAME\", {says}]\n"
            );
            let problems = check(Path::new("callgate.toml"), text.as_bytes()).expect_err("refused");
            problems
                .iter()
                .find(|p| p.message.contains("env_inherit"))
                .map(|p| (p.message.clone(), p.position.as_ref().map(|at| at.line)))
                .unwrap_or_else(|| panic!("{entry} {says}: {problems:?}"))
        };
        let (message, line) = refused("command = \"svc\"", "\"CALLGATE_SECRET_X\"");
        assert!(message.contains("one of callgate's own"), "{message}");
        assert_eq!(line, Some(5));
        let (message, _) = refused("command = \"svc\"", "\"https_proxy\"");
        assert!(
            message.contains("not an environment variable name"),
            "{message}"
        );
        let (message, _) = refused("command = \"svc\"", "7");
        assert!(message.contains("env_inherit"), "{message}");
        let (message, _) = refused("url = \"https://svc.example/mcp\"", "\"X\"");
        assert!(message.contains("applies to stdio servers"), "{message}");
    }

    #[test]
    fn exp_003_a_checked_config_loads() {
        let loaded = loaded(
            r#"version = 1

[expose]
mode = "passthrough"

[journal]
store = "sqlite:data/journal.db"
redact = ["args.password"]
queue_capacity = 500
write_timeout = "5s"
durability = "fsync"

[server.repo]
command = "repo-server"
args = ["--fast"]
env = { TOKEN = "secret:repo-token", LEVEL = "2" }
timeout = "90s"
concurrency = 3

[server.crm]
url = "https://crm.example.com/mcp"
headers = { X-Api-Key = "secret:crm-key" }

[[rule]]
id = "read"
tools = ["repo.list_issues"]
verdict = "allow"
"#,
        );

        assert_eq!(loaded.expose, ExposeMode::Passthrough);
        let names: Vec<&str> = loaded.servers.iter().map(ServerConfig::name).collect();
        assert_eq!(names, ["repo", "crm"]);
        let expected = ServerConfig::stdio("repo", "repo-server")
            .args(["--fast"])
            .env("LEVEL", "2")
            .env("TOKEN", "secret:repo-token")
            .timeout(Duration::from_secs(90))
            .concurrency(3);
        assert_eq!(format!("{:?}", loaded.servers[0]), format!("{expected:?}"));
        let crm = ServerConfig::http("crm", "https://crm.example.com/mcp")
            .header("X-Api-Key", "secret:crm-key");
        assert_eq!(format!("{:?}", loaded.servers[1]), format!("{crm:?}"));
        assert!(loaded.uses_secrets);
        assert_eq!(
            loaded.journal,
            JournalSettings {
                path: Some(PathBuf::from("/conf/data/journal.db")),
                redact: vec!["args.password".into()],
                queue_capacity: Some(500),
                write_timeout: Some(Duration::from_secs(5)),
                durability: callgate_journal::Durability::Fsync,
                record_results: false,
            }
        );
        assert_eq!(loaded.policy.canonical(), {
            let rule =
                callgate_policy::Rule::new("read", Verdict::Allow).tools(["repo.list_issues"]);
            Policy::new(vec![rule]).expect("policy").canonical()
        });

        let plain = loaded_default();
        assert_eq!(plain.expose, ExposeMode::Code);
        assert!(!plain.uses_secrets);
        let headers = self::loaded(
            "version = 1\n\n[server.crm]\nurl = \"https://crm.example.com/mcp\"\n\
             headers = { X-Api-Key = \"secret:crm-key\" }\n",
        );
        assert!(headers.uses_secrets, "a header is a secret reference");
    }

    #[test]
    fn jrn_001_journal_durability_is_process_or_fsync() {
        let durability = |line: &str| {
            loaded(&format!(
                "version = 1\n\n[journal]\nstore = \"sqlite:j.db\"\n{line}\n"
            ))
            .journal
            .durability
        };
        assert_eq!(durability(""), callgate_journal::Durability::Process);
        assert_eq!(
            durability("durability = \"process\""),
            callgate_journal::Durability::Process
        );
        assert_eq!(
            durability("durability = \"fsync\""),
            callgate_journal::Durability::Fsync
        );
        let problems = check(
            Path::new("callgate.toml"),
            b"version = 1\n\n[journal]\ndurability = \"full\"\n",
        )
        .expect_err("refused");
        assert!(
            problems
                .iter()
                .any(|p| p.message.contains("unknown durability `full`")
                    && p.position.as_ref().map(|at| at.line) == Some(4)),
            "{problems:?}"
        );
    }

    fn loaded_default() -> Loaded {
        loaded("version = 1\n\n[server.a]\ncommand = \"a\"\n")
    }

    /// In every mode, so that switching to passthrough never changes what a
    /// config means (#74).
    #[test]
    fn exp_003_server_names_with_double_underscores_are_refused_in_every_mode() {
        for mode in [
            "",
            "[expose]\nmode = \"passthrough\"\n\n",
            "[expose]\nmode = \"code\"\n\n",
        ] {
            let text = format!("version = 1\n\n{mode}[server.a__b]\ncommand = \"x\"\n");
            let found = problems(&text);
            assert!(
                found.iter().any(|m| m.contains("`a__b` contains `__`")),
                "{mode:?}: {found:?}"
            );
        }
        let single = "version = 1\n\n[server.a_b]\ncommand = \"x\"\n";
        assert!(check(Path::new("callgate.toml"), single.as_bytes()).is_ok());
    }

    /// `server_name_refusals` is the config's check of server names, name by
    /// name: what the `stub_sections` fuzz target leaves out is exactly what
    /// `check` refuses, for each of the refusals (`__`, a reserved module,
    /// one identifier for two servers, and the name's characters and
    /// length), in the order of the names in the file, and of a name's
    /// refusals (`a__b`, after `a--b`, has two). The first three names are
    /// the target's seed `one_identifier_two_servers` (H11 of the Phase 2
    /// gate, 8179914587 on #206; 8182336143 on #744).
    #[test]
    fn tru_003_server_name_refusals_are_the_configs_refusals_name_by_name() {
        use ServerNameRefusal as R;
        let long = "x".repeat(MAX_SERVER_NAME + 1);
        let cases: Vec<(&str, Vec<R>, Vec<&str>)> = vec![
            (
                "2epobug__",
                vec![R::Separator],
                vec!["`2epobug__` contains `__`"],
            ),
            ("from", vec![], vec![]),
            (
                "from_",
                vec![R::SameIdentifier {
                    first: "from".into(),
                    identifier: "from_".into(),
                }],
                vec!["servers `from` and `from_` are both `from_`"],
            ),
            (
                "tools",
                vec![R::Reserved {
                    module: "tools",
                    what: RESERVED_MODULES[1].1,
                }],
                vec!["server name `tools` is reserved"],
            ),
            (
                "callgate",
                vec![R::Reserved {
                    module: "callgate",
                    what: RESERVED_MODULES[0].1,
                }],
                vec!["server name `callgate` is reserved"],
            ),
            ("a-b", vec![], vec![]),
            (
                "a_b",
                vec![R::SameIdentifier {
                    first: "a-b".into(),
                    identifier: "a_b".into(),
                }],
                vec!["servers `a-b` and `a_b` are both `a_b`"],
            ),
            ("a--b", vec![], vec![]),
            (
                "a__b",
                vec![
                    R::SameIdentifier {
                        first: "a--b".into(),
                        identifier: "a__b".into(),
                    },
                    R::Separator,
                ],
                vec![
                    "servers `a--b` and `a__b` are both `a__b`",
                    "`a__b` contains `__`",
                ],
            ),
            (
                &long,
                vec![R::TooLong],
                vec!["is longer than 64 characters"],
            ),
            (
                "bad.name",
                vec![R::Characters],
                vec!["invalid server name `bad.name`"],
            ),
            ("ok", vec![], vec![]),
        ];
        let names: Vec<&str> = cases.iter().map(|(name, _, _)| *name).collect();
        let expected: Vec<Vec<R>> = cases
            .iter()
            .map(|(_, refused, _)| refused.clone())
            .collect();
        assert_eq!(server_name_refusals(&names), expected);
        // The config, its servers in the same order, refuses those names
        // with those reasons, in that order, and nothing else.
        let mut text = String::from("version = 1\n");
        for name in &names {
            text.push_str(&format!("\n[server.{name:?}]\ncommand = \"x\"\n"));
        }
        let found = problems(&text);
        let messages: Vec<&str> = cases
            .iter()
            .flat_map(|(_, _, messages)| messages.iter().copied())
            .collect();
        assert_eq!(found.len(), messages.len(), "{found:?}");
        for (found, message) in found.iter().zip(&messages) {
            assert!(found.contains(message), "{message}: {found}");
        }
        // Each name the check takes loads.
        let taken: Vec<&str> = names
            .iter()
            .zip(&expected)
            .filter(|(_, refused)| refused.is_empty())
            .map(|(name, _)| *name)
            .collect();
        let mut text = String::from("version = 1\n");
        for name in &taken {
            text.push_str(&format!("\n[server.{name:?}]\ncommand = \"x\"\n"));
        }
        assert!(
            check(Path::new("callgate.toml"), text.as_bytes()).is_ok(),
            "{taken:?}"
        );
    }

    #[test]
    fn exe_004_server_names_scripts_reserve_are_refused() {
        for (name, module) in [("callgate", "callgate"), ("tools", "tools")] {
            let text = format!("version = 1\n\n[server.{name}]\ncommand = \"g\"\n");
            let found = problems(&text);
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("is reserved") && m.contains(&format!("`{module}`"))),
                "{name}: {found:?}"
            );
        }
        let other = "version = 1\n\n[server.call-gate]\ncommand = \"g\"\n";
        assert!(check(Path::new("callgate.toml"), other.as_bytes()).is_ok());
    }

    /// `output_store_mb` in [execute] (decision on #109): from 1 to 4,096,
    /// loaded as set, and the default when it is not.
    #[test]
    fn exe_004_output_store_mb_is_bounded_and_loads() {
        let with = |value: &str| format!("version = 1\n\n[execute]\noutput_store_mb = {value}\n");
        for value in ["0", "4097", "-1", "1.5", "\"256\""] {
            let found = problems(&with(value));
            assert!(
                found
                    .iter()
                    .any(|m| m.contains("`output_store_mb` in [execute] must be")),
                "{value}: {found:?}"
            );
        }
        for (value, mb) in [("1", 1), ("4096", 4096), ("300", 300)] {
            assert_eq!(loaded(&with(value)).output_store_mb, Some(mb), "{value}");
        }
        assert_eq!(loaded_default().output_store_mb, None);
    }

    #[test]
    fn exp_003_unknown_modes_and_stores_are_errors() {
        let found = problems("version = 1\n\n[expose]\nmode = \"pasthrough\"\n");
        assert!(
            found
                .iter()
                .any(|m| m.contains("unknown mode `pasthrough`")),
            "{found:?}"
        );
        for store in ["journal.db", "sqlite:", "postgres://db/journal"] {
            let found = problems(&format!("version = 1\n\n[journal]\nstore = {store:?}\n"));
            assert!(
                found.iter().any(|m| m.contains("must be `sqlite:<path>`")),
                "{store}: {found:?}"
            );
        }
    }

    #[test]
    fn dx_001_positions_count_characters() {
        assert_eq!(
            position("a = 1\nb = \"é\" x".as_bytes(), 14),
            Position { line: 2, column: 8 }
        );
    }
}
