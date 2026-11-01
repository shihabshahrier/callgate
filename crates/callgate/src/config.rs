//! `callgate.toml`: strict validation of the configuration file
//! (docs/architecture/interface.md, "Configuration", and the policy keys in
//! docs/architecture/gate.md, "Policy file").
//!
//! [`check`] reads only the config and the files it includes: it resolves no
//! secrets, starts no servers and opens no connections. Unknown keys are errors, input
//! is limited to [`MAX_CONFIG_BYTES`], and every problem is reported with its
//! position, the key it concerns and, where one exists, a hint.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};

use toml::Spanned;
use toml::de::{DeTable, DeValue};

/// Largest config file accepted, in bytes (1 MiB).
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// The only config format version so far.
pub const CONFIG_VERSION: i64 = 1;

/// Verdicts a rule can give (docs/architecture/gate.md, "Concepts").
pub const VERDICTS: &[&str] = &["allow", "ask", "deny"];

const TOP_LEVEL_KEYS: &[&str] = &[
    "version",
    "server",
    "expose",
    "execute",
    "label",
    "label_kinds",
    "policy",
    "rule",
    "taint",
    "limits",
    "approvals",
    "journal",
    "telemetry",
];
const SERVER_KEYS: &[&str] = &["command", "args", "env", "url", "auth", "trust_annotations"];
const EXPOSE_KEYS: &[&str] = &["mode", "direct"];
const EXECUTE_KEYS: &[&str] = &["language", "tier", "limits"];
const EXECUTE_LIMITS_KEYS: &[&str] = &["wall_ms", "memory_mb", "calls", "output_kb"];
const POLICY_KEYS: &[&str] = &["presets"];
const LABEL_KEYS: &[&str] = &["tools", "add", "when"];
const LABEL_KINDS_KEYS: &[&str] = &["sources", "sinks"];
const TAINT_KEYS: &[&str] = &["conversation_ttl"];

/// Bounds of `[taint] conversation_ttl`, in seconds (1 minute to 30 days).
const TTL_MIN_SECONDS: u64 = 60;
const TTL_MAX_SECONDS: u64 = 30 * 24 * 60 * 60;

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
const LIMITS_KEYS: &[&str] = &["calls_per_run", "denials_per_run"];
const APPROVALS_KEYS: &[&str] = &["channels", "timeout"];
const JOURNAL_KEYS: &[&str] = &["store", "redact"];
const TELEMETRY_KEYS: &[&str] = &["otlp_endpoint"];

/// What a valid config contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub servers: usize,
    pub rules: usize,
}

/// A 1-based line and column (in characters) in the config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

/// One problem in a config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// The included file the problem is in; `None` for the main file.
    pub file: Option<PathBuf>,
    /// Where the problem is; `None` when it concerns the whole file.
    pub position: Option<Position>,
    pub message: String,
    pub hint: Option<String>,
}

/// Reads at most [`MAX_CONFIG_BYTES`] + 1 bytes of `path`, so an endless or
/// huge input (for example `/dev/zero`) is refused without reading it whole.
pub fn read_config(path: &Path) -> io::Result<Vec<u8>> {
    let limit = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX) + 1;
    let mut bytes = Vec::new();
    File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Validates the config file `main`, given its contents.
///
/// Returns every problem found, ordered by file and position, or a summary of
/// a valid config.
pub fn check(main: &Path, bytes: &[u8]) -> Result<Summary, Vec<Diagnostic>> {
    let _ = main;
    let source = decode(bytes).map_err(|d| vec![d])?;
    let root = DeTable::parse(source).map_err(|err| vec![syntax_error(source, &err)])?;

    let mut checker = Checker::new(source, None);
    let summary = checker.root(root.get_ref());
    checker.finish().map(|()| summary)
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
fn position(bytes: &[u8], offset: usize) -> Position {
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

struct Checker<'s> {
    /// The file being checked: its text, and `None` for the main file.
    source: &'s str,
    file: Option<PathBuf>,
    /// How many files came before this one, to order diagnostics by file.
    order: usize,
    diagnostics: Vec<(usize, Diagnostic)>,
}

impl<'s> Checker<'s> {
    fn new(source: &'s str, file: Option<PathBuf>) -> Self {
        Self {
            source,
            file,
            order: 0,
            diagnostics: Vec::new(),
        }
    }

    /// The diagnostics in file order, then by position.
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
        };
        if let Some(servers) = root.get("server") {
            summary.servers = self.servers(servers);
        }
        if let Some(value) = root.get("expose")
            && let Some(table) = self.table(value, "`expose`")
        {
            self.unknown_keys(table, "in [expose]", EXPOSE_KEYS);
            self.optional_string(table, "mode", "[expose]");
            if let Some(direct) = table.get("direct") {
                self.tool_patterns(direct, "`direct` in [expose]");
            }
        }
        if let Some(value) = root.get("execute") {
            self.execute(value);
        }
        let declared = root
            .get("label_kinds")
            .map(|value| self.label_kinds(value))
            .unwrap_or_default();
        if let Some(value) = root.get("label") {
            self.labels(value, &declared);
        }
        if let Some(value) = root.get("policy")
            && let Some(table) = self.table(value, "`policy`")
        {
            self.unknown_keys(table, "in [policy]", POLICY_KEYS);
            if let Some(presets) = table.get("presets") {
                self.strings(presets, "`presets` in [policy]");
            }
        }
        if let Some(value) = root.get("rule") {
            summary.rules = self.rules(value);
        }
        if let Some(value) = root.get("taint")
            && let Some(table) = self.table(value, "`taint`")
        {
            self.unknown_keys(table, "in [taint]", TAINT_KEYS);
            if let Some(ttl) = table.get("conversation_ttl") {
                self.conversation_ttl(ttl);
            }
        }
        if let Some(value) = root.get("limits")
            && let Some(table) = self.table(value, "`limits`")
        {
            self.unknown_keys(table, "in [limits]", LIMITS_KEYS);
            for key in LIMITS_KEYS {
                if let Some(v) = table.get(*key) {
                    self.count(v, &format!("`{key}` in [limits]"), 0);
                }
            }
        }
        if let Some(value) = root.get("approvals")
            && let Some(table) = self.table(value, "`approvals`")
        {
            self.unknown_keys(table, "in [approvals]", APPROVALS_KEYS);
            if let Some(channels) = table.get("channels") {
                self.strings(channels, "`channels` in [approvals]");
            }
            if let Some(timeout) = table.get("timeout") {
                self.duration(timeout, "`timeout` in [approvals]");
            }
        }
        if let Some(value) = root.get("journal")
            && let Some(table) = self.table(value, "`journal`")
        {
            self.unknown_keys(table, "in [journal]", JOURNAL_KEYS);
            self.optional_string(table, "store", "[journal]");
            if let Some(redact) = table.get("redact") {
                self.strings(redact, "`redact` in [journal]");
            }
        }
        if let Some(value) = root.get("telemetry")
            && let Some(table) = self.table(value, "`telemetry`")
        {
            self.unknown_keys(table, "in [telemetry]", TELEMETRY_KEYS);
            self.optional_string(table, "otlp_endpoint", "[telemetry]");
        }
        summary
    }

    // --- sections ------------------------------------------------------------------

    fn servers(&mut self, value: &Value<'_>) -> usize {
        let Some(servers) = self.table(value, "`server`") else {
            return 0;
        };
        for (name, server) in servers.iter() {
            let ctx = format!("[server.{}]", name.get_ref());
            if !is_name(name.get_ref()) {
                self.error(
                    Some(name.span()),
                    format!("invalid server name `{}`", name.get_ref()),
                    Some("server names use letters, digits, `_` and `-`".into()),
                );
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
            if let Some(args) = table.get("args") {
                self.strings(args, &format!("`args` in {ctx}"));
            }
            if let Some(env) = table.get("env") {
                self.env(env, &ctx);
            }
            if let Some(auth) = table.get("auth") {
                self.auth(auth, &ctx);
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

    fn auth(&mut self, value: &Value<'_>, ctx: &str) {
        let what = format!("`auth` in {ctx}");
        let Some(auth) = self.string(value, &what) else {
            return;
        };
        if auth.starts_with("secret:") {
            self.secret_reference(auth, value.span(), &what);
        } else if auth != "oauth" {
            // The value is not repeated: it may be a credential pasted by mistake.
            self.error(
                Some(value.span()),
                format!("{what} must be `oauth` or `secret:<name>`"),
                Some(
                    "never put a credential in the config; store it and use `secret:<name>`".into(),
                ),
            );
        }
    }

    /// A `secret:<name>` reference is checked for form only, never resolved.
    fn secret_reference(&mut self, text: &str, span: Range<usize>, what: &str) {
        if let Some(name) = text.strip_prefix("secret:")
            && !is_secret_name(name)
        {
            self.error(
                Some(span),
                format!("{what}: invalid secret reference `{text}`"),
                Some("write `secret:<name>`; names use letters, digits, `_`, `-` and `.`".into()),
            );
        }
    }

    fn execute(&mut self, value: &Value<'_>) {
        let Some(table) = self.table(value, "`execute`") else {
            return;
        };
        self.unknown_keys(table, "in [execute]", EXECUTE_KEYS);
        self.optional_string(table, "language", "[execute]");
        // Values are checked in Phase 1 (GAT-002); for now only the type.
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
                self.optional_string(table, "tier", "[execute]");
            }
        }
        if let Some(limits) = table.get("limits")
            && let Some(limits) = self.table(limits, "`limits` in [execute]")
        {
            self.unknown_keys(limits, "in [execute.limits]", EXECUTE_LIMITS_KEYS);
            for key in EXECUTE_LIMITS_KEYS {
                if let Some(v) = limits.get(*key) {
                    self.count(v, &format!("`{key}` in [execute.limits]"), 1);
                }
            }
        }
    }

    /// `[[label]]` entries (gate.md, "Where labels come from"): `tools` and `add`
    /// are required, `when` is an optional condition that `check` does not evaluate.
    fn labels(&mut self, value: &Value<'_>, declared: &HashSet<String>) {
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
            self.unknown_keys(table, &format!("in {ctx}"), LABEL_KEYS);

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
                        if !BUILT_IN_LABELS.contains(&label.as_str()) && !declared.contains(&label)
                        {
                            self.undeclared_label(&label, span, &what);
                        }
                    }
                }
            }
            if let Some((when, span)) = self.optional_string(table, "when", &ctx)
                && when.trim().is_empty()
            {
                self.error(
                    Some(span),
                    format!("`when` in {ctx} is empty"),
                    Some("leave `when` out to label the tools on every call".into()),
                );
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

    /// `[label_kinds]`: custom labels declared as `sources` or `sinks`. Returns
    /// the names declared correctly.
    fn label_kinds(&mut self, value: &Value<'_>) -> HashSet<String> {
        let mut declared = HashSet::new();
        let Some(table) = self.table(value, "`label_kinds`") else {
            return declared;
        };
        self.unknown_keys(table, "in [label_kinds]", LABEL_KINDS_KEYS);
        let mut kind_of: Vec<(String, &str)> = Vec::new();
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
                } else if let Some((_, other)) = kind_of.iter().find(|(name, _)| *name == label) {
                    self.error(
                        Some(span),
                        format!("`{label}` is declared in both `{other}` and `{kind}` in [label_kinds]"),
                        Some("a label is either a source (data a tool returns) or a sink (what a call does)".into()),
                    );
                } else {
                    kind_of.push((label.clone(), kind));
                    declared.insert(label);
                }
            }
        }
        declared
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
        let mut ids = HashSet::new();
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

            match self.optional_string(table, "id", &ctx) {
                None if !table.contains_key("id") => self.error(
                    Some(rule.span()),
                    format!("{ctx} has no `id`"),
                    Some("give every rule a unique `id`; decisions record it".into()),
                ),
                Some((id, span)) if !ids.insert(id.clone()) => self.error(
                    Some(span),
                    format!("duplicate rule id `{id}`"),
                    Some("rule ids must be unique".into()),
                ),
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
            if let Some((when, span)) = self.optional_string(table, "when", &ctx)
                && when.trim().is_empty()
            {
                self.error(
                    Some(span),
                    format!("`when` in {ctx} is empty"),
                    Some("leave `when` out to match every call".into()),
                );
            }
            self.optional_string(table, "reason", &ctx);
            match table.get("verdict") {
                None => self.error(
                    Some(rule.span()),
                    format!("{ctx} has no `verdict`"),
                    Some(format!("add a `verdict`: one of {}", list(VERDICTS))),
                ),
                Some(verdict) => {
                    let what = format!("`verdict` in {ctx}");
                    if let Some(text) = self.string(verdict, &what)
                        && !VERDICTS.contains(&text)
                    {
                        self.error(
                            Some(verdict.span()),
                            format!("unknown verdict `{text}` in {ctx}"),
                            Some(format!("`verdict` is one of {}", list(VERDICTS))),
                        );
                    }
                }
            }
        }
        rules.len()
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

    /// How long conversation taint lasts: `<n><s|m|h|d>`, from 1m to 30d.
    fn conversation_ttl(&mut self, value: &Value<'_>) {
        let what = "`conversation_ttl` in [taint]";
        let Some(text) = value.get_ref().as_str() else {
            let found = value.get_ref().type_str();
            self.error(
                Some(value.span()),
                format!("{what} must be a string, found {} {found}", article(found)),
                Some("quote it, with a unit: `conversation_ttl = \"24h\"`".into()),
            );
            return;
        };
        match ttl_seconds(text) {
            None => self.error(
                Some(value.span()),
                format!("{what} must be a positive whole number with a unit (`s`, `m`, `h` or `d`), found `{text}`"),
                Some("for example `conversation_ttl = \"24h\"`".into()),
            ),
            Some(seconds) if !(TTL_MIN_SECONDS..=TTL_MAX_SECONDS).contains(&seconds) => self.error(
                Some(value.span()),
                format!("{what} is `{text}`, outside the allowed range of 1m to 30d"),
                None,
            ),
            Some(_) => {}
        }
    }

    fn duration(&mut self, value: &Value<'_>, what: &str) {
        if let Some(text) = self.string(value, what)
            && !is_duration(text)
        {
            self.error(
                Some(value.span()),
                format!("{what} must be a duration such as `30s`, `10m` or `1h`, found `{text}`"),
                None,
            );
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
            let hint = match closest(name, known) {
                _ if name == "version" => {
                    "the file has one `version`, at the top level; sections have none".to_owned()
                }
                Some(close) => format!("did you mean `{close}`? Known keys: {}", list(known)),
                None => format!("known keys: {}", list(known)),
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

/// `*`, or `<server>.<tool>` where `*` is the only wildcard.
fn check_tool_pattern(pattern: &str) -> Result<(), &'static str> {
    if pattern.is_empty() {
        return Err("the pattern is empty");
    }
    if pattern == "*" {
        return Ok(());
    }
    let Some((server, tool)) = pattern.split_once('.') else {
        return Err("expected `<server>.<tool>`");
    };
    let part = |s: &str, extra: char| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '*') || c == extra)
    };
    if server.is_empty() {
        return Err("the server part is empty");
    }
    if tool.is_empty() {
        return Err("the tool part is empty");
    }
    if !part(server, '*') {
        return Err("the server part may use only letters, digits, `_`, `-` and `*`");
    }
    if !part(tool, '.') {
        return Err("the tool part may use only letters, digits, `_`, `-`, `.` and `*`");
    }
    Ok(())
}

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

fn is_env_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// `<digits><unit>` with unit `ms`, `s`, `m`, `h` or `d`.
fn is_duration(text: &str) -> bool {
    let digits = text.chars().take_while(char::is_ascii_digit).count();
    digits > 0 && matches!(&text[digits..], "ms" | "s" | "m" | "h" | "d")
}

/// Seconds in `^[1-9][0-9]*(s|m|h|d)$`; `None` when the text does not match
/// (or is too large to count).
fn ttl_seconds(text: &str) -> Option<u64> {
    let unit = text.chars().last()?;
    let scale = match unit {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        _ => return None,
    };
    let digits = &text[..text.len() - 1];
    if !digits.starts_with(|c: char| ('1'..='9').contains(&c))
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(scale)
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
            assert!(is_duration(ok), "{ok}");
        }
        for bad in ["", "m", "10", "10 m", "1.5h", "-1s", "10min"] {
            assert!(!is_duration(bad), "{bad}");
        }
    }

    #[test]
    fn dx_001_taint_ttl_seconds() {
        assert_eq!(ttl_seconds("60s"), Some(60));
        assert_eq!(ttl_seconds("24h"), Some(86_400));
        assert_eq!(ttl_seconds("30d"), Some(TTL_MAX_SECONDS));
        for bad in [
            "", "h", "0h", "01h", "24", "1w", "24H", "-1h", "1.5h", "24 h", "é",
        ] {
            assert_eq!(ttl_seconds(bad), None, "{bad}");
        }
        // Too large to count is not a match, never a wrap-around.
        assert_eq!(ttl_seconds("99999999999999999999d"), None);
        assert_eq!(ttl_seconds("999999999999999999d"), None);
    }

    #[test]
    fn dx_001_typo_hints() {
        assert_eq!(closest("arg", SERVER_KEYS), Some("args"));
        assert_eq!(closest("servers", TOP_LEVEL_KEYS), Some("server"));
        assert_eq!(closest("comand", SERVER_KEYS), Some("command"));
        assert_eq!(closest("zzz", SERVER_KEYS), None);
    }

    #[test]
    fn dx_001_positions_count_characters() {
        assert_eq!(
            position("a = 1\nb = \"é\" x".as_bytes(), 14),
            Position { line: 2, column: 8 }
        );
    }
}
