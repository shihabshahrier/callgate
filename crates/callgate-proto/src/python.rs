//! Python names for the servers and tools a script calls (interface.md,
//! "Naming"). The catalog writes them into stubs and the worker binds them,
//! so both use this one rule.

/// Longest generated identifier, in characters.
pub const MAX_IDENTIFIER_CHARS: usize = 64;

/// The module of callgate's own functions in scripts (EXE-004). It is no
/// server: no server may take its name, and the worker binds it in every run.
pub const HOST_MODULE: &str = "callgate";

/// `callgate.read_output(handle, offset=0, limit=65536) -> str`: a page of
/// an output an earlier script in the session printed past its `output_kb`
/// (EXE-004). The worker sends it as a `call` with this name and the
/// arguments `handle`, `offset` and `limit`; the host answers it, and it is
/// no tool call.
pub const READ_OUTPUT: &str = "callgate.read_output";

/// `read_output`'s default `limit`, in bytes.
pub const READ_OUTPUT_LIMIT: u64 = 64 * 1024;

/// Python's keywords (soft keywords such as `type` and `match` are valid
/// names).
pub const KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

/// One server's section of a run's stubs: its module name in scripts, and
/// its stub source, a Python module of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubSection {
    /// The server's identifier ([`identifier`]).
    pub module: String,
    /// The section's text, from its `# server:` line to the next one.
    pub source: String,
}

/// The server sections of `stubs`, a run's stubs as the worker gets them, in
/// order: each starts at a `# server: <name> · …` line, the rule the worker
/// binds its modules by. A section for [`HOST_MODULE`] is dropped, as the
/// worker drops it, and so is a server named a second time.
pub fn stub_sections(stubs: &str) -> Vec<StubSection> {
    let mut sections: Vec<StubSection> = Vec::new();
    let mut current: Option<usize> = None;
    for line in stubs.split_inclusive('\n') {
        if let Some(header) = line.strip_prefix("# server: ") {
            let server = header.split(" · ").next().unwrap_or(header).trim();
            let module = identifier(server);
            current = if module == HOST_MODULE || sections.iter().any(|s| s.module == module) {
                None
            } else {
                sections.push(StubSection {
                    module,
                    source: String::new(),
                });
                Some(sections.len() - 1)
            };
        }
        if let Some(index) = current {
            sections[index].source.push_str(line);
        }
    }
    sections
}

/// A Python identifier for `name`: ASCII letters, digits and `_` (anything
/// else becomes `_`), not starting with a digit, at most 64 characters, and
/// not a keyword (`from` → `from_`).
pub fn identifier(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(MAX_IDENTIFIER_CHARS)
        .collect();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if KEYWORDS.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EXE-005 criterion 3: the type checker splits a run's stubs into
    /// modules by the rule the worker binds them by.
    #[test]
    fn exe_005_stubs_split_into_their_server_sections() {
        let stubs = "# server: repo · 2 tools\ndef a(*, x: str) -> Any: ...\n\
                     # server: my-crm · 1 tool\ndef b() -> Any: ...\n\
                     # server: callgate · 1 tool\ndef c() -> Any: ...\n";
        let sections = stub_sections(stubs);
        let modules: Vec<&str> = sections.iter().map(|s| s.module.as_str()).collect();
        assert_eq!(modules, ["repo", "my_crm"]);
        assert_eq!(
            sections[1].source,
            "# server: my-crm · 1 tool\ndef b() -> Any: ...\n"
        );
    }
}
