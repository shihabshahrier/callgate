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

/// The longest `handle` `read_output` takes, in UTF-8 bytes; real handles
/// are far shorter. The host reads a longer one as a worker that is not
/// ours, so the worker refuses it first, with a `ValueError` in the script,
/// and a script cannot cause a protocol violation (F1 of the review of
/// the race fixes on #291).
pub const READ_OUTPUT_HANDLE_BYTES: usize = 128;

/// Python's keywords (soft keywords such as `type` and `match` are valid
/// names), and `__debug__`, which is no keyword but can be neither assigned
/// nor a parameter or a class field ("cannot assign to __debug__"; H3 in
/// the review of #278).
pub const KEYWORDS: &[&str] = &[
    "False",
    "None",
    "True",
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
    "__debug__",
];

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

    /// H3 in the review of #278: `__debug__` passes the character rule but
    /// is no Python name, so it gets a `_` like a keyword; soft keywords
    /// stay as they are.
    #[test]
    fn typ_004_keywords_and_debug_are_no_names() {
        assert_eq!(identifier("__debug__"), "__debug___");
        assert_eq!(identifier("from"), "from_");
        assert_eq!(identifier("type"), "type");
        assert_eq!(identifier("__debug"), "__debug");
    }
}
