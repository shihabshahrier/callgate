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
        // Within the bound, so an identifier it gives is its own (#404:
        // `identifier(name) == name` checks a name given to a stub).
        out.truncate(MAX_IDENTIFIER_CHARS);
    }
    if KEYWORDS.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

/// The tool property a script's keyword names, by `parameters`, the stub's
/// own table (#399): the property of the parameter the stub names
/// `keyword`, else `keyword` itself. The one lookup [`map_keywords`] and the
/// plan's analysis both use (item 2 of the review of `ca192107` on #401).
pub fn property_of<'a>(parameters: &'a [(String, String)], keyword: &'a str) -> &'a str {
    parameters
        .iter()
        .find(|(name, _)| name == keyword)
        .map_or(keyword, |(_, property)| property.as_str())
}

/// A script call's `arguments`, its keywords mapped back to the tool's
/// property names with `parameters`, the stub's own table of each
/// parameter's name in the stub and the property it is (#399; interface.md,
/// "names"). A keyword that is no parameter name of the stub stays as
/// written (`**{"pull-request": 1}`). `Err` with the property when two
/// keywords land on it (`from_=` and `**{"from": ...}`): Python's "multiple
/// values for argument", never one of them silently.
///
/// Its cost is keywords × parameters: the keywords come from one frame the
/// worker wrote, at most `MAX_MESSAGE_BYTES`, and the parameters from one
/// tool's stub, whose walk is bounded by the stub budget.
pub fn map_keywords(
    parameters: &[(String, String)],
    arguments: serde_json::Map<String, serde_json::Value>,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    if parameters.is_empty() {
        return Ok(arguments);
    }
    let mut mapped = serde_json::Map::with_capacity(arguments.len());
    for (keyword, value) in arguments {
        let property = property_of(parameters, &keyword).to_owned();
        if mapped.contains_key(&property) {
            return Err(property);
        }
        mapped.insert(property, value);
    }
    Ok(mapped)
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
