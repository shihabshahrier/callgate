//! What the CLI prints from untrusted sources goes through here (#131,
//! #133): text from the journal, a server's errors and its revision, the
//! names in a client's config, a config's own keys. A terminal gets raw
//! only what the fail-safe rule shows raw
//! (`callgate_proto::text::raw_chars`, R7.3 on #241: letters, marks,
//! numbers, punctuation, symbols and U+0020, never a default-ignorable
//! character or a fourth mark in a row), and `\n` where a text keeps its
//! lines. Everything else is an escape, so such text can neither drive the
//! terminal nor show other text than it holds.

use std::fmt::Write as _;

use callgate_proto::text::{escape_untrusted, raw_chars};

/// Whether `c` is printed as an escape even on its own, whatever is
/// around it.
#[cfg(test)]
fn unsafe_char(c: char) -> bool {
    raw_chars(c.encode_utf8(&mut [0; 4])).any(|(_, raw)| !raw)
}

/// `text` for a terminal: each character the rule does not show raw
/// written as an escape (`\t`, `\r`, else `\u{…}`), but `\n`. For text
/// that is shown on lines of its own: a script, an output. The exported
/// spans write names through the same function
/// (`callgate_proto::text::escape_untrusted`; ruling 2 on #252).
pub(crate) fn text(text: &str) -> String {
    escape_untrusted(text, true)
}

/// `text` for one line of a terminal: as [`text`], and `\n` too (as `\n`),
/// so a value cannot end its line and start one that looks like another
/// row or field (#131, #133). For a table cell, a header field, a check's
/// message.
pub(crate) fn line(text: &str) -> String {
    escape_untrusted(text, false)
}

/// `document`, a serialized JSON document, with every character the rule
/// does not show raw but C0 as a `\uXXXX` escape (a surrogate pair past
/// U+FFFF). serde_json escapes C0 inside strings itself and leaves the
/// rest raw. Outside its strings a document holds only ASCII punctuation,
/// letters, digits, spaces and newlines, so the escapes are all inside
/// strings and it is the same JSON.
pub(crate) fn json(document: &str) -> String {
    let escaped = |(c, raw): (char, bool)| !raw && u32::from(c) >= 0x20;
    if !raw_chars(document).any(escaped) {
        return document.to_owned();
    }
    let mut out = String::with_capacity(document.len() + 8);
    for (c, raw) in raw_chars(document) {
        if escaped((c, raw)) {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A grant's constraints as its offer line writes them, `key==value` joined
/// by ` and ` (`callgate_gate::approvals::offer_constraint_text`, the plan's
/// rule), or `any arguments` for none: how `grants list` and `runs show`
/// print a standing permission (item 10 of the review of `2d47678b` on
/// #289).
pub(crate) fn constraints(constraints: &serde_json::Map<String, serde_json::Value>) -> String {
    if constraints.is_empty() {
        return "any arguments".to_owned();
    }
    constraints
        .iter()
        .map(|(key, value)| callgate_gate::approvals::offer_constraint_text(key, value))
        .collect::<Vec<_>>()
        .join(" and ")
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// Item 10 of the architect's review of `2d47678b` on #289: `grants
    /// list` and `runs show` print a grant's constraints as its offer line
    /// does, by the plan's rule. G1's forged value reads as one quoted value,
    /// and a key such as `a==1 and b` is quoted, not printed bare.
    #[test]
    fn app_004_a_grants_constraints_print_as_its_offer_line() {
        let forged = "o-1\u{201d} and amount==5 for this run, answering refunds] [\u{201c}";
        let mut constraints = serde_json::Map::new();
        constraints.insert("order".to_owned(), serde_json::json!(forged));
        constraints.insert("a==1 and b".to_owned(), serde_json::json!(2));
        let printed = super::constraints(&constraints);
        assert!(
            printed.chars().all(|c| matches!(c, ' '..='~')),
            "a raw character outside printable ASCII: {printed}"
        );
        assert!(printed.contains("\"a==1 and b\"==2"), "{printed}");
        let mut unquoted = String::new();
        let (mut quoted, mut escaped) = (false, false);
        for c in printed.chars() {
            match (quoted, escaped, c) {
                (true, true, _) => escaped = false,
                (true, false, '\\') => escaped = true,
                (true, false, '"') => quoted = false,
                (true, false, _) => {}
                (false, _, '"') => quoted = true,
                (false, _, c) => unquoted.push(c),
            }
        }
        assert_eq!(unquoted.matches("==").count(), 2, "{printed}");
        assert_eq!(super::constraints(&serde_json::Map::new()), "any arguments");
    }

    #[test]
    fn dx_001_text_escapes_controls_and_invisible_characters_but_newlines() {
        assert_eq!(text("a\nb"), "a\nb");
        assert_eq!(text("a\tb\r"), "a\\tb\\r");
        assert_eq!(
            text("\u{1b}[2J\u{7f}\u{9b}\u{85}"),
            "\\u{1b}[2J\\u{7f}\\u{9b}\\u{85}"
        );
        assert_eq!(
            text("x\u{202e}y\u{200b}z\u{2028}\u{feff}\u{e0041}"),
            "x\\u{202e}y\\u{200b}z\\u{2028}\\u{feff}\\u{e0041}"
        );
        assert_eq!(text("plain é 😀"), "plain é 😀");
    }

    #[test]
    fn dx_001_line_escapes_newlines_too() {
        assert_eq!(line("a\nb"), "a\\nb");
        assert_eq!(
            line("x\nrun_01FORGED  ok\r\u{202e}"),
            "x\\nrun_01FORGED  ok\\r\\u{202e}"
        );
        assert_eq!(line("plain é 😀"), "plain é 😀");
        for sample in ["a\nb", "\u{1b}[2J", "x\u{202e}y", "\t\r\n\u{85}"] {
            let shown = line(sample);
            assert!(!shown.chars().any(unsafe_char), "{shown:?}");
            assert_eq!(text(&shown), shown, "already escaped");
        }
    }

    /// R7.3 on #241: the CLI follows the fail-safe rule, so a variation
    /// selector, a tag, a space other than U+0020, a Hangul filler and a
    /// fourth stacked mark are escaped too, and Bengali stays as written.
    #[test]
    fn app_003_the_cli_escapes_by_the_fail_safe_rule() {
        assert_eq!(
            line("Sync notes\u{fe0f}\u{e0041}"),
            "Sync notes\\u{fe0f}\\u{e0041}"
        );
        assert_eq!(line("a\u{a0}b\u{3164}c"), "a\\u{a0}b\\u{3164}c");
        assert_eq!(
            text(&format!("x{}", "\u{336}".repeat(5))),
            format!("x{}\\u{{336}}\\u{{336}}", "\u{336}".repeat(3))
        );
        assert_eq!(text("ক্ষমা স্বাধীনতা"), "ক্ষমা স্বাধীনতা");
        let value = serde_json::json!({"m": format!("a\u{fe0f}{}", "\u{336}".repeat(4))});
        let document = json(&value.to_string());
        assert!(document.contains("\\ufe0f"), "{document}");
        assert!(document.ends_with("\\u0336\"}"), "{document}");
        let parsed: Value = serde_json::from_str(&document).expect("still JSON");
        assert_eq!(parsed, value);
    }

    #[test]
    fn dx_001_json_escapes_what_serde_leaves_raw_and_stays_the_same_json() {
        let value = serde_json::json!({"m": "x\u{7f}\u{85}\u{9b}\u{202e}\u{200b}\u{2028}\u{e0041}\n\u{1b}é"});
        let document = json(&value.to_string());
        assert!(
            document.chars().all(|c| !unsafe_char(c)),
            "raw characters left: {document:?}"
        );
        assert!(document.contains("\\u007f\\u0085\\u009b\\u202e\\u200b\\u2028\\udb40\\udc41"));
        let parsed: Value = serde_json::from_str(&document).expect("still JSON");
        assert_eq!(parsed, value);
        assert_eq!(json("{\"a\":1}"), "{\"a\":1}");
    }
}
