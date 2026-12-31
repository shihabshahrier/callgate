//! The one way `init` prints (CON-002). What `init` says holds text from
//! the client files it reads: a server's name, a variable's name, a value's
//! place. The CLI's rule is that such text reaches a terminal only through
//! `escape` (#131, #133), so every line `init` prints goes through
//! [`escape::line`] here, and its `--json` document through
//! [`escape::json`], as the other commands print theirs. A row
//! (`con_002_init_prints_only_through_its_printer`) holds that no other
//! file of `init` prints.

use std::fmt::Display;

use serde_json::Value;

use crate::escape;

/// One line on stdout. A line break in `text` is printed as `\n`, so a
/// name cannot start a line of its own.
pub(super) fn line(text: &str) {
    outln!("{}", escape::line(text));
}

/// A warning on stderr, after `label`, which the CLI makes itself.
pub(super) fn warning(label: impl Display, text: &str) {
    errln!("callgate init: {label}: {}", escape::line(text));
}

/// The failure that ends `init`, on stderr: its message, then each of
/// `lines` on a line of its own, indented, each escaped on its own.
pub(super) fn failure(label: impl Display, message: &str, lines: &[String]) {
    errln!("callgate init: {label}: {}", failure_text(message, lines));
}

/// [`failure`]'s text after its label: the message and each line, each
/// escaped on its own, the lines on lines of their own, indented.
fn failure_text(message: &str, lines: &[String]) -> String {
    let mut out = escape::line(message);
    for line in lines {
        out.push_str("\n  ");
        out.push_str(&escape::line(line));
    }
    out
}

/// The `--json` document on stdout.
pub(super) fn document(document: &Value) {
    outln!("{}", escape::json(&document.to_string()));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CON-002: a failure's message, and each line it lists, are escaped on
    /// their own, and only the lines' own breaks start a line: a line break
    /// or a control character in a line is written as an escape.
    #[test]
    fn con_002_a_failures_message_and_each_line_it_lists_are_escaped() {
        let lines = vec![
            "export A=\u{2026}  # a\u{1b}[2J\u{202e}b".to_owned(),
            "second\nforged line\r\u{9b}1m".to_owned(),
        ];
        let text = failure_text("stop\u{7}:", &lines);
        let shown: Vec<&str> = text.lines().collect();
        assert_eq!(shown.len(), 3, "{text:?}");
        assert!(
            callgate_proto::text::raw_chars(&text).all(|(c, raw)| raw || c == '\n'),
            "{text:?}"
        );
        assert!(
            shown[1].starts_with("  export A=") && shown[2].starts_with("  second"),
            "{text:?}"
        );
    }
}
