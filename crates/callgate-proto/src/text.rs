//! Untrusted text (#131, #133): the characters a view of it must not let
//! through raw, beyond control characters; and how text from outside
//! callgate is cut (#146): redacted first, then cut, and never cut so that
//! the start of a secret is left at the end. [`raw_chars`] is the
//! fail-safe rule a view of untrusted text for a person follows (R7.3 on
//! #241).

use icu_properties::props::{DefaultIgnorableCodePoint, GeneralCategory, GeneralCategoryGroup};
use icu_properties::{CodePointMapData, CodePointSetData};

/// What a failed task's `JoinError` is shown as (#43): "the task panicked"
/// or "the task was cancelled", from `error.is_panic()`. Never its own
/// `Display` or `Debug`, which carry a panicked task's payload: that may
/// hold a secret, and the panic hook, which redacts payloads, never sees
/// that copy. `cargo xtask join-errors` holds every crate to it. It takes
/// the flag, not the error, so this crate needs no tokio.
pub fn join_error_text(panicked: bool) -> &'static str {
    if panicked {
        "the task panicked"
    } else {
        "the task was cancelled"
    }
}

/// Characters that are invisible or reorder text: bidi controls, zero-width
/// characters, other format characters and line or paragraph separators.
/// A view of untrusted text escapes them (the CLI) or drops them (the
/// stubs a script sees), with control characters, so text cannot hide part
/// of itself or show other text than it holds.
pub fn is_invisible(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Most marks in a row a view of untrusted text shows raw: a fourth and
/// later one is escaped, so a stack of marks cannot draw over the text
/// around it (R7.3 on #241).
pub const MAX_RAW_MARKS: usize = 3;

/// Each character of `text`, and whether a view of untrusted text may show
/// it raw (R7.3 on #241). The rule is fail-safe: only what is known to draw
/// as itself is raw, and the view escapes everything else. A character is
/// raw only when:
///
/// - its General Category is a letter, mark, number, punctuation or symbol
///   (L, M, N, P or S), or it is U+0020;
/// - it is not a Default_Ignorable_Code_Point;
/// - for a mark, it is at most the [`MAX_RAW_MARKS`]th in a run of marks.
///
/// So controls, format characters, private-use and unassigned code points,
/// line and paragraph separators, every space but U+0020, and every
/// default-ignorable character whatever its category are escaped: a
/// variation selector, a tag or a Hangul filler can carry text no one
/// sees, and a bidi control can reorder it. A view that keeps `\n` raw
/// decides that before this rule.
pub fn raw_chars(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let categories = CodePointMapData::<GeneralCategory>::new();
    let ignorable = CodePointSetData::new::<DefaultIgnorableCodePoint>();
    let mut marks = 0;
    text.chars().map(move |c| {
        let category = categories.get(c);
        let mark = GeneralCategoryGroup::Mark.contains(category);
        marks = if mark { marks + 1 } else { 0 };
        let draws = c == ' '
            || [
                GeneralCategoryGroup::Letter,
                GeneralCategoryGroup::Mark,
                GeneralCategoryGroup::Number,
                GeneralCategoryGroup::Punctuation,
                GeneralCategoryGroup::Symbol,
            ]
            .iter()
            .any(|group| group.contains(category));
        let raw = draws && !ignorable.contains(c) && (!mark || marks <= MAX_RAW_MARKS);
        (c, raw)
    })
}

/// `text` for a person to read, as untrusted text (#131, #133): each
/// character the fail-safe rule does not show raw ([`raw_chars`]) written
/// as an escape (`\t`, `\r`, `\n`, else `\u{…}` in lower-case hex, such
/// as `\u{1b}` or `\u{202e}`), so it can neither drive a terminal nor show
/// other text than it holds. With `lines`, a `\n` stays a line break, for
/// text shown on lines of its own. The CLI's views and the exported spans
/// both write through it, so they write one form (ruling 2 on #252).
pub fn escape_untrusted(text: &str, lines: bool) -> String {
    if raw_chars(text).all(|(c, raw)| raw || (lines && c == '\n')) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for (c, raw) in raw_chars(text) {
        match c {
            '\n' if lines => out.push('\n'),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if !raw => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// Redacts text from outside callgate (a server's message, a tool's
/// error) before it is cut, shown, logged or journaled (CRD-003, #146).
pub trait Redact: Send + Sync {
    /// `text` with every known secret replaced.
    fn redact(&self, text: &str) -> String;

    /// How many bytes at the end of `text` are the start of a secret cut
    /// short, on a character boundary: what a cut must drop so that it
    /// leaves no part of one. None by default.
    fn partial_suffix(&self, text: &str) -> usize {
        let _ = text;
        0
    }

    /// How many bytes at the start of `text` are the end of a secret cut
    /// short, on a character boundary: what to drop from text whose front
    /// was cut away. None by default.
    fn partial_prefix(&self, text: &str) -> usize {
        let _ = text;
        0
    }

    /// Whether `number`, a value a protocol field types as a number (a
    /// progress value), holds a secret. Such a number cannot become a
    /// marker string, so what carries it is dropped instead (B4 of the
    /// architect's review of #293). None by default.
    fn number_holds_secret(&self, number: f64) -> bool {
        let _ = number;
        false
    }
}

/// `text` redacted with `redact`, then cut to at most `max_chars`
/// characters, `marker` included, when it is longer; the start of a secret
/// before the marker is dropped (#146).
pub fn redact_and_cut_chars(
    text: &str,
    max_chars: usize,
    marker: &str,
    redact: Option<&dyn Redact>,
) -> String {
    let text = redacted(text, redact);
    if text.chars().count() <= max_chars {
        return text;
    }
    let keep = max_chars.saturating_sub(marker.chars().count());
    let end = text
        .char_indices()
        .nth(keep)
        .map_or(text.len(), |(at, _)| at);
    finish(&text[..end], marker, redact)
}

/// `text` redacted with `redact`, then cut to at most `max_bytes` bytes,
/// `marker` included, at a character boundary, when it is longer; the start
/// of a secret before the marker is dropped (#146).
pub fn redact_and_cut_bytes(
    text: &str,
    max_bytes: usize,
    marker: &str,
    redact: Option<&dyn Redact>,
) -> String {
    let text = redacted(text, redact);
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes.saturating_sub(marker.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    finish(&text[..end], marker, redact)
}

fn redacted(text: &str, redact: Option<&dyn Redact>) -> String {
    match redact {
        Some(redact) => redact.redact(text),
        None => text.to_owned(),
    }
}

/// `kept`, less the start of a secret at its end, then `marker`.
fn finish(kept: &str, marker: &str, redact: Option<&dyn Redact>) -> String {
    let partial = redact.map_or(0, |redact| redact.partial_suffix(kept));
    let mut end = kept.len().saturating_sub(partial);
    while !kept.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{marker}", &kept[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 2 on #252: one form, as cli.md shows it, for the CLI's views
    /// and the exported spans.
    #[test]
    fn jrn_006_untrusted_text_has_one_escape_form() {
        assert_eq!(
            escape_untrusted("a\u{1b}[2J\u{7f}\u{9b}\u{202e}\u{200b}\u{e0041}b", false),
            "a\\u{1b}[2J\\u{7f}\\u{9b}\\u{202e}\\u{200b}\\u{e0041}b"
        );
        assert_eq!(escape_untrusted("a\nb\tc\r", false), "a\\nb\\tc\\r");
        assert_eq!(escape_untrusted("a\nb\tc\r", true), "a\nb\\tc\\r");
        assert_eq!(escape_untrusted("plain é 😀", false), "plain é 😀");
    }

    /// Replaces one secret, and reports a cut-short start of it.
    struct One(&'static str);

    impl Redact for One {
        fn redact(&self, text: &str) -> String {
            text.replace(self.0, "[REDACTED:tok]")
        }

        fn partial_suffix(&self, text: &str) -> usize {
            (1..self.0.len())
                .rev()
                .find(|n| text.ends_with(&self.0[..*n]))
                .unwrap_or(0)
        }
    }

    const SECRET: &str = "tok-CANARY-straddle-0123456789";

    #[test]
    fn crd_003_outside_text_is_redacted_before_it_is_cut() {
        let one = One(SECRET);
        for n in 0..60 {
            let text = format!("{} {SECRET} and more after it", "0".repeat(n));
            for shown in [
                redact_and_cut_chars(&text, 40, "…", Some(&one)),
                redact_and_cut_bytes(&text, 40, "…", Some(&one)),
            ] {
                assert!(!shown.contains("tok-CANA"), "{n}: {shown}");
                assert!(
                    shown.chars().count() <= 40 && shown.len() <= 40 + 2,
                    "{shown}"
                );
            }
        }
        // Short text is only redacted.
        assert_eq!(
            redact_and_cut_chars(&format!("x {SECRET}"), 100, "…", Some(&one)),
            "x [REDACTED:tok]"
        );
    }

    #[test]
    fn crd_003_a_cut_drops_the_start_of_a_secret_the_text_holds() {
        // A server that sent only the secret's first characters, at the cut.
        let one = One(SECRET);
        let text = format!("{} {}{}", "0".repeat(20), &SECRET[..12], "x".repeat(40));
        let shown = redact_and_cut_chars(&text, 34, "…", Some(&one));
        assert_eq!(shown, format!("{} …", "0".repeat(20)));
        let shown = redact_and_cut_bytes(&text, 34, "…", Some(&one));
        assert_eq!(shown, format!("{} …", "0".repeat(20)));
        // Without a redactor, only the cut.
        assert!(redact_and_cut_chars(&text, 34, "…", None).contains("tok-CANAR"));
    }

    #[test]
    fn exe_001_bidi_zero_width_and_separators_are_invisible() {
        for c in [
            '\u{202E}',
            '\u{200B}',
            '\u{2028}',
            '\u{2066}',
            '\u{FEFF}',
            '\u{AD}',
            '\u{E0041}',
        ] {
            assert!(is_invisible(c), "U+{:04X}", u32::from(c));
        }
        for c in ['a', ' ', '\n', 'é', '\u{1F600}'] {
            assert!(!is_invisible(c), "U+{:04X}", u32::from(c));
        }
    }
}
