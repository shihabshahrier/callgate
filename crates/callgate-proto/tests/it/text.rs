//! APP-003, R7.3 on #241: the fail-safe view of untrusted text. A view
//! shows a character raw only when it is known to draw as itself; every
//! other character is for the view to escape (`text::raw_chars`).

use callgate_proto::text::{is_invisible, raw_chars};
use proptest::prelude::*;

fn raw(text: &str) -> Vec<bool> {
    raw_chars(text).map(|(_, raw)| raw).collect()
}

/// Letters, marks, numbers, punctuation, symbols and U+0020 are raw.
#[test]
fn app_003_what_draws_as_itself_is_raw() {
    for c in [
        'a', 'Z', 'é', 'ß', 'ক', '中', 'ж', '1', '٣', '.', '"', '\\', '[', '·', '…', '+', '$', '€',
        '😀', ' ', '\u{301}', '\u{9cd}',
    ] {
        assert_eq!(raw(&c.to_string()), [true], "{c:?} is raw");
    }
}

/// Every other class is escaped: controls, format characters, private
/// use, unassigned code points, line and paragraph separators, every space
/// but U+0020, and every default-ignorable code point whatever its General
/// Category (variation selectors, tags, the grapheme joiner, the Hangul
/// fillers, the Khmer inherent vowels, the Mongolian selectors).
#[test]
fn app_003_everything_else_is_escaped() {
    for (c, what) in [
        ('\u{0}', "NUL, Cc"),
        ('\n', "a newline, Cc"),
        ('\u{1b}', "ESC, Cc"),
        ('\u{7f}', "DEL, Cc"),
        ('\u{85}', "NEL, Cc"),
        ('\u{9b}', "CSI, Cc"),
        ('\u{ad}', "a soft hyphen, Cf"),
        ('\u{200b}', "a zero-width space, Cf"),
        ('\u{200d}', "a zero-width joiner, Cf"),
        ('\u{202e}', "a bidi override, Cf"),
        ('\u{2066}', "a bidi isolate, Cf"),
        ('\u{feff}', "a byte-order mark, Cf"),
        ('\u{890}', "the Arabic pound mark above, Cf"),
        ('\u{891}', "the Arabic piastre mark above, Cf"),
        ('\u{2028}', "the line separator, Zl"),
        ('\u{2029}', "the paragraph separator, Zp"),
        ('\u{a0}', "a no-break space, Zs"),
        ('\u{2009}', "a thin space, Zs"),
        ('\u{3000}', "the ideographic space, Zs"),
        ('\u{e000}', "private use, Co"),
        ('\u{f0000}', "supplementary private use, Co"),
        ('\u{378}', "unassigned, Cn"),
        ('\u{10ffff}', "a noncharacter, Cn"),
        ('\u{fe00}', "variation selector 1, Mn and ignorable"),
        ('\u{fe0f}', "variation selector 16, Mn and ignorable"),
        ('\u{e0100}', "variation selector 17, Mn and ignorable"),
        ('\u{e01ef}', "variation selector 256, Mn and ignorable"),
        ('\u{e0001}', "the language tag, Cf"),
        ('\u{e0041}', "tag A, Cf"),
        ('\u{e007f}', "the cancel tag, Cf"),
        ('\u{34f}', "the grapheme joiner, Mn and ignorable"),
        ('\u{115f}', "the Hangul choseong filler, Lo and ignorable"),
        ('\u{1160}', "the Hangul jungseong filler, Lo and ignorable"),
        ('\u{3164}', "the Hangul filler, Lo and ignorable"),
        ('\u{ffa0}', "the halfwidth Hangul filler, Lo and ignorable"),
        ('\u{17b4}', "a Khmer inherent vowel, Mn and ignorable"),
        ('\u{17b5}', "a Khmer inherent vowel, Mn and ignorable"),
        (
            '\u{180b}',
            "Mongolian free variation selector 1, Mn and ignorable",
        ),
        ('\u{180e}', "the Mongolian vowel separator, Cf"),
        (
            '\u{180f}',
            "Mongolian free variation selector 4, Mn and ignorable",
        ),
    ] {
        assert_eq!(raw(&c.to_string()), [false], "{what} ({c:?}) is escaped");
    }
}

/// At most three marks in a row are raw: a stack of them draws over the
/// text around it. Anything but a mark ends the run.
#[test]
fn app_003_a_fourth_mark_in_a_run_is_escaped() {
    let stack = format!("a{}", "\u{336}".repeat(150));
    let shown = raw(&stack);
    assert_eq!(shown[..4], [true; 4], "a letter and three marks");
    assert!(shown[4..].iter().all(|raw| !raw), "the 4th mark on");
    assert!(
        raw("a\u{301}\u{302}\u{303}b\u{301}\u{302}\u{303}")
            .iter()
            .all(|raw| *raw),
        "a letter starts a new run"
    );
}

/// Bengali is shown as it is written: conjuncts with a virama, and vowel
/// signs, are marks between letters.
#[test]
fn app_003_bengali_is_raw() {
    let corpus = "ক্ষমা চাই, আমি বাংলায় কথা বলি। স্বাধীনতা, রাষ্ট্র, ঐক্য, কৃষ্ণ, শ্রদ্ধা, জ্ঞান";
    let shown: Vec<(char, bool)> = raw_chars(corpus).collect();
    let escaped: Vec<char> = shown
        .iter()
        .filter(|(_, raw)| !raw)
        .map(|(c, _)| *c)
        .collect();
    assert!(escaped.is_empty(), "escaped {escaped:?}");
}

proptest! {
    /// The rule is a superset of the earlier one: every control character
    /// and every character `is_invisible` names is escaped.
    #[test]
    fn app_003_raw_chars_escapes_every_control_and_invisible_character(c in any::<char>()) {
        let shown = raw(&c.to_string());
        if c.is_control() || is_invisible(c) {
            prop_assert_eq!(shown, [false]);
        }
    }

    /// One character per character of the text, in order.
    #[test]
    fn app_003_raw_chars_gives_each_character_once(text in any::<String>()) {
        let chars: String = raw_chars(&text).map(|(c, _)| c).collect();
        prop_assert_eq!(chars, text);
    }
}
