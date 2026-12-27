//! #567, the architect's ruling 8110750378 on #580 as amended by 8110955972
//! (after the reviewer's check, 8110840629): no safety property of a
//! script rests on what the pre-scan counts. The parser re-lexes what the
//! scan read as one token (an f-string's interpolation, a raw format spec,
//! recovery that lowers the lexer's nesting), so the two readings of one
//! text can differ. A script's bound is its length in bytes instead: every
//! token but a `Dedent` and those at the end covers at least one byte of
//! its own, there is at most one `Dedent` per `Indent`, whose line has at
//! least three bytes (two on the last line, which needs no line break),
//! and the end gives at most an `Unknown` (a bracket still open), a
//! `Newline` and the end of the file. So however a text of `B` bytes is
//! lexed, the tokens under the frames open at one time are at most
//! `B + B/3 + 4`, and `Parsed::tokens`, which leaves the end of the file
//! out, has at most `B + B/3 + 3` entries.
//!
//! A server's stub section keeps the scan's token count, since it is no
//! script. The scan holds for it because the scan and the parser read the
//! same tokens of a text with valid syntax: the re-lex of recovery runs
//! only on an error, and the two in an interpolation act only on a string
//! that is never closed.
//!
//! These check both against the parser's own token list (`Parsed::tokens`:
//! comments, line breaks inside brackets and all, but not the end of the
//! file), on texts the scan does not read as the parser does among them:
//! the reviewer's prefix `x = f"""{"""` hides the rest of the text from the
//! scan (8110535021).

use callgate_proto::{MAX_SCRIPT_BYTES, MAX_TOKENS, STACK_BYTES};
use proptest::prelude::*;
use ruff_python_ast::token::TokenKind;
use ruff_python_parser::{Mode, lexer};
use ruff_text_size::{Ranged, TextRange};

/// The byte bound of the ruling: 64 KiB.
const BYTES: usize = 64 * 1024;

/// `f(text)` on a thread of [`STACK_BYTES`], as every thread that parses a
/// script runs.
fn on_the_parsers_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn_scoped(scope, f)
            .expect("a thread of STACK_BYTES")
            .join()
            .expect("the parse ends")
    })
}

/// What the parser reads of `text`: whether its syntax is valid, and its
/// own token list (each token's kind and range). Its tree is taken apart
/// without recursion.
fn parsed(text: &str) -> (bool, Vec<(TokenKind, TextRange)>) {
    let parsed =
        ruff_python_parser::parse_unchecked_source(text, ruff_python_ast::PySourceType::Python);
    let valid = parsed.has_valid_syntax();
    let tokens = parsed
        .tokens()
        .iter()
        .map(|token| (token.kind(), token.range()))
        .collect();
    callgate_proto::tree::teardown(parsed.into_syntax());
    (valid, tokens)
}

/// The tokens the lexer alone gives `text`, as the pre-scan reads them
/// (each token's kind and range), up to the end of the file, which is left
/// out as `Parsed::tokens` leaves it out.
fn lexed(text: &str) -> Vec<(TokenKind, TextRange)> {
    let mut lexer = lexer::lex(text, Mode::Module);
    let mut tokens = Vec::new();
    loop {
        match lexer.next_token() {
            TokenKind::EndOfFile => return tokens,
            kind => tokens.push((kind, lexer.current_range())),
        }
    }
}

/// `tokens` without comments and line breaks inside brackets or on blank
/// lines: what the pre-scan counts.
fn counted(tokens: &[(TokenKind, TextRange)]) -> Vec<(TokenKind, TextRange)> {
    tokens
        .iter()
        .filter(|(kind, _)| !matches!(kind, TokenKind::Comment | TokenKind::NonLogicalNewline))
        .copied()
        .collect()
}

/// The most entries the derivation allows `Parsed::tokens` for a text of
/// `bytes` bytes.
fn derived(bytes: usize) -> usize {
    bytes + bytes / 3 + 3
}

/// The most tokens under the parser's frames at one time for a text of
/// `bytes` bytes: those of [`derived`], and the end of the file.
fn under_frames(bytes: usize) -> usize {
    bytes + bytes / 3 + 4
}

/// `prefix`, then `unit` as many whole times as fit within `most` bytes.
fn filled(prefix: &str, unit: &str, most: usize) -> String {
    let mut text = prefix.to_owned();
    while text.len() + unit.len() <= most {
        text.push_str(unit);
    }
    text
}

/// Both properties of one text: its token list is within the derivation,
/// and, if its syntax is valid, the parser read the tokens the scan reads.
fn holds(text: &str) -> Result<(), String> {
    let (valid, tokens) = parsed(text);
    if tokens.len() > derived(text.len()) {
        return Err(format!(
            "{} tokens in {} bytes, more than {}: {text:?}",
            tokens.len(),
            text.len(),
            derived(text.len())
        ));
    }
    if valid && counted(&tokens) != counted(&lexed(text)) {
        return Err(format!(
            "valid syntax, but the parser read other tokens than the lexer: {text:?}"
        ));
    }
    Ok(())
}

/// The ruling's figures: a script has at most 64 KiB, and the most tokens
/// under the parser's frames at one time for it, `B + B/3 + 4`, are within
/// [`MAX_TOKENS`], which stays 100,000, so the stacks sized from it do not
/// move.
#[test]
fn exe_003_the_byte_bound_is_64_kib_and_its_tokens_fit_the_token_bound() {
    assert_eq!(MAX_SCRIPT_BYTES, BYTES, "the byte bound");
    assert!(
        under_frames(MAX_SCRIPT_BYTES) <= MAX_TOKENS,
        "the tokens of a script within the byte bound fit the token bound"
    );
    assert_eq!(under_frames(MAX_SCRIPT_BYTES), 87_385);
    assert_eq!(MAX_TOKENS, 100_000, "the token bound stays");
    assert_eq!(callgate_proto::tree::DEEPEST, 2 * MAX_TOKENS);
}

/// The reviewer's counterexample to `B + B/3 + 2` (8110840629): `" ("`, two
/// bytes, gives `Indent`, `(`, `Unknown` (the bracket still open at the
/// end), `Newline` and `Dedent`, five entries, which is `B + B/3 + 3`.
#[test]
fn exe_003_a_space_and_an_open_bracket_give_five_tokens_the_most_two_bytes_can() {
    let (_, tokens) = on_the_parsers_stack(|| parsed(" ("));
    let kinds: Vec<TokenKind> = tokens.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(
        kinds,
        [
            TokenKind::Indent,
            TokenKind::Lpar,
            TokenKind::Unknown,
            TokenKind::Newline,
            TokenKind::Dedent
        ]
    );
    assert_eq!(tokens.len(), derived(2));
}

/// The densest texts at the whole byte bound, each within the derivation,
/// and so within [`MAX_TOKENS`]: a token a byte (`;`, a line break, the
/// reviewer's hidden text of `a;`), comments, indentation that steps in and
/// out, and f-strings with and without what goes in their braces.
#[test]
fn exe_003_the_densest_texts_at_the_byte_bound_are_within_the_derivation() {
    let hidden = "x = f\"\"\"{\"\"\"\n";
    let staircase: String = (0..40)
        .map(|depth| " ".repeat(depth) + "a\n")
        .collect::<String>()
        + "a\n";
    let shapes = [
        ("a;", "", "a;".to_owned()),
        ("semicolons", "", ";".to_owned()),
        ("lines", "", "a\n".to_owned()),
        ("blank lines", "", "\n".to_owned()),
        ("comments", "", "#\n".to_owned()),
        ("indentation", "", staircase),
        ("f-strings", "", "f\"{a}\";".to_owned()),
        ("empty f-strings", "", "f\"{}\";".to_owned()),
        ("hidden a;", hidden, "a;".to_owned()),
        ("hidden semicolons", hidden, ";".to_owned()),
    ];
    for (name, prefix, unit) in shapes {
        let text = filled(prefix, &unit, MAX_SCRIPT_BYTES);
        assert!(
            text.len() + unit.len() > MAX_SCRIPT_BYTES,
            "{name} fills it"
        );
        let (_, tokens) = on_the_parsers_stack(|| parsed(&text));
        assert!(
            tokens.len() <= derived(text.len()),
            "{name}: {} tokens in {} bytes",
            tokens.len(),
            text.len()
        );
        assert!(
            tokens.len() <= MAX_TOKENS,
            "{name}: {} tokens in {} bytes, more than MAX_TOKENS ({MAX_TOKENS})",
            tokens.len(),
            text.len()
        );
    }
}

/// The reviewer's enumerator's words (8110840629): brackets, quotes and
/// f-string starts, what re-lexes in an interpolation (a nested quote, a
/// format spec, a conversion), tabs, spaces and every line break, a
/// backslash, a comment, and characters of two and three bytes.
const WORDS: &[&str] = &[
    "(", ")", "[", "{", "}", "\"", "'", "\"\"\"", "f\"", "f\"\"\"", "f\"{", "rf\"{", ":", "!r",
    "a", "1", " ", "\t", "\n", "\r\n", "\r", "\\", "#", ",", "=", "é", "€", "\x0c",
];

/// Every text of up to three of [`WORDS`], each within the derivation, and
/// the parser's tokens of each with valid syntax the lexer's.
#[test]
fn exe_003_every_text_of_up_to_three_words_holds_both_properties() {
    on_the_parsers_stack(|| {
        let mut failed = Vec::new();
        let mut texts = vec![String::new()];
        for _ in 0..3 {
            texts = texts
                .iter()
                .flat_map(|text| WORDS.iter().map(move |word| format!("{text}{word}")))
                .collect();
            failed.extend(texts.iter().filter_map(|text| holds(text).err()));
        }
        assert!(
            failed.is_empty(),
            "{} texts fail, the first: {:?}",
            failed.len(),
            failed.first()
        );
    });
}

/// What the scan and the parser may read apart: the reviewer's prefixes,
/// which open an f-string's code or a string the scan never closes.
const PREFIXES: &[&str] = &[
    "",
    "x = f\"\"\"{\"\"\"\n",
    "x = f\"{\"\n",
    "f\"\"\"{",
    "f\"{",
    "\"\"\"",
    "#",
    "x = (\n",
    " ",
];

/// Pieces of a text: a token a byte, strings and f-strings opened and
/// closed, what re-lexes (an interpolation, a format spec, a conversion),
/// every kind of line break and of space, and characters of each width.
const PIECES: &[&str] = &[
    "a", "1", "(", ")", "[", "]", "{", "}", ",", ";", ":", ".", "=", "-", "*", "!", "~", "@", "#",
    "\"", "'", "f\"", "f'", "f\"{", "f\"\"\"{", "\"\"\"", "'''", "t\"{", "rf\"{", "b\"", "!r",
    ":>", "\\", "\\\n", "\n", "\r\n", "\r", "\t", "\x0c", " ", "    ", "\0", "é", "€", "😀",
    "if a:", "lambda", "yield", "...", "->", ":=", "**=", "0x", "1e", "1j", "_",
];

/// A text within the byte bound: a prefix, then a unit of 5 to 64 pieces,
/// once or as many whole times as fit within 64 KiB (and within
/// `MAX_SCRIPT_BYTES`).
fn text() -> impl Strategy<Value = String> {
    (
        prop::sample::select(PREFIXES),
        prop::collection::vec(prop::sample::select(PIECES), 5..=64),
        any::<bool>(),
    )
        .prop_map(|(prefix, pieces, fill)| {
            let unit = pieces.concat();
            if fill {
                filled(prefix, &unit, BYTES.min(MAX_SCRIPT_BYTES))
            } else {
                format!("{prefix}{unit}")
            }
        })
}

/// Statements with valid syntax, among them each that re-lexes: f-strings
/// with nested quotes, format specs, conversions and nested f-strings,
/// raw and triple-quoted strings over lines, comments, brackets over lines,
/// line continuations, and the blocks the parser rewinds (`with (`,
/// `match`).
const STATEMENTS: &[&str] = &[
    "a = 1\n",
    "f(a, b=2)\n",
    "x = f\"{a!r:>{w}}\"\n",
    "x = f\"{f'{a}'}\"\n",
    "x = f\"{a:{b}.{c}f}\"\n",
    "x = f'''{\n a\n}'''\n",
    "x = rf\"\\{a}\\n\"\n",
    "x = f\"{'}'}\"\n",
    "x = f\"{a=}\"\n",
    "s = '''\nq\n'''\n",
    "# a comment\n",
    "x = [\n    1,  # in brackets\n\n    2,\n]\n",
    "x = 1 + \\\n    2\n",
    "if a:\n    pass\nelse:\n    b = 1\n",
    "with (a as b, c):\n    pass\n",
    "match a:\n    case [1, *r]:\n        pass\n    case _:\n        pass\n",
    "def g(*, a: int = 1) -> None:\n    return\n",
    "lambda: (yield)\n",
    "\n",
    "\tpass\n",
];

/// A text of 1 to 24 valid statements, which mostly has valid syntax.
fn statements() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(STATEMENTS), 1..=24).prop_map(|all| all.concat())
}

proptest! {
    /// The derivation, checked: for any text within the byte bound, the
    /// parser's own token list has at most `B + B/3 + 3` entries for its
    /// `B` bytes; and with valid syntax, it read the tokens the scan reads.
    #[test]
    fn exe_003_any_text_within_the_byte_bound_holds_both_properties(text in text()) {
        let held = on_the_parsers_stack(|| holds(&text));
        prop_assert!(held.is_ok(), "{}", held.unwrap_err());
    }

    /// For a text with valid syntax, the parser's tokens, without comments
    /// and line breaks, are the lexer's: what a stub section's scan rests
    /// on.
    #[test]
    fn exe_003_a_text_with_valid_syntax_gives_the_parser_the_lexers_tokens(text in statements()) {
        let (valid, tokens) = on_the_parsers_stack(|| parsed(&text));
        if valid {
            prop_assert_eq!(counted(&tokens), counted(&lexed(&text)), "{:?}", text);
        }
    }
}
