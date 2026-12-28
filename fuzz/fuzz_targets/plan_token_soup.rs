//! fuzzes: callgate_catalog::Plan
//!
//! #567, criterion 6: scripts of the nesting vocabulary, up to and past
//! the token bound `T`, through the plan's extractor as `serve` runs it.
//! Counting the shapes that nest missed one four times; the token bound is
//! what the proof now rests on, and this target looks for a shape that
//! beats it. Each pair of input bytes is a word of [`WORDS`] and how many
//! times it repeats (1 to 65,536), so a short input makes a script of tens
//! of thousands of tokens, cut at the 1 MiB script limit.
//!
//! Any such script gives a plan or one of the extractor's errors, and the
//! process lives: no stack overflow in the parse or in a drop. A script of
//! more than `T` tokens is refused, and one within `T` whose tree is deeper
//! than `MAX_DEPTH` is never walked. The parser's own token list of a text
//! of `B` bytes never has more than `B + B/3 + 3` entries, however the scan
//! read the text (the architect's ruling 8110750378 on #580, amended by
//! 8110955972). The seeds are
//! the shapes that ended the process before (#567), and the reviewer's
//! repro behind `x = f"""{"""` (8110535021 on #580).
#![no_main]

use callgate_catalog::plan::{MAX_DEPTH, PlanError, STACK_BYTES, Tools, extract};
use callgate_proto::prescan::{Bounds, Exceeded, prescan};
use libfuzzer_sys::fuzz_target;

/// The nesting vocabulary: what nests through a comma, a default, a
/// bracket or a block, what makes the parser drop what it parsed (a target
/// that is no name, a rewind of `with` and `match`), and the glue.
const WORDS: &[&str] = &[
    "x = ",
    "yield 1, ",
    "yield ",
    "lambda: ",
    "lambda a=",
    ": a",
    "f(",
    "yield 1 = 1)\n",
    "1 = 1)\n",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    "-",
    "not ",
    "await ",
    "*",
    "**",
    ", ",
    " = ",
    "1",
    "a",
    ".b",
    "[0]",
    " if a else ",
    "[a for a in ",
    "(a := ",
    "with (",
    "):\n    pass\n",
    " as a",
    "match ",
    ":\n    case _:\n        pass\n",
    "del ",
    "for ",
    " in b:\n    pass\n",
    "\n",
    ";",
    ":",
    // What the scan and the parser read apart (8110535021 on #580): an
    // f-string's code opened, a string the scan never closes, a comment.
    // Kept last, so the seeds' word numbers stay.
    "f\"\"\"{",
    "\"\"\"",
    "f\"{",
    "\"",
    "#",
];

const T: usize = callgate_proto::MAX_TOKENS;

fuzz_target!(|data: &[u8]| {
    let mut source = String::new();
    for pair in data.chunks(2) {
        let word = WORDS[usize::from(pair[0]) % WORDS.len()];
        let times = pair.get(1).map_or(1, |b| (usize::from(*b) + 1).pow(2));
        let room = (callgate_proto::MAX_SCRIPT_BYTES - source.len()) / word.len();
        source.push_str(&word.repeat(times.min(room)));
        if times > room {
            break;
        }
    }
    // The parser's token list of a text of `B` bytes, comments and all, has
    // at most `B + B/3 + 3` entries, whatever the scan counts (the ruling
    // 8110750378 on #580, amended by 8110955972): on the plan thread's own
    // stack.
    let tokens = stacker::grow(STACK_BYTES, || {
        let parsed = ruff_python_parser::parse_unchecked_source(
            &source,
            ruff_python_ast::PySourceType::Python,
        );
        let tokens = parsed.tokens().len();
        callgate_proto::tree::teardown(parsed.into_syntax());
        tokens
    });
    let bytes = source.len();
    assert!(
        tokens <= bytes + bytes / 3 + 3,
        "{tokens} tokens in {bytes} bytes"
    );
    let answer = extract(&source, &Tools::new());
    let only_tokens = Bounds {
        nesting: usize::MAX,
        operators: usize::MAX,
        postfix: usize::MAX,
        depth: usize::MAX,
        tokens: T,
    };
    if prescan(&source, &only_tokens) == Err(Exceeded::Tokens) {
        // Refused before any parse: by the token bound, or by a count the
        // scan passed first.
        assert!(answer.is_err(), "more than T tokens reached the parse");
        return;
    }
    // Within T the oracle parses too, on the plan thread's own stack, which
    // is sized for T tokens.
    let Some(depth) = stacker::grow(STACK_BYTES, || callgate_proto::tree::depth_of(&source)) else {
        assert_eq!(answer, Err(PlanError::TooManyBytes), "past the byte bound");
        return;
    };
    if depth > MAX_DEPTH {
        assert!(
            matches!(answer, Err(PlanError::TooDeep | PlanError::TooLong)),
            "a tree {depth} deep reached the walk or its errors: {answer:?}"
        );
    }
});
