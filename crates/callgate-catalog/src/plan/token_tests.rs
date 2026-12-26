//! #567: one token bound, `T`, on every path that parses a script, and a
//! plan thread whose stack holds any parse of `T` tokens with what the
//! parser drops while it parses. Counting the shapes that nest missed one
//! again (`yield 1, yield 1, …` nests through its commas, which reset the
//! scan's counts), and the parser, past the thread's stack, dropped a deep
//! argument on one of its own 1 MiB segments and ended `serve`.
//!
//! These run [`extract`] as the product does: the scan on the caller's
//! thread, the parse on the plan thread of [`STACK_BYTES`]. A crash ends the
//! test's process, which fails the test; each waits at most a minute for
//! its answer, so a hang fails it too.

use std::sync::mpsc;
use std::time::Duration;

use callgate_proto::prescan::{Bounds, Exceeded, prescan};
use ruff_python_ast::token::TokenKind;
use ruff_python_parser::{Mode, lexer};

use super::*;

/// `T`, criterion 2 of #567: the type check's own token bound.
const T: usize = 100_000;

/// The longest a test waits for one extraction.
const WAIT: Duration = Duration::from_secs(60);

/// `code`'s tokens as the pre-scan counts them: every token but a comment,
/// a line break inside brackets or on a blank line, and the end.
fn counted(code: &str) -> usize {
    let mut lexer = lexer::lex(code, Mode::Module);
    let mut tokens = 0;
    loop {
        match lexer.next_token() {
            TokenKind::EndOfFile => return tokens,
            TokenKind::Comment | TokenKind::NonLogicalNewline => {}
            _ => tokens += 1,
        }
    }
}

/// A script of exactly `n` tokens (`n` at least 3): `a;` pairs, then a
/// last statement of two tokens (`a`) or three (`-a`), and its line break.
fn of_tokens(n: usize) -> String {
    let (pairs, last) = if n.is_multiple_of(2) {
        ((n - 2) / 2, "a\n")
    } else {
        ((n - 3) / 2, "-a\n")
    };
    let code = "a;".repeat(pairs) + last;
    assert_eq!(counted(&code), n, "the script has {n} tokens");
    code
}

/// [`extract`] of `code`, answered within [`WAIT`].
fn extracted(code: String) -> Result<Plan, PlanError> {
    let (sent, answer) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(extract(&code, &Tools::new()));
    });
    answer
        .recv_timeout(WAIT)
        .expect("the extractor answered within a minute")
}

/// The plan's words for a script past `T`.
fn past_t(error: &PlanError) -> bool {
    error
        .to_string()
        .contains(&format!("it has more than {T} tokens"))
}

/// Criterion 4 of #567: `T` tokens pass the plan's scan and are read;
/// `T + 1` are refused before any parse, in words of their own.
#[test]
fn app_001_a_script_of_t_tokens_is_read_and_one_more_is_refused() {
    assert_eq!(prescan(&of_tokens(T), &Bounds::PLAN), Ok(()));
    assert_eq!(
        prescan(&of_tokens(T + 1), &Bounds::PLAN),
        Err(Exceeded::Tokens)
    );
    assert!(extracted(of_tokens(T)).is_ok(), "T tokens are read");
    let refused = extracted(of_tokens(T + 1)).expect_err("T + 1 tokens are refused");
    assert!(past_t(&refused), "{refused}");
}

/// Criterion 4 of #567, the repro: a `yield` list nests through its commas
/// past the plan thread's stack, then `f(` takes a second list as its
/// argument, which the parser drops at `= 1`. At the sizes the issue found
/// ending the process, in a debug build (20,000 and 5,000) and in a release
/// one (60,000 and 25,000), the extractor answers: the first, under `T`, is
/// read and refused by its depth; the second is past `T`.
#[test]
fn app_001_a_yield_list_around_an_argument_the_parser_drops_is_answered() {
    let shape = |outer: usize, inner: usize| {
        format!(
            "x = {}f({}yield 1 = 1)\n",
            "yield 1, ".repeat(outer),
            "yield 1, ".repeat(inner)
        )
    };
    for (outer, inner) in [(20_000, 5_000), (60_000, 25_000)] {
        let code = shape(outer, inner);
        assert!(code.len() <= callgate_proto::MAX_SCRIPT_BYTES);
        let tokens = counted(&code);
        let answer = extracted(code);
        if tokens <= T {
            assert!(
                matches!(answer, Err(PlanError::TooDeep)),
                "{outer} and {inner}: {answer:?}"
            );
        } else {
            assert!(
                answer.as_ref().is_err_and(past_t),
                "{outer} and {inner}: {answer:?}"
            );
        }
    }
}

/// Criterion 4 of #567, the rewinds: a parenthesized `with` and a `match`
/// parse their head once, drop what they parsed and parse it again. Here
/// the head is the repro's shape, a `yield` list around `f(` with an
/// argument the parser drops, so the drop and the rewind both come after
/// the outer chain. At the repro's sizes the extractor answers: under `T`
/// with a refusal of the script (its depth, or its syntax), past `T` in
/// the words of the token bound.
#[test]
fn app_001_the_rewinds_of_a_with_and_a_match_after_an_outer_chain_are_answered() {
    let lists = |outer: usize, inner: usize| {
        format!(
            "{}f({}yield 1 = 1)",
            "yield 1, ".repeat(outer),
            "yield 1, ".repeat(inner)
        )
    };
    type Shape = (&'static str, fn(&str) -> String);
    let shapes: [Shape; 2] = [
        ("with", |head| format!("with ({head}):\n    pass\n")),
        ("match", |head| {
            format!("match {head}:\n    case _:\n        pass\n")
        }),
    ];
    for (name, shape) in shapes {
        for (outer, inner) in [(20_000, 5_000), (60_000, 25_000)] {
            let code = shape(&lists(outer, inner));
            assert!(code.len() <= callgate_proto::MAX_SCRIPT_BYTES);
            let tokens = counted(&code);
            let answer = extracted(code);
            if tokens <= T {
                assert!(
                    matches!(answer, Err(PlanError::TooDeep | PlanError::Syntax { .. })),
                    "{name}, {outer} and {inner}: {answer:?}"
                );
            } else {
                assert!(
                    answer.as_ref().is_err_and(past_t),
                    "{name}, {outer} and {inner}: {answer:?}"
                );
            }
        }
    }
}

/// The real depth of `code`'s tree, measured on a thread far larger than
/// any parse needs (the test's own measure, not the product's path).
fn depth(code: &str) -> usize {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(3 << 30)
            .spawn_scoped(scope, || {
                let parsed = ruff_python_parser::parse_unchecked_source(
                    code,
                    ruff_python_ast::PySourceType::Python,
                );
                let depth = callgate_proto::tree::measure(parsed.syntax()).depth;
                callgate_proto::tree::teardown(parsed.into_syntax());
                depth
            })
            .expect("a thread")
            .join()
            .expect("measured")
    })
}

/// Condition 1 of the ruling on #567's design note: the parse, the walk and
/// every drop of the tree happen on the plan thread, whose stack is sized
/// from `T`, and only the plan or an error with no tree in it crosses back.
/// Pinned at a depth just under [`MAX_DEPTH`] with a run of unary `-`: a
/// valid tree, so it is walked, and the deepest a token builds. The scan's
/// operator count would refuse it first, so only its token bound holds
/// here. It runs in both profiles (the nightly's `release-depth`).
#[test]
fn app_001_a_tree_just_under_the_depth_bound_is_parsed_walked_and_dropped_on_the_plan_thread() {
    let shape = |steps: usize| format!("x = {}1\n", "-".repeat(steps));
    let (mut low, mut high) = (1, MAX_DEPTH + 1);
    assert!(depth(&shape(high)) > MAX_DEPTH, "a step adds a level");
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if depth(&shape(middle)) <= MAX_DEPTH {
            low = middle;
        } else {
            high = middle;
        }
    }
    let code = shape(low);
    let reached = depth(&code);
    assert!(
        reached <= MAX_DEPTH && reached + 10 > MAX_DEPTH,
        "{low} steps reach depth {reached}"
    );
    assert!(counted(&code) <= T, "within T");
    let plan = extracted_within_t(code).expect("a plan");
    assert!(plan.sites.is_empty(), "no tool is called");
}

/// Criterion 4 of #567: the repro with a chain of `lambda`s as the outer
/// chain. At the issue's sizes (20,000 and 5,000; 60,000 and 25,000) the
/// scan's operator count refuses the chain before any parse. With as many
/// lambdas as it passes (9,000), the script reaches the parser: under `T`
/// (5,000 inside) the inner list is dropped where the parser finds `= 1`,
/// and the answer is its syntax error; past `T` (30,000 inside) the script
/// is refused before the parse. Each answer is the scan's refusal, or the
/// parser's, and comes back.
#[test]
fn app_001_a_lambda_chain_around_an_argument_the_parser_drops_is_answered() {
    let shape = |outer: usize, inner: usize| {
        format!(
            "x = {}f({}yield 1 = 1)\n",
            "lambda: ".repeat(outer),
            "yield 1, ".repeat(inner)
        )
    };
    assert_eq!(
        prescan(&shape(9_000, 5_000), &Bounds::PLAN),
        Ok(()),
        "the parser is reached"
    );
    assert_eq!(
        prescan(&shape(9_000, 30_000), &Bounds::PLAN),
        Err(Exceeded::Tokens),
        "past T"
    );
    for (outer, inner) in [
        (20_000, 5_000),
        (60_000, 25_000),
        (9_000, 5_000),
        (9_000, 30_000),
    ] {
        let code = shape(outer, inner);
        assert!(code.len() <= callgate_proto::MAX_SCRIPT_BYTES);
        let scanned = prescan(&code, &Bounds::PLAN);
        let answer = extracted(code);
        match scanned {
            Err(exceeded) => assert_eq!(
                answer,
                Err(PlanError::past(exceeded)),
                "{outer} and {inner}"
            ),
            Ok(()) => assert!(
                matches!(answer, Err(PlanError::Syntax { .. })),
                "{outer} and {inner}: {answer:?}"
            ),
        }
    }
}

/// [`extract_within`] of `code` with only the token bound `T`, answered
/// within [`WAIT`].
fn extracted_within_t(code: String) -> Result<Plan, PlanError> {
    let (sent, answer) = mpsc::channel();
    std::thread::spawn(move || {
        let only_tokens = Bounds {
            nesting: usize::MAX,
            operators: usize::MAX,
            postfix: usize::MAX,
            depth: usize::MAX,
            tokens: T,
        };
        let _ = sent.send(extract_within(&code, &Tools::new(), &only_tokens));
    });
    answer
        .recv_timeout(WAIT)
        .expect("the extractor answered within a minute")
}

/// Criteria 3 and 4 of #567: the shapes that cost the parser the most stack
/// a token, `(` and `[` left open (4,224 bytes a token in a debug build and
/// 1,888 in a release one, the table on the pull request), at exactly `T`
/// tokens, are parsed and dropped on the plan thread and answered. The
/// scan's other counts refuse them first in the product; here only its
/// token bound holds, because the plan thread's stack must not rest on the
/// others. Left open, `(` builds a tree of 3 levels, and `[` one of `T`
/// levels, refused by its depth.
#[test]
fn app_001_the_shapes_that_cost_the_most_stack_a_token_are_answered_at_t_tokens() {
    for (open, deep) in [("(", false), ("[", true)] {
        // The lexer ends brackets left open with tokens of its own.
        let extra = counted(&format!("{open}\n")) - 1;
        let code = open.repeat(T - extra) + "\n";
        assert_eq!(counted(&code), T, "{open}");
        let answer = extracted_within_t(code);
        if deep {
            assert!(
                matches!(answer, Err(PlanError::TooDeep)),
                "{open}: {answer:?}"
            );
        } else {
            assert!(
                matches!(answer, Err(PlanError::Syntax { .. })),
                "{open}: {answer:?}"
            );
        }
    }
}
