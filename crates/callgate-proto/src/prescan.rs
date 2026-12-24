//! A bounded pre-scan of a Python script's tokens, before anything parses it
//! into a tree: the one scanner of the type check (EXE-005, the rulings on
//! #228) and of APP-001's plan extractor, each with its own [`Bounds`] (D3
//! of the architect's review of #251, and the ruling on it). Parsers and type checkers recurse over the tree, so a script that
//! nests or chains too deep can overflow their stack, which aborts the whole
//! process, or keep them busy for minutes. The pre-scan is linear, needs no
//! recursion, and refuses such a script first.
//!
//! What it counts, from the lexer's tokens only:
//! - **Nesting:** open brackets (`(`, `[`, `{`, an f-string) plus indented
//!   blocks.
//! - **Operators:** the tokens that deepen an expression's tree without a
//!   bracket: arithmetic and bitwise operators, unary ones included (`- - 1`),
//!   `not`, a conditional expression's `if`, `lambda`, `await`, `yield` and
//!   `:=`. Comparisons and `and`/`or` are flat in the tree, so they do not
//!   count. A comma, a `;` or the end of a statement starts the count again,
//!   at its bracket level; a comma among a lambda's parameters does not,
//!   since each `lambda a, b:` nests the next one.
//! - **Postfix chains:** `.name`, a call `(…)` and a subscript `[…]` applied
//!   one after another to one primary (`a.b.c`, `f(1)(2)`, `a[0][0]`). Any
//!   other token ends the chain at its level, but a comment or a line break
//!   inside brackets does not (`(a\n.b\n.c)` is one chain); a bracket's
//!   contents are a level of their own, so `a.b(c.d).e` is a chain of four,
//!   and `c.d` one of one inside it.
//!
//! The operator and chain counts are summed over the open brackets: a chain
//! inside a call inside a chain deepens the tree by both. Every bound is
//! deterministic: the same script passes or fails on any machine.

use ruff_python_ast::AnyNodeRef;
use ruff_python_ast::token::TokenKind;
use ruff_python_ast::visitor::source_order::{SourceOrderVisitor, TraversalSignal};
use ruff_python_parser::{Mode, ParseOptions, lexer};

/// The most a script may nest and chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Open brackets plus indented blocks.
    pub nesting: usize,
    /// Operators that deepen the tree, summed over the open brackets.
    pub operators: usize,
    /// Postfix operations in a chain, summed over the open brackets.
    pub postfix: usize,
    /// The depth of the tree the parser builds, as the scan bounds it.
    pub depth: usize,
}

impl Bounds {
    /// The type checker's bounds (#228: the ruling on the spike). At these,
    /// nothing overflows the checker's 8 MiB stack: 200 nested calls around
    /// a 999-term chain check in 0.02 s, where 3000 terms in one chain abort
    /// it and an attribute chain of 2000 takes 10 s.
    pub const TYPE_CHECK: Bounds = Bounds {
        nesting: 200,
        operators: 1000,
        postfix: 250,
        depth: 2_000,
    };

    /// APP-001's plan extractor's bounds (D3 of the architect's review of
    /// #251: one scanner, each caller with its own bounds): what keeps its
    /// parser and its walk within their stack. Past them the plan is
    /// refused (fail closed).
    pub const PLAN: Bounds = Bounds {
        nesting: 200,
        operators: 10_000,
        postfix: 10_000,
        depth: 22_000,
    };
}

/// The bound a script passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exceeded {
    /// Its brackets and blocks nest deeper than [`Bounds::nesting`].
    Nesting,
    /// Its expressions chain more operators than [`Bounds::operators`].
    Operators,
    /// It chains more postfix operations than [`Bounds::postfix`].
    Postfix,
    /// Its tree would be deeper than [`Bounds::depth`].
    Depth,
}

impl std::fmt::Display for Exceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Nesting => "its brackets and blocks nest too deep",
            Self::Operators => "an expression chains too many operators",
            Self::Postfix => "an expression chains too many attributes, calls or subscripts",
            Self::Depth => "its expressions nest too deep",
        })
    }
}

/// What one bracket level has counted.
#[derive(Debug, Default, Clone, Copy)]
struct Level {
    operators: usize,
    chain: usize,
    /// Lambdas at this level whose parameters have not ended (no `:` yet).
    lambdas: usize,
}

/// The counts while scanning.
#[derive(Debug)]
struct Counts {
    levels: Vec<Level>,
    blocks: usize,
    operators: usize,
    chain: usize,
}

impl Counts {
    fn current(&mut self) -> &mut Level {
        // The base level is never popped.
        let last = self.levels.len() - 1;
        &mut self.levels[last]
    }

    fn operator(&mut self) {
        self.end_chain();
        self.current().operators += 1;
        self.operators += 1;
    }

    fn postfix(&mut self) {
        self.current().chain += 1;
        self.chain += 1;
    }

    fn end_chain(&mut self) {
        let level = self.current();
        let chain = std::mem::take(&mut level.chain);
        self.chain -= chain;
    }

    /// A comma or a `;`: the level's counts start again.
    fn separate(&mut self) {
        let level = std::mem::take(self.current());
        self.operators -= level.operators;
        self.chain -= level.chain;
    }

    fn open(&mut self) {
        self.levels.push(Level::default());
    }

    fn close(&mut self) {
        if self.levels.len() > 1
            && let Some(level) = self.levels.pop()
        {
            self.operators -= level.operators;
            self.chain -= level.chain;
        }
    }

    /// The end of a logical line: every level starts again.
    fn statement(&mut self) {
        self.levels.truncate(1);
        self.levels[0] = Level::default();
        self.operators = 0;
        self.chain = 0;
    }

    fn nesting(&self) -> usize {
        self.levels.len() - 1 + self.blocks
    }
}

/// Whether `source` stays within `bounds`. A token the lexer does not know is
/// not counted: the parser reports it.
pub fn prescan(source: &str, bounds: &Bounds) -> Result<(), Exceeded> {
    scan(source, bounds).map(|_| ())
}

/// [`prescan`]'s work: the deepest tree its statements may have, as the
/// scan bounds it, once every bound held. The API only, for now: it bounds
/// no depth and says 0 (the next commits).
fn scan(source: &str, bounds: &Bounds) -> Result<usize, Exceeded> {
    let mut lexer = lexer::lex(source, Mode::Module);
    let mut counts = Counts {
        levels: vec![Level::default()],
        blocks: 0,
        operators: 0,
        chain: 0,
    };
    // Whether the last token ends a primary, which a postfix operation
    // continues.
    let mut primary = false;
    loop {
        let kind = lexer.next_token();
        let mut ends_primary = false;
        match kind {
            TokenKind::EndOfFile => return Ok(0),
            TokenKind::Lpar | TokenKind::Lsqb => {
                if primary {
                    counts.postfix();
                } else {
                    counts.end_chain();
                }
                counts.open();
            }
            TokenKind::Lbrace | TokenKind::FStringStart | TokenKind::TStringStart => {
                counts.end_chain();
                counts.open();
            }
            TokenKind::Rpar
            | TokenKind::Rsqb
            | TokenKind::Rbrace
            | TokenKind::FStringEnd
            | TokenKind::TStringEnd => {
                counts.close();
                ends_primary = true;
            }
            TokenKind::Dot if primary => counts.postfix(),
            // A lambda deepens the tree, and its parameters run to its `:`:
            // a comma among them separates nothing (D3).
            TokenKind::Lambda => {
                counts.operator();
                counts.current().lambdas += 1;
            }
            TokenKind::Colon if counts.current().lambdas > 0 => {
                counts.current().lambdas -= 1;
            }
            TokenKind::Comma if counts.current().lambdas > 0 => counts.end_chain(),
            // Among a lambda's parameters, a `*`, `**` or `/` that follows no
            // term marks a parameter, and deepens nothing; in a default
            // value (`b=2*3`) it follows a term, and counts.
            TokenKind::Star | TokenKind::DoubleStar | TokenKind::Slash
                if !primary && counts.current().lambdas > 0 =>
            {
                counts.end_chain();
            }
            TokenKind::Comma | TokenKind::Semi => counts.separate(),
            // Neither ends a chain or a term inside brackets (D3).
            TokenKind::Comment | TokenKind::NonLogicalNewline => ends_primary = primary,
            TokenKind::Newline => counts.statement(),
            TokenKind::Indent => counts.blocks += 1,
            TokenKind::Dedent => counts.blocks = counts.blocks.saturating_sub(1),
            TokenKind::Identifier
            | TokenKind::Int
            | TokenKind::Float
            | TokenKind::Complex
            | TokenKind::String
            | TokenKind::Ellipsis
            | TokenKind::None
            | TokenKind::True
            | TokenKind::False => ends_primary = true,
            kind if deepens(kind) => counts.operator(),
            // Anything else (a comparison, `and`, `else`, a colon, …) ends a
            // chain, and deepens nothing.
            _ => counts.end_chain(),
        }
        primary = ends_primary;
        if counts.nesting() > bounds.nesting {
            return Err(Exceeded::Nesting);
        }
        if counts.operators > bounds.operators {
            return Err(Exceeded::Operators);
        }
        if counts.chain > bounds.postfix {
            return Err(Exceeded::Postfix);
        }
    }
}

/// The tokens that deepen an expression's tree without a bracket.
fn deepens(kind: TokenKind) -> bool {
    use TokenKind as T;
    matches!(
        kind,
        T::Plus
            | T::Minus
            | T::Star
            | T::DoubleStar
            | T::Slash
            | T::DoubleSlash
            | T::Percent
            | T::At
            | T::Vbar
            | T::Amper
            | T::CircumFlex
            | T::Tilde
            | T::LeftShift
            | T::RightShift
            | T::Not
            | T::If
            | T::Lambda
            | T::Await
            | T::Yield
            | T::ColonEqual
    )
}

/// The depth of the tree the parser builds of `source`, errors included:
/// the most nodes on a path from the module down, every node `ruff`'s
/// source-order visitor enters counted. Measured without recursion, for the
/// tests and the fuzz targets' invariant (D-1 of the delta read of #251).
/// The parser and the tree's drop recurse, so call it on a thread whose
/// stack holds the tree.
pub fn tree_depth(source: &str) -> usize {
    /// Collects a node's children, and enters none of them.
    struct Children<'a>(Vec<AnyNodeRef<'a>>);
    impl<'a> SourceOrderVisitor<'a> for Children<'a> {
        fn enter_node(&mut self, node: AnyNodeRef<'a>) -> TraversalSignal {
            self.0.push(node);
            TraversalSignal::Skip
        }
    }
    let parsed = ruff_python_parser::parse_unchecked(source, ParseOptions::from(Mode::Module));
    let mut deepest = 0;
    let mut stack = vec![(AnyNodeRef::from(parsed.syntax()), 1)];
    while let Some((node, at)) = stack.pop() {
        deepest = deepest.max(at);
        let mut children = Children(Vec::new());
        node.visit_source_order(&mut children);
        stack.extend(children.0.into_iter().map(|child| (child, at + 1)));
    }
    deepest
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: Bounds = Bounds::TYPE_CHECK;

    fn scan(source: &str) -> Result<(), Exceeded> {
        prescan(source, &B)
    }

    /// The corpus's shapes pass, with room: its largest script has one
    /// operator per expression, three postfix operations and depth 8.
    #[test]
    fn exe_005_ordinary_scripts_pass() {
        for source in [
            "print(repo.list_issues(owner=\"acme\", repo=\"docs\"))\n",
            "for i in range(3):\n    if i:\n        x = a.b.c(d)[0].e + 1 - 2\n",
            "rows = [crm.get(id=i) for i in range(10) if i % 2]\nprint(sorted(rows))\n",
            "f = lambda x: x + 1\nprint(f\"{x:>{w}} {y!r}\")\n",
            "",
        ] {
            assert_eq!(scan(source), Ok(()), "{source}");
        }
    }

    /// Each bound, at it and past it: the spike's crashing shapes.
    #[test]
    fn exe_005_each_bound_holds_at_its_limit() {
        let chain = |n: usize| format!("x = 1{}\n", " + 1".repeat(n));
        assert_eq!(scan(&chain(1000)), Ok(()));
        assert_eq!(scan(&chain(1001)), Err(Exceeded::Operators));
        let unary = |n: usize| format!("x = {}1\n", "-".repeat(n));
        assert_eq!(scan(&unary(1000)), Ok(()));
        assert_eq!(scan(&unary(1001)), Err(Exceeded::Operators));
        let dots = |n: usize| format!("x = a{}\n", ".b".repeat(n));
        assert_eq!(scan(&dots(250)), Ok(()));
        assert_eq!(scan(&dots(251)), Err(Exceeded::Postfix));
        let subs = |n: usize| format!("x = a{}\n", "[0]".repeat(n));
        assert_eq!(scan(&subs(250)), Ok(()));
        assert_eq!(scan(&subs(251)), Err(Exceeded::Postfix));
        let calls = |n: usize| format!("x = f{}\n", "(1)".repeat(n));
        assert_eq!(scan(&calls(251)), Err(Exceeded::Postfix));
        let nest = |n: usize| format!("x = {}1{}\n", "(".repeat(n), ")".repeat(n));
        assert_eq!(scan(&nest(200)), Ok(()));
        assert_eq!(scan(&nest(201)), Err(Exceeded::Nesting));
    }

    /// Counts are summed over open brackets: a chain spread over nested
    /// calls deepens the tree as one chain does.
    #[test]
    fn exe_005_counts_add_up_through_brackets() {
        let nested = format!("x = {}1{}\n", "1 + f(".repeat(150), ")".repeat(150));
        assert_eq!(scan(&nested), Ok(()));
        let deep = format!(
            "x = {}1{}\n",
            "1 + 1 + 1 + 1 + 1 + 1 + 1 + f(".repeat(150),
            ")".repeat(150)
        );
        assert_eq!(scan(&deep), Err(Exceeded::Operators));
        let lambdas = format!("f = {}1\n", "lambda: ".repeat(1001));
        assert_eq!(scan(&lambdas), Err(Exceeded::Operators));
    }

    /// Separate terms, statements and items start again: a long script of
    /// ordinary statements, or a long flat list, passes.
    #[test]
    fn exe_005_separate_terms_do_not_add_up() {
        let statements: String = (0..5000).map(|i| format!("v{i} = a.b.c + {i}\n")).collect();
        assert_eq!(scan(&statements), Ok(()));
        let items: String = format!("x = [{}]\n", "f(a.b) + 1, ".repeat(5000));
        assert_eq!(scan(&items), Ok(()));
        let flat = format!("x = a.b {}\n", "and a.b ".repeat(5000));
        assert_eq!(scan(&flat), Ok(()));
    }

    /// A chain ends at any other token at its level, and goes on after a
    /// call's brackets close.
    #[test]
    fn exe_005_a_chain_goes_on_through_a_call() {
        // Two per `.b(`, and the inner `.d` on top: 2 * 124 + 1 at most.
        let through = format!("x = a{}\n", ".b(c.d)".repeat(124));
        assert_eq!(scan(&through), Ok(()));
        let past = format!("x = a{}\n", ".b(c.d)".repeat(126));
        assert_eq!(scan(&past), Err(Exceeded::Postfix));
    }

    // --- D3 of the architect's review of #251: the two shapes that got through ------------

    /// Commas inside a lambda's parameters do not start the level again:
    /// `lambda a, b:` repeated counts every lambda.
    #[test]
    fn exe_005_commas_in_a_lambdas_parameters_do_not_start_the_level_again() {
        let lambdas = |n: usize| format!("f = {}1\n", "lambda a, b=(1, 2), *c, **d: ".repeat(n));
        assert_eq!(scan(&lambdas(1000)), Ok(()));
        assert_eq!(scan(&lambdas(1001)), Err(Exceeded::Operators));
        // After its body, a comma separates as before.
        let items = format!("x = [{}]\n", "lambda a, b: a + b, ".repeat(5000));
        assert_eq!(scan(&items), Ok(()));
    }

    /// A comment or a line break inside brackets does not end a chain:
    /// `(a\n.b\n.b…)` counts every `.b`.
    #[test]
    fn exe_005_a_comment_or_a_line_break_does_not_end_a_chain() {
        let broken = |n: usize, gap: &str| format!("x = (a{})\n", format!("{gap}.b").repeat(n));
        for gap in ["\n", "  # why\n", " \\\n"] {
            assert_eq!(scan(&broken(250, gap)), Ok(()), "{gap:?}");
            assert_eq!(scan(&broken(251, gap)), Err(Exceeded::Postfix), "{gap:?}");
        }
    }

    /// The plan extractor's bounds, through the same scanner: both shapes
    /// at them pass, one over is refused.
    #[test]
    fn app_001_the_plan_bounds_hold_both_shapes() {
        let lambdas = |n: usize| format!("f = {}1\n", "lambda a, b: ".repeat(n));
        assert_eq!(prescan(&lambdas(10_000), &Bounds::PLAN), Ok(()));
        assert_eq!(
            prescan(&lambdas(10_001), &Bounds::PLAN),
            Err(Exceeded::Operators)
        );
        let broken = |n: usize| format!("x = (a{})\n", "  # c\n.b".repeat(n));
        assert_eq!(prescan(&broken(10_000), &Bounds::PLAN), Ok(()));
        assert_eq!(
            prescan(&broken(10_001), &Bounds::PLAN),
            Err(Exceeded::Postfix)
        );
    }
}
