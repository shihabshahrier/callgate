//! A bounded pre-scan of a Python script's tokens, before anything parses it
//! into a tree: the one scanner of the type check (EXE-005, the rulings on
//! #228) and of APP-001's plan extractor, each with its own [`Bounds`] (D3
//! of the architect's review of #251, and the ruling on it). Parsers and type
//! checkers recurse over the tree, so a script that nests or chains too deep
//! can overflow their stack, which aborts the whole process, or keep them
//! busy for minutes. The pre-scan is linear, needs no recursion, and refuses
//! the usual such shapes first, cheaply.
//!
//! **It is an early exit, and no safety property of a script rests on it**
//! (the architect's ruling 8110750378 on #580, as amended by 8110955972).
//! The scan reads the lexer's tokens, and the parser lexes some of a text
//! again: inside an f-string's code, and when it recovers from an error.
//! So the two can read one text as different tokens: after `x = f"""{"""`
//! the rest of a script is one string to the scan and code to the parser.
//! What holds a script's parse is its length: every function that parses a
//! script refuses one longer than [`crate::MAX_SCRIPT_BYTES`] first, with
//! [`within_bytes`], before any lexer runs, so the parser's stack and its
//! memory rest on those bytes ([`crate::MAX_SCRIPT_BYTES`] has the
//! derivation). After the parse, [`crate::tree::measure`] holds the depth.
//!
//! What it counts, from the lexer's tokens only:
//! - **Nesting:** open brackets (`(`, `[`, `{`, an f-string) plus indented
//!   blocks. Each open bracket keeps its opener, and a closer of another
//!   kind closes nothing, as the parser skips it and stays inside
//!   (`f(],f(],…` nests; rule 5 of 8045485017).
//! - **Operators:** the tokens that deepen an expression's tree without a
//!   bracket: arithmetic and bitwise operators, unary ones included (`- - 1`),
//!   `not`, a conditional expression's `if`, `lambda`, `await`, `yield` and
//!   `:=`. Comparisons and `and`/`or` are flat in the tree, so they do not
//!   count. A comma, a `;` or the end of a statement starts the count again,
//!   at its bracket level; a comma among a lambda's parameters does not,
//!   since each `lambda a, b:` nests the next one. A `*`, `**` or `/` is a
//!   lambda's parameter marker, which counts nothing, only by its place:
//!   directly after `lambda`, or after a comma among its parameters (D-2 of
//!   the delta read of #251 at `23a1ae57`). Anywhere else it is an operator,
//!   whatever comes before it.
//! - **Postfix chains:** `.name`, a call `(…)` and a subscript `[…]` applied
//!   one after another to one primary (`a.b.c`, `f(1)(2)`, `a[0][0]`). Every
//!   `.` is a step and ends a primary, after a `.` too, since the parser
//!   makes an attribute with no name of it and goes on (`a.. ..`, `a.().()`;
//!   rule 5 of 8045485017). A `(` or `[` continues a chain only after a
//!   token that ends a primary, and which tokens cannot is a closed list
//!   ([`cannot_end_primary`]): the operators, the opening brackets, `,` `;`
//!   `:` `=` and the assignment operators, the line and block tokens, and
//!   the hard keywords. Every other token ends a primary: names, literals,
//!   closing brackets, the soft keywords (`match`, `case`, `type`, `lazy`),
//!   which the parser makes names of, and any kind a later lexer adds. Directly
//!   after a `.`, every keyword ends one too, since the parser makes the
//!   attribute's name of it (D-1 of the delta read). Any token on the list
//!   ends the chain at its level, but a comment or a line break inside
//!   brackets does not (`(a\n.b\n.c)` is one chain); a bracket's contents are
//!   a level of their own, so `a.b(c.d).e` is a chain of four, and `c.d` one
//!   of one inside it. Parentheses around an expression make no node, so a
//!   chain inside them goes on after them: `((a.b).c).d` is a chain of three.
//! - **Depth:** a bound of the depth of the tree the parser builds, which no
//!   count above holds alone: a group that closed still lies under what
//!   follows it (`((1 + 1) + 1) + 1`), and some constructs put more than one
//!   node on a path (a lambda's default lies under the lambda, its
//!   parameters and the parameter). Each item of a bracket level, between
//!   its separators, can be no deeper than its operators, its longest chain,
//!   the nodes no token counts (`or`, `and` and a comparison, at most one of
//!   each, a comprehension, a slice's or a dict's `:`, an `as`), and its
//!   deepest bracket level, or a leaf; a bracket level adds the nodes its
//!   kind may put above its items ([`Frame`]); a statement adds the module,
//!   itself, and two for each block around it. This estimate is an early
//!   exit, not a guarantee (rule 5 of 8045485017): the parser builds a
//!   whole tree for a script with syntax errors too, and its error recovery
//!   can make one deeper than any count of tokens (`x = yield 1, yield 1,
//!   …`). So each caller measures the tree after the parse, without
//!   recursion ([`crate::tree::measure`]), and refuses it past
//!   [`Bounds::depth`] (#486).
//!
//! - **Tokens:** every token but a comment, a line break inside brackets or
//!   on a blank line, and the end (the ruling on #251's 1 MiB finding). It
//!   bounds a server's stub section, which is no script and has no byte
//!   bound of its own (`Bounds::TYPE_CHECK`): the type checker holds about
//!   2.4 MB a KiB of short statements, so a section past it is left out.
//!   The scan holds for a section because a section's text has valid
//!   syntax, and for such a text the scan and the parser read the same
//!   tokens: the parser re-lexes only on an error, or in a string that is
//!   never closed. No script within the byte bound reaches the bound
//!   (`MAX_SCRIPT_BYTES + MAX_SCRIPT_BYTES / 3 + 4` tokens at most). The
//!   scan stops at the first token past it.
//!
//! The operator and chain counts are summed over the open brackets: a chain
//! inside a call inside a chain deepens the tree by both. Every bound is
//! deterministic: the same script passes or fails on any machine.

use ruff_python_ast::token::TokenKind;
use ruff_python_parser::{Mode, lexer};

/// The most a script may nest and chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Open brackets plus indented blocks.
    pub nesting: usize,
    /// Operators that deepen the tree, summed over the open brackets.
    pub operators: usize,
    /// Postfix operations in a chain, summed over the open brackets.
    pub postfix: usize,
    /// The depth of the tree the parser builds: the scan's estimate is an
    /// early exit, and the caller measures the tree itself against it.
    pub depth: usize,
    /// The tokens a text may have: every token but a comment, a line break
    /// inside brackets or on a blank line, and the end. A consumer's memory
    /// grows with statements and tokens, not bytes, so a long string literal
    /// or a long comment is one token, or none. It bounds a server's stub
    /// section; no script within [`crate::MAX_SCRIPT_BYTES`] reaches it.
    pub tokens: usize,
}

impl Bounds {
    /// The type checker's bounds (#228: the ruling on the spike). The spike
    /// found 200 nested calls around a 999-term chain (a tree about 1,400
    /// deep) checked in 0.02 s, where 3000 terms in one chain aborted an
    /// 8 MiB stack and an attribute chain of 2000 took 10 s. The depth bound
    /// sits under the abort, and over that spike's shape, which the scan
    /// estimates at 1,804. The checker checks on a stack of its own named
    /// size (`callgate_typecheck::STACK_BYTES`), proven against the deepest
    /// scripts these bounds admit (ruling 8044945570 on #251).
    ///
    /// Its token bound, [`crate::MAX_TOKENS`] (#567), keeps the checker
    /// within its address space on a server's stub section, which has no
    /// byte bound (the ruling on #251's 1 MiB finding, and 8110955972 on
    /// #580): the checker holds about 2.4 MB a KiB of short statements, and
    /// a section past it is left out. A script is held by its byte bound
    /// instead, checked before this scan.
    pub const TYPE_CHECK: Bounds = Bounds {
        nesting: 200,
        operators: 1000,
        postfix: 250,
        depth: 2_000,
        tokens: crate::MAX_TOKENS,
    };

    /// APP-001's plan extractor's bounds (D3 of the architect's review of
    /// #251: one scanner, each caller with its own bounds): what keeps its
    /// parser, its walk and its drop within their stack. Past them the plan
    /// is refused (fail closed). The depth bound is twice the chain bound
    /// and ten for each level of nesting, room for both chains at their
    /// bound under every level.
    /// All of them are early refusals that keep the usual shapes cheap: the
    /// parser's stack rests on the script's byte bound, checked first
    /// ([`within_bytes`]), and its token bound, [`crate::MAX_TOKENS`], is
    /// past what any script within that bound can reach (ruling 8110750378
    /// on #580, as amended by 8110955972).
    pub const PLAN: Bounds = Bounds {
        nesting: 200,
        operators: 10_000,
        postfix: 10_000,
        depth: 22_000,
        tokens: crate::MAX_TOKENS,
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
    /// It has more tokens than [`Bounds::tokens`]. No script within
    /// [`crate::MAX_SCRIPT_BYTES`] gets it; a stub section can.
    Tokens,
    /// Its text is longer than [`crate::MAX_SCRIPT_BYTES`]: [`within_bytes`]
    /// refuses it before any lexer runs, the scan's included, and the scan
    /// itself never answers it (ruling 8110750378 on #580).
    Bytes,
}

impl std::fmt::Display for Exceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Nesting => "its brackets and blocks nest too deep",
            Self::Operators => "an expression chains too many operators",
            Self::Postfix => "an expression chains too many attributes, calls or subscripts",
            Self::Depth => "its expressions nest too deep",
            Self::Tokens => "it has too many tokens",
            Self::Bytes => "it is too long",
        })
    }
}

impl Exceeded {
    /// The bound's name, as a worker's refusal names it (#518): `nesting`,
    /// `operators`, `postfix`, `depth`, `tokens` or `bytes`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Nesting => "nesting",
            Self::Operators => "operators",
            Self::Postfix => "postfix",
            Self::Depth => "depth",
            Self::Tokens => "tokens",
            Self::Bytes => "bytes",
        }
    }

    /// The bound [`Exceeded::name`] names `name`, if any.
    pub fn named(name: &str) -> Option<Exceeded> {
        [
            Self::Nesting,
            Self::Operators,
            Self::Postfix,
            Self::Depth,
            Self::Tokens,
            Self::Bytes,
        ]
        .into_iter()
        .find(|exceeded| exceeded.name() == name)
    }
}

impl Bounds {
    /// The bound of these that `exceeded` names. A script's byte bound,
    /// [`crate::MAX_SCRIPT_BYTES`], is the same at every caller's bounds.
    pub fn of(&self, exceeded: Exceeded) -> usize {
        match exceeded {
            Exceeded::Nesting => self.nesting,
            Exceeded::Operators => self.operators,
            Exceeded::Postfix => self.postfix,
            Exceeded::Depth => self.depth,
            Exceeded::Tokens => self.tokens,
            Exceeded::Bytes => crate::MAX_SCRIPT_BYTES,
        }
    }
}

/// A script's own bound, its length (the architect's ruling 8110750378 on
/// #580, as amended by 8110955972): `Err(Exceeded::Bytes)` for a text
/// longer than [`crate::MAX_SCRIPT_BYTES`]. Every function that parses a
/// script calls it first, before any lexer runs, whatever its caller has
/// checked: the plan's extractor, [`crate::tree::depth_of`], the worker's
/// gather and the type checker's check. The parser's stack and memory rest
/// on it. A server's stub section has no byte bound: the scan's token
/// count holds it.
pub fn within_bytes(source: &str) -> Result<(), Exceeded> {
    if source.len() > crate::MAX_SCRIPT_BYTES {
        Err(Exceeded::Bytes)
    } else {
        Ok(())
    }
}

/// What a worker says of a script [`prescan`] refused at `bounds` (#518):
/// the bound's name and one more than the bound it passed, `<bound>
/// <count>`. It names the bound, not what the scan counted: for the depth
/// estimate the two differ (item 3 of the architect's read of #517).
pub fn refusal_text(exceeded: Exceeded, bounds: &Bounds) -> String {
    format!(
        "{} {}",
        exceeded.name(),
        bounds.of(exceeded).saturating_add(1)
    )
}

/// The bound a worker's refusal names, read strictly (#518): `Some` only
/// for `<bound> <count>`, a name [`Exceeded::name`] gives, one space and a
/// count in canonical decimal, past that bound of `bounds` and at most
/// `most`, the highest count a script of the size limit can reach.
pub fn read_refusal(text: &str, bounds: &Bounds, most: usize) -> Option<Exceeded> {
    let (name, count) = text.split_once(' ')?;
    let exceeded = Exceeded::named(name)?;
    let reached: usize = count.parse().ok()?;
    (reached.to_string() == count && reached > bounds.of(exceeded) && reached <= most)
        .then_some(exceeded)
}

/// What one bracket level has counted.
#[derive(Debug, Default, Clone, Copy)]
struct Level {
    operators: usize,
    chain: usize,
    /// Lambdas at this level whose parameters have not ended (no `:` yet).
    lambdas: usize,
    /// Opened by a `(` that is no call: parentheses around an expression,
    /// which make no node, or a tuple.
    group: bool,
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

    fn open(&mut self, group: bool) {
        self.levels.push(Level {
            group,
            ..Level::default()
        });
    }

    fn close(&mut self) {
        if self.levels.len() > 1
            && let Some(level) = self.levels.pop()
        {
            self.operators -= level.operators;
            // Parentheses make no node: the chain in them goes on after
            // them (`(a.b).c`), and ends at the next token that ends a
            // chain, as any chain does.
            if level.group {
                self.current().chain += level.chain;
            } else {
                self.chain -= level.chain;
            }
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

/// The nodes a bracket level's kind may put above its items, on one path.
mod above {
    /// A `(` that is no call: a tuple, a generator, a sequence pattern, or
    /// nothing (parentheses around an expression).
    pub const GROUP: usize = 1;
    /// A `[` that is no subscript: a list, a list comprehension, a sequence
    /// pattern.
    pub const DISPLAY: usize = 1;
    /// A `{`: a dict, a set or a mapping pattern; in an f-string, an
    /// interpolation and its format spec.
    pub const BRACES: usize = 2;
    /// A `(` after a primary: a call's arguments and a keyword argument; a
    /// `def`'s parameters, a parameter with its default and the parameter;
    /// a class's arguments; a class pattern's arguments and a keyword
    /// pattern.
    pub const CALL: usize = 3;
    /// A `[` after a primary: a tuple and a slice; type parameters and a
    /// type parameter.
    pub const SUBSCRIPT: usize = 2;
    /// An f- or t-string: the expression, its part and an interpolation.
    pub const INTERPOLATED: usize = 3;
    /// A lambda's parameters: the parameters and a parameter with its
    /// default.
    pub const PARAMETERS: usize = 2;
    /// A leaf and what it holds: a name, a literal and its part, an
    /// attribute's name.
    pub const LEAF: usize = 2;
    /// A compound statement and a clause around its body (`except`,
    /// `elif`, `else`, a match's case).
    pub const BLOCK: usize = 2;
    /// The module, the statement, and a tuple without brackets.
    pub const STATEMENT: usize = 3;
}

/// What one item of a bracket level, between its separators, may put on a
/// path.
#[derive(Debug, Default, Clone, Copy)]
struct Item {
    /// Every operator of the item: each makes one node, and one path may
    /// pass them all.
    operators: usize,
    chain: usize,
    longest_chain: usize,
    /// The deepest bracket level that closed in the item.
    child: usize,
    /// Nodes no token counts that may repeat on a path: a `:` (a slice, a
    /// dict's item, an annotation, a body on the header's line, a format
    /// spec), an `as`, a clause keyword.
    others: usize,
    or: bool,
    and: bool,
    compare: bool,
    comprehension: bool,
}

impl Item {
    /// Its nodes above any bracket level in it.
    fn own(&self) -> usize {
        self.operators
            + self.longest_chain
            + self.others
            + usize::from(self.or)
            + usize::from(self.and)
            + usize::from(self.compare)
            + 2 * usize::from(self.comprehension)
    }

    fn depth(&self) -> usize {
        self.own() + self.child.max(above::LEAF)
    }
}

/// One bracket level, or a lambda's parameters, of the depth's scan.
#[derive(Debug, Default)]
struct Frame {
    above: usize,
    item: Item,
    /// The deepest item that ended at a separator.
    deepest: usize,
    parameters: bool,
}

/// The depth's scan: its frames, and the sum of what each frame's open item
/// holds, which only grows into the statement's depth.
#[derive(Debug)]
struct Depth {
    frames: Vec<Frame>,
    open: usize,
}

impl Depth {
    fn new() -> Depth {
        Depth {
            frames: vec![Frame::default()],
            open: 0,
        }
    }

    fn top(&mut self) -> &mut Frame {
        let last = self.frames.len() - 1;
        &mut self.frames[last]
    }

    fn change(&mut self, change: impl FnOnce(&mut Item)) {
        let item = &mut self.top().item;
        let before = item.own();
        change(item);
        let after = item.own();
        self.open = self.open - before + after;
    }

    fn operator(&mut self) {
        self.change(|item| {
            item.chain = 0;
            item.operators += 1;
        });
    }

    fn postfix(&mut self) {
        self.change(|item| {
            item.chain += 1;
            item.longest_chain = item.longest_chain.max(item.chain);
        });
    }

    fn end_chain(&mut self) {
        self.top().item.chain = 0;
    }

    fn separate(&mut self) {
        let frame = self.top();
        let item = std::mem::take(&mut frame.item);
        frame.deepest = frame.deepest.max(item.depth());
        self.open -= item.own();
    }

    fn open(&mut self, above: usize, parameters: bool) {
        self.frames.push(Frame {
            above,
            parameters,
            ..Frame::default()
        });
        self.open += above;
    }

    /// Closes the top frame, the base excepted, into its parent's item, and
    /// says how deep it was.
    fn close(&mut self) -> Option<usize> {
        if self.frames.len() < 2 {
            return None;
        }
        self.separate();
        let frame = self.frames.pop()?;
        self.open -= frame.above;
        let depth = frame.above + frame.deepest;
        let item = &mut self.top().item;
        item.child = item.child.max(depth);
        Some(depth)
    }

    /// Closes the bracket frame on top, and first any lambda's parameters
    /// still open in it, which end with it; says how deep it was.
    fn close_bracket(&mut self) -> Option<usize> {
        while self.frames.len() > 1 && self.top().parameters {
            self.close();
        }
        self.close()
    }

    /// The end of a logical line: its depth, every frame closed.
    fn statement(&mut self) -> usize {
        while self.close().is_some() {}
        self.separate();
        let depth = std::mem::take(&mut self.top().deepest);
        self.open = 0;
        depth
    }
}

/// Whether `closer` closes a bracket that `opener` opened.
fn closes(opener: TokenKind, closer: TokenKind) -> bool {
    use TokenKind as T;
    matches!(
        (opener, closer),
        (T::Lpar, T::Rpar)
            | (T::Lsqb, T::Rsqb)
            | (T::Lbrace, T::Rbrace)
            | (T::FStringStart, T::FStringEnd)
            | (T::TStringStart, T::TStringEnd)
    )
}

/// Whether `source` stays within `bounds`. A token the lexer does not know
/// ends a primary: the parser reports it.
pub fn prescan(source: &str, bounds: &Bounds) -> Result<(), Exceeded> {
    scan(source, bounds).map(|_| ())
}

/// [`prescan`]'s work: the deepest tree its statements may have, as the
/// scan estimates it, once every bound held.
fn scan(source: &str, bounds: &Bounds) -> Result<usize, Exceeded> {
    let mut lexer = lexer::lex(source, Mode::Module);
    let mut counts = Counts {
        levels: vec![Level::default()],
        blocks: 0,
        operators: 0,
        chain: 0,
    };
    let mut depth = Depth::new();
    let mut deepest = 0;
    // The tokens counted against `bounds.tokens`.
    let mut tokens = 0usize;
    // Whether the last token ends a primary, which a postfix operation
    // continues.
    let mut primary = false;
    // The last token that is no comment or line break inside brackets.
    let mut last = None;
    // The opener of each open bracket, innermost last: a closer of another
    // kind closes nothing, as the parser skips it and stays inside (rule 5
    // of 8045485017).
    let mut openers: Vec<TokenKind> = Vec::new();
    loop {
        let kind = lexer.next_token();
        if !matches!(
            kind,
            TokenKind::Comment | TokenKind::NonLogicalNewline | TokenKind::EndOfFile
        ) {
            tokens += 1;
            if tokens > bounds.tokens {
                return Err(Exceeded::Tokens);
            }
        }
        let mut ends_primary = false;
        // The depth a closing bracket's level reached, checked below with
        // what stays open around it.
        let mut closed = 0;
        let statement = |depth: &mut Depth, blocks: usize| {
            above::STATEMENT + above::BLOCK * blocks + depth.statement()
        };
        match kind {
            TokenKind::EndOfFile => {
                let at_end = statement(&mut depth, counts.blocks);
                if at_end > bounds.depth {
                    return Err(Exceeded::Depth);
                }
                return Ok(deepest.max(at_end));
            }
            TokenKind::Lpar | TokenKind::Lsqb => {
                let call = kind == TokenKind::Lpar;
                if primary {
                    counts.postfix();
                    depth.postfix();
                    depth.open(if call { above::CALL } else { above::SUBSCRIPT }, false);
                } else {
                    counts.end_chain();
                    depth.end_chain();
                    depth.open(if call { above::GROUP } else { above::DISPLAY }, false);
                }
                counts.open(call && !primary);
                openers.push(kind);
            }
            TokenKind::Lbrace => {
                counts.end_chain();
                counts.open(false);
                depth.end_chain();
                depth.open(above::BRACES, false);
                openers.push(kind);
            }
            TokenKind::FStringStart | TokenKind::TStringStart => {
                counts.end_chain();
                counts.open(false);
                depth.end_chain();
                depth.open(above::INTERPOLATED, false);
                openers.push(kind);
            }
            TokenKind::Rpar
            | TokenKind::Rsqb
            | TokenKind::Rbrace
            | TokenKind::FStringEnd
            | TokenKind::TStringEnd => {
                if openers.last().is_some_and(|&opener| closes(opener, kind)) {
                    openers.pop();
                    counts.close();
                    closed = depth.close_bracket().unwrap_or(0);
                    ends_primary = true;
                }
            }
            // Every `.` is a postfix step and ends a primary, after a `.`
            // too: `a.. ..`, `a.().()` and `a.[0].[0]` chain as `a.b.b` does
            // (rule 5 of 8045485017).
            TokenKind::Dot => {
                counts.postfix();
                depth.postfix();
                ends_primary = true;
            }
            // Directly after a `.`, a keyword is the attribute's name.
            kind if last == Some(TokenKind::Dot) && kind.is_keyword() => ends_primary = true,
            // A lambda deepens the tree, and its parameters run to its `:`:
            // a comma among them separates nothing (D3).
            TokenKind::Lambda => {
                counts.operator();
                counts.current().lambdas += 1;
                depth.operator();
                depth.open(above::PARAMETERS, true);
            }
            TokenKind::Colon if counts.current().lambdas > 0 => {
                counts.current().lambdas -= 1;
                if depth.top().parameters {
                    closed = depth.close().unwrap_or(0);
                }
            }
            TokenKind::Comma if counts.current().lambdas > 0 => {
                counts.end_chain();
                depth.separate();
            }
            // A parameter marker, by its place only (D-2): directly after
            // `lambda`, or after a comma among the parameters. Anywhere
            // else, as in a default value (`b=2*3`), it is an operator.
            TokenKind::Star | TokenKind::DoubleStar | TokenKind::Slash
                if counts.current().lambdas > 0
                    && matches!(last, Some(TokenKind::Lambda | TokenKind::Comma)) =>
            {
                counts.end_chain();
                depth.end_chain();
            }
            TokenKind::Comma | TokenKind::Semi => {
                counts.separate();
                depth.separate();
            }
            // Neither ends a chain or a term inside brackets (D3).
            TokenKind::Comment | TokenKind::NonLogicalNewline => ends_primary = primary,
            TokenKind::Newline => {
                let line = statement(&mut depth, counts.blocks);
                if line > bounds.depth {
                    return Err(Exceeded::Depth);
                }
                deepest = deepest.max(line);
                counts.statement();
                openers.clear();
            }
            TokenKind::Indent => counts.blocks += 1,
            TokenKind::Dedent => counts.blocks = counts.blocks.saturating_sub(1),
            kind if deepens(kind) => {
                counts.operator();
                depth.operator();
            }
            // On the closed list: ends a chain, and deepens nothing but the
            // nodes no token counts.
            kind if cannot_end_primary(kind) => {
                counts.end_chain();
                depth.end_chain();
                match kind {
                    TokenKind::Or => depth.change(|item| item.or = true),
                    TokenKind::And => depth.change(|item| item.and = true),
                    TokenKind::Less
                    | TokenKind::Greater
                    | TokenKind::EqEqual
                    | TokenKind::NotEqual
                    | TokenKind::LessEqual
                    | TokenKind::GreaterEqual
                    | TokenKind::In
                    | TokenKind::Is => depth.change(|item| item.compare = true),
                    TokenKind::For => depth.change(|item| item.comprehension = true),
                    TokenKind::Colon
                    | TokenKind::As
                    | TokenKind::Except
                    | TokenKind::Elif
                    | TokenKind::With
                    | TokenKind::Import => depth.change(|item| item.others += 1),
                    _ => {}
                }
            }
            // Every other token ends a primary: a name, a literal, a soft
            // keyword, and any kind a later lexer adds (D-1).
            _ => ends_primary = true,
        }
        primary = ends_primary;
        if !matches!(kind, TokenKind::Comment | TokenKind::NonLogicalNewline) {
            last = Some(kind);
        }
        if counts.nesting() > bounds.nesting {
            return Err(Exceeded::Nesting);
        }
        if counts.operators > bounds.operators {
            return Err(Exceeded::Operators);
        }
        if counts.chain > bounds.postfix {
            return Err(Exceeded::Postfix);
        }
        // What is open can only grow into the statement's depth, and a
        // level that closed lies under it.
        let open = above::STATEMENT + above::BLOCK * counts.blocks + depth.open;
        if open + closed > bounds.depth {
            return Err(Exceeded::Depth);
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

/// The closed list of tokens that cannot end a primary (D-1 of the delta
/// read of #251): after one of them, a `.`, `(` or `[` continues no chain.
/// Every token not listed ends a primary, so a kind a later lexer adds is
/// counted, never skipped.
fn cannot_end_primary(kind: TokenKind) -> bool {
    use TokenKind as T;
    matches!(
        kind,
        // The operators.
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
            | T::Less
            | T::Greater
            | T::EqEqual
            | T::NotEqual
            | T::LessEqual
            | T::GreaterEqual
            | T::Rarrow
            | T::ColonEqual
            | T::Exclamation
            | T::Question
            // The opening brackets.
            | T::Lpar
            | T::Lsqb
            | T::Lbrace
            | T::FStringStart
            | T::TStringStart
            // `,` `;` `:` `=` and the assignment operators.
            | T::Comma
            | T::Semi
            | T::Colon
            | T::Equal
            | T::PlusEqual
            | T::MinusEqual
            | T::StarEqual
            | T::SlashEqual
            | T::DoubleSlashEqual
            | T::PercentEqual
            | T::AtEqual
            | T::AmperEqual
            | T::VbarEqual
            | T::CircumflexEqual
            | T::LeftShiftEqual
            | T::RightShiftEqual
            | T::DoubleStarEqual
            // The line and block tokens.
            | T::Newline
            | T::NonLogicalNewline
            | T::Comment
            | T::Indent
            | T::Dedent
            | T::EndOfFile
            // The hard keywords, but `True`, `False` and `None`, which are
            // values (`None.__class__`).
            | T::And
            | T::As
            | T::Assert
            | T::Async
            | T::Await
            | T::Break
            | T::Class
            | T::Continue
            | T::Def
            | T::Del
            | T::Elif
            | T::Else
            | T::Except
            | T::Finally
            | T::For
            | T::From
            | T::Global
            | T::If
            | T::Import
            | T::In
            | T::Is
            | T::Lambda
            | T::Nonlocal
            | T::Not
            | T::Or
            | T::Pass
            | T::Raise
            | T::Return
            | T::Try
            | T::While
            | T::With
            | T::Yield
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const B: Bounds = Bounds::TYPE_CHECK;

    /// #518, criterion 4: what a worker says of a refused script, and what
    /// the host reads back. Each bound has one name; the count is the bound
    /// plus one, since the scan stops at the first token past it; and the
    /// text reads back to its bound only within `bounds` and `most`.
    #[test]
    fn exe_003_a_refusal_names_its_bound_and_reads_back() {
        let all = [
            (Exceeded::Nesting, "nesting"),
            (Exceeded::Operators, "operators"),
            (Exceeded::Postfix, "postfix"),
            (Exceeded::Depth, "depth"),
            (Exceeded::Tokens, "tokens"),
        ];
        for (exceeded, name) in all {
            assert_eq!(exceeded.name(), name);
            assert_eq!(Exceeded::named(name), Some(exceeded));
        }
        for wrong in ["", "Nesting", "nesting ", "brackets", "tokens\n"] {
            assert_eq!(Exceeded::named(wrong), None, "{wrong:?}");
        }
        let plan = Bounds::PLAN;
        assert_eq!(plan.of(Exceeded::Nesting), plan.nesting);
        assert_eq!(plan.of(Exceeded::Operators), plan.operators);
        assert_eq!(plan.of(Exceeded::Postfix), plan.postfix);
        assert_eq!(plan.of(Exceeded::Depth), plan.depth);
        assert_eq!(B.of(Exceeded::Tokens), B.tokens);
        let most = 1024 * 1024 + 1;
        for (exceeded, name) in &all[..4] {
            let text = refusal_text(*exceeded, &plan);
            assert_eq!(text, format!("{name} {}", plan.of(*exceeded) + 1));
            assert_eq!(read_refusal(&text, &plan, most), Some(*exceeded));
            // Read against another's bounds, or past `most`, it is refused.
            assert_eq!(read_refusal(&text, &plan, plan.of(*exceeded)), None);
        }
        let tokens = refusal_text(Exceeded::Tokens, &B);
        assert_eq!(tokens, "tokens 100001");
        assert_eq!(read_refusal(&tokens, &B, most), Some(Exceeded::Tokens));
        // The plan's token bound is the type check's (#567): the same count
        // is past it.
        assert_eq!(plan.of(Exceeded::Tokens), B.tokens);
        assert_eq!(read_refusal(&tokens, &plan, most), Some(Exceeded::Tokens));
        // What `prescan` refuses is what the text names.
        let open = format!("x = {}1{}\n", "(".repeat(201), ")".repeat(201));
        assert_eq!(prescan(&open, &plan), Err(Exceeded::Nesting));
        let chain = format!("x = {}1\n", "1+".repeat(10_001));
        assert_eq!(prescan(&chain, &plan), Err(Exceeded::Operators));
        let attributes = format!("x = a{}\n", ".b".repeat(10_001));
        assert_eq!(prescan(&attributes, &plan), Err(Exceeded::Postfix));
    }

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

    // --- D-1 and D-2 of the architect's delta read of #251 at `23a1ae57` ---

    /// Every keyword the lexer has, hard and soft.
    const KEYWORDS: &[&str] = &[
        "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
        "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
        "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
        "try", "while", "with", "yield", "case", "lazy", "match", "type",
    ];

    /// No bound: the scan's depth, and nothing refused.
    const UNBOUNDED: Bounds = Bounds {
        nesting: usize::MAX,
        operators: usize::MAX,
        postfix: usize::MAX,
        depth: usize::MAX,
        tokens: usize::MAX,
    };

    /// Every kind of token the lexer has, from lexing texts that hold each
    /// one: [`KEYWORDS`] and a few lines of everything else, as a module
    /// and in IPython's mode (its escape command and its `?`).
    fn every_kind() -> std::collections::BTreeSet<TokenKind> {
        let module = [
            "x = (a, b); y = [c] @ {d: e} if f else 1 + 1.5 - 1j * 'b' / 2 % 3\n",
            "x += 1; x -= 1; x *= 1; x /= 1; x %= 1; x &= 1; x |= 1; x ^= 1\n",
            "x <<= 1; x >>= 1; x **= 1; x //= 1; x @= 1; x = ...  # a comment\n",
            "z = a < b > c == d != e <= f >= g | h & i ^ j << k >> l ** m // n + ~o\n",
            "w = (p := f'q{r!s:>{t}}' t'u{v}'\n)\n",
            "def g() -> None:\n    pass\nv = a.b\n$\n",
        ];
        let mut kinds = std::collections::BTreeSet::new();
        let mut lex = |text: &str, mode: Mode| {
            let mut lexer = lexer::lex(text, mode);
            loop {
                let kind = lexer.next_token();
                kinds.insert(kind);
                if kind == TokenKind::EndOfFile {
                    break;
                }
            }
        };
        for text in module.iter().copied().chain(KEYWORDS.iter().copied()) {
            lex(text, Mode::Module);
        }
        lex("!ls\na?\n", Mode::Ipython);
        kinds
    }

    /// [`KEYWORDS`] is every keyword the lexer has, by `TokenKind::is_keyword`
    /// itself and with no assumption about where the keywords lie among the
    /// kinds: every kind of the lexer is found by lexing (as many as its
    /// enum has, `Unknown` its last), and those `is_keyword` holds for are
    /// exactly the kinds of [`KEYWORDS`], each its own.
    #[test]
    fn exe_005_the_keyword_list_is_every_keyword_the_lexer_has() {
        let every = every_kind();
        assert_eq!(
            every.len(),
            usize::from(TokenKind::Unknown as u8) + 1,
            "a kind is not lexed by every_kind(): {every:?}"
        );
        let keywords: std::collections::BTreeSet<TokenKind> = every
            .iter()
            .copied()
            .filter(|kind| kind.is_keyword())
            .collect();
        let listed: std::collections::BTreeSet<TokenKind> = KEYWORDS
            .iter()
            .map(|keyword| lexer::lex(keyword, Mode::Module).next_token())
            .collect();
        assert_eq!(listed.len(), KEYWORDS.len(), "two keywords lex as one kind");
        assert_eq!(listed, keywords);
    }

    /// D-1: directly after a `.`, every keyword is the attribute's name, so
    /// each `.` counts: at the chain bound the scan passes, one over it is
    /// refused, at both callers' bounds.
    #[test]
    fn exe_005_every_keyword_after_a_dot_counts() {
        for bounds in [Bounds::TYPE_CHECK, Bounds::PLAN] {
            for keyword in KEYWORDS {
                let chain = |n: usize| format!("x = a{}\n", format!(".{keyword}").repeat(n));
                assert_eq!(
                    prescan(&chain(bounds.postfix), &bounds),
                    Ok(()),
                    "{keyword} at {bounds:?}"
                );
                assert_eq!(
                    prescan(&chain(bounds.postfix + 1), &bounds),
                    Err(Exceeded::Postfix),
                    "{keyword} at {bounds:?}"
                );
            }
        }
    }

    /// D-1: the four shapes of the read, each `.`, call and subscript
    /// counted: `.type`, `.type()`, `.match[0]`, `.in`, at both callers'
    /// bounds and one over.
    #[test]
    fn exe_005_chains_of_keyword_names_count_every_step() {
        for bounds in [Bounds::TYPE_CHECK, Bounds::PLAN] {
            for (unit, each) in [(".type", 1), (".type()", 2), (".match[0]", 2), (".in", 1)] {
                let chain = unit.repeat(bounds.postfix / each);
                assert_eq!(
                    prescan(&format!("x = a{chain}\n"), &bounds),
                    Ok(()),
                    "{unit} at {bounds:?}"
                );
                assert_eq!(
                    prescan(&format!("x = a{chain}.b\n"), &bounds),
                    Err(Exceeded::Postfix),
                    "{unit} at {bounds:?}"
                );
            }
        }
    }

    /// D-1 and D-2: every keyword as an operand: an operator after it is
    /// counted, in a lambda's default as anywhere, so a chain of
    /// `bounds.operators + 1` of them is refused, at both callers' bounds,
    /// by the bound it reaches first. That is the operators' for most. Each
    /// `as`, `elif`, `except`, `import` and `with` is also a node the depth
    /// counts, and each `lambda` opens its parameters, so at the type
    /// check's bounds their depth passes 2,000 before their operators pass
    /// 1,000. At the plan's, only a `lambda` with a marker after it does,
    /// since a `*`, `**` or `/` directly after `lambda` counts nothing.
    #[test]
    fn exe_005_every_keyword_as_an_operand_has_its_operators_counted() {
        for bounds in [Bounds::TYPE_CHECK, Bounds::PLAN] {
            for keyword in KEYWORDS {
                for op in ["*", "**", "/", "+"] {
                    let deeper = if bounds == Bounds::TYPE_CHECK {
                        ["as", "elif", "except", "import", "with", "lambda"].contains(keyword)
                    } else {
                        *keyword == "lambda" && op != "+"
                    };
                    let expected = if deeper {
                        Exceeded::Depth
                    } else {
                        Exceeded::Operators
                    };
                    let terms = format!("{op}{keyword}").repeat(bounds.operators + 1);
                    for source in [
                        format!("x = {keyword}{terms}\n"),
                        format!("f = lambda a={keyword}{terms}: 0\n"),
                    ] {
                        assert_eq!(
                            prescan(&source, &bounds),
                            Err(expected),
                            "{keyword} {op} at {bounds:?}: {}",
                            &source[..40]
                        );
                    }
                }
            }
        }
    }

    /// D-2: a `*`, `**` or `/` is a lambda's parameter marker by its place
    /// only, directly after `lambda` or after a comma among its parameters:
    /// `lambda a=type**type**…: 0` counts every operator. The markers still
    /// count nothing; a `*` inside a default's brackets counts.
    #[test]
    fn exe_005_a_lambda_marker_is_known_by_its_place() {
        for bounds in [Bounds::TYPE_CHECK, Bounds::PLAN] {
            for op in ["*", "**", "/"] {
                // One for the lambda, the rest in its default.
                let default =
                    |n: usize| format!("f = lambda a=type{}: 0\n", format!("{op}type").repeat(n));
                assert_eq!(
                    prescan(&default(bounds.operators - 1), &bounds),
                    Ok(()),
                    "{op} at {bounds:?}"
                );
                assert_eq!(
                    prescan(&default(bounds.operators), &bounds),
                    Err(Exceeded::Operators),
                    "{op} at {bounds:?}"
                );
            }
        }
        for parameters in ["*a, **b", "a, /, b", "*, a", "a, b=1, *c, d=2, **e", "**kw"] {
            let lambdas =
                |n: usize| format!("f = {}1\n", format!("lambda {parameters}: ").repeat(n));
            assert_eq!(scan(&lambdas(1000)), Ok(()), "{parameters}");
            assert_eq!(
                scan(&lambdas(1001)),
                Err(Exceeded::Operators),
                "{parameters}"
            );
        }
        // The `*` counts at its bracket's level, with the lambdas around it.
        let starred = |n: usize| format!("f = {}1\n", "lambda a=(1, *b): ".repeat(n));
        assert_eq!(scan(&starred(999)), Ok(()));
        assert_eq!(scan(&starred(1000)), Err(Exceeded::Operators));
    }

    /// Found while writing D-1's invariant: a bracket level that closed
    /// still lies under what follows it, which no count of the open levels
    /// holds. `((1 + …) + …) + …` is as deep as all its operators, though
    /// no level holds more than 700 at once; `((a.b…).b…).b…` is one chain;
    /// a call's arguments lie under what follows the call; and a lambda's
    /// default lies three nodes under the lambda.
    #[test]
    fn exe_005_a_bracket_level_that_closed_still_counts() {
        let groups = format!("x = (((1{}\n", format!("{})", " + 1".repeat(700)).repeat(3));
        assert_eq!(scan(&groups), Err(Exceeded::Depth));
        let chain = format!(
            "x = ((a{}\n",
            format!("{})", ".b".repeat(100)).repeat(2) + &".b".repeat(100)
        );
        assert_eq!(scan(&chain), Err(Exceeded::Postfix));
        let calls = format!(
            "x = f(f(f(1{}\n",
            format!("{})", " + 1".repeat(700)).repeat(3)
        );
        assert_eq!(scan(&calls), Err(Exceeded::Depth));
        let defaults = format!("f = {}0{}\n", "lambda a=".repeat(700), ": 0".repeat(700));
        assert_eq!(scan(&defaults), Err(Exceeded::Depth));
        // Two groups side by side are not under each other.
        let siblings = format!(
            "x = (1{}) + (1{})\n",
            " + 1".repeat(700),
            " + 1".repeat(700)
        );
        assert_eq!(scan(&siblings), Ok(()));
    }

    /// Scripts of every statement and bracket kind, and the shapes of these
    /// tests at small sizes.
    fn shapes() -> Vec<String> {
        let mut shapes: Vec<String> = [
            "",
            "x = 1\n",
            "x = a.b.c(d)[e].f\n",
            "x = (1 + 2) * 3 - -+~a ** -b\n",
            "x = a @ b // c % d << e >> f & g ^ h | i\n",
            "x = not a and b or c < d <= e is not f not in g\n",
            "x = 1 if a else 2 if b else lambda: c or d and not e < f\n",
            "x = [i for i in y if i for j in i]\n",
            "x = {k: v for k, v in d.items() if v}\n",
            "x = {a, *b}, [*c], {**d, 'e': f}\n",
            "x = (i for i in y)\nf(i for i in y)\n",
            "x = a[1:2:3, ::4, ...]\nx = a[*b]\n",
            "x = f(a, *b, c=d, **e)(g)[h]\n",
            "x = lambda a, b=1, *c, d=2, **e: a\ny = lambda *, a: 0\nz = lambda a, /, b: 0\n",
            "x = f\"{a!r:>{w}} {b=} {c:{d:{e}}}\"\n",
            "x = t\"{a} {b:{c}}\"\n",
            "x = 'a' 'b' f'c{d}' b'e'\n",
            "(x := 1)\nx += 1\nx: int\nx: list[int] = []\n",
            "async def f(a: int = 1, /, b: str = 'x', *c: int, d: int = 2, **e: int) -> list[int]:\n    await a\n    async for b in c:\n        async with d as e, f:\n            yield from g\n    return (yield)\n",
            "@a.b(c)\n@d\nclass C[T](B, metaclass=M):\n    x: int = 1\n    def f(self):\n        return self.a.b\n",
            "try:\n    pass\nexcept* (E, F) as e:\n    pass\nelse:\n    pass\nfinally:\n    pass\n",
            "if a:\n    pass\nelif b:\n    if c: d\nelse:\n    pass\nwhile a:\n    break\nelse:\n    continue\n",
            "match x:\n    case {'a': [1, *rest], **kw} if rest:\n        pass\n    case Point(x=0, y=(1 | 2) as z) | [_, _]:\n        pass\n    case -1 | 1 + 2j | None | a.b:\n        pass\n",
            "type A[T: int, *Ts, **P] = list[T]\n",
            "import a.b as c, d\nfrom .e import (f as g, h)\nfrom . import i\n",
            "global a\nnonlocal b\ndel a[0], b.c\nassert a, b\nraise A from B\n",
            "with (open(a) as b, c):\n    pass\nfor a, (b, c) in d:\n    pass\n",
            "x = a.type.match.case.lazy.in.if\n",
            "match = case = type = lazy = 1\nmatch(a).b\ntype(a).b\n",
            "x = (\n",
            "x = a.in.in(\n",
            "def (:\n",
            "x = ]\n",
            "f(a for)\n",
            "lambda: (yield)\n",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let deep = 60;
        for (open, close) in [("(", ")"), ("[", "]"), ("{", "}"), ("f(", ")"), ("a[", "]")] {
            shapes.push(format!(
                "x = {}1{}\n",
                open.repeat(deep),
                close.repeat(deep)
            ));
        }
        shapes.push(format!("x = {}1{}\n", "f\"{".repeat(10), "}\"".repeat(10)));
        shapes.push(format!(
            "x = {}0{}\n",
            "lambda a=".repeat(deep),
            ": 0".repeat(deep)
        ));
        shapes.push(format!(
            "x = {}0\n",
            "lambda a, b=(1, 2), *c, **d: ".repeat(deep)
        ));
        shapes.push(format!(
            "x = (((1{}\n",
            format!("{})", " + 1".repeat(deep)).repeat(3)
        ));
        shapes.push(format!(
            "x = ((a{}\n",
            format!("{})", ".b".repeat(deep)).repeat(2)
        ));
        shapes.push(format!(
            "x = f(f(f(1{}\n",
            format!("{})", " + 1".repeat(deep)).repeat(3)
        ));
        shapes.push(format!("x = 1{}\n", " if a else 1".repeat(deep)));
        shapes.push(format!("x = {}1\n", "not -".repeat(deep)));
        shapes.push(format!("x = a{}\n", ".type()".repeat(deep)));
        shapes.push(format!("f = lambda a=type{}: 0\n", "**type".repeat(deep)));
        let mut blocks = String::new();
        for depth in 0..30 {
            blocks.push_str(&"    ".repeat(depth));
            blocks.push_str(["if a:\n", "try:\n", "with a as b:\n", "for a in b:\n"][depth % 4]);
        }
        blocks.push_str(&"    ".repeat(30));
        blocks.push_str("x = (a or b and c < f(d)[e].g)\n");
        for depth in (0..30).rev() {
            if depth % 4 == 1 {
                blocks.push_str(&"    ".repeat(depth));
                blocks.push_str("except E as e:\n");
                blocks.push_str(&"    ".repeat(depth + 1));
                blocks.push_str("pass\n");
            }
        }
        shapes.push(blocks);
        shapes.extend(undercounted().into_iter().map(|(_, shape)| shape));
        // Shape 1's root and shape 3 of 8045485017, which the scan counts
        // since its two fixes.
        shapes.push(format!("x = a{}\n", ".. ".repeat(deep)));
        shapes.push(format!("x = a{}\n", ".()".repeat(deep)));
        shapes.push(format!("x = a{}\n", ".[0]".repeat(deep)));
        shapes.push(format!("x = {}\n", "f(],".repeat(deep)));
        // Blocks after an unclosed bracket, which the parser reads as
        // logical lines with their indents, where the scan sees one bracket
        // and no block (8045485017).
        let mut unclosed = String::from("f(\n");
        for level in 0..deep {
            unclosed.push_str(&" ".repeat(level));
            unclosed.push_str("if a:\n");
        }
        unclosed.push_str(&" ".repeat(deep));
        unclosed.push_str("pass\n");
        shapes.push(unclosed);
        shapes
    }

    /// The shapes whose tree the scan's depth estimate is under, at small
    /// sizes: shapes 2 and 4 of 8045485017. Rule 5 leaves them to rule 1:
    /// the tree is measured after the parse, and refused past the bound.
    fn undercounted() -> Vec<(&'static str, String)> {
        let deep = 60;
        vec![
            (
                "2: yields after commas",
                format!("x = yield 1{}\n", ", yield 1".repeat(deep)),
            ),
            (
                "4: or, and and < under lambdas",
                format!("x = {}1\n", "1 or 1 and 1 < lambda: ".repeat(deep)),
            ),
        ]
    }

    /// Rule 5 of 8045485017: the scan's depth estimate is an early exit,
    /// not a guarantee. It is at least the tree's depth, as
    /// `callgate_proto::tree` measures it, for every shape but those listed
    /// in [`undercounted`], which the estimate is under and which the
    /// measure after the parse refuses (rule 1). A new shape the estimate
    /// is under fails here, to be listed or counted. The fuzz targets check
    /// that no tree past a bound reaches the walk or the type check.
    #[test]
    fn exe_005_the_scans_estimate_is_under_the_depth_only_where_listed() {
        let listed: Vec<String> = undercounted().into_iter().map(|(_, shape)| shape).collect();
        let mut wrong = Vec::new();
        for source in shapes() {
            let bounded = super::scan(&source, &UNBOUNDED).expect("nothing bounded");
            let depth = crate::tree::depth_of(&source).expect("within the byte bound");
            let under = bounded < depth;
            if under != listed.contains(&source) {
                wrong.push(format!(
                    "a tree {depth} deep, the scan says {bounded}: {:?}",
                    &source[..source.len().min(80)]
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// `callgate_proto::tree::depth_of` counts every node on the deepest
    /// path, as the plan and the checker measure a tree.
    #[test]
    fn exe_005_depth_of_counts_every_node() {
        use crate::tree::depth_of;
        // The module, the statement, the attribute and the name.
        assert_eq!(depth_of("a.b\n"), Some(4));
        // The module, the assignment, three binary operations, a number.
        assert_eq!(depth_of("x = 1 + 1 + 1 + 1\n"), Some(6));
        assert_eq!(depth_of(""), Some(1));
        assert_eq!(
            depth_of(&format!("x = {}1\n", "-".repeat(5_000))),
            Some(5_003)
        );
    }

    /// The architect's ruling 8110750378 on #580: a script's own bound is
    /// its length. Exactly [`crate::MAX_SCRIPT_BYTES`] is within it and one
    /// byte more is not, whatever the text; [`crate::tree::depth_of`]
    /// refuses the longer one before any lexer runs, and the bound has its
    /// own name in a worker's refusal, which the host reads.
    #[test]
    fn exe_003_a_text_past_the_byte_bound_is_refused_before_any_lexer_runs() {
        let at = "a\n".repeat(crate::MAX_SCRIPT_BYTES / 2);
        assert_eq!(at.len(), crate::MAX_SCRIPT_BYTES);
        assert_eq!(within_bytes(&at), Ok(()));
        assert_eq!(crate::tree::depth_of(&at), Some(3));
        for past in [
            format!("{at} "),
            "(".repeat(crate::MAX_SCRIPT_BYTES + 1),
            format!(
                "x = f\"\"\"{{\"\"\"\n{}",
                "#".repeat(crate::MAX_SCRIPT_BYTES)
            ),
        ] {
            assert_eq!(within_bytes(&past), Err(Exceeded::Bytes));
            assert_eq!(crate::tree::depth_of(&past), None);
        }
        assert_eq!(Exceeded::Bytes.name(), "bytes");
        assert_eq!(Exceeded::named("bytes"), Some(Exceeded::Bytes));
        for bounds in [Bounds::PLAN, Bounds::TYPE_CHECK] {
            assert_eq!(bounds.of(Exceeded::Bytes), crate::MAX_SCRIPT_BYTES);
        }
        let text = refusal_text(Exceeded::Bytes, &Bounds::PLAN);
        assert_eq!(text, format!("bytes {}", crate::MAX_SCRIPT_BYTES + 1));
        let most = crate::MAX_SCRIPT_BYTES + 1;
        assert_eq!(
            read_refusal(&text, &Bounds::PLAN, most),
            Some(Exceeded::Bytes)
        );
        let within = format!("bytes {}", crate::MAX_SCRIPT_BYTES);
        assert_eq!(read_refusal(&within, &Bounds::PLAN, most), None);
    }

    /// Rule 5 of 8045485017, its first fix: every `.` is a postfix step and
    /// ends a primary, after a `.` too. `a.. ..` (an attribute with no name,
    /// again and again), `a.().()` and `a.[0].[0]` chain as `a.b.b` does.
    #[test]
    fn exe_005_every_dot_is_a_postfix_step() {
        for step in [". ", ".()", ".[0]"] {
            let shape = format!("x = a{}\n", step.repeat(251));
            assert_eq!(scan(&shape), Err(Exceeded::Postfix), "{step}");
        }
        // Each `.` counts once, as one step of `a.b.b`.
        assert_eq!(scan(&format!("x = a{}\n", ". ".repeat(250))), Ok(()));
    }

    /// Rule 5 of 8045485017, its second fix: each level records its opener,
    /// and a closer of another kind closes nothing, as the parser skips it
    /// and stays inside (`x = f(],f(],…` nests a call in each).
    #[test]
    fn exe_005_a_closer_of_another_kind_closes_nothing() {
        let wrong = |n: usize| format!("x = {}\n", "f(],".repeat(n));
        assert_eq!(scan(&wrong(201)), Err(Exceeded::Nesting));
        for (opener, wrong_closer) in [
            ("(", "]"),
            ("(", "}"),
            ("[", ")"),
            ("[", "}"),
            ("{", ")"),
            ("{", "]"),
        ] {
            let source = format!("x = {}\n", format!("{opener}{wrong_closer}").repeat(201));
            assert_eq!(
                scan(&source),
                Err(Exceeded::Nesting),
                "{opener}{wrong_closer}"
            );
        }
        // The right closer still closes its level.
        assert_eq!(scan(&format!("x = {}\n", "f(),".repeat(201))), Ok(()));
    }

    /// `n` tokens (at least 3 when odd), in `pass` statements of two
    /// tokens each (`pass` and its line's end), and one of three (`-a`)
    /// for an odd `n`.
    fn statements(n: usize) -> String {
        if n.is_multiple_of(2) {
            "pass\n".repeat(n / 2)
        } else {
            format!("{}-a\n", "pass\n".repeat((n - 3) / 2))
        }
    }

    /// The ruling on #251's 1 MiB finding: what the token bound counts, on
    /// scripts counted by hand. A name, `=`, a string and a line's end are
    /// four tokens, however long the string; a comment, a blank line and a
    /// line break inside brackets are none; an indented block's start and
    /// end are one each.
    #[test]
    fn exe_005_the_token_bound_counts_tokens_not_bytes() {
        let within = |tokens: usize| Bounds { tokens, ..B };
        let long = format!(
            "x = \"{}\"  # {}\n\n\n",
            "s".repeat(500_000),
            "c".repeat(500_000)
        );
        assert_eq!(prescan(&long, &within(4)), Ok(()));
        assert_eq!(prescan(&long, &within(3)), Err(Exceeded::Tokens));
        // `x`, `=`, `(`, `1`, `,`, `2`, `,`, `)` and the line's end: the
        // line breaks inside the brackets are uncounted.
        let broken = "x = (\n    1,\n    2,\n)\n";
        assert_eq!(prescan(broken, &within(9)), Ok(()));
        assert_eq!(prescan(broken, &within(8)), Err(Exceeded::Tokens));
        // `if` `a` `:`, the line's end, the block's start, `b`, its line's
        // end and the block's end.
        let block = "if a:\n    b\n";
        assert_eq!(prescan(block, &within(8)), Ok(()));
        assert_eq!(prescan(block, &within(7)), Err(Exceeded::Tokens));
    }

    /// The type check's token bound, at it and one token past it.
    #[test]
    fn exe_005_the_token_bound_holds_at_its_limit() {
        assert_eq!(scan(&statements(B.tokens)), Ok(()));
        assert_eq!(scan(&statements(B.tokens + 1)), Err(Exceeded::Tokens));
    }

    /// The plan's token bound is the type check's (#567): a text at it
    /// passes both and one token past it is refused by both. A script at
    /// the byte bound of short statements, the most tokens a byte can give
    /// a statement, is within both (#580; refused at 1 MiB before it).
    #[test]
    fn exe_005_the_plan_counts_tokens_as_the_type_check_does() {
        let at_the_byte_bound = "a\n".repeat(crate::MAX_SCRIPT_BYTES / 2);
        assert_eq!(scan(&at_the_byte_bound), Ok(()));
        assert_eq!(prescan(&at_the_byte_bound, &Bounds::PLAN), Ok(()));
        assert_eq!(prescan(&statements(B.tokens), &Bounds::PLAN), Ok(()));
        assert_eq!(
            prescan(&statements(B.tokens + 1), &Bounds::PLAN),
            Err(Exceeded::Tokens)
        );
    }
}
