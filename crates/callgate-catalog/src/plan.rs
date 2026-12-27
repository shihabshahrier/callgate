//! Plan preview's extractor (APP-001; gate.md, "Plan preview"; ADR-013).
//!
//! Before a script runs, its tool call sites are read from its text with
//! `ruff_python_parser`, the parser Monty runs it with: each site's tool,
//! its arguments as literal values or `dynamic(<expression text>)`, where
//! it is, and its context. Nothing here runs the script.
//!
//! - **What a site is.** A call whose callee names a tool through a name
//!   the worker binds: `server.tool(...)`, `tools.server.tool(...)`, and
//!   the same after `import server as s`, `import tools as t`, `from tools
//!   import server` or `from server import tool`. Names are followed
//!   wherever they are bound in the script (flow-insensitive), so a name
//!   that is rebound later still counts: more sites, never fewer.
//! - **Unresolved references.** A tool or a tool module used other than as
//!   a call's callee (`f = shop.refund`, `getattr(shop, name)`) cannot be
//!   followed. Each is counted; its calls ask when they run (ruling 3 of
//!   the testability review of #213).
//! - **Context** (ruling 2 of the testability review): `in loop` inside a
//!   `for`, `while`, comprehension, generator, `def` or `lambda` body;
//!   `conditional` inside `if`/`elif`/`else`, `try`, `match`, a conditional
//!   expression or the right of `and`/`or`; `once` otherwise. A loop
//!   anywhere around a site wins.
//! - **Bounds, all deterministic** (ruling 8; the architect's change on
//!   #288): bracket and block nesting over [`MAX_NESTING`], more than
//!   [`MAX_SITES`] sites, more than [`MAX_NODES`] syntax nodes, or more
//!   than [`MAX_CHAIN`] operators, or postfix operations, chained in one
//!   expression (`a + b + …`, `x.y.z…`, `--1`), counted as the type check
//!   counts them, by the one scanner both use (`callgate_proto::prescan`; D3
//!   of the architect's review of #251), at this module's bounds. Each is a
//!   `script_error`, and so is a script the parser refuses. The scan's
//!   bounds are a cheap first refusal, not a guarantee: the parser builds
//!   a whole tree for a script with syntax errors too, and its error
//!   recovery can make one as deep as the script is long (#486). So the
//!   tree itself is measured after the parse, without recursion, before
//!   its errors are read and before anything recursive touches it: a tree
//!   deeper than [`MAX_DEPTH`] is refused like a nesting past
//!   [`MAX_NESTING`], and is taken apart without recursion
//!   ([`callgate_proto::tree`]). Every tree this module walks is then
//!   shallow enough for its own thread's stack ([`STACK_BYTES`]), and the
//!   parser grows its own stack where it recurses deep (its `stacker`
//!   feature, named on the workspace dependency). The walk carries its
//!   depth too, and resolves a run of attributes (`a.b.c`) once, from its
//!   base up, without recursion (D-1 of the delta read of #251 at
//!   `23a1ae57`). A long flat list is not deep, and is extracted.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use callgate_proto::prescan::{Bounds, Exceeded};
use callgate_proto::private_key::private_name;
use ruff_python_ast::{
    self as ast, BoolOp, ElifElseClause, ExceptHandler, Expr, InterpolatedStringElement, Number,
    PySourceType, Stmt, UnaryOp,
};
use ruff_text_size::{Ranged, TextRange};
use serde_json::{Map, Value};

/// Deepest bracket and block nesting a script may have (ruling 8).
pub const MAX_NESTING: usize = 200;
/// Most call sites a script may have (ruling 8).
pub const MAX_SITES: usize = 10_000;
/// Most syntax nodes a script may have: the corpus's largest script has a
/// few thousand.
pub const MAX_NODES: usize = 1_000_000;
/// Most operators, and most postfix operations, an expression may chain,
/// summed over the brackets open around them (`callgate_proto::prescan`).
pub const MAX_CHAIN: usize = 10_000;
/// The stack of the thread a script is parsed, walked and dropped on: every
/// parser's, sized from the token bound (`callgate_proto::STACK_BYTES`,
/// #567).
pub const STACK_BYTES: usize = callgate_proto::STACK_BYTES;
/// Deepest syntax tree the extractor walks, as
/// [`callgate_proto::tree::measure`] counts it (#486): the one bound of
/// `callgate_proto::tree`, which the script worker reads too (#495). The
/// tests that carry it here are in `plan/depth_tests.rs`, run in the debug
/// and the release profile:
/// `app_001_valid_python_is_refused_by_its_real_depth_past_max_depth`,
/// the `app_001_every_…_is_walked_at_max_depth` tests,
/// `app_001_format_specs_and_t_strings_are_walked_at_max_depth` and
/// `app_001_statements_nest_as_deep_as_a_script_can_indent_them_and_are_walked`.
/// Together they walk every kind of node that holds others on the
/// extractor's thread at one step under this depth, within
/// [`STACK_BYTES`], and refuse it one step over.
pub use callgate_proto::tree::MAX_DEPTH;
/// Most characters of an expression a dynamic argument shows. The request
/// cuts it there once the text is redacted, so a cut never leaves part of
/// a secret (finding 3 of the review of #288).
pub const MAX_DYNAMIC_CHARS: usize = 256;
/// Most characters of an expression the extractor keeps for a dynamic
/// argument: room past [`MAX_DYNAMIC_CHARS`] for a secret that starts before
/// that cut to be redacted whole first.
pub const MAX_DYNAMIC_SOURCE_CHARS: usize = 1_024;

/// The tools a script can call: each server's tool names.
pub type Tools = BTreeMap<String, BTreeSet<String>>;

/// What the extractor found.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// The call sites, in the order they appear.
    pub sites: Vec<Site>,
    /// References to tools that could not be followed.
    pub unresolved: usize,
}

/// A script's text is untrusted: a model wrote it (TRU-003).
impl callgate_proto::UntrustedParser for Plan {}

/// One call site.
#[derive(Debug, Clone, PartialEq)]
pub struct Site {
    /// The tool, as `server.tool`.
    pub tool: String,
    /// Its arguments in the order written, each with its kind: a keyword
    /// by its name, a position by its index, or a `**mapping`. The kind is
    /// the call's syntax, never text in a name, so no property name reads
    /// as a position or a mapping (APP-001, #403).
    pub arguments: Vec<(Kind, Argument)>,
    /// Whether every argument is a keyword with a literal value, so the
    /// site's arguments are known before it runs.
    pub literal: bool,
    /// Where the call starts: a 1-based line, and a 1-based column in
    /// characters.
    pub line: usize,
    pub column: usize,
    pub context: Context,
}

impl Site {
    /// Its keyword arguments as JSON, by name: a literal as its value, a
    /// dynamic one as `"dynamic(<expression text>)"`. Its positions and
    /// mappings are not among them ([`positional`](Self::positional),
    /// [`mappings`](Self::mappings)).
    pub fn keywords_json(&self) -> Value {
        Value::Object(
            self.arguments
                .iter()
                .filter_map(|(kind, argument)| match kind {
                    Kind::Keyword(name) => Some((name.clone(), argument.to_json())),
                    Kind::Position(_) | Kind::Mapping => None,
                })
                .collect::<Map<String, Value>>(),
        )
    }

    /// Its positional arguments, in order: each as JSON, as
    /// [`keywords_json`](Self::keywords_json) writes a value, and whether it
    /// is dynamic.
    pub fn positional(&self) -> Vec<(Value, bool)> {
        self.unnamed(|kind| matches!(kind, Kind::Position(_)))
    }

    /// Its `**mapping` arguments, in order, as
    /// [`positional`](Self::positional) gives positions.
    pub fn mappings(&self) -> Vec<(Value, bool)> {
        self.unnamed(|kind| *kind == Kind::Mapping)
    }

    fn unnamed(&self, of: impl Fn(&Kind) -> bool) -> Vec<(Value, bool)> {
        self.arguments
            .iter()
            .filter(|(kind, _)| of(kind))
            .map(|(_, argument)| (argument.to_json(), matches!(argument, Argument::Dynamic(_))))
            .collect()
    }

    /// Whether some argument is known under no name before the call runs:
    /// a position, a `**mapping`, or a keyword given twice (findings 2 and
    /// 10 of the review of #288). Then every argument is unknown.
    pub fn opaque(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.arguments.iter().any(|(kind, _)| match kind {
            Kind::Keyword(name) => !seen.insert(name.as_str()),
            Kind::Position(_) | Kind::Mapping => true,
        })
    }

    /// The names of the keyword arguments not known under their names
    /// before the call runs: the dynamic ones; or, at an
    /// [`opaque`](Self::opaque) site, every one.
    pub fn unknown_keys(&self) -> Vec<String> {
        if !self.opaque() {
            return self.dynamic_keys();
        }
        let keys: BTreeSet<String> = self
            .arguments
            .iter()
            .filter_map(|(kind, _)| match kind {
                Kind::Keyword(name) => Some(name.clone()),
                Kind::Position(_) | Kind::Mapping => None,
            })
            .collect();
        keys.into_iter().collect()
    }

    /// The names of the keyword arguments whose value is not known before
    /// the call runs.
    pub fn dynamic_keys(&self) -> Vec<String> {
        self.arguments
            .iter()
            .filter_map(|(kind, argument)| match (kind, argument) {
                (Kind::Keyword(name), Argument::Dynamic(_)) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }
}

/// What an argument of a call site is (APP-001, #403): a keyword with its
/// name, a position with its 1-based index, or a `**mapping`. The extractor
/// records it from the call's syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// `name=value`.
    Keyword(String),
    /// A positional argument, from 1.
    Position(usize),
    /// `**mapping`.
    Mapping,
}

/// An argument's value.
#[derive(Debug, Clone, PartialEq)]
pub enum Argument {
    /// A literal: its value as the worker sends it.
    Literal(Value),
    /// Known only when the call runs: the expression's text, cut at
    /// [`MAX_DYNAMIC_SOURCE_CHARS`] characters.
    Dynamic(String),
}

impl Argument {
    fn to_json(&self) -> Value {
        match self {
            Self::Literal(value) => value.clone(),
            Self::Dynamic(text) => Value::String(format!("dynamic({text})")),
        }
    }
}

/// How often a site may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Context {
    Once,
    Conditional,
    InLoop,
}

impl Context {
    /// `once`, `conditional` or `in loop`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Conditional => "conditional",
            Self::InLoop => "in loop",
        }
    }
}

/// Why a script has no plan: each is a `script_error` before any call, but
/// [`PlanError::PrivateKey`], an `invalid_arguments`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The parser refused it, at this line and column.
    Syntax {
        line: usize,
        column: usize,
        message: String,
    },
    /// Its brackets and blocks nest deeper than [`MAX_NESTING`], or its
    /// syntax tree is deeper than [`MAX_DEPTH`].
    TooDeep,
    /// One statement chains more than [`MAX_CHAIN`] operators.
    TooLong,
    /// It has more than [`MAX_SITES`] call sites.
    TooManySites,
    /// It has more than [`MAX_NODES`] syntax nodes.
    TooLarge,
    /// It has more tokens than [`callgate_proto::MAX_TOKENS`] (#567). No
    /// script within [`callgate_proto::MAX_SCRIPT_BYTES`] gets here: such a
    /// script holds at most `MAX_SCRIPT_BYTES + MAX_SCRIPT_BYTES / 3 + 4`
    /// tokens. It stays so that [`PlanError::past`] answers every bound of
    /// the scan, whose token count still holds a server's stub section
    /// (the architect's ruling 8110750378 on #580, as amended by
    /// 8110955972).
    TooManyTokens,
    /// It is longer than [`callgate_proto::MAX_SCRIPT_BYTES`]: refused
    /// before any lexer runs (ruling 8110750378 on #580). The host refuses
    /// such a script first, with `limit_exceeded`, so a model sees this only
    /// if a caller skipped that.
    TooManyBytes,
    /// A literal argument of the call at this line and column has a dict
    /// with a key serde_json keeps for itself, `name` ([`private_name`]): no
    /// tool can be sent it, so the script does not run (#588). One in a dict
    /// that is not all literal is refused by the worker, when it runs.
    PrivateKey {
        name: &'static str,
        line: usize,
        column: usize,
    },
}

impl PlanError {
    /// The plan's refusal of a script past the pre-scan's bound `exceeded`:
    /// what the extractor answers, and what the host answers when a worker
    /// refused the script for it (#518).
    pub fn past(exceeded: Exceeded) -> PlanError {
        match exceeded {
            Exceeded::Nesting | Exceeded::Depth => PlanError::TooDeep,
            Exceeded::Operators | Exceeded::Postfix => PlanError::TooLong,
            Exceeded::Tokens => PlanError::TooManyTokens,
            Exceeded::Bytes => PlanError::TooManyBytes,
        }
    }
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax {
                line,
                column,
                message,
            } => write!(f, "line {line}, column {column}: {message}"),
            Self::TooDeep => write!(
                f,
                "it nests too deep: more than {MAX_NESTING} levels of brackets and blocks, \
                 or a syntax tree more than {MAX_DEPTH} levels deep"
            ),
            Self::TooLong => write!(
                f,
                "one of its statements chains more than {MAX_CHAIN} operators"
            ),
            Self::TooManySites => write!(f, "it has more than {MAX_SITES} tool calls"),
            Self::TooLarge => write!(f, "it has more than {MAX_NODES} syntax nodes"),
            Self::TooManyTokens => {
                write!(f, "it has more than {} tokens", callgate_proto::MAX_TOKENS)
            }
            Self::TooManyBytes => write!(
                f,
                "it is longer than {} bytes",
                callgate_proto::MAX_SCRIPT_BYTES
            ),
            Self::PrivateKey { name, line, column } => write!(
                f,
                "its tool call on line {line}, column {column} has an argument with the key \
                 `{name}`, which serde_json keeps for itself, so no tool can be sent it"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// The plan of `source`, a script that can call `tools`, or why it has
/// none; `Err` when the plan thread could not start, which says nothing of
/// the script (finding 2 of the second read of #580, and the architect's
/// ruling 8110750378 on it). A script longer than
/// [`callgate_proto::MAX_SCRIPT_BYTES`] is refused first, before any lexer
/// runs, whatever the caller checked: the plan thread's stack and memory
/// rest on that bound (the same ruling). Then it is scanned, an early exit,
/// and parsed, walked and dropped on a thread of its own with a
/// [`STACK_BYTES`] stack.
pub fn read(source: &str, tools: &Tools) -> Result<Result<Plan, PlanError>, Unstarted> {
    if let Err(refused) = callgate_proto::prescan::within_bytes(source)
        .map_err(PlanError::past)
        .and_then(|()| prescan_at(source, &Bounds::PLAN))
    {
        return Ok(Err(refused));
    }
    on_plan_thread(source, tools)
}

/// [`read`] for the tests, the fuzz targets and the examples: a plan
/// thread that cannot start panics here, where `serve` answers that the
/// script was not read.
pub fn extract(source: &str, tools: &Tools) -> Result<Plan, PlanError> {
    read(source, tools).unwrap_or_else(|unstarted| panic!("{unstarted}"))
}

/// A plan thread that could not start: the system refused its stack or
/// the thread. It says nothing of the script, which was not read, and the
/// same script may be read again (ruling 8110750378 on #580). Its text is
/// the system's error, which holds nothing of the script.
#[derive(Debug)]
pub struct Unstarted(std::io::Error);

impl std::fmt::Display for Unstarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the plan thread could not start: {}", self.0)
    }
}

impl std::error::Error for Unstarted {}

/// The extractor below its byte bound, for the tests: the scan at
/// `bounds`, then the plan thread, with no byte check. It reaches the
/// walk's own bounds, and the scan's, with texts the byte bound refuses
/// first since #580 (the architect's ruling 8110750378): a script within
/// 64 KiB holds neither 1,000,000 syntax nodes nor 100,000 tokens, and few
/// of the shapes that chain 10,000 operators. With the scan's bounds
/// raised it reaches the measured depth bound alone. A plan thread that
/// cannot start panics.
#[cfg(test)]
fn extract_within(source: &str, tools: &Tools, bounds: &Bounds) -> Result<Plan, PlanError> {
    prescan_at(source, bounds)?;
    on_plan_thread(source, tools).unwrap_or_else(|unstarted| panic!("{unstarted}"))
}

/// [`extract_here`] on the extractor's own thread, past the scan.
///
/// The tree never leaves this thread (condition 1 of the ruling on #567's
/// design note): the parse, the walk, the measure and every drop of the
/// tree, of a partial tree on a syntax error and of anything that owns a
/// subtree, happen on it, and its stack holds the most tokens a script
/// within the byte bound just checked can have. What crosses back is the
/// plan, or a [`PlanError`], which holds no tree; or [`Unstarted`], when
/// the thread could not start (its stack could not be mapped, say), which
/// is no answer about the script.
fn on_plan_thread(source: &str, tools: &Tools) -> Result<Result<Plan, PlanError>, Unstarted> {
    std::thread::scope(|scope| {
        let thread = std::thread::Builder::new()
            .name("callgate-plan".into())
            .stack_size(STACK_BYTES)
            .spawn_scoped(scope, || extract_here(source, tools))
            .map_err(Unstarted)?;
        Ok(thread.join().unwrap_or_else(|_| {
            Err(PlanError::Syntax {
                line: 1,
                column: 1,
                message: "the extractor stopped".into(),
            })
        }))
    })
}

/// [`prescan_at`] at the plan's own bounds, [`Bounds::PLAN`], as the tests
/// of `plan/depth_tests.rs` scan.
#[cfg(test)]
fn prescan(source: &str) -> Result<(), PlanError> {
    prescan_at(source, &Bounds::PLAN)
}

/// The bounds a token scan can check before anything is parsed: the type
/// check's scanner (`callgate_proto::prescan`, the one scanner of both; D3
/// of the architect's review of #251) at `bounds`. Past them the plan is
/// refused (fail closed). A cheap first refusal, not a guarantee: the
/// tree's depth is measured after the parse (#486).
fn prescan_at(source: &str, bounds: &Bounds) -> Result<(), PlanError> {
    callgate_proto::prescan::prescan(source, bounds).map_err(PlanError::past)
}

// The plan's bounds, as the scanner holds them, are this module's.
const _: () = assert!(
    Bounds::PLAN.nesting == MAX_NESTING
        && Bounds::PLAN.operators == MAX_CHAIN
        && Bounds::PLAN.postfix == MAX_CHAIN
        && Bounds::PLAN.depth == MAX_DEPTH
        && Bounds::PLAN.tokens == callgate_proto::MAX_TOKENS
        && Bounds::TYPE_CHECK.tokens == callgate_proto::MAX_TOKENS
);

/// [`extract`]'s work, on its own thread. The tree is measured before its
/// errors are read, and taken apart without recursion whatever the answer
/// (#486).
fn extract_here(source: &str, tools: &Tools) -> Result<Plan, PlanError> {
    let parsed = ruff_python_parser::parse_unchecked_source(source, PySourceType::Python);
    if callgate_proto::tree::measure(parsed.syntax()).depth > MAX_DEPTH {
        callgate_proto::tree::teardown(parsed.into_syntax());
        return Err(PlanError::TooDeep);
    }
    let answer = match parsed.errors().first() {
        Some(error) => {
            let (line, column) = Lines::new(source).at(error.location.start().to_usize());
            Err(PlanError::Syntax {
                line,
                column,
                message: error.error.to_string(),
            })
        }
        None => walk(source, tools, parsed.syntax()),
    };
    callgate_proto::tree::teardown(parsed.into_syntax());
    answer
}

/// The plan of `module`, the tree of `source`, within [`MAX_DEPTH`].
fn walk(source: &str, tools: &Tools, module: &ast::ModModule) -> Result<Plan, PlanError> {
    let mut walker = Walker::new(source, tools, &module.body);
    walker.stmts(&module.body, Context::Once)?;
    Ok(walker.plan)
}

/// What a name refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ref {
    /// The `tools` module.
    Tools,
    /// A server's module.
    Server(String),
    /// A server's tool: `(server, tool)`.
    Tool(String, String),
}

/// The names the worker binds before the script runs, and those its
/// imports bind, wherever they are: each with everything it may refer to.
/// A name bound again keeps what it was bound to before, so a call through
/// it is a site of each tool it may be (finding 11 of the review of #288).
fn names(body: &[Stmt], tools: &Tools) -> HashMap<String, Vec<Ref>> {
    let mut names: HashMap<String, Vec<Ref>> = HashMap::new();
    let mut bind = |name: &str, target: Ref| {
        let refs = names.entry(name.to_owned()).or_default();
        if !refs.contains(&target) {
            refs.push(target);
        }
    };
    for server in tools.keys() {
        bind(server, Ref::Server(server.clone()));
    }
    bind("tools", Ref::Tools);
    let mut stack: Vec<&[Stmt]> = vec![body];
    while let Some(body) = stack.pop() {
        for stmt in body {
            match stmt {
                Stmt::Import(import) => {
                    for alias in &import.names {
                        let full = alias.name.as_str();
                        let target = match full.split_once('.') {
                            None if full == "tools" => Some(Ref::Tools),
                            None if tools.contains_key(full) => Some(Ref::Server(full.into())),
                            Some(("tools", server)) if tools.contains_key(server) => {
                                Some(Ref::Server(server.into()))
                            }
                            _ => None,
                        };
                        match (&alias.asname, target) {
                            (Some(asname), Some(target)) => bind(asname.as_str(), target),
                            // `import tools.shop` binds `tools`.
                            (None, Some(_)) => {
                                let first = full.split('.').next().unwrap_or(full);
                                let bound = if first == "tools" {
                                    Ref::Tools
                                } else {
                                    Ref::Server(first.to_owned())
                                };
                                bind(first, bound);
                            }
                            _ => {}
                        }
                    }
                }
                Stmt::ImportFrom(from) if from.level == 0 => {
                    let module = from.module.as_ref().map(|m| m.as_str()).unwrap_or("");
                    for alias in &from.names {
                        let name = alias.name.as_str();
                        let target = match module.split_once('.') {
                            None if module == "tools" && tools.contains_key(name) => {
                                Some(Ref::Server(name.into()))
                            }
                            None if tools.get(module).is_some_and(|t| t.contains(name)) => {
                                Some(Ref::Tool(module.into(), name.into()))
                            }
                            Some(("tools", server))
                                if tools.get(server).is_some_and(|t| t.contains(name)) =>
                            {
                                Some(Ref::Tool(server.into(), name.into()))
                            }
                            _ => None,
                        };
                        if let Some(target) = target {
                            let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                            bind(bound.as_str(), target);
                        }
                    }
                }
                Stmt::FunctionDef(def) => stack.push(&def.body),
                Stmt::ClassDef(class) => stack.push(&class.body),
                Stmt::For(stmt) => {
                    stack.push(&stmt.body);
                    stack.push(&stmt.orelse);
                }
                Stmt::While(stmt) => {
                    stack.push(&stmt.body);
                    stack.push(&stmt.orelse);
                }
                Stmt::If(stmt) => {
                    stack.push(&stmt.body);
                    for clause in &stmt.elif_else_clauses {
                        stack.push(&clause.body);
                    }
                }
                Stmt::With(stmt) => stack.push(&stmt.body),
                Stmt::Try(stmt) => {
                    stack.push(&stmt.body);
                    for ExceptHandler::ExceptHandler(handler) in &stmt.handlers {
                        stack.push(&handler.body);
                    }
                    stack.push(&stmt.orelse);
                    stack.push(&stmt.finalbody);
                }
                Stmt::Match(stmt) => {
                    for case in &stmt.cases {
                        stack.push(&case.body);
                    }
                }
                _ => {}
            }
        }
    }
    names
}

/// 1-based lines and columns of byte offsets in a source.
struct Lines<'s> {
    source: &'s str,
    starts: Vec<usize>,
}

impl<'s> Lines<'s> {
    /// Lines end at `\r\n`, a lone `\r` or `\n`, by the one rule the type
    /// check counts lines with too (D-5 of the delta read of #251).
    fn new(source: &'s str) -> Self {
        Self {
            source,
            starts: callgate_proto::python::line_starts(source),
        }
    }

    /// The line and column of byte `offset`.
    fn at(&self, offset: usize) -> (usize, usize) {
        let offset = offset.min(self.source.len());
        let line = self.starts.partition_point(|&start| start <= offset).max(1);
        let start = self.starts[line - 1];
        let column = self
            .source
            .get(start..offset)
            .map_or(1, |text| text.chars().count() + 1);
        (line, column)
    }
}

struct Walker<'a> {
    source: &'a str,
    lines: Lines<'a>,
    tools: &'a Tools,
    names: HashMap<String, Vec<Ref>>,
    plan: Plan,
    nodes: usize,
    /// How deep in the tree the walk is: the statements and expressions
    /// around the one it walks.
    depth: usize,
    /// The steps the resolution of names took, for the tests: one a node
    /// of a run of attributes, each time it was read.
    #[cfg(test)]
    resolve_steps: std::cell::Cell<usize>,
}

impl<'a> Walker<'a> {
    /// A walk of `body`, a script's statements, that can call `tools`.
    fn new(source: &'a str, tools: &'a Tools, body: &[Stmt]) -> Walker<'a> {
        Walker {
            source,
            lines: Lines::new(source),
            tools,
            names: names(body, tools),
            plan: Plan {
                sites: Vec::new(),
                unresolved: 0,
            },
            nodes: 0,
            depth: 0,
            #[cfg(test)]
            resolve_steps: std::cell::Cell::new(0),
        }
    }

    /// Counts one syntax node against [`MAX_NODES`].
    fn node(&mut self) -> Result<(), PlanError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(PlanError::TooLarge);
        }
        Ok(())
    }

    /// One level deeper, `levels` deep, within [`MAX_DEPTH`]: a tree the
    /// scan let through deeper than that is refused here, before the walk
    /// goes down it (D-1 of the delta read of #251).
    fn deeper(&mut self, levels: usize) -> Result<(), PlanError> {
        self.depth += levels;
        if self.depth > MAX_DEPTH {
            return Err(PlanError::TooDeep);
        }
        Ok(())
    }

    fn stmts(&mut self, body: &[Stmt], context: Context) -> Result<(), PlanError> {
        for stmt in body {
            self.stmt(stmt, context)?;
        }
        Ok(())
    }

    fn stmt(&mut self, stmt: &Stmt, context: Context) -> Result<(), PlanError> {
        self.node()?;
        self.deeper(1)?;
        let walked = self.stmt_here(stmt, context);
        self.depth -= 1;
        walked
    }

    fn stmt_here(&mut self, stmt: &Stmt, context: Context) -> Result<(), PlanError> {
        let loop_ = context.max(Context::InLoop);
        let maybe = context.max(Context::Conditional);
        match stmt {
            Stmt::FunctionDef(def) => {
                for decorator in &def.decorator_list {
                    self.expr(&decorator.expression, context)?;
                }
                self.parameters(&def.parameters, context)?;
                if let Some(returns) = &def.returns {
                    self.expr(returns, context)?;
                }
                // A function's body runs as often as it is called.
                self.stmts(&def.body, loop_)
            }
            Stmt::ClassDef(class) => {
                for decorator in &class.decorator_list {
                    self.expr(&decorator.expression, context)?;
                }
                if let Some(arguments) = &class.arguments {
                    self.arguments(arguments, context)?;
                }
                self.stmts(&class.body, context)
            }
            Stmt::Return(stmt) => self.option(stmt.value.as_deref(), context),
            Stmt::Delete(stmt) => self.exprs(&stmt.targets, context),
            Stmt::Assign(stmt) => {
                self.exprs(&stmt.targets, context)?;
                self.expr(&stmt.value, context)
            }
            Stmt::AugAssign(stmt) => {
                self.expr(&stmt.target, context)?;
                self.expr(&stmt.value, context)
            }
            Stmt::AnnAssign(stmt) => {
                self.expr(&stmt.target, context)?;
                self.expr(&stmt.annotation, context)?;
                self.option(stmt.value.as_deref(), context)
            }
            Stmt::TypeAlias(stmt) => self.expr(&stmt.value, context),
            Stmt::For(stmt) => {
                self.expr(&stmt.target, context)?;
                self.expr(&stmt.iter, context)?;
                self.stmts(&stmt.body, loop_)?;
                self.stmts(&stmt.orelse, maybe)
            }
            Stmt::While(stmt) => {
                self.expr(&stmt.test, loop_)?;
                self.stmts(&stmt.body, loop_)?;
                self.stmts(&stmt.orelse, maybe)
            }
            Stmt::If(stmt) => {
                self.expr(&stmt.test, context)?;
                self.stmts(&stmt.body, maybe)?;
                for ElifElseClause { test, body, .. } in &stmt.elif_else_clauses {
                    self.option(test.as_ref(), maybe)?;
                    self.stmts(body, maybe)?;
                }
                Ok(())
            }
            Stmt::With(stmt) => {
                for item in &stmt.items {
                    self.expr(&item.context_expr, context)?;
                    self.option(item.optional_vars.as_deref(), context)?;
                }
                self.stmts(&stmt.body, context)
            }
            Stmt::Match(stmt) => {
                self.expr(&stmt.subject, context)?;
                for case in &stmt.cases {
                    self.option(case.guard.as_deref(), maybe)?;
                    self.stmts(&case.body, maybe)?;
                }
                Ok(())
            }
            Stmt::Raise(stmt) => {
                self.option(stmt.exc.as_deref(), context)?;
                self.option(stmt.cause.as_deref(), context)
            }
            Stmt::Try(stmt) => {
                self.stmts(&stmt.body, maybe)?;
                for ExceptHandler::ExceptHandler(handler) in &stmt.handlers {
                    self.option(handler.type_.as_deref(), maybe)?;
                    self.stmts(&handler.body, maybe)?;
                }
                self.stmts(&stmt.orelse, maybe)?;
                self.stmts(&stmt.finalbody, maybe)
            }
            Stmt::Assert(stmt) => {
                self.expr(&stmt.test, context)?;
                self.option(stmt.msg.as_deref(), maybe)
            }
            Stmt::Expr(stmt) => self.expr(&stmt.value, context),
            Stmt::Import(_)
            | Stmt::ImportFrom(_)
            | Stmt::Global(_)
            | Stmt::Nonlocal(_)
            | Stmt::Pass(_)
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::IpyEscapeCommand(_) => Ok(()),
        }
    }

    fn option(&mut self, expr: Option<&Expr>, context: Context) -> Result<(), PlanError> {
        match expr {
            Some(expr) => self.expr(expr, context),
            None => Ok(()),
        }
    }

    fn exprs<'e>(
        &mut self,
        exprs: impl IntoIterator<Item = &'e Expr>,
        context: Context,
    ) -> Result<(), PlanError> {
        for expr in exprs {
            self.expr(expr, context)?;
        }
        Ok(())
    }

    fn parameters(
        &mut self,
        parameters: &ast::Parameters,
        context: Context,
    ) -> Result<(), PlanError> {
        for parameter in parameters.iter_non_variadic_params() {
            self.option(parameter.default.as_deref(), context)?;
            self.option(parameter.parameter.annotation.as_deref(), context)?;
        }
        Ok(())
    }

    fn arguments(&mut self, arguments: &ast::Arguments, context: Context) -> Result<(), PlanError> {
        self.exprs(&arguments.args, context)?;
        for keyword in &arguments.keywords {
            self.expr(&keyword.value, context)?;
        }
        Ok(())
    }

    fn comprehension(
        &mut self,
        generators: &[ast::Comprehension],
        context: Context,
    ) -> Result<(), PlanError> {
        let loop_ = context.max(Context::InLoop);
        for (index, generator) in generators.iter().enumerate() {
            // The first iterable is evaluated once, where the comprehension
            // is; everything else, once per item.
            self.expr(&generator.iter, if index == 0 { context } else { loop_ })?;
            self.expr(&generator.target, loop_)?;
            self.exprs(&generator.ifs, loop_)?;
        }
        Ok(())
    }

    /// What `expr` may refer to, of the `tools` module, a server's module
    /// and a tool: empty when it names none of them.
    fn resolve(&self, expr: &Expr) -> Vec<Ref> {
        let (names, base) = self.run_of(expr);
        let (resolved, refs) = self.resolved(base, &names);
        if resolved == names.len() + 1 {
            refs
        } else {
            Vec::new()
        }
    }

    /// The run of attributes `expr` is (`a.b.c`): their names, from the
    /// outermost in, and the expression under them, read without
    /// recursion.
    fn run_of<'e>(&self, expr: &'e Expr) -> (Vec<&'e str>, &'e Expr) {
        let mut names = Vec::new();
        let mut base = expr;
        while let Expr::Attribute(attribute) = base {
            #[cfg(test)]
            self.resolve_steps.set(self.resolve_steps.get() + 1);
            names.push(attribute.attr.as_str());
            base = &attribute.value;
        }
        (names, base)
    }

    /// How many of a run's prefixes refer to something, counted from its
    /// base up (`0` when its base is no name that does), and what the
    /// outermost of them refers to. Each prefix is resolved once, from the
    /// one under it, so a run is read once whatever its length.
    fn resolved(&self, base: &Expr, names: &[&str]) -> (usize, Vec<Ref>) {
        let Expr::Name(name) = base else {
            return (0, Vec::new());
        };
        let mut refs = self
            .names
            .get(name.id.as_str())
            .cloned()
            .unwrap_or_default();
        if refs.is_empty() {
            return (0, refs);
        }
        let mut resolved = 1;
        for attr in names.iter().rev() {
            #[cfg(test)]
            self.resolve_steps.set(self.resolve_steps.get() + 1);
            let mut found = Vec::new();
            for base in &refs {
                let next = match base {
                    Ref::Tools if self.tools.contains_key(*attr) => Ref::Server((*attr).to_owned()),
                    Ref::Server(server)
                        if self
                            .tools
                            .get(server)
                            .is_some_and(|tools| tools.contains(*attr)) =>
                    {
                        Ref::Tool(server.clone(), (*attr).to_owned())
                    }
                    _ => continue,
                };
                if !found.contains(&next) {
                    found.push(next);
                }
            }
            if found.is_empty() {
                break;
            }
            refs = found;
            resolved += 1;
        }
        (resolved, refs)
    }

    /// A name or a run of attributes (`a.b.c`): the outermost of its
    /// prefixes that refers to a tool or a tool module is a reference that
    /// cannot be followed, counted once, and nothing under it is walked;
    /// with none, its base is walked, its depth counted (`eval` and `exec`
    /// by name).
    fn run(&mut self, expr: &Expr, context: Context) -> Result<(), PlanError> {
        let (names, base) = self.run_of(expr);
        // The run is as deep as its names: past the bound it is refused, as
        // any deeper tree is, though it is read without recursion.
        if self.depth + names.len() > MAX_DEPTH {
            return Err(PlanError::TooDeep);
        }
        let (resolved, _) = self.resolved(base, &names);
        // The prefixes the walk passes before it stops, `expr` counted by
        // the caller.
        let passed = (names.len() + 1).saturating_sub(resolved.max(1));
        for _ in 0..passed {
            self.node()?;
        }
        if resolved > 0 {
            self.plan.unresolved += 1;
            return Ok(());
        }
        // Monty runs `eval` and `exec`, so a tool call in their text is
        // one the analysis cannot name. Each use of either name, called or
        // not, is one unresolved reference; where an alias of it goes is
        // not followed (finding 5 of the review of #288, and the
        // architect's answer of 13 Dec).
        if let Expr::Name(name) = base {
            if matches!(name.id.as_str(), "eval" | "exec") {
                self.plan.unresolved += 1;
            }
            return Ok(());
        }
        self.deeper(names.len())?;
        let walked = self.expr_here(base, context);
        self.depth -= names.len();
        walked
    }

    fn expr(&mut self, expr: &Expr, context: Context) -> Result<(), PlanError> {
        self.node()?;
        self.deeper(1)?;
        let walked = self.expr_here(expr, context);
        self.depth -= 1;
        walked
    }

    fn expr_here(&mut self, expr: &Expr, context: Context) -> Result<(), PlanError> {
        let maybe = context.max(Context::Conditional);
        let loop_ = context.max(Context::InLoop);
        match expr {
            Expr::Call(call) => {
                let refs = self.resolve(&call.func);
                if refs.is_empty() {
                    self.expr(&call.func, context)?;
                }
                // A site of each tool the callee may be.
                for target in refs {
                    match target {
                        Ref::Tool(server, tool) => self.site(call, server, tool, context)?,
                        Ref::Tools | Ref::Server(_) => self.plan.unresolved += 1,
                    }
                }
                self.arguments(&call.arguments, context)
            }
            // A reference to a tool or a tool module that is not a call's
            // callee cannot be followed; it is not walked into, so each
            // counts once.
            Expr::Name(_) | Expr::Attribute(_) => self.run(expr, context),
            Expr::BoolOp(bool_op) => {
                let _: &BoolOp = &bool_op.op;
                for (index, value) in bool_op.values.iter().enumerate() {
                    self.expr(value, if index == 0 { context } else { maybe })?;
                }
                Ok(())
            }
            Expr::Named(named) => {
                self.expr(&named.target, context)?;
                self.expr(&named.value, context)
            }
            Expr::BinOp(bin_op) => {
                self.expr(&bin_op.left, context)?;
                self.expr(&bin_op.right, context)
            }
            Expr::UnaryOp(unary) => self.expr(&unary.operand, context),
            Expr::Lambda(lambda) => {
                if let Some(parameters) = &lambda.parameters {
                    self.parameters(parameters, context)?;
                }
                self.expr(&lambda.body, loop_)
            }
            Expr::If(if_exp) => {
                self.expr(&if_exp.test, context)?;
                self.expr(&if_exp.body, maybe)?;
                self.expr(&if_exp.orelse, maybe)
            }
            Expr::Dict(dict) => {
                for item in dict.iter() {
                    self.option(item.key.as_ref(), context)?;
                    self.expr(&item.value, context)?;
                }
                Ok(())
            }
            Expr::Set(set) => self.exprs(set.iter(), context),
            Expr::List(list) => self.exprs(list.iter(), context),
            Expr::Tuple(tuple) => self.exprs(tuple.iter(), context),
            Expr::ListComp(comp) => {
                self.comprehension(&comp.generators, context)?;
                self.expr(&comp.elt, loop_)
            }
            Expr::SetComp(comp) => {
                self.comprehension(&comp.generators, context)?;
                self.expr(&comp.elt, loop_)
            }
            Expr::DictComp(comp) => {
                self.comprehension(&comp.generators, context)?;
                self.option(comp.key.as_deref(), loop_)?;
                self.expr(&comp.value, loop_)
            }
            Expr::Generator(generator) => {
                self.comprehension(&generator.generators, context)?;
                self.expr(&generator.elt, loop_)
            }
            Expr::Await(await_) => self.expr(&await_.value, context),
            Expr::Yield(yield_) => self.option(yield_.value.as_deref(), context),
            Expr::YieldFrom(yield_from) => self.expr(&yield_from.value, context),
            Expr::Compare(compare) => self.exprs(compare.operands.iter(), context),
            Expr::FString(fstring) => {
                for part in fstring.value.iter() {
                    if let ast::FStringPartRef::FString(fstring) = part {
                        self.interpolations(&fstring.elements, context)?;
                    }
                }
                Ok(())
            }
            Expr::TString(tstring) => {
                for part in tstring.value.iter() {
                    self.interpolations(&part.elements, context)?;
                }
                Ok(())
            }
            Expr::Subscript(subscript) => {
                self.expr(&subscript.value, context)?;
                self.expr(&subscript.slice, context)
            }
            Expr::Starred(starred) => self.expr(&starred.value, context),
            Expr::Slice(slice) => {
                self.option(slice.lower.as_deref(), context)?;
                self.option(slice.upper.as_deref(), context)?;
                self.option(slice.step.as_deref(), context)
            }
            Expr::StringLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::NumberLiteral(_)
            | Expr::BooleanLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::EllipsisLiteral(_)
            | Expr::IpyEscapeCommand(_) => Ok(()),
        }
    }

    fn interpolations(
        &mut self,
        elements: &ast::InterpolatedStringElements,
        context: Context,
    ) -> Result<(), PlanError> {
        for element in elements.iter() {
            if let InterpolatedStringElement::Interpolation(interpolation) = element {
                self.expr(&interpolation.expression, context)?;
                if let Some(spec) = &interpolation.format_spec {
                    self.interpolations(&spec.elements, context)?;
                }
            }
        }
        Ok(())
    }

    /// A call of `server`'s `tool`.
    fn site(
        &mut self,
        call: &ast::ExprCall,
        server: String,
        tool: String,
        context: Context,
    ) -> Result<(), PlanError> {
        if self.plan.sites.len() >= MAX_SITES {
            return Err(PlanError::TooManySites);
        }
        let mut arguments = Vec::new();
        let mut literal = true;
        for (index, argument) in call.arguments.args.iter().enumerate() {
            literal = false;
            arguments.push((Kind::Position(index + 1), self.argument(argument)));
        }
        for keyword in &call.arguments.keywords {
            let value = self.argument(&keyword.value);
            match &keyword.arg {
                Some(name) => {
                    // A keyword given twice is refused when the script runs;
                    // its arguments are not known (finding 10 of the review
                    // of #288).
                    let repeated = arguments.iter().any(
                        |(kind, _)| matches!(kind, Kind::Keyword(had) if had == name.as_str()),
                    );
                    literal &= !repeated && matches!(value, Argument::Literal(_));
                    arguments.push((Kind::Keyword(name.as_str().to_owned()), value));
                }
                None => {
                    literal = false;
                    arguments.push((Kind::Mapping, value));
                }
            }
        }
        let (line, column) = self.lines.at(call.start().to_usize());
        let private = arguments.iter().find_map(|(_, argument)| match argument {
            Argument::Literal(value) => value_private_key(value),
            _ => None,
        });
        if let Some(name) = private {
            return Err(PlanError::PrivateKey { name, line, column });
        }
        self.plan.sites.push(Site {
            tool: format!("{server}.{tool}"),
            arguments,
            literal,
            line,
            column,
            context,
        });
        Ok(())
    }

    /// An argument's value: a literal, or the expression's text. A literal
    /// is read no deeper than the walk may go from here.
    fn argument(&self, expr: &Expr) -> Argument {
        match literal(expr, MAX_DEPTH.saturating_sub(self.depth)) {
            Some(value) => Argument::Literal(value),
            None => Argument::Dynamic(self.text(expr.range())),
        }
    }

    /// The source text of `range`, cut at [`MAX_DYNAMIC_SOURCE_CHARS`]
    /// characters: not redacted yet, so not cut to what is shown. A cut
    /// text ends with [`CUT_MARK`] ([`cut_text`]).
    fn text(&self, range: TextRange) -> String {
        let text = self
            .source
            .get(range.start().to_usize()..range.end().to_usize())
            .unwrap_or("");
        let mut chars = text.chars();
        let mut shown: String = chars.by_ref().take(MAX_DYNAMIC_SOURCE_CHARS).collect();
        if chars.next().is_some() {
            shown.push(CUT_MARK);
        }
        shown
    }
}

/// What ends an expression's text that [`MAX_DYNAMIC_SOURCE_CHARS`] cut:
/// `…`, which no expression's own text ends with (it is no Python token
/// outside a string, and a string ends with its quote).
pub const CUT_MARK: char = '…';

/// `text`, a dynamic argument's expression, without its [`CUT_MARK`] when
/// the extractor cut it, else `None`. It was cut before anything was
/// redacted, so whoever shows it drops the start of a secret at its end
/// (R2 of the re-check of #288).
pub fn cut_text(text: &str) -> Option<&str> {
    text.strip_suffix(CUT_MARK)
}

/// `expr` as the JSON value the worker sends for it, when it is a literal:
/// a string (an f-string with no placeholder too), an integer that fits 64
/// bits, a finite float, `True`, `False`, `None`, or a list, tuple or dict
/// of those with string keys. Anything else is known only when it runs,
/// and so is a literal nested deeper than `depth`.
fn literal(expr: &Expr, depth: usize) -> Option<Value> {
    let depth = depth.checked_sub(1)?;
    let literal = |expr: &Expr| literal(expr, depth);
    match expr {
        Expr::StringLiteral(string) => Some(Value::String(string.value.to_str().to_owned())),
        Expr::FString(fstring) => {
            let mut text = String::new();
            for part in fstring.value.iter() {
                match part {
                    ast::FStringPartRef::Literal(literal) => text.push_str(&literal.value),
                    ast::FStringPartRef::FString(fstring) => {
                        for element in fstring.elements.iter() {
                            match element {
                                InterpolatedStringElement::Literal(literal) => {
                                    text.push_str(&literal.value);
                                }
                                InterpolatedStringElement::Interpolation(_) => return None,
                            }
                        }
                    }
                }
            }
            Some(Value::String(text))
        }
        Expr::NumberLiteral(number) => number_value(&number.value, false),
        Expr::UnaryOp(unary) if unary.op == UnaryOp::USub => match unary.operand.as_ref() {
            Expr::NumberLiteral(number) => number_value(&number.value, true),
            _ => None,
        },
        Expr::BooleanLiteral(boolean) => Some(Value::Bool(boolean.value)),
        Expr::NoneLiteral(_) => Some(Value::Null),
        Expr::List(list) => list
            .iter()
            .map(literal)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Expr::Tuple(tuple) => tuple
            .iter()
            .map(literal)
            .collect::<Option<Vec<_>>>()
            .map(Value::Array),
        Expr::Dict(dict) => {
            let mut map = Map::new();
            for item in dict.iter() {
                let Some(Expr::StringLiteral(key)) = &item.key else {
                    return None;
                };
                map.insert(key.value.to_str().to_owned(), literal(&item.value)?);
            }
            Some(Value::Object(map))
        }
        _ => None,
    }
}

/// The key serde_json keeps for itself ([`private_name`]) that an object in
/// `value`, a literal of at most [`MAX_DEPTH`] levels, has. `value` was
/// built here from the script's own syntax, not parsed as JSON, so the key
/// is still a key in it.
fn value_private_key(value: &Value) -> Option<&'static str> {
    match value {
        Value::Array(items) => items.iter().find_map(value_private_key),
        Value::Object(map) => map
            .iter()
            .find_map(|(key, value)| private_name(key).or_else(|| value_private_key(value))),
        _ => None,
    }
}

fn number_value(number: &Number, negative: bool) -> Option<Value> {
    match number {
        Number::Int(int) => {
            let value = int.as_i64()?;
            let value = if negative {
                value.checked_neg()?
            } else {
                value
            };
            Some(Value::from(value))
        }
        Number::Float(float) => {
            let value = if negative { -float } else { *float };
            serde_json::Number::from_f64(value).map(Value::Number)
        }
        Number::Complex { .. } => None,
    }
}

#[cfg(test)]
mod depth_tests;

#[cfg(test)]
mod token_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shop() -> Tools {
        let mut tools = Tools::new();
        tools.insert(
            "shop".into(),
            ["refund", "email_customer", "list_orders", "get_order"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
        );
        tools
    }

    fn plan(code: &str) -> Plan {
        extract(code, &shop()).unwrap_or_else(|error| panic!("{error}: {code}"))
    }

    fn site(plan: &Plan, line: usize) -> &Site {
        plan.sites
            .iter()
            .find(|site| site.line == line)
            .unwrap_or_else(|| panic!("no site on line {line}: {plan:?}"))
    }

    /// Ruling 2 of the testability review of #213: every row of the
    /// context table, and literal and dynamic arguments.
    #[test]
    fn app_001_each_site_has_its_literals_dynamics_and_context() {
        let code = "n = 7\n\
                    order = 'o-' + str(n)\n\
                    shop.refund(order=order, amount=5)\n\
                    shop.refund(order=f'o-{n}', amount=5)\n\
                    shop.refund(order=f'o-7', amount=-5)\n\
                    for i in range(2):\n\
                    \x20   shop.email_customer(to='a', body='loop')\n\
                    if n > 3:\n\
                    \x20   shop.email_customer(to='b', body='if')\n\
                    try:\n\
                    \x20   shop.email_customer(to='c', body='try')\n\
                    except RuntimeError:\n\
                    \x20   pass\n\
                    def later():\n\
                    \x20   return shop.email_customer(to='d', body='def')\n\
                    x = n > 3 and shop.email_customer(to='e', body='and')\n\
                    y = shop.email_customer(to='f', body='ternary') if n else None\n\
                    z = [shop.email_customer(to='g', body='comp') for _ in range(1)]\n\
                    for j in range(1):\n\
                    \x20   if n:\n\
                    \x20       shop.email_customer(to='h', body='if in for')\n\
                    w = lambda: shop.email_customer(to='i', body='lambda')\n\
                    while n:\n\
                    \x20   shop.email_customer(to='j', body='while')\n\
                    match n:\n\
                    \x20   case 7:\n\
                    \x20       shop.email_customer(to='k', body='match')\n";
        let plan = plan(code);
        assert_eq!(plan.sites.len(), 14);
        let expect = [
            (3, "once"),
            (7, "in loop"),
            (9, "conditional"),
            (11, "conditional"),
            (15, "in loop"),
            (16, "conditional"),
            (17, "conditional"),
            (18, "in loop"),
            (21, "in loop"),
            (22, "in loop"),
            (24, "in loop"),
            (27, "conditional"),
        ];
        for (line, context) in expect {
            assert_eq!(site(&plan, line).context.as_str(), context, "line {line}");
        }
        assert_eq!(
            site(&plan, 3).keywords_json(),
            json!({"order": "dynamic(order)", "amount": 5})
        );
        assert!(!site(&plan, 3).literal);
        assert_eq!(
            site(&plan, 4).keywords_json(),
            json!({"order": "dynamic(f'o-{n}')", "amount": 5})
        );
        assert_eq!(
            site(&plan, 5).keywords_json(),
            json!({"order": "o-7", "amount": -5})
        );
        assert!(site(&plan, 5).literal);
        assert_eq!((site(&plan, 5).line, site(&plan, 5).column), (5, 1));
    }

    /// Criterion 3: every name the worker binds, and imports of them.
    #[test]
    fn app_001_sites_are_found_under_every_bound_name() {
        let plan = plan(
            "shop.refund(order='o-1', amount=1)\n\
             tools.shop.refund(order='o-2', amount=2)\n\
             import shop as s\n\
             s.refund(order='o-3', amount=3)\n\
             import tools as t\n\
             t.shop.email_customer(to='a', body='x')\n\
             from tools import shop as s2\n\
             s2.list_orders()\n\
             from shop import get_order as g\n\
             g(order='o-9')\n\
             shop.not_a_tool()\n\
             other.refund()\n",
        );
        let found: Vec<(usize, &str)> = plan
            .sites
            .iter()
            .map(|site| (site.line, site.tool.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                (1, "shop.refund"),
                (2, "shop.refund"),
                (4, "shop.refund"),
                (6, "shop.email_customer"),
                (8, "shop.list_orders"),
                (10, "shop.get_order"),
            ]
        );
        // `shop.not_a_tool` names no tool, but an attribute of a tool
        // module may reach one (`shop.__dict__`): it is not followed, and
        // counts. `other` is no tool module.
        assert_eq!(plan.unresolved, 1, "{plan:?}");
    }

    /// Ruling 3 of the testability review: a reference that is not a call's
    /// callee is counted, once, and is no site.
    #[test]
    fn app_001_unresolved_references_are_counted() {
        let plan = plan(
            "f = shop.refund\n\
             f(order='o-1', amount=5)\n\
             g = getattr(shop, 'refund')\n\
             m = tools\n\
             shop.refund.__doc__\n\
             shop.email_customer(to='a', body='b')\n",
        );
        assert_eq!(plan.sites.len(), 1);
        assert_eq!(plan.unresolved, 4, "{plan:?}");
    }

    /// Positional arguments and `**` make a site's arguments unknown. Each
    /// is kept by its kind, apart from the keywords (#403).
    #[test]
    fn app_001_positional_and_spread_arguments_are_not_literal() {
        let plan =
            plan("shop.refund('o-1', amount=5)\nshop.refund(**{'order': 'o-1'})\nshop.refund()\n");
        assert!(!plan.sites[0].literal);
        assert_eq!(plan.sites[0].positional(), [(json!("o-1"), false)]);
        assert_eq!(plan.sites[0].keywords_json(), json!({"amount": 5}));
        assert!(plan.sites[0].opaque());
        assert!(!plan.sites[1].literal);
        assert_eq!(plan.sites[1].mappings(), [(json!({"order": "o-1"}), false)]);
        assert_eq!(plan.sites[1].keywords_json(), json!({}));
        assert!(plan.sites[1].opaque());
        assert!(plan.sites[2].literal, "no arguments are all literal");
        assert!(!plan.sites[2].opaque());
    }

    /// Literals as the worker sends them; anything else is dynamic.
    #[test]
    fn app_001_literals_are_json_and_the_rest_is_dynamic() {
        let plan = plan(
            "shop.refund(a='x' 'y', b=1.5, c=True, d=None, e=[1, (2, 3)], f={'k': [False]}, \
             g=b'x', h={1, 2}, i=10**3, j=99999999999999999999, k={1: 2})\n",
        );
        assert_eq!(
            plan.sites[0].keywords_json(),
            json!({"a": "xy", "b": 1.5, "c": true, "d": null, "e": [1, [2, 3]],
                   "f": {"k": [false]}, "g": "dynamic(b'x')", "h": "dynamic({1, 2})",
                   "i": "dynamic(10**3)", "j": "dynamic(99999999999999999999)",
                   "k": "dynamic({1: 2})"})
        );
    }

    /// A long dynamic expression is cut. The extractor keeps up to
    /// [`MAX_DYNAMIC_SOURCE_CHARS`]: the request cuts it to
    /// [`MAX_DYNAMIC_CHARS`] once it is redacted (finding 3 of the review of
    /// #288; the request's cut is tested in `callgate`'s approvals).
    #[test]
    fn app_001_a_dynamic_argument_is_cut() {
        let long = format!("x + {}", "1 + ".repeat(300));
        let plan = plan(&format!("shop.refund(order={long}1)\n"));
        let shown = plan.sites[0].keywords_json()["order"]
            .as_str()
            .expect("text")
            .to_owned();
        assert!(shown.ends_with("…)"), "{shown}");
        assert!(shown.chars().count() <= MAX_DYNAMIC_SOURCE_CHARS + "dynamic(…)".len());
        assert!(shown.chars().count() > MAX_DYNAMIC_CHARS + "dynamic(…)".len());
    }

    /// Ruling 8: the parser's refusals and every bound are errors.
    #[test]
    fn app_001_bounds_and_refusals_are_errors() {
        let tools = shop();
        assert!(matches!(
            extract("shop.refund(order='o-1'\nprint(\n", &tools),
            Err(PlanError::Syntax { .. })
        ));
        let deep = format!("x = {}1{}\n", "(".repeat(201), ")".repeat(201));
        assert_eq!(extract(&deep, &tools), Err(PlanError::TooDeep));
        let fits = format!("x = {}1{}\n", "(".repeat(200), ")".repeat(200));
        assert!(extract(&fits, &tools).is_ok());
        let mut blocks = String::new();
        for depth in 0..201 {
            blocks.push_str(&" ".repeat(depth));
            blocks.push_str("if x:\n");
        }
        blocks.push_str(&" ".repeat(201));
        blocks.push_str("pass\n");
        assert_eq!(extract(&blocks, &tools), Err(PlanError::TooDeep));
        // 10,000 sites of `shop.get_order` are past the byte bound (#580),
        // which refuses them first; below it, the walk's own count.
        let many: String = (0..=MAX_SITES)
            .map(|i| format!("shop.get_order(order='o-{i}')\n"))
            .collect();
        assert_eq!(extract(&many, &tools), Err(PlanError::TooManyBytes));
        assert_eq!(
            extract_within(&many, &tools, &Bounds::PLAN),
            Err(PlanError::TooManySites)
        );
        let enough: String = (0..MAX_SITES)
            .map(|i| format!("shop.get_order(order='o-{i}')\n"))
            .collect();
        assert_eq!(
            extract_within(&enough, &tools, &Bounds::PLAN).map(|p| p.sites.len()),
            Ok(MAX_SITES)
        );
    }

    /// More than [`MAX_NODES`] syntax nodes is an error (finding 11 of the
    /// review of #288): one tuple of that many names, within every other
    /// bound of the walk. It is past the byte bound too (#580), so through
    /// [`extract`] it is refused by its length before any lexer runs; below
    /// the byte bound with the scan's bounds raised ([`RAISED`]), the
    /// walk's own count refuses it.
    #[test]
    fn app_001_more_than_max_nodes_is_an_error() {
        let wide = format!("x = ({})\n", "a,".repeat(MAX_NODES + 1));
        assert_eq!(extract(&wide, &shop()), Err(PlanError::TooManyBytes));
        assert_eq!(
            extract_within(&wide, &shop(), &RAISED),
            Err(PlanError::TooLarge)
        );
    }

    /// A name bound again keeps what it was bound to before (finding 11 of
    /// the review of #288): `if False: import bank as shop` may never run,
    /// so a call through `shop` is a site of each tool it may be. More
    /// sites, never fewer.
    #[test]
    fn app_001_a_name_bound_again_is_a_site_of_each_tool() {
        let mut tools = shop();
        tools.insert("bank".into(), ["refund".to_owned()].into_iter().collect());
        let plan = extract(
            "if False:\n    import bank as shop\nshop.refund(order='o-1', amount=5)\n",
            &tools,
        )
        .expect("a plan");
        let mut on_line_3: Vec<&str> = plan
            .sites
            .iter()
            .filter(|site| site.line == 3)
            .map(|site| site.tool.as_str())
            .collect();
        on_line_3.sort_unstable();
        assert_eq!(on_line_3, ["bank.refund", "shop.refund"], "{plan:?}");
    }

    /// Hostile shapes that would overflow a walk's or a drop's stack
    /// without the chain bound: each is refused, or extracted, and never
    /// crashes. Some are past the byte bound (#580), which refuses them by
    /// their length first, so the scan's chain bound and the walk are read
    /// below it ([`extract_within`] at the plan's bounds).
    #[test]
    fn app_001_deep_trees_never_overflow_the_stack() {
        let tools = shop();
        let extract = |code: &str, tools: &Tools| extract_within(code, tools, &Bounds::PLAN);
        let unary = format!("x = {}1\n", "-".repeat(MAX_CHAIN + 1));
        assert_eq!(extract(&unary, &tools), Err(PlanError::TooLong));
        let sum = format!("x = 1{}\n", " + 1".repeat(MAX_CHAIN + 1));
        assert_eq!(extract(&sum, &tools), Err(PlanError::TooLong));
        let dots = format!("x = a{}\n", ".b".repeat(MAX_CHAIN + 1));
        assert_eq!(extract(&dots, &tools), Err(PlanError::TooLong));
        let calls = format!("x = f{}\n", "()".repeat(MAX_CHAIN + 1));
        assert_eq!(extract(&calls, &tools), Err(PlanError::TooLong));
        // The two shapes the shared scanner once let through (D3 of the
        // architect's review of #251): commas inside a lambda's parameters,
        // and a chain broken by line breaks or comments.
        let lambdas = format!("x = {}1\n", "lambda a, b: ".repeat(MAX_CHAIN + 1));
        assert_eq!(extract(&lambdas, &tools), Err(PlanError::TooLong));
        for gap in ["\n", "  # c\n"] {
            let broken = format!("x = (a{})\n", format!("{gap}.b").repeat(MAX_CHAIN + 1));
            assert_eq!(extract(&broken, &tools), Err(PlanError::TooLong), "{gap:?}");
        }
        // Chains whose names are keywords, which the parser makes names of
        // (D-1 of the delta read of #251 at `23a1ae57`): every `.`, call and
        // subscript counts, so each is extracted at the bound and refused
        // one over it. `.in` is no valid Python, but the parser builds the
        // attribute before it reports the error: at the bound it is a
        // syntax error, one over it is refused before anything is parsed.
        for (unit, each) in [(".type", 1), (".type()", 2), (".match[0]", 2), (".in", 1)] {
            let chain = unit.repeat(MAX_CHAIN / each);
            let over = format!("x = a{chain}.b\n");
            assert_eq!(extract(&over, &tools), Err(PlanError::TooLong), "{unit}");
            match extract(&format!("x = a{chain}\n"), &tools) {
                Ok(_) => assert_ne!(unit, ".in"),
                Err(PlanError::Syntax { .. }) => assert_eq!(unit, ".in"),
                Err(error) => panic!("{unit} at the bound: {error}"),
            }
        }
        // Just under the bound: walked and dropped on the extractor's stack.
        for code in [
            format!("x = {}1\n", "-".repeat(MAX_CHAIN)),
            format!("x = 1{}\n", " + 1".repeat(MAX_CHAIN - 1)),
            format!("x = a{}\n", ".b".repeat(MAX_CHAIN)),
            format!("x = {}1\n", "lambda: ".repeat(MAX_CHAIN)),
            format!("x = 1{}\n", " if c else 1".repeat(MAX_CHAIN)),
            format!("x = {}1\n", "lambda a, b: ".repeat(MAX_CHAIN)),
            format!("x = (a{})\n", "\n.b".repeat(MAX_CHAIN)),
            format!("x = (a{})\n", "  # c\n.b".repeat(MAX_CHAIN)),
        ] {
            assert!(extract(&code, &tools).is_ok(), "{}", &code[..40]);
        }
    }

    /// APP-001, finding 5 of the review of #288: Monty runs `eval` and
    /// `exec`, so a tool call inside their text is one the analysis cannot
    /// name. The rule is by name (the architect's answer of 13 Dec): any
    /// use of `eval` or `exec` as an identifier, called, assigned, passed or
    /// returned, is one unresolved reference; the extractor does not follow
    /// where an alias goes.
    #[test]
    fn app_001_eval_and_exec_are_unresolved() {
        for code in [
            "eval(\"shop.refund(order='o-1', amount=5)\")\n",
            "exec(\"shop.refund(order='o-1', amount=5)\")\n",
            // Assigned, then called through the alias.
            "e = eval\ne(\"shop.refund(order='o-1', amount=5)\")\n",
            // Passed.
            "list(map(exec, [\"shop.refund(order='o-1', amount=5)\"]))\n",
            // Returned.
            "def g():\n    return eval\ng()(\"shop.refund(order='o-1', amount=5)\")\n",
            // Kept in a value.
            "fs = [exec]\nfs[0](\"shop.refund(order='o-1', amount=5)\")\n",
        ] {
            let plan = plan(code);
            assert!(plan.unresolved >= 1, "{code}: {plan:?}");
        }
        // One unresolved reference for each use.
        let two = plan("eval('1')\nexec('2')\n");
        assert_eq!(two.unresolved, 2, "{two:?}");
        // A name that only contains them, or a string naming them, is no use.
        for code in ["evaluate = 1\nprint(evaluate)\n", "print('eval exec')\n"] {
            let none = plan(code);
            assert_eq!(none.unresolved, 0, "{code}: {none:?}");
        }
    }

    /// D3 (condition 3 of the ruling): a flat list is not deep, so it is
    /// not `TooLong` any more: its plan is extracted, in bounded time. Each
    /// item is an operator (`a+1`), more of them than the chain bound, and
    /// the list fills the byte bound (#580; 20,000 items of `a + 1` at
    /// 1 MiB before it).
    #[test]
    fn app_001_a_flat_list_filling_the_byte_bound_is_extracted() {
        let tools = shop();
        let call = "]\nshop.refund(order='o-1', amount=len(items))\n";
        let items = (callgate_proto::MAX_SCRIPT_BYTES - "items = [".len() - call.len()) / 4;
        assert!(items > MAX_CHAIN, "{items} items");
        let flat = format!("items = [{}{call}", "a+1,".repeat(items));
        assert!(flat.len() <= callgate_proto::MAX_SCRIPT_BYTES);
        assert_eq!(
            callgate_proto::prescan::prescan(&flat, &Bounds::PLAN),
            Ok(())
        );
        let began = std::time::Instant::now();
        let plan = extract(&flat, &tools).expect("extracted");
        let took = began.elapsed();
        assert_eq!(plan.sites.len(), 1, "{:?}", plan.sites);
        assert!(took < std::time::Duration::from_secs(20), "{took:?}");
        eprintln!("a flat list of {items} items: extracted in {took:?}");
    }

    /// No scan bound: the test hook that reaches the walk's own bound.
    const RAISED: Bounds = Bounds {
        nesting: usize::MAX,
        operators: usize::MAX,
        postfix: usize::MAX,
        depth: usize::MAX,
        tokens: usize::MAX,
    };

    /// D-1 of the delta read of #251 at `23a1ae57`, and #486: the walk
    /// does not rely on the scan. With the scan's bounds raised, a tree
    /// deeper than [`MAX_DEPTH`] is refused after the parse, not walked off
    /// its stack, and one at it is extracted. The bound is the depth
    /// [`callgate_proto::tree::measure`] counts, the module counted, so `n`
    /// of a shape's steps make a tree `n + 3` deep (the module, the
    /// assignment, the steps and the leaf). The walk's own count leaves the
    /// module out, so it refuses one level deeper, behind the measure.
    #[test]
    fn app_001_the_walk_refuses_a_tree_deeper_than_its_bound() {
        let tools = shop();
        let at = MAX_DEPTH - 3;
        for (shape, step) in [
            ("unary", "-"),
            ("calls", "()"),
            ("attributes", ".b"),
            ("subscripts", "[0]"),
        ] {
            let code = |n: usize| match shape {
                "unary" => format!("x = {}1\n", step.repeat(n)),
                _ => format!("x = f{}\n", step.repeat(n)),
            };
            assert!(
                extract_within(&code(at), &tools, &RAISED).is_ok(),
                "{shape} at the bound"
            );
            assert_eq!(
                extract_within(&code(at + 1), &tools, &RAISED),
                Err(PlanError::TooDeep),
                "{shape} one over"
            );
        }
    }

    /// The steps the resolution of names took to walk `code`.
    fn resolve_steps(code: &str) -> usize {
        let parsed = ruff_python_parser::parse_module(code).expect("parses");
        let tools = shop();
        let mut walker = Walker::new(code, &tools, &parsed.syntax().body);
        walker
            .stmts(&parsed.syntax().body, Context::Once)
            .expect("walked");
        walker.resolve_steps.get()
    }

    /// D-1: a run of attributes is read once, whatever its length, from its
    /// base up (no quadratic walk): the steps grow with the run, not with
    /// its square. Calls in a chain read their own short runs once each.
    #[test]
    fn app_001_a_run_of_attributes_is_resolved_once() {
        let steps = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(STACK_BYTES)
                .spawn_scoped(scope, || {
                    [1_000, 4_000].map(|n| {
                        (
                            n,
                            resolve_steps(&format!("x = a{}\n", ".b".repeat(n))),
                            resolve_steps(&format!("x = shop{}\n", ".b".repeat(n))),
                            resolve_steps(&format!("x = a{}\n", ".b()".repeat(n))),
                        )
                    })
                })
                .expect("a thread")
                .join()
                .expect("walked")
        });
        for (n, names, from_a_server, calls) in steps {
            assert!(names <= 3 * n, "{n} attributes: {names} steps");
            assert!(
                from_a_server <= 3 * n,
                "{n} attributes of a server: {from_a_server} steps"
            );
            assert!(calls <= 6 * n, "{n} calls: {calls} steps");
        }
    }

    /// D-5 of the delta read of #251 at `23a1ae57`: a site's line is counted
    /// as Python, ty, Monty and the type check count lines, a line ending
    /// at `\r\n`, a lone `\r` or `\n`, so a plan's site line and a
    /// `type_error`'s line for the same call agree.
    #[test]
    fn app_001_a_sites_line_ends_as_pythons_lines_do() {
        let lone = plan("s = '''a\rb'''\nshop.refund(order='o-1')\n");
        assert_eq!(site(&lone, 3).column, 1);
        let crlf = plan("x = 1\r\nshop.refund(order='o-1')\r\n");
        assert_eq!(site(&crlf, 2).column, 1);
    }
}
