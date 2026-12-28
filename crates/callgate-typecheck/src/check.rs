//! One check (EXE-005; the rulings on #228): the script against the stubs
//! the worker gets for its run, answered with the mistakes at tool call
//! sites only (OQ2).
//!
//! - **Bounds first.** The token pre-scan (`callgate_proto::prescan`)
//!   refuses a script that nests or chains past [`Bounds::TYPE_CHECK`]
//!   before anything recurses over it: the checker would overflow its stack
//!   or run for minutes. A script longer than
//!   [`callgate_proto::MAX_SCRIPT_BYTES`] is refused before that, before
//!   any lexer runs: the checker's stack and memory rest on its length (the
//!   architect's ruling 8110750378 on #580). Such a script is not checked,
//!   and runs unchecked. The scan's token bound holds a stub section, which
//!   has no byte bound: the checker's memory grows with tokens, and past
//!   the bound a section would not fit its address space (the ruling on
//!   #251's 1 MiB finding).
//!   Each stub section passes the same scan, measure and teardown before
//!   its signatures are read or ty sees it, since its text comes from
//!   server schemas: one past them is left out, and the others are checked
//!   (F2 of the architect's read of `6b650915` on #251).
//! - **One script at a time.** The checker's database keeps the stubs while
//!   they stay the same (a new database for new stubs), and the script is
//!   always written to the same path, so no earlier script can be resolved
//!   or show in a later diagnostic (condition 4 of the ruling on the spike).
//! - **Only tool call sites.** `ty`'s diagnostics are read as JSON, and each
//!   is kept only when it falls in a call to a tool and is one of: an unknown
//!   tool, an unknown, missing or mistyped argument, a positional argument,
//!   or a tool called by its bare name. The call sites come from parsing the
//!   script, under every name the worker binds.
//! - **Only what is certain** (A of the architect's review of #251). A
//!   diagnostic counts only when the innermost call around it is the tool
//!   call: one inside another call in a tool call's argument is that call's,
//!   and the run decides it. A mistyped argument refuses only when its value
//!   is a literal constant, whose value the check knows; any other value's
//!   type is what `ty` infers, which a script that runs can contradict, so it
//!   is left to the host's schema check when the call is made.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use callgate_proto::prescan::{Bounds, prescan, within_bytes};
use callgate_proto::python::{
    HOST_MODULE, READ_OUTPUT_LIMIT, StubSection, line_starts, stub_sections,
};
use callgate_proto::tree;
use callgate_proto::typecheck::{
    CheckRequest, CheckerMessage, Finding, FindingKind, LONG_NAME, MAX_CANDIDATES, MAX_EXPECTED,
    MAX_FINDINGS, MAX_FINDINGS_COUNTED, MAX_NAME_BYTES, Unchecked,
};
use monty_type_checking::{SourceFile, TypeCheckContext, TypeChecker};
use monty_types::{ModuleStub, TypeCheckingConfig, TypeCheckingFormat};
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{Expr, FStringPartRef, ModModule, Stmt, UnaryOp};
use ruff_text_size::{Ranged, TextRange, TextSize};
use serde_json::Value;

/// The script's file in the checker's database: always this one, and a name
/// no server's module can take (identifiers have no `-`).
const SCRIPT_FILE: &str = "callgate-script.py";

/// The stubs file that binds every name the worker binds before a script
/// runs, star-imported into the script. A server module of this name is
/// left out.
const BOUND_MODULE: &str = "_callgate_bound";

/// The module of every server's module, as `tools.<server>`.
const TOOLS_MODULE: &str = "tools";

/// The checker, with its database.
#[derive(Default)]
pub struct Checker {
    checker: TypeChecker,
    /// The stubs its database holds.
    stubs: Option<String>,
}

impl std::fmt::Debug for Checker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checker").finish_non_exhaustive()
    }
}

impl Checker {
    /// The answer to `request`. A script longer than
    /// [`callgate_proto::MAX_SCRIPT_BYTES`] is not checked, as `bounds`,
    /// before any lexer runs, whatever the host checked: the checker's
    /// stack and memory rest on that bound (the architect's ruling
    /// 8110750378 on #580). The scan's bounds are then a cheap first
    /// refusal, not a guarantee: the parser builds a whole tree for a
    /// script with syntax errors too, as deep as its error recovery makes
    /// it (#486). So the tree is measured after the parse, without
    /// recursion, before its errors are read and before ty (which parses
    /// the script again), the sites' walk or a drop touches it, and a tree
    /// deeper than the type check's depth bound is not checked. Every tree
    /// is taken apart without recursion (rules 1 and 2 of 8045485017).
    pub fn check(&mut self, request: &CheckRequest) -> CheckerMessage {
        if within_bytes(&request.script).is_err()
            || prescan(&request.script, &Bounds::TYPE_CHECK).is_err()
        {
            return CheckerMessage::Unchecked {
                cause: Unchecked::Bounds,
            };
        }
        let parsed = ruff_python_parser::parse_unchecked_source(
            &request.script,
            ruff_python_ast::PySourceType::Python,
        );
        let answer = if tree::measure(parsed.syntax()).depth > Bounds::TYPE_CHECK.depth {
            CheckerMessage::Unchecked {
                cause: Unchecked::Bounds,
            }
        } else if !parsed.has_valid_syntax() {
            // A script that does not parse is the worker's to report, with
            // its line, as a `script_error`: no call site of it can be
            // checked.
            clean()
        } else {
            self.check_tree(request, parsed.syntax())
        };
        tree::teardown(parsed.into_syntax());
        answer
    }

    /// The answer to `request`, whose script parsed to `module`, within the
    /// type check's bounds.
    fn check_tree(&mut self, request: &CheckRequest, module: &ModModule) -> CheckerMessage {
        let stubs = Stubs::new(&request.stubs);
        if self.stubs.as_deref() != Some(request.stubs.as_str()) {
            // New stubs, a new database: no module of earlier stubs stays.
            self.checker = TypeChecker::default();
            self.stubs = Some(request.stubs.clone());
        }
        let module_stubs = stubs.module_stubs();
        let bound_source = stubs.bound_source();
        let bound_path = format!("{BOUND_MODULE}.pyi");
        let bound = SourceFile::new(&bound_source, &bound_path);
        let context = TypeCheckContext {
            stubs: Some(&bound),
            module_stubs: &module_stubs,
            prelude: "",
        };
        let config = TypeCheckingConfig {
            format: TypeCheckingFormat::Json,
            color: false,
        };
        let script = SourceFile::new(&request.script, SCRIPT_FILE);
        let rendered = match self.checker.run_with(&script, &context, config) {
            Ok(None) => return Found::default().answer(stubs.left_out),
            Ok(Some(found)) => found.to_string(),
            Err(_) => {
                return CheckerMessage::Unchecked {
                    cause: Unchecked::Error,
                };
            }
        };
        let Ok(Value::Array(diagnostics)) = serde_json::from_str::<Value>(&rendered) else {
            return CheckerMessage::Unchecked {
                cause: Unchecked::Error,
            };
        };
        let sites = Sites::of(module, &stubs);
        let callable = Callable::new(&request.callable);
        let lines = Lines::new(&request.script);
        let mut found = Found::default();
        for diagnostic in &diagnostics {
            // Past the count's bound the total says "at least", and the
            // rest are counted in it, not located (F3 of the architect's
            // read of `6b650915` on #251).
            if found.more {
                break;
            }
            for finding in classify(diagnostic, &sites, &stubs, &callable, &lines) {
                found.add(finding);
            }
        }
        found.answer(stubs.left_out.clone())
    }
}

/// The findings of one check: at most [`MAX_FINDINGS`] kept, the first by
/// line, and every distinct one counted (D2 of the architect's review of
/// #251: never all built, then cut), up to [`MAX_FINDINGS_COUNTED`]. Once
/// one more comes, the check reads no further diagnostic: the total says
/// "at least", and the findings kept are the first by line of those read
/// (F3 of the architect's read of `6b650915`). By line; on a line, the cause before
/// its consequences: a misnamed argument (`repository=`) also leaves the
/// right one (`repo`) missing, and the text names the first.
#[derive(Default)]
struct Found {
    /// By line, rank and column, then in the order found.
    kept: BTreeMap<(u32, u8, u32, usize), Finding>,
    /// A hash of what tells each finding apart, for the count: a finding
    /// ty reports twice counts once. At most [`MAX_FINDINGS_COUNTED`], so
    /// the count's memory is bounded too (D-4 of the delta read of #251).
    seen: HashSet<u64>,
    /// A distinct finding came past [`MAX_FINDINGS_COUNTED`]: the total is
    /// "at least".
    more: bool,
    order: usize,
}

/// What tells `finding` apart, hashed with fixed keys: its line, column,
/// kind, tool and argument.
fn identity_of(finding: &Finding) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut hasher = std::hash::DefaultHasher::new();
    (
        finding.line,
        finding.column,
        finding.kind,
        &finding.tool,
        &finding.argument,
    )
        .hash(&mut hasher);
    hasher.finish()
}

impl Found {
    fn add(&mut self, finding: Finding) {
        let identity = identity_of(&finding);
        if self.seen.contains(&identity) {
            return;
        }
        if self.seen.len() < MAX_FINDINGS_COUNTED as usize {
            self.seen.insert(identity);
        } else {
            // Past the bound it is counted as "more", and kept only if no
            // finding kept is the same one.
            self.more = true;
            if self.kept.values().any(|kept| identity_of(kept) == identity) {
                return;
            }
        }
        let key = (finding.line, rank(finding.kind), finding.column, self.order);
        self.order += 1;
        if self.kept.len() == MAX_FINDINGS {
            match self.kept.last_key_value() {
                Some((last, _)) if *last > key => {
                    self.kept.pop_last();
                }
                _ => return,
            }
        }
        self.kept.insert(key, finding);
    }

    /// The answer, naming `left_out`, the modules whose sections the
    /// checker left out (D-3 of the delta read of #251).
    fn answer(self, left_out: Vec<String>) -> CheckerMessage {
        CheckerMessage::Checked {
            findings_total: u32::try_from(self.seen.len())
                .unwrap_or(u32::MAX)
                .saturating_add(u32::from(self.more)),
            findings: self.kept.into_values().collect(),
            left_out,
        }
    }
}

/// Which of a line's findings the text names first.
fn rank(kind: FindingKind) -> u8 {
    match kind {
        FindingKind::UnknownTool | FindingKind::BareName => 0,
        FindingKind::UnknownArgument => 1,
        FindingKind::PositionalArgument => 2,
        FindingKind::ArgumentType => 3,
        FindingKind::MissingArgument => 4,
    }
}

/// An answer with no findings, for a script that does not parse: no
/// section was read for it.
fn clean() -> CheckerMessage {
    Found::default().answer(Vec::new())
}

// --- the stubs ------------------------------------------------------------------------

/// A function's parameters' names, in order. The checker names no type:
/// what a parameter takes is the host's to say, from its own stubs (A-2 of
/// the delta read of #251).
type Parameters = Vec<String>;

/// A run's stubs, as the checker reads them.
struct Stubs {
    sections: Vec<StubSection>,
    /// Each module's functions: their parameters' names, in order.
    functions: BTreeMap<String, BTreeMap<String, Parameters>>,
    /// The modules whose sections were left out, in the stubs' order: the
    /// answer names them (D-3 of the delta read of #251).
    left_out: Vec<String>,
}

impl Stubs {
    /// The sections of `text` the checker reads as the worker binds them.
    /// A section is left out, and calls through its module refuse nothing
    /// (D4 of the architect's review of #251), when the two could read it
    /// differently: its source does not parse here (the worker still binds
    /// its functions), or its module's name is one the checker cannot take,
    /// such as a module the sandbox provides (`json`, `time`, `re`), which a
    /// script may import in its place. A section past the type check's
    /// bounds is left out too, so neither its signatures' parse nor ty ever
    /// reads it ([`read_section`]).
    fn new(text: &str) -> Stubs {
        let mut sections = Vec::new();
        let mut functions = BTreeMap::new();
        let mut left_out = Vec::new();
        for section in stub_sections(text) {
            if section.module == BOUND_MODULE
                || section.module == TOOLS_MODULE
                || ModuleStub::new(section.module.clone(), String::new()).is_err()
            {
                left_out.push(section.module);
                continue;
            }
            let Some(signatures) = read_section(&section.source) else {
                left_out.push(section.module);
                continue;
            };
            functions.insert(section.module.clone(), signatures);
            sections.push(section);
        }
        Stubs {
            sections,
            functions,
            left_out,
        }
    }

    fn has_module(&self, module: &str) -> bool {
        self.functions.contains_key(module)
    }

    fn parameters(&self, module: &str, function: &str) -> Option<&Parameters> {
        self.functions.get(module)?.get(function)
    }

    /// Each server's module as `<server>` and `tools.<server>`, `tools`
    /// itself, and `callgate`, as the worker binds them. A module the
    /// checker cannot take (a reserved name) is left out, and its calls go
    /// unchecked.
    fn module_stubs(&self) -> Vec<ModuleStub> {
        let mut stubs = Vec::new();
        let mut package = String::new();
        for section in &self.sections {
            let module = &section.module;
            if let Ok(stub) = ModuleStub::new(module.clone(), section.source.clone()) {
                stubs.push(stub);
            }
            if let Ok(stub) =
                ModuleStub::new(format!("{TOOLS_MODULE}.{module}"), section.source.clone())
            {
                stubs.push(stub);
                package.push_str(&format!("from . import {module} as {module}\n"));
            }
        }
        if let Ok(stub) = ModuleStub::new(TOOLS_MODULE, package) {
            stubs.push(stub);
        }
        let host = format!(
            "def read_output(handle: str, offset: int = 0, limit: int = {READ_OUTPUT_LIMIT}) -> str: ...\n"
        );
        if let Ok(stub) = ModuleStub::new(HOST_MODULE, host) {
            stubs.push(stub);
        }
        stubs
    }

    /// The stubs file that binds `tools`, `callgate` and each server's
    /// module, as the worker binds them before a script runs.
    fn bound_source(&self) -> String {
        let mut source = format!(
            "import {TOOLS_MODULE} as {TOOLS_MODULE}\nimport {HOST_MODULE} as {HOST_MODULE}\n"
        );
        for section in &self.sections {
            source.push_str(&format!("import {0} as {0}\n", section.module));
        }
        source
    }
}

/// The functions stub section `source` defines, read as a script is
/// ([`Checker::check`]; F2 of the architect's read of `6b650915` on #251).
/// The section's text comes from server schemas: an `anyOf` of constants
/// is one `|` per member in one annotation. So the token pre-scan comes
/// first, then the parse, and the tree is measured without recursion
/// before anything reads it. `None`, and the section is left out (D-3),
/// when it is past the type check's bounds or does not parse. Its tree is
/// taken apart without recursion either way.
fn read_section(source: &str) -> Option<BTreeMap<String, Parameters>> {
    if prescan(source, &Bounds::TYPE_CHECK).is_err() {
        return None;
    }
    let parsed =
        ruff_python_parser::parse_unchecked_source(source, ruff_python_ast::PySourceType::Python);
    let read = (tree::measure(parsed.syntax()).depth <= Bounds::TYPE_CHECK.depth
        && parsed.has_valid_syntax())
    .then(|| signatures(parsed.syntax()));
    tree::teardown(parsed.into_syntax());
    read
}

/// The functions a stub section's tree, `module`, defines at its top
/// level: each one's parameters' names, in order, and its `**` parameter
/// last, as `**<name>`.
fn signatures(module: &ModModule) -> BTreeMap<String, Parameters> {
    let mut functions = BTreeMap::new();
    for statement in &module.body {
        let Stmt::FunctionDef(function) = statement else {
            continue;
        };
        let parameters = &function.parameters;
        let mut named: Parameters = parameters
            .posonlyargs
            .iter()
            .chain(&parameters.args)
            .chain(&parameters.kwonlyargs)
            .map(|parameter| parameter.parameter.name.to_string())
            .collect();
        // A tool that takes keywords its schema does not declare (TYP-001,
        // the architect's answer (B) on #251): its `**` parameter, written
        // `**<name>`, comes last, so a finding's `expected` shows it.
        if let Some(kwarg) = &parameters.kwarg {
            named.push(format!("**{}", kwarg.name));
        }
        functions.insert(function.name.to_string(), named);
    }
    functions
}

// --- the script's call sites ----------------------------------------------------------

/// What a name or an attribute refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ref {
    Tools,
    Module(String),
    Tool(String, String),
}

/// What a call calls.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// A tool of a server's module.
    Tool { module: String, function: String },
    /// A name a server's module does not have.
    UnknownTool { module: String, attribute: String },
    /// A plain name, not bound to a tool.
    Bare(String),
}

/// One call in the script.
#[derive(Debug)]
struct Site {
    range: TextRange,
    func: TextRange,
    /// Its arguments, within the parentheses.
    arguments: TextRange,
    target: Target,
    /// Each keyword argument: its name, its whole range, and whether its
    /// value is a literal constant ([`is_literal`]).
    keywords: Vec<(String, TextRange, bool)>,
}

/// The script's calls, under every name the worker binds, kept for
/// lookups whose work does not grow with the number of calls (F3 of the
/// architect's read of `6b650915` on #251): one diagnostic is placed by a
/// binary search and a walk up the calls around it, at most as many as
/// the tree is deep, which the type check's depth bound bounds.
struct Sites {
    /// By start, and of one start, the longer first: a call before the
    /// calls inside it.
    sites: Vec<Site>,
    /// Each site's nearest site around it, by index in `sites`.
    site_parents: Vec<Option<usize>>,
    /// The arguments of every call in the script, a tool call's or not, by
    /// start (no two start at one `(`).
    arguments: Vec<TextRange>,
    /// Each arguments' nearest arguments around them, by index.
    argument_parents: Vec<Option<usize>>,
}

/// Each range's nearest range around it, by index, for `ranges` sorted by
/// start and, of one start, the longer first. Ranges of a syntax tree's
/// nodes are nested or apart; two that touch (one ending where the next
/// starts) are apart.
fn parents(ranges: impl Iterator<Item = TextRange>) -> Vec<Option<usize>> {
    let mut parents = Vec::new();
    let mut open: Vec<(usize, TextRange)> = Vec::new();
    for (index, range) in ranges.enumerate() {
        while open
            .last()
            .is_some_and(|(_, around)| !around.contains_range(range))
        {
            open.pop();
        }
        parents.push(open.last().map(|(around, _)| *around));
        open.push((index, range));
    }
    parents
}

impl Sites {
    fn of(module: &ruff_python_ast::ModModule, stubs: &Stubs) -> Sites {
        let mut names: HashMap<String, Ref> = HashMap::new();
        names.insert(TOOLS_MODULE.to_owned(), Ref::Tools);
        for section in &stubs.sections {
            names.insert(section.module.clone(), Ref::Module(section.module.clone()));
        }
        // Names an import binds, wherever it is (flow-insensitive, as
        // APP-001's extractor: more sites, never fewer).
        let mut imports = Imports {
            names: &mut names,
            stubs,
        };
        for statement in &module.body {
            imports.visit_stmt(statement);
        }
        let mut calls = Calls {
            names: &names,
            stubs,
            sites: Vec::new(),
            arguments: Vec::new(),
        };
        for statement in &module.body {
            calls.visit_stmt(statement);
        }
        let mut sites = calls.sites;
        sites.sort_by_key(|site| (site.range.start(), std::cmp::Reverse(site.range.end())));
        let mut arguments = calls.arguments;
        arguments.sort_by_key(|arguments| (arguments.start(), std::cmp::Reverse(arguments.end())));
        Sites {
            site_parents: parents(sites.iter().map(|site| site.range)),
            argument_parents: parents(arguments.iter().copied()),
            sites,
            arguments,
        }
    }

    /// Whether `offset` falls in the arguments of another call inside
    /// `site`'s arguments (A2 of the review of #251): a diagnostic there is
    /// about that call, such as `names.index(key)` in `limit=`, not about
    /// the tool call around it. Such arguments start inside `site`'s, at or
    /// before `offset`, and end at or after it; the last arguments to start
    /// there is one of them, or inside one, so the walk up from it finds
    /// one if any is there.
    fn in_inner_call(&self, site: &Site, offset: TextSize) -> bool {
        let within = site.arguments;
        let last = offset.min(within.end() - TextSize::from(1));
        let mut at = self
            .arguments
            .partition_point(|arguments| arguments.start() <= last)
            .checked_sub(1);
        while let Some(index) = at {
            let arguments = self.arguments[index];
            if arguments.start() <= within.start() {
                return false;
            }
            if arguments.end() >= offset {
                return true;
            }
            at = self.argument_parents[index];
        }
        false
    }

    /// The innermost call to a tool, or by a bare name, around `offset`:
    /// the last site to start at or before it, or the nearest site around
    /// that one which holds `offset`.
    fn around(&self, offset: TextSize) -> Option<&Site> {
        let mut at = self
            .sites
            .partition_point(|site| site.range.start() <= offset)
            .checked_sub(1);
        while let Some(index) = at {
            let site = &self.sites[index];
            if site.range.contains_inclusive(offset) {
                return Some(site);
            }
            at = self.site_parents[index];
        }
        None
    }
}

struct Imports<'a> {
    names: &'a mut HashMap<String, Ref>,
    stubs: &'a Stubs,
}

impl<'a> Visitor<'a> for Imports<'_> {
    fn visit_stmt(&mut self, statement: &'a Stmt) {
        match statement {
            Stmt::Import(import) => {
                for alias in &import.names {
                    let dotted = alias.name.as_str();
                    let target = match dotted.split_once('.') {
                        None if dotted == TOOLS_MODULE => Some(Ref::Tools),
                        None if self.stubs.has_module(dotted) => {
                            Some(Ref::Module(dotted.to_owned()))
                        }
                        Some((TOOLS_MODULE, module)) if self.stubs.has_module(module) => {
                            Some(Ref::Module(module.to_owned()))
                        }
                        _ => None,
                    };
                    match (&alias.asname, target) {
                        (Some(asname), Some(target)) => {
                            self.names.insert(asname.to_string(), target);
                        }
                        // `import tools.repo` binds `tools`.
                        (None, Some(_)) => {
                            let top = dotted.split('.').next().unwrap_or(dotted);
                            if top == TOOLS_MODULE {
                                self.names.insert(TOOLS_MODULE.to_owned(), Ref::Tools);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Stmt::ImportFrom(import) if import.level == 0 => {
                let Some(from) = import.module.as_ref().map(|module| module.as_str()) else {
                    return;
                };
                for alias in &import.names {
                    let name = alias.name.as_str();
                    let bound = alias.asname.as_ref().map_or(name, |asname| asname.as_str());
                    let target = if from == TOOLS_MODULE && self.stubs.has_module(name) {
                        Some(Ref::Module(name.to_owned()))
                    } else if self.stubs.parameters(from, name).is_some() {
                        Some(Ref::Tool(from.to_owned(), name.to_owned()))
                    } else {
                        None
                    };
                    if let Some(target) = target {
                        self.names.insert(bound.to_owned(), target);
                    }
                }
            }
            _ => walk_stmt(self, statement),
        }
    }
}

struct Calls<'a> {
    names: &'a HashMap<String, Ref>,
    stubs: &'a Stubs,
    sites: Vec<Site>,
    arguments: Vec<TextRange>,
}

impl Calls<'_> {
    fn resolve(&self, expr: &Expr) -> Option<Ref> {
        match expr {
            Expr::Name(name) => self.names.get(name.id.as_str()).cloned(),
            Expr::Attribute(attribute) => match self.resolve(&attribute.value)? {
                Ref::Tools if self.stubs.has_module(attribute.attr.as_str()) => {
                    Some(Ref::Module(attribute.attr.to_string()))
                }
                Ref::Module(module)
                    if self
                        .stubs
                        .parameters(&module, attribute.attr.as_str())
                        .is_some() =>
                {
                    Some(Ref::Tool(module, attribute.attr.to_string()))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn target(&self, func: &Expr) -> Option<Target> {
        if let Some(Ref::Tool(module, function)) = self.resolve(func) {
            return Some(Target::Tool { module, function });
        }
        match func {
            Expr::Attribute(attribute) => match self.resolve(&attribute.value)? {
                Ref::Module(module) => Some(Target::UnknownTool {
                    module,
                    attribute: attribute.attr.to_string(),
                }),
                _ => None,
            },
            Expr::Name(name) if !self.names.contains_key(name.id.as_str()) => {
                Some(Target::Bare(name.id.to_string()))
            }
            _ => None,
        }
    }
}

impl<'a> Visitor<'a> for Calls<'_> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr {
            self.arguments.push(call.arguments.range());
            if let Some(target) = self.target(&call.func) {
                let keywords = call
                    .arguments
                    .keywords
                    .iter()
                    .filter_map(|keyword| {
                        let name = keyword.arg.as_ref()?;
                        Some((
                            name.to_string(),
                            keyword.range(),
                            is_literal(&keyword.value),
                        ))
                    })
                    .collect();
                self.sites.push(Site {
                    range: call.range(),
                    func: call.func.range(),
                    arguments: call.arguments.range(),
                    target,
                    keywords,
                });
            }
        }
        walk_expr(self, expr);
    }
}

/// Whether `value` is a literal constant (A1 of the review of #251): a
/// string, bytes, a number (signed or not), `True`, `False`, `None` or
/// `...`. A string made of literal parts only is one, implicit
/// concatenation and an f-string with no replacement field included; an
/// f-string with a field is not, since its value is not known (the ruling
/// on #251). Nothing else is: a name, an attribute, a subscript, a call, a
/// container, a conditional or a lambda.
fn is_literal(value: &Expr) -> bool {
    match value {
        Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::EllipsisLiteral(_) => true,
        Expr::UnaryOp(unary) => {
            matches!(unary.op, UnaryOp::USub | UnaryOp::UAdd)
                && matches!(*unary.operand, Expr::NumberLiteral(_))
        }
        Expr::FString(fstring) => fstring.value.iter().all(|part| match part {
            FStringPartRef::Literal(_) => true,
            FStringPartRef::FString(fstring) => fstring.elements.interpolations().next().is_none(),
        }),
        _ => false,
    }
}

// --- the diagnostics ------------------------------------------------------------------

/// The tools a script may call, as it names them, by bare name: what a bare
/// name's finding may suggest, in the host's order.
struct Callable {
    by_name: HashMap<String, Vec<String>>,
}

impl Callable {
    fn new(callable: &[String]) -> Callable {
        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        for name in callable {
            if let Some((_, function)) = name.split_once('.') {
                let candidates = by_name.entry(function.to_owned()).or_default();
                if candidates.len() < MAX_CANDIDATES && !candidates.contains(name) {
                    candidates.push(name.clone());
                }
            }
        }
        Callable { by_name }
    }
}

/// The script's lines, to turn a line and a column in characters into a
/// byte offset in constant time, whatever the column (F3 of the
/// architect's read of `6b650915` on #251).
struct Lines {
    /// The byte offset where each line starts.
    starts: Vec<usize>,
    /// For a text that is not all ASCII: the byte offset of each character,
    /// then the text's length, and the character each line starts at. An
    /// ASCII text's characters are its bytes.
    chars: Option<(Vec<u32>, Vec<u32>)>,
    len: usize,
}

impl Lines {
    /// Lines end at `\r\n`, a lone `\r` or `\n`, as Python's tokenizer, ty
    /// and Monty count them (D4 of the architect's review of #251), by the
    /// rule the plan counts them with too (D-5 of its delta read). A byte
    /// order mark that starts the text is no column of line 1, as ty's line
    /// index counts none for it (item 5 of the delta read at `24a8732a`).
    fn new(text: &str) -> Lines {
        let starts = line_starts(text);
        let chars = (!text.is_ascii()).then(|| {
            let mut offsets: Vec<u32> = text
                .char_indices()
                .map(|(at, _)| u32::try_from(at).unwrap_or(u32::MAX))
                .collect();
            offsets.push(u32::try_from(text.len()).unwrap_or(u32::MAX));
            let mut firsts: Vec<u32> = starts
                .iter()
                .map(|start| {
                    let start = u32::try_from(*start).unwrap_or(u32::MAX);
                    let first = offsets.partition_point(|offset| *offset < start);
                    u32::try_from(first).unwrap_or(u32::MAX)
                })
                .collect();
            if text.starts_with('\u{FEFF}')
                && let Some(first) = firsts.first_mut()
            {
                *first = 1;
            }
            (offsets, firsts)
        });
        Lines {
            starts,
            chars,
            len: text.len(),
        }
    }

    /// The offset of 1-based `line` and `column` (in characters): past the
    /// text's end, its end.
    fn offset(&self, line: usize, column: usize) -> Option<TextSize> {
        let line = line.checked_sub(1)?;
        let start = *self.starts.get(line)?;
        let within = column.checked_sub(1)?;
        let at = match &self.chars {
            None => start.saturating_add(within).min(self.len),
            Some((offsets, firsts)) => {
                let first = usize::try_from(*firsts.get(line)?).ok()?;
                let index = first.saturating_add(within).min(offsets.len() - 1);
                usize::try_from(offsets[index]).ok()?
            }
        };
        TextSize::try_from(at).ok()
    }
}

/// The offset of a diagnostic's `{row, column}` location (1-based, the
/// column in characters), when it has one.
fn location_of(location: &Value, lines: &Lines) -> Option<TextSize> {
    let row = usize::try_from(location["row"].as_u64()?).ok()?;
    let column = usize::try_from(location["column"].as_u64()?).ok()?;
    lines.offset(row, column)
}

/// The findings `diagnostic` makes, when it is at a tool call site.
fn classify(
    diagnostic: &Value,
    sites: &Sites,
    stubs: &Stubs,
    callable: &Callable,
    lines: &Lines,
) -> Vec<Finding> {
    let code = diagnostic["code"]
        .as_str()
        .or_else(|| diagnostic["name"].as_str())
        .unwrap_or_default();
    let message = diagnostic["message"].as_str().unwrap_or_default();
    let location = &diagnostic["location"];
    let (Some(row), Some(column)) = (
        location["row"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok()),
        location["column"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok()),
    ) else {
        return Vec::new();
    };
    let Some(offset) = lines.offset(row, column) else {
        return Vec::new();
    };
    // The diagnostic's whole range, when it says where it ends: a missing
    // argument is reported on the whole call it is missing from (A-5 of
    // the delta read of #251).
    let whole = location_of(&diagnostic["end_location"], lines)
        .filter(|end| *end >= offset)
        .map(|end| TextRange::new(offset, end));
    let Some(site) = sites.around(offset) else {
        return Vec::new();
    };
    let at = |kind: FindingKind, tool: String| Finding {
        line: u32::try_from(row).unwrap_or(u32::MAX),
        column: u32::try_from(column).unwrap_or(u32::MAX),
        kind,
        tool: bounded(tool),
        argument: None,
        expected: Vec::new(),
        candidates: Vec::new(),
    };
    match (&site.target, code) {
        // A diagnostic in another call inside the tool call's arguments is
        // that call's (A2).
        (Target::Tool { .. }, _) if sites.in_inner_call(site, offset) => Vec::new(),
        (Target::Tool { module, function }, _) => {
            let Some(parameters) = stubs.parameters(module, function) else {
                return Vec::new();
            };
            let tool = format!("{module}.{function}");
            let expected: Vec<String> = parameters
                .iter()
                .take(MAX_EXPECTED)
                .map(|name| bounded(name.clone()))
                .collect();
            let finding = |kind: FindingKind, argument: Option<String>| Finding {
                argument: argument.map(bounded),
                expected: expected.clone(),
                ..at(kind, tool.clone())
            };
            // ty marks a keyword argument's whole range, from its name. The
            // keywords are in the source's order, and apart.
            let keyword_at = || {
                let after = site
                    .keywords
                    .partition_point(|(_, range, _)| range.start() <= offset);
                site.keywords[..after]
                    .last()
                    .filter(|(_, range, _)| range.contains_inclusive(offset))
            };
            match code {
                "unknown-argument" => keyword_at()
                    .map(|(argument, _, _)| {
                        vec![finding(
                            FindingKind::UnknownArgument,
                            Some(argument.clone()),
                        )]
                    })
                    .unwrap_or_default(),
                // Only a literal's type is certain (A1).
                "invalid-argument-type" => keyword_at()
                    .filter(|(_, _, literal)| *literal)
                    .map(|(argument, _, _)| {
                        vec![finding(FindingKind::ArgumentType, Some(argument.clone()))]
                    })
                    .unwrap_or_default(),
                // Only on the tool call itself: one inside its arguments, or
                // on a call chained to it, starts at or inside it too.
                "missing-argument" if whole == Some(site.range) => backticked(message)
                    .into_iter()
                    .filter(|name| parameters.contains(name))
                    .map(|argument| finding(FindingKind::MissingArgument, Some(argument)))
                    .collect(),
                "too-many-positional-arguments" => {
                    vec![finding(FindingKind::PositionalArgument, None)]
                }
                _ => Vec::new(),
            }
        }
        (Target::UnknownTool { module, attribute }, "unresolved-attribute")
            if site.func.contains_inclusive(offset) =>
        {
            vec![at(
                FindingKind::UnknownTool,
                format!("{module}.{attribute}"),
            )]
        }
        (Target::Bare(name), "unresolved-reference") if site.func.contains_inclusive(offset) => {
            match callable.by_name.get(name) {
                Some(candidates) if !candidates.is_empty() => vec![Finding {
                    candidates: candidates.iter().cloned().map(bounded).collect(),
                    ..at(FindingKind::BareName, name.clone())
                }],
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

/// The names in backticks in `message` but the last, the function's:
/// "No arguments provided for required parameters `a`, `b` of function `f`".
fn backticked(message: &str) -> Vec<String> {
    let mut names: Vec<String> = message
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    names.pop();
    names
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// `text`, or [`LONG_NAME`] in its place when it is over
/// [`MAX_NAME_BYTES`]: no part of such a name is sent, since the host
/// could only redact it after the cut (C3 of the architect's review of
/// #251).
fn bounded(text: String) -> String {
    if text.len() > MAX_NAME_BYTES {
        LONG_NAME.to_owned()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STUBS: &str = "# server: repo · 2 tools\n\
                         \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                         from typing import Any\n\n\
                         def list_issues(*, owner: str, repo: str) -> Any: ...\n\
                         def count(*, limit: int) -> Any: ...\n\
                         # server: alpha · 1 tool\n\
                         \"\"\"Server `alpha` is `alpha` in scripts.\"\"\"\n\
                         from typing import Any\n\n\
                         def lookup(*, key: str) -> Any: ...\n";

    fn request(script: &str, stubs: &str) -> CheckRequest {
        CheckRequest {
            script: script.to_owned(),
            stubs: stubs.to_owned(),
            callable: vec![
                "repo.list_issues".into(),
                "repo.count".into(),
                "alpha.lookup".into(),
            ],
        }
    }

    fn findings(message: &CheckerMessage) -> Vec<(u32, FindingKind, String, Option<String>)> {
        match message {
            CheckerMessage::Checked { findings, .. } => findings
                .iter()
                .map(|f| (f.line, f.kind, f.tool.clone(), f.argument.clone()))
                .collect(),
            other => panic!("not checked: {other:?}"),
        }
    }

    /// Each kind of mistake at a tool call site, under every name the
    /// worker binds; nothing else.
    #[test]
    fn exe_005_each_mistake_at_a_tool_call_site_is_found() {
        let mut checker = Checker::default();
        let script = "repo.list_issues(owner='a', repository='d')\n\
                      repo.count(limit='7')\n\
                      repo.list_isues(owner='a', repo='d')\n\
                      tools.repo.list_issues('a', 'd')\n\
                      lookup(key='k')\n\
                      import alpha as a\n\
                      a.lookup()\n\
                      n: int = 'not an int'\n";
        let found = findings(&checker.check(&request(script, STUBS)));
        let kinds: Vec<(u32, FindingKind)> = found.iter().map(|(l, k, _, _)| (*l, *k)).collect();
        assert_eq!(
            kinds,
            [
                (1, FindingKind::UnknownArgument),
                (1, FindingKind::MissingArgument),
                (2, FindingKind::ArgumentType),
                (3, FindingKind::UnknownTool),
                (4, FindingKind::PositionalArgument),
                (4, FindingKind::MissingArgument),
                (4, FindingKind::MissingArgument),
                (5, FindingKind::BareName),
                (7, FindingKind::MissingArgument),
            ],
            "{found:#?}"
        );
        assert_eq!(found[0].3.as_deref(), Some("repository"));
        assert_eq!(found[3].2, "repo.list_isues");
        assert_eq!(found[8].2, "alpha.lookup");
    }

    /// Condition 4 of the ruling on the spike: one script in the database
    /// at a time. Script A defines a name and runs; script B then uses A's
    /// module name and A's symbols. B's answer is a fresh checker's, and
    /// none of A's text is in it.
    #[test]
    fn exe_005_an_earlier_script_is_never_seen_by_a_later_one() {
        let a = "def list_issues(**kw):\n    return 'from script A, marker_a'\n\
                 marker_a = repo.count(limit=1)\n";
        let b = "import callgate_script\n\
                 x = callgate_script.marker_a\n\
                 list_issues(owner='a', repo='d')\n\
                 print(marker_a)\n";
        let mut reused = Checker::default();
        let first = reused.check(&request(a, STUBS));
        assert_eq!(findings(&first), []);
        let after_a = reused.check(&request(b, STUBS));
        let fresh = Checker::default().check(&request(b, STUBS));
        assert_eq!(after_a, fresh);
        // B's bare name is found: A's `list_issues` is not visible to it.
        assert_eq!(
            findings(&after_a)
                .iter()
                .map(|(_, kind, _, _)| *kind)
                .collect::<Vec<_>>(),
            [FindingKind::BareName]
        );
        let text = format!("{after_a:?}");
        assert!(
            !text.contains("marker_a") && !text.contains("from script A"),
            "{text}"
        );
    }

    /// New stubs, a new database: a server the new stubs do not have is
    /// gone, as for a fresh checker.
    #[test]
    fn exe_005_new_stubs_leave_nothing_of_the_old_ones() {
        let without_alpha = STUBS.split("# server: alpha").next().unwrap_or(STUBS);
        let script = "alpha.lookup()\n";
        let mut reused = Checker::default();
        let with = reused.check(&request(script, STUBS));
        assert_eq!(findings(&with).len(), 1, "{with:?}");
        let after = reused.check(&request(script, without_alpha));
        let fresh = Checker::default().check(&request(script, without_alpha));
        assert_eq!(after, fresh);
    }

    /// A script past the pre-scan's bounds is not checked; one the parser
    /// refuses is the worker's to report; a clean one has no finding.
    #[test]
    fn exe_005_bounds_syntax_and_clean_scripts() {
        let mut checker = Checker::default();
        let long = format!("x = 1{}\n", " + 1".repeat(1001));
        assert_eq!(
            checker.check(&request(&long, STUBS)),
            CheckerMessage::Unchecked {
                cause: Unchecked::Bounds
            }
        );
        for script in [
            "repo.list_issues(owner='a'\n",
            "print(repo.list_issues(owner='a', repo='d'))\n",
        ] {
            assert_eq!(
                checker.check(&request(script, STUBS)),
                CheckerMessage::Checked {
                    findings: Vec::new(),
                    findings_total: 0,
                    left_out: Vec::new(),
                },
                "{script}"
            );
        }
    }

    /// #567, criterion 1: the checker's child parses a script the type
    /// check's scan passes, so a script that ended the process parsing it
    /// must not end the checker. A `yield` list nests through its commas,
    /// which reset the scan's counts, past the parser's stack; then `f(`
    /// takes a second list as its argument, which the parser drops at `= 1`
    /// on one of its own 1 MiB segments. Under the type check's token bound,
    /// on the checker's own stack, it is answered: not checked, by the
    /// depth measured after the parse.
    #[test]
    fn exe_005_a_yield_list_around_an_argument_the_parser_drops_is_answered_on_the_checkers_stack()
    {
        let script = format!(
            "x = {}f({}yield 1 = 1)\n",
            "yield 1, ".repeat(20_000),
            "yield 1, ".repeat(5_000)
        );
        assert_eq!(
            prescan(&script, &Bounds::TYPE_CHECK),
            Ok(()),
            "the scan passes it"
        );
        let answer = on_the_checkers_stack(|| Checker::default().check(&request(&script, STUBS)));
        assert_eq!(
            answer,
            CheckerMessage::Unchecked {
                cause: Unchecked::Bounds
            }
        );
    }

    /// Past [`MAX_FINDINGS`], the answer holds that many and counts all.
    #[test]
    fn exe_005_findings_past_the_bound_are_counted() {
        let script: String = (0..MAX_FINDINGS + 5)
            .map(|i| format!("repo.count(limit=1, wrong_{i}=1)\n"))
            .collect();
        match Checker::default().check(&request(&script, STUBS)) {
            CheckerMessage::Checked {
                findings,
                findings_total,
                ..
            } => {
                assert_eq!(findings.len(), MAX_FINDINGS);
                assert_eq!(findings_total as usize, MAX_FINDINGS + 5);
            }
            other => panic!("{other:?}"),
        }
    }

    /// EXE-005, F3 of the architect's read of `6b650915` on #251, in the
    /// relative form of #541: the work per diagnostic does not grow with
    /// its column. A line of `a;` yields a diagnostic per statement, none
    /// at a call site; the control is the same statements one to a line.
    /// Each script fills the byte bound, 64 KiB (#580; before it, the type
    /// check's token bound, just under 100 KiB), within a statement of it.
    ///
    /// Both are checked in this process, three times each and in turn, by a
    /// new checker each time, so no check is answered from an earlier one.
    /// No budget applies here, so the host's 10 s budget and the load the
    /// test meets decide nothing. The best check of the one line costs at
    /// most three times the best over lines: load slows both alike. That
    /// a check past its budget is a `timeout` is the host's, tested in
    /// `callgate`'s `exe_005_a_checker_that_hangs_on_every_script_costs_each_its_budget`.
    #[test]
    fn exe_005_a_diagnostic_on_one_long_line_costs_what_it_costs_on_a_line_of_its_own() {
        // Each statement is two bytes, `a;` or `a` and its line break.
        let head = "x = repo.list_issues(owner=\"acme\", repo=\"docs\")\n";
        let bound = Bounds::TYPE_CHECK;
        let statements = (callgate_proto::MAX_SCRIPT_BYTES - head.len() - 1) / 2;
        let script = |statement: &str| format!("{head}{}\n", statement.repeat(statements));
        let (one_line, lines) = (script("a;"), script("a\n"));
        for script in [&one_line, &lines] {
            assert!(script.len() <= callgate_proto::MAX_SCRIPT_BYTES);
            assert_eq!(prescan(script, &bound), Ok(()));
        }
        let check = |script: &str| {
            let began = std::time::Instant::now();
            let answer = Checker::default().check(&request(script, STUBS));
            let took = began.elapsed();
            // Checked, and nothing refused: no diagnostic is at a call site.
            assert_eq!(findings(&answer), Vec::new());
            took
        };
        let (mut best_one_line, mut best_lines) =
            (std::time::Duration::MAX, std::time::Duration::MAX);
        for _ in 0..3 {
            best_one_line = best_one_line.min(check(&one_line));
            best_lines = best_lines.min(check(&lines));
        }
        // The two times, for the record of a run (`--success-output`).
        eprintln!("best of three: one line {best_one_line:?}, lines {best_lines:?}");
        assert!(
            best_one_line <= best_lines * 3,
            "the one line took {best_one_line:?} at best, the lines {best_lines:?}: more than three times"
        );
    }

    /// The bare-name hint names only the callable tools it is given.
    #[test]
    fn exe_005_a_bare_name_suggests_only_callable_tools() {
        let mut only_repo = request("lookup(key='k')\nlist_issues(owner='a', repo='d')\n", STUBS);
        only_repo.callable = vec!["repo.list_issues".into()];
        let found = findings(&Checker::default().check(&only_repo));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].2, "list_issues");
    }

    // --- #251, review at 77f4f27e, A1 and A2: what a mismatch refuses ---------------------

    /// A1: a mistyped keyword refuses only when its value is a literal
    /// constant: a number (with a unary minus), a string, bytes, `True`,
    /// `False` or `None`. An f-string without a replacement field is a
    /// string literal; one with a field is not (the ruling on #251). Every
    /// other value refuses nothing, whatever `ty` says of its type. Each
    /// call here is mistyped to `ty`.
    #[test]
    fn exe_005_only_a_literal_of_the_wrong_type_refuses() {
        let script = "repo.count(limit='7')\n\
                      repo.count(limit=-1.5)\n\
                      repo.count(limit=b'7')\n\
                      repo.count(limit=None)\n\
                      alpha.lookup(key=True)\n\
                      alpha.lookup(key=-3)\n\
                      repo.count(limit=f'seven')\n\
                      s = 'seven'\n\
                      repo.count(limit=s)\n\
                      repo.count(limit=s.upper)\n\
                      repo.count(limit={'k': 'v'}['k'])\n\
                      repo.count(limit=str(7))\n\
                      repo.count(limit=['7'])\n\
                      repo.count(limit=('7',))\n\
                      repo.count(limit={'7'})\n\
                      repo.count(limit={'n': 7})\n\
                      repo.count(limit=s if s else None)\n\
                      repo.count(limit=lambda: 7)\n\
                      repo.count(limit=f'{s}')\n";
        let found = findings(&Checker::default().check(&request(script, STUBS)));
        let refused: Vec<(u32, FindingKind)> = found.iter().map(|(l, k, _, _)| (*l, *k)).collect();
        assert_eq!(
            refused,
            (1..=7)
                .map(|line| (line, FindingKind::ArgumentType))
                .collect::<Vec<_>>(),
            "{found:#?}"
        );
    }

    /// A2: a diagnostic counts only when the innermost call around it is the
    /// tool call itself. Each line has one inside a call that is not a tool
    /// call, within a tool call's keyword: none refuses.
    #[test]
    fn exe_005_a_diagnostic_in_a_nested_call_is_not_the_tool_calls() {
        let script = "def double(n):\n    return n * 2\n\n\
                      def run(items: list[str] | None, owners: list[str | None], \
                      counts: dict[str, int], key: str | None, names: list[str]):\n    \
                      repo.count(limit=len(items))\n    \
                      alpha.lookup(key=', '.join(owners))\n    \
                      repo.count(limit=counts.get(key, 0))\n    \
                      repo.count(limit=double(2, 3))\n    \
                      repo.count(limit=double())\n    \
                      alpha.lookup(key=str(repo.count(limit=1)).strip(1))\n    \
                      repo.count(limit=names.index(key))\n";
        let found = findings(&Checker::default().check(&request(script, STUBS)));
        assert_eq!(found, [], "{found:#?}");
    }

    // --- #251, (B): calls to tools whose stub takes `**kwargs` ----------------------------

    /// The six rows of the architect's answer (B) on #251 (comment
    /// 8012359249), as the stub generator writes them: no `properties` and
    /// not closed; `additionalProperties: int`; closed; declared parameters
    /// and `additionalProperties: true`; declared parameters only; a stub
    /// the bound or the visit budget cut.
    const ROWS: &str = "# server: svc · 6 tools\n\
                        \"\"\"Server `svc` is `svc` in scripts.\"\"\"\n\
                        from typing import Any\n\n\
                        def open_any(**kwargs: Any) -> Any: ...\n\
                        def typed(**kwargs: int) -> Any: ...\n\
                        def closed() -> Any: ...\n\
                        def more(*, key: str, **kwargs: Any) -> Any: ...\n\
                        def strict(*, key: str) -> Any: ...\n\
                        def cut(**kwargs: Any) -> Any: ...\n";

    /// The findings at each call of `script`, one call per line, against
    /// [`ROWS`]: `(line, kind, argument)`.
    fn verdicts(script: &str) -> Vec<(u32, FindingKind, Option<String>)> {
        let request = CheckRequest {
            script: script.to_owned(),
            stubs: ROWS.to_owned(),
            callable: [
                "svc.open_any",
                "svc.typed",
                "svc.closed",
                "svc.more",
                "svc.strict",
                "svc.cut",
            ]
            .map(String::from)
            .to_vec(),
        };
        findings(&Checker::default().check(&request))
            .into_iter()
            .map(|(line, kind, _, argument)| (line, kind, argument))
            .collect()
    }

    /// The findings of `script` against [`ROWS`], whole.
    fn row_findings(script: &str) -> Vec<Finding> {
        let request = CheckRequest {
            script: script.to_owned(),
            stubs: ROWS.to_owned(),
            callable: ["svc.open_any", "svc.typed", "svc.more", "svc.strict"]
                .map(String::from)
                .to_vec(),
        };
        match Checker::default().check(&request) {
            CheckerMessage::Checked { findings, .. } => findings,
            other => panic!("not checked: {other:?}"),
        }
    }

    /// What a finding says the tool takes. It names no type: the host says
    /// that from its own stubs (A-2 of the delta read of #251).
    fn expected(finding: &Finding) -> Vec<&str> {
        finding.expected.iter().map(String::as_str).collect()
    }

    fn at(line: u32, kind: FindingKind, argument: &str) -> (u32, FindingKind, Option<String>) {
        (
            line,
            kind,
            Some(argument.to_owned()).filter(|a| !a.is_empty()),
        )
    }

    /// Row 1: any keyword is taken; a positional argument still refuses.
    #[test]
    fn exe_005_an_open_tool_takes_any_keyword_and_no_positional_argument() {
        let found = verdicts(
            "svc.open_any(order='o-' + '1', n=3)\n\
             svc.open_any(anything=None)\n\
             svc.open_any('o-1')\n",
        );
        assert_eq!(
            found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
            [(3, FindingKind::PositionalArgument)],
            "{found:?}"
        );
        // What the finding says the tool takes is its stub's `**kwargs`,
        // not "no arguments".
        let whole = row_findings("svc.open_any('o-1')\n");
        assert_eq!(whole.len(), 1, "{whole:?}");
        assert_eq!(expected(&whole[0]), ["**kwargs"]);
    }

    /// Row 2: each keyword is checked against the `**kwargs` type.
    #[test]
    fn exe_005_typed_keywords_are_checked_against_their_type() {
        let found = verdicts(
            "svc.typed(n=3, m=4)\n\
             svc.typed(n='three')\n\
             svc.typed(3)\n",
        );
        assert_eq!(
            found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
            [
                (2, FindingKind::ArgumentType),
                (3, FindingKind::PositionalArgument)
            ],
            "{found:?}"
        );
        assert_eq!(found[0], at(2, FindingKind::ArgumentType, "n"));
        // The finding names the `**kwargs` parameter, whose annotation is
        // the type the host shows (A-2 of the delta read of #251).
        let whole = row_findings("svc.typed(n='three')\n");
        assert_eq!(whole.len(), 1, "{whole:?}");
        assert_eq!(expected(&whole[0]), ["**kwargs"]);
    }

    /// Row 3: a closed tool without properties takes no argument.
    #[test]
    fn exe_005_a_closed_tool_without_properties_takes_no_argument() {
        let found = verdicts(
            "svc.closed()\n\
             svc.closed(order='o-1')\n\
             svc.closed('o-1')\n",
        );
        assert_eq!(
            found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
            [
                (2, FindingKind::UnknownArgument),
                (3, FindingKind::PositionalArgument)
            ],
            "{found:?}"
        );
        assert_eq!(found[0], at(2, FindingKind::UnknownArgument, "order"));
    }

    /// Row 4: declared parameters and more keywords. A misspelt declared
    /// name is one of the keywords, so only the missing required one
    /// refuses.
    #[test]
    fn exe_005_declared_parameters_with_more_keywords() {
        let found = verdicts(
            "svc.more(key='k', extra=1)\n\
             svc.more(kye='k')\n\
             svc.more('k')\n",
        );
        assert_eq!(
            found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
            [
                (2, FindingKind::MissingArgument),
                (3, FindingKind::PositionalArgument),
                (3, FindingKind::MissingArgument)
            ],
            "{found:?}"
        );
        assert_eq!(found[0], at(2, FindingKind::MissingArgument, "key"));
        let whole = row_findings("svc.more(kye='k')\n");
        assert_eq!(whole.len(), 1, "{whole:?}");
        assert_eq!(expected(&whole[0]), ["key", "**kwargs"]);
    }

    /// Row 5: declared parameters only. A misspelt name and an extra one
    /// refuse.
    #[test]
    fn exe_005_declared_parameters_only() {
        let found = verdicts(
            "svc.strict(key='k')\n\
             svc.strict(kye='k')\n\
             svc.strict(key='k', extra=1)\n\
             svc.strict('k')\n",
        );
        assert_eq!(
            found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
            [
                (2, FindingKind::UnknownArgument),
                (2, FindingKind::MissingArgument),
                (3, FindingKind::UnknownArgument),
                (4, FindingKind::PositionalArgument),
                (4, FindingKind::MissingArgument)
            ],
            "{found:?}"
        );
        assert_eq!(found[0], at(2, FindingKind::UnknownArgument, "kye"));
        assert_eq!(found[2], at(3, FindingKind::UnknownArgument, "extra"));
        let whole = row_findings("svc.strict(kye='k')\n");
        assert_eq!(expected(&whole[0]), ["key"]);
    }

    /// Row 6: a cut stub takes any keyword, as row 1.
    #[test]
    fn exe_005_a_cut_tool_takes_any_keyword_and_no_positional_argument() {
        let found = verdicts("svc.cut(p={'deep_field': 'x'})\nsvc.cut(1)\n");
        assert_eq!(
            found.iter().map(|f| (f.0, f.1)).collect::<Vec<_>>(),
            [(2, FindingKind::PositionalArgument)],
            "{found:?}"
        );
    }

    /// C3 of the architect's review of #251: a name over the bound is not
    /// sent in part (the host could only redact it after the cut); the
    /// finding holds the fixed marker instead.
    #[test]
    fn exe_005_a_name_over_the_bound_is_sent_as_the_marker() {
        let long = format!("secret_{}", "x".repeat(600));
        let script = format!("repo.count(limit=1, {long}=1)\nrepo.{long}()\n");
        let found = findings(&Checker::default().check(&request(&script, STUBS)));
        assert_eq!(
            found,
            [
                (
                    1,
                    FindingKind::UnknownArgument,
                    "repo.count".to_owned(),
                    Some(callgate_proto::typecheck::LONG_NAME.to_owned())
                ),
                (
                    2,
                    FindingKind::UnknownTool,
                    callgate_proto::typecheck::LONG_NAME.to_owned(),
                    None
                ),
            ]
        );
    }

    /// D2: past [`MAX_FINDINGS`] the answer holds the first that many by
    /// line, and counts each distinct finding once, however many times ty
    /// reports it.
    #[test]
    fn exe_005_the_first_findings_by_line_are_kept_and_all_are_counted() {
        let script: String = (0..MAX_FINDINGS * 3)
            .rev()
            .map(|i| format!("repo.count(limit=1, wrong_{i}=1)\n"))
            .collect();
        match Checker::default().check(&request(&script, STUBS)) {
            CheckerMessage::Checked {
                findings,
                findings_total,
                ..
            } => {
                assert_eq!(findings.len(), MAX_FINDINGS);
                assert_eq!(findings_total as usize, MAX_FINDINGS * 3);
                let lines: Vec<u32> = findings.iter().map(|finding| finding.line).collect();
                let first: Vec<u32> = (1..=u32::try_from(MAX_FINDINGS).expect("few")).collect();
                assert_eq!(lines, first);
            }
            other => panic!("{other:?}"),
        }
    }

    // --- D4 of the architect's review of #251: where the checker and the worker could disagree

    /// A section of the stubs that does not parse gives its module no
    /// functions here, while the worker still binds them: its calls refuse
    /// nothing. The other sections are checked as before.
    #[test]
    fn exe_005_a_section_that_does_not_parse_refuses_nothing() {
        let stubs = "# server: repo · 2 tools\n\
                     \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                     from typing import Any\n\n\
                     def list_issues(*, owner: str, repo: str) -> Any: ...\n\
                     def count(*, limit: int) -> Any: ...\n\
                     # server: alpha · 1 tool\n\
                     \"\"\"Server `alpha` is `alpha` in scripts.\"\"\"\n\
                     from typing import Any\n\n\
                     def lookup(*, key: str -> Any: ...\n";
        let script = "alpha.lookup(key='k')\nalpha.lookup(wrong=1)\nalpha.other()\n\
                      repo.count(limit=1, wrong=1)\n";
        let found = findings(&Checker::default().check(&request(script, stubs)));
        assert_eq!(
            found,
            [(
                4,
                FindingKind::UnknownArgument,
                "repo.count".to_owned(),
                Some("wrong".to_owned())
            )]
        );
    }

    /// A lone `\r` ends a line, as Python's tokenizer (and Monty's, and
    /// ty's) counts lines: a finding after one is on the line ty reports,
    /// and still found.
    #[test]
    fn exe_005_a_lone_carriage_return_ends_a_line() {
        let script = "s = '''a\rb'''\nrepo.count(limit=1, wrong=1)\n";
        let found = findings(&Checker::default().check(&request(script, STUBS)));
        assert_eq!(
            found,
            [(
                3,
                FindingKind::UnknownArgument,
                "repo.count".to_owned(),
                Some("wrong".to_owned())
            )]
        );
    }

    /// A server named as a module the sandbox provides (`json`, `time`,
    /// `re`): a script may import that module, which then is not the
    /// server's, so no call through the name refuses anything.
    #[test]
    fn exe_005_a_server_named_as_a_sandbox_module_refuses_nothing() {
        for server in ["json", "time", "re"] {
            let stubs = format!(
                "# server: {server} · 1 tool\n\
                 \"\"\"Server `{server}` is `{server}` in scripts.\"\"\"\n\
                 from typing import Any\n\n\
                 def loads(*, text: str) -> Any: ...\n"
            );
            for script in [
                format!("{server}.loads(text='x')\n{server}.loads(s='x')\n{server}.dumps(1)\n"),
                format!("import {server}\n{server}.loads('x')\n"),
            ] {
                let answer = Checker::default().check(&CheckRequest {
                    script: script.clone(),
                    stubs: stubs.clone(),
                    callable: vec![format!("{server}.loads")],
                });
                assert!(
                    matches!(&answer, CheckerMessage::Checked { findings, .. } if findings.is_empty()),
                    "{server}: {script:?}: {answer:?}"
                );
            }
        }
    }

    /// D-1 and D-2 of the delta read of #251 at `23a1ae57`: chains whose
    /// names are keywords, and a lambda's default of keyword operands, are
    /// within the pre-scan's bounds at the bound, so checked, and not
    /// checked one over. Each is checked on a thread with the stack the
    /// checker answers on, its process's main thread's 8 MiB.
    #[test]
    fn exe_005_keyword_chains_and_defaults_past_the_bounds_are_not_checked() {
        let unchecked = |answer: &CheckerMessage| {
            matches!(
                answer,
                CheckerMessage::Unchecked {
                    cause: Unchecked::Bounds
                }
            )
        };
        let check = |script: String| {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .stack_size(8 * 1024 * 1024)
                    .spawn_scoped(scope, || Checker::default().check(&request(&script, STUBS)))
                    .expect("a thread")
                    .join()
                    .expect("checked")
            })
        };
        for (unit, each) in [(".type", 1), (".type()", 2), (".match[0]", 2), (".in", 1)] {
            let chain = unit.repeat(Bounds::TYPE_CHECK.postfix / each);
            let at = check(format!("x = a{chain}\n"));
            assert!(!unchecked(&at), "{unit} at the bound: {at:?}");
            let over = check(format!("x = a{chain}.b\n"));
            assert!(unchecked(&over), "{unit} one over: {over:?}");
        }
        for op in ["*", "**", "/"] {
            let default =
                |n: usize| format!("f = lambda a=type{}: 0\n", format!("{op}type").repeat(n));
            let at = check(default(Bounds::TYPE_CHECK.operators - 1));
            assert!(!unchecked(&at), "{op} at the bound: {at:?}");
            let over = check(default(Bounds::TYPE_CHECK.operators));
            assert!(unchecked(&over), "{op} one over: {over:?}");
        }
    }

    /// A-5 of the delta read of #251 at `23a1ae57`: a `missing-argument`
    /// of a call that is no tool call refuses nothing, even when the name
    /// it misses is one of the tool's parameters: `obj.size()` inside
    /// `repo.count(...)`'s arguments, and `.index()` called on what
    /// `kv.find(...)` returns. ty reports a missing argument on the whole
    /// call it is missing from (`all_arguments_range` in ty's `bind.rs`),
    /// so only a diagnostic whose range is the tool call's own is the tool
    /// call's. The tool call's own missing argument still refuses.
    #[test]
    fn exe_005_a_missing_argument_of_a_call_that_is_no_site_refuses_nothing() {
        const KV: &str = "# server: kv · 1 tool\n\
                          \"\"\"Server `kv` is `kv` in scripts.\"\"\"\n\
                          from typing import Any\n\n\
                          class Found:\n    def index(self, value: str) -> int: ...\n\n\
                          def find(*, value: str) -> Found: ...\n";
        let mut checker = Checker::default();
        let inner = "class Obj:\n    def size(self, limit: int) -> int:\n        return limit\n\n\
                     obj = Obj()\nrepo.count(limit=obj.size())\n";
        let found = findings(&checker.check(&request(inner, STUBS)));
        assert!(found.is_empty(), "{found:?}");
        let chained = CheckRequest {
            script: "kv.find(value=\"x\").index()\n".into(),
            stubs: KV.into(),
            callable: vec!["kv.find".into()],
        };
        let found = findings(&checker.check(&chained));
        assert!(found.is_empty(), "{found:?}");
        let own = findings(&checker.check(&request("repo.count()\n", STUBS)));
        assert_eq!(
            own,
            [(
                1,
                FindingKind::MissingArgument,
                "repo.count".to_owned(),
                Some("limit".to_owned())
            )]
        );
    }

    /// D-3 of the delta read of #251 at `23a1ae57`: the answer names the
    /// modules whose sections the checker left out (D4), in the stubs'
    /// order, so the host can record that calls through them went
    /// unchecked: a section that does not parse, and a server named as a
    /// module the sandbox provides or as one the checker binds itself. A
    /// request with nothing left out names none.
    #[test]
    fn exe_005_the_answer_names_the_sections_it_left_out() {
        let left_out = |answer: &CheckerMessage| match answer {
            CheckerMessage::Checked { left_out, .. } => left_out.clone(),
            other => panic!("not checked: {other:?}"),
        };
        let mut checker = Checker::default();
        assert_eq!(
            left_out(&checker.check(&request("repo.count(limit=1)\n", STUBS))),
            Vec::<String>::new()
        );
        let stubs = "# server: repo · 2 tools\n\
                     \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                     from typing import Any\n\n\
                     def list_issues(*, owner: str, repo: str) -> Any: ...\n\
                     def count(*, limit: int) -> Any: ...\n\
                     # server: alpha · 1 tool\n\
                     from typing import Any\n\n\
                     def lookup(*, key: str -> Any: ...\n\
                     # server: json · 1 tool\n\
                     from typing import Any\n\n\
                     def loads(*, text: str) -> Any: ...\n\
                     # server: tools · 1 tool\n\
                     from typing import Any\n\n\
                     def ping() -> Any: ...\n";
        let answer = checker.check(&request("repo.count(limit=1)\n", stubs));
        assert_eq!(left_out(&answer), ["alpha", "json", "tools"]);
    }

    /// F2 of the architect's read of `6b650915` on #251: each stub section
    /// passes the scan, the measure and the teardown a script does before
    /// its signatures are read or ty sees it. Next to the ordinary `repo`
    /// and `alpha`, a section whose one annotation is a union of 4,090
    /// `Literal`s (the largest the schema bounds let in), and sections of
    /// each syntax error shape of 8045485017 as one line of 1 MiB, are left
    /// out, by name and in order. The others are checked: `repo`'s wrong
    /// argument is found. On the checker's own stack, with no abort.
    #[test]
    fn exe_005_a_stub_section_past_the_bounds_is_left_out_and_the_others_checked() {
        // A section is no script and has no byte bound (the architect's
        // amendment 8110955972 on #580): its lines stay at 1 MiB.
        let mib = 1 << 20;
        let union = (0..4_090)
            .map(|n| format!("Literal[\"v{n}\"]"))
            .collect::<Vec<_>>()
            .join(" | ");
        let mut stubs = format!(
            "{STUBS}# server: wide · 1 tool\n\
             from typing import Any, Literal\n\n\
             def pick(*, choice: {union}) -> Any: ...\n"
        );
        let mut expected = vec!["wide".to_owned()];
        for (n, (_, head, step)) in SHAPES.iter().enumerate() {
            let line = format!(
                "{head}{}\n",
                step.repeat((mib - head.len() - 1) / step.len())
            );
            stubs.push_str(&format!("# server: shape{n} · 1 tool\n{line}"));
            expected.push(format!("shape{n}"));
        }
        let script = "repo.count(limit='7')\nwide.pick(choice='v1')\n";
        let answer = on_the_checkers_stack(|| Checker::default().check(&request(script, &stubs)));
        let CheckerMessage::Checked {
            findings, left_out, ..
        } = &answer
        else {
            panic!("not checked: {answer:?}");
        };
        assert_eq!(left_out, &expected);
        assert_eq!(
            findings
                .iter()
                .map(|f| (f.line, f.kind, f.tool.as_str()))
                .collect::<Vec<_>>(),
            [(1, FindingKind::ArgumentType, "repo.count")]
        );
    }

    /// F3 of the architect's read of `6b650915` on #251: the lookups that
    /// place a diagnostic, by binary search and a walk up the calls around
    /// it, give what a scan of every call gives, at every offset of scripts
    /// of nested, chained and side by side calls. A line and a column give
    /// the offset a walk along the line's characters gives, on lines of
    /// ASCII, of other scripts, and ended each way, past their end too.
    #[test]
    fn exe_005_the_lookups_agree_with_a_scan() {
        let scripts = [
            "repo.count(limit=f(g(1), h(2)(3)), x=k(1))\n",
            "repo.list_issues(owner=a.b(c).d(e), repo=f(1)(2)(3))\nlookup(key=repo.count(limit=1))\n",
            "x = [repo.count(limit=i) for i in f(g(h(1)))]\ny = repo.count(limit=(1, f(2), g(h(3), 4)))\n",
            "repo.count(limit=1)(2)(repo.count(limit=f()))\nprint(repo.count(limit=1), lookup(key=2))\n",
        ];
        let stubs = Stubs::new(STUBS);
        for script in scripts {
            let parsed = ruff_python_parser::parse_module(script).expect("it parses");
            let sites = Sites::of(parsed.syntax(), &stubs);
            for offset in 0..=script.len() {
                let offset = TextSize::try_from(offset).expect("small");
                let scanned = sites
                    .sites
                    .iter()
                    .filter(|site| site.range.contains_inclusive(offset))
                    .min_by_key(|site| site.range.len());
                assert_eq!(
                    sites.around(offset).map(|site| site.range),
                    scanned.map(|site| site.range),
                    "{script:?} at {offset:?}"
                );
                for site in &sites.sites {
                    let scanned = sites.arguments.iter().any(|arguments| {
                        *arguments != site.arguments
                            && site.arguments.contains_range(*arguments)
                            && arguments.contains_inclusive(offset)
                    });
                    assert_eq!(
                        sites.in_inner_call(site, offset),
                        scanned,
                        "{script:?}, site {:?}, at {offset:?}",
                        site.range
                    );
                }
            }
        }
        for text in [
            "abc\ndef\r\nghi\rjk",
            "x = 'ชื่อ'\r\ny = 'নাম্বার'\rz = 1\n\u{1F600}a\n",
        ] {
            let lines = Lines::new(text);
            let starts = line_starts(text);
            for line in 0..=starts.len() + 1 {
                for column in 0..text.chars().count() + 3 {
                    let walked = line
                        .checked_sub(1)
                        .and_then(|line| starts.get(line))
                        .zip(column.checked_sub(1))
                        .map(|(start, within)| {
                            let at = start
                                + text[*start..]
                                    .chars()
                                    .take(within)
                                    .map(char::len_utf8)
                                    .sum::<usize>();
                            TextSize::try_from(at).expect("small")
                        });
                    assert_eq!(
                        lines.offset(line, column),
                        walked,
                        "{text:?}: line {line}, column {column}"
                    );
                }
            }
        }
    }

    /// D-4 of the delta read of #251 at `23a1ae57`: the cap bounds what the
    /// count holds, not only the findings kept. Past `MAX_FINDINGS_COUNTED`
    /// distinct findings the count holds no more, the total is one more,
    /// "at least that many"; a finding seen before still counts once; and
    /// a finding that comes twice past the cap is kept once.
    #[test]
    fn exe_005_past_the_count_bound_the_total_says_at_least() {
        use callgate_proto::typecheck::MAX_FINDINGS_COUNTED;
        let at = |line: u32| Finding {
            line,
            column: 1,
            kind: FindingKind::UnknownArgument,
            tool: "repo.count".into(),
            argument: Some("wrong".into()),
            expected: vec!["limit".into()],
            candidates: Vec::new(),
        };
        let counted = MAX_FINDINGS_COUNTED;
        let mut found = Found::default();
        for line in 1..=counted {
            found.add(at(line));
        }
        found.add(at(1));
        assert_eq!(found.seen.len(), counted as usize);
        // Past the bound, earlier by column than every finding kept.
        let mut first = at(1);
        first.column = 0;
        found.add(first.clone());
        found.add(first);
        // Two more past the bound: counted as one more, and not held.
        found.add(at(counted + 1));
        found.add(at(counted + 2));
        assert_eq!(found.seen.len(), counted as usize, "held past the bound");
        let CheckerMessage::Checked {
            findings,
            findings_total,
            ..
        } = found.answer(Vec::new())
        else {
            panic!("not checked");
        };
        assert_eq!(findings_total, counted + 1, "at least");
        assert_eq!(findings.len(), MAX_FINDINGS);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.column == 0)
                .count(),
            1,
            "kept once"
        );
    }

    /// D-5 of the delta read of #251 at `23a1ae57`: `\r\n` ends one line,
    /// as the plan counts it too.
    #[test]
    fn exe_005_a_crlf_ends_one_line() {
        let script = "x = 1\r\nrepo.count(limit=1, wrong=1)\r\n";
        let found = findings(&Checker::default().check(&request(script, STUBS)));
        assert_eq!(
            found,
            [(
                2,
                FindingKind::UnknownArgument,
                "repo.count".to_owned(),
                Some("wrong".to_owned())
            )]
        );
    }

    /// The four shapes of 8045485017 and shape 1's two variants, each a
    /// syntax error the parser still builds a whole tree for: one line of
    /// `step`s after `head`.
    const SHAPES: [(&str, &str, &str); 6] = [
        ("1: attributes with no name", "x = a", ".. "),
        ("1: calls on attributes with no name", "x = a", ".()"),
        ("1: subscripts on attributes with no name", "x = a", ".[0]"),
        ("2: yields after commas", "x = yield 1", ", yield 1"),
        ("3: closers of another kind", "x = ", "f(],"),
        (
            "4: or, and and < under lambdas",
            "x = ",
            "1 or 1 and 1 < lambda: ",
        ),
    ];

    /// `f` on a thread with the checker's own stack, [`crate::STACK_BYTES`].
    fn on_the_checkers_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(crate::STACK_BYTES)
                .spawn_scoped(scope, f)
                .expect("a thread")
                .join()
                .expect("no panic")
        })
    }

    /// The depth of `source`'s tree, as the checker measures it: a script
    /// within the byte bound.
    fn depth(source: &str) -> usize {
        callgate_proto::tree::depth_of(source).expect("within the byte bound")
    }

    /// What the checker answers `script` by its bounds: not checked when
    /// the scan refuses it or its tree is deeper than the type check's
    /// depth bound, and otherwise no finding (every script here is a syntax
    /// error, the worker's to report).
    fn by_its_bounds(script: &str) -> CheckerMessage {
        if prescan(script, &Bounds::TYPE_CHECK).is_err() || depth(script) > Bounds::TYPE_CHECK.depth
        {
            CheckerMessage::Unchecked {
                cause: Unchecked::Bounds,
            }
        } else {
            clean()
        }
    }

    /// The most `step`s after `head` the scan lets one line have, up to a
    /// line at the byte bound.
    fn most_the_scan_passes(head: &str, step: &str) -> usize {
        let line = |n: usize| format!("{head}{}\n", step.repeat(n));
        let mut high = (callgate_proto::MAX_SCRIPT_BYTES - head.len() - 1) / step.len();
        let mut low = 0;
        if prescan(&line(high), &Bounds::TYPE_CHECK).is_ok() {
            return high;
        }
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if prescan(&line(middle), &Bounds::TYPE_CHECK).is_ok() {
                low = middle;
            } else {
                high = middle;
            }
        }
        low
    }

    /// The fewest `step`s after `head` whose tree is deeper than the type
    /// check's depth bound.
    fn past_the_bound(head: &str, step: &str) -> usize {
        let line = |n: usize| format!("{head}{}\n", step.repeat(n));
        let (mut low, mut high) = (0, Bounds::TYPE_CHECK.depth);
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if depth(&line(middle)) > Bounds::TYPE_CHECK.depth {
                high = middle;
            } else {
                low = middle;
            }
        }
        high
    }

    /// Test a of 8045485017, the checker's half: each shape at the largest
    /// script that reaches the checker ([`callgate_proto::MAX_SCRIPT_BYTES`]),
    /// as one line and as lines of as many steps as the scan lets one line
    /// have, and one line just past the depth bound, is answered by its
    /// bounds, on the checker's own stack, with no abort. A tree past the
    /// bound is measured after the parse and taken apart without recursion
    /// before anything recursive (ty, the sites' walk, a drop) touches it.
    /// Run in the debug and the release profile, under `timeout`.
    #[test]
    fn exe_005_the_four_shapes_are_answered_by_their_bounds_at_the_largest_script() {
        let bound = callgate_proto::MAX_SCRIPT_BYTES;
        let mut wrong = Vec::new();
        for (shape, head, step) in SHAPES {
            let one_line = format!(
                "{head}{}\n",
                step.repeat((bound - head.len() - 1) / step.len())
            );
            let short = format!("{head}{}\n", step.repeat(most_the_scan_passes(head, step)));
            let lines = short.repeat(bound / short.len());
            let past = format!("{head}{}\n", step.repeat(past_the_bound(head, step)));
            for (size, script) in [
                ("the byte bound, one line", one_line),
                ("the byte bound of the longest lines the scan passes", lines),
                ("just past the depth bound", past),
            ] {
                assert!(
                    script.len() <= bound,
                    "{shape}, {size}: {} bytes",
                    script.len()
                );
                let expected = by_its_bounds(&script);
                let answer =
                    on_the_checkers_stack(|| Checker::default().check(&request(&script, STUBS)));
                if answer != expected {
                    wrong.push(format!("{shape}, {size}: {answer:?}, not {expected:?}"));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Ruling 8044945570 on #251: the deepest scripts the type check's
    /// bounds admit are checked on a thread of exactly the checker's own
    /// stack ([`crate::STACK_BYTES`]), in the test profile: 200 calls around
    /// a 998-operator chain, the chains at the postfix bound, the depth
    /// bound's own shape, three groups (or calls) one inside the other with
    /// as many operators after each as the scan admits, and a lambda chain
    /// and a conditional-expression chain as long as the bounds admit (F10
    /// of the read of `6b650915`). Each is within every bound, and is
    /// checked (no `crash` of the checker).
    #[test]
    fn exe_005_the_deepest_scripts_the_bounds_admit_are_checked_on_the_checkers_stack() {
        use callgate_proto::prescan::Exceeded;
        let b = Bounds::TYPE_CHECK;
        let mut scripts = vec![(
            "200 calls around 998 operators",
            format!(
                "x = {}1{}{}\n",
                "f(".repeat(b.nesting),
                " + 1".repeat(b.operators - 2),
                ")".repeat(b.nesting)
            ),
        )];
        for (name, open) in [
            ("groups at the depth bound", "("),
            ("calls at the depth bound", "f("),
        ] {
            let shape = |n: usize| {
                format!(
                    "x = {}1{}\n",
                    open.repeat(3),
                    format!("{})", " + 1".repeat(n)).repeat(3)
                )
            };
            let (mut low, mut high) = (0, b.operators);
            while high - low > 1 {
                let middle = low + (high - low) / 2;
                if prescan(&shape(middle), &b).is_ok() {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            assert_eq!(
                prescan(&shape(high), &b),
                Err(Exceeded::Depth),
                "{name}: one more operator is past the depth bound"
            );
            scripts.push((name, shape(low)));
        }
        for (unit, each) in [(".type", 1), (".type()", 2), (".match[0]", 2), (".in", 1)] {
            scripts.push((unit, format!("x = a{}\n", unit.repeat(b.postfix / each))));
        }
        // F10 of the architect's read of `6b650915`: a lambda chain and a
        // conditional-expression chain, each as long as the bounds admit:
        // one more link is past the scan or the depth bound.
        for (name, link) in [
            ("a lambda chain at the bound", "lambda: "),
            ("a conditional chain at the bound", "1 if 1 else "),
        ] {
            let shape = |n: usize| format!("x = {}1\n", link.repeat(n));
            let admitted = |n: usize| prescan(&shape(n), &b).is_ok() && depth(&shape(n)) <= b.depth;
            let (mut low, mut high) = (0, b.depth + 1);
            assert!(!admitted(high), "{name}: a link adds no level");
            while high - low > 1 {
                let middle = low + (high - low) / 2;
                if admitted(middle) {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            assert!(low > 0, "{name}: no link is admitted");
            scripts.push((name, shape(low)));
        }
        for (name, script) in scripts {
            assert_eq!(prescan(&script, &b), Ok(()), "{name} is within the bounds");
            let measured = depth(&script);
            assert!(measured <= b.depth, "{name}: {measured} deep");
            let answer =
                on_the_checkers_stack(|| Checker::default().check(&request(&script, STUBS)));
            assert!(
                matches!(answer, CheckerMessage::Checked { .. }),
                "{name}, {measured} deep: {answer:?}"
            );
        }
    }

    // --- the ruling on the 1 MiB finding: the type check's token bound ----------------------

    /// A script at the byte bound is checked: `repo`'s wrong argument on
    /// its first line is found. One byte more and it is not checked, as
    /// `bounds`, before any lexer runs (#580; before it, the token bound,
    /// which a server's stub section still has: a section past it is left
    /// out, below). On the checker's own stack.
    #[test]
    fn exe_005_a_script_at_the_byte_bound_is_checked_and_one_byte_more_is_not() {
        let head = "repo.count(limit='7')\n";
        let bound = callgate_proto::MAX_SCRIPT_BYTES;
        let passes = (bound - head.len()) / "pass\n".len();
        let rest = bound - head.len() - passes * "pass\n".len();
        let at = format!("{head}{}{}", "pass\n".repeat(passes), "\n".repeat(rest));
        assert_eq!(at.len(), bound);
        let past = format!("{at}\n");
        let (at, past) = on_the_checkers_stack(|| {
            let mut checker = Checker::default();
            (
                checker.check(&request(&at, STUBS)),
                checker.check(&request(&past, STUBS)),
            )
        });
        assert_eq!(
            findings(&at)
                .into_iter()
                .map(|(line, kind, tool, _)| (line, kind, tool))
                .collect::<Vec<_>>(),
            [(1, FindingKind::ArgumentType, "repo.count".to_owned())]
        );
        assert!(
            matches!(
                past,
                CheckerMessage::Unchecked {
                    cause: Unchecked::Bounds
                }
            ),
            "{past:?}"
        );
    }

    /// Item 5 of the architect's delta read of #251 at `24a8732a`: a script
    /// may start with a byte order mark (U+FEFF), which the worker's parser
    /// skips. Each finding is where it is in the script without the mark, at
    /// the same line and column, as ruff's line index counts no column for
    /// the mark: a wrong argument on line 1 is still refused.
    #[test]
    fn exe_005_a_script_that_starts_with_a_byte_order_mark_is_refused_where_it_is_wrong() {
        let script = "x = repo.count(limit='7')\nrepo.list_issues(owner='a', repository='d')\n";
        let marked = format!("\u{FEFF}{script}");
        let (plain, with_mark) = on_the_checkers_stack(|| {
            let mut checker = Checker::default();
            (
                checker.check(&request(script, STUBS)),
                checker.check(&request(&marked, STUBS)),
            )
        });
        let at = |message: &CheckerMessage| match message {
            CheckerMessage::Checked { findings, .. } => findings
                .iter()
                .map(|f| (f.line, f.column, f.kind, f.tool.clone(), f.argument.clone()))
                .collect::<Vec<_>>(),
            other => panic!("not checked: {other:?}"),
        };
        assert!(
            at(&plain)
                .iter()
                .any(|(line, _, kind, tool, _)| (*line, *kind, tool.as_str())
                    == (1, FindingKind::ArgumentType, "repo.count")),
            "{:?}",
            at(&plain)
        );
        assert_eq!(at(&with_mark), at(&plain));
    }

    /// The named case of the ruling: 1 MiB of `a` statements, whose check
    /// held about 2.3 GB, past the checker's address space, is not checked, as
    /// `bounds`, and nothing parses it. Since #580 it is past the byte bound,
    /// refused by its length before any lexer runs (the token bound refused
    /// it before).
    #[test]
    fn exe_005_a_1_mib_script_of_short_statements_is_not_checked() {
        let script = "a\n".repeat(1 << 19);
        let answer = on_the_checkers_stack(|| Checker::default().check(&request(&script, STUBS)));
        assert!(
            matches!(
                answer,
                CheckerMessage::Unchecked {
                    cause: Unchecked::Bounds
                }
            ),
            "{answer:?}"
        );
    }

    /// A stub section past the token bound is left out, as one past the
    /// other bounds is (F2), and the others are checked: `repo`'s wrong
    /// argument is found.
    #[test]
    fn exe_005_a_stub_section_past_the_token_bound_is_left_out() {
        // Each `def` is 14 tokens: `def`, its name, `(`, `*`, `,`, `key`,
        // `:`, `str`, `)`, `->`, `Any`, `:`, `...` and the end.
        let functions = Bounds::TYPE_CHECK.tokens / 14 + 1;
        let mut stubs = format!(
            "{STUBS}# server: many · {functions} tools\n\
             from typing import Any\n\n"
        );
        for n in 0..functions {
            stubs.push_str(&format!("def tool{n}(*, key: str) -> Any: ...\n"));
        }
        let answer = on_the_checkers_stack(|| {
            Checker::default().check(&request("repo.count(limit='7')\n", &stubs))
        });
        let CheckerMessage::Checked {
            findings, left_out, ..
        } = &answer
        else {
            panic!("not checked: {answer:?}");
        };
        assert_eq!(left_out, &["many".to_owned()]);
        assert_eq!(
            findings
                .iter()
                .map(|f| (f.line, f.kind, f.tool.as_str()))
                .collect::<Vec<_>>(),
            [(1, FindingKind::ArgumentType, "repo.count")]
        );
    }

    /// The reviewer's prefix (8110535021 on #580): the scan reads the second
    /// `"""` as a string that is never closed, one token to the end of the
    /// text; the parser re-lexes it as the end of the f-string and parses
    /// the rest as code. No bound of the scan holds for what follows it.
    const HIDDEN: &str = "x = f\"\"\"{\"\"\"\n";

    /// The byte bound of the architect's ruling 8110750378 on #580: 64 KiB.
    const BYTES: usize = 64 * 1024;

    /// The reviewer's repro behind [`HIDDEN`]: `brackets` brackets left
    /// open, then `f(` takes a list of `yields` yields as its argument,
    /// which the parser drops at `= 1`.
    fn hidden_repro(brackets: usize, yields: usize) -> String {
        format!(
            "{HIDDEN}y = {}f({}yield 1 = 1)\n",
            "(".repeat(brackets),
            "yield 1, ".repeat(yields)
        )
    }

    /// [`hidden_repro`] of exactly `bytes` bytes: `yields` yields, and as
    /// many brackets as fill the rest.
    fn hidden_repro_of(bytes: usize, yields: usize) -> String {
        let rest = hidden_repro(0, yields).len();
        let code = hidden_repro(bytes - rest, yields);
        assert_eq!(code.len(), bytes);
        code
    }

    /// Texts past the byte bound: one byte past it behind the reviewer's
    /// prefix, with and without yields; brackets the scan refuses for their
    /// nesting (the byte bound answers first); and the reviewer's two
    /// scripts that ended the process at `67cb64c9`, in a debug build
    /// (295,032 bytes) and in a release one (475,032 bytes).
    fn past_the_byte_bound() -> [(&'static str, String); 5] {
        [
            (
                "one byte past, behind the prefix",
                hidden_repro_of(BYTES + 1, 0),
            ),
            (
                "one byte past, with yields",
                hidden_repro_of(BYTES + 1, 5_000),
            ),
            ("brackets the scan refuses", "(".repeat(BYTES + 1)),
            ("the debug build's repro", hidden_repro(250_000, 5_000)),
            ("the release build's repro", hidden_repro(250_000, 25_000)),
        ]
    }

    /// The ruling 8110750378 on #580, finding 1: the checker's stack rests
    /// on the byte bound, not on the scan. The reviewer's repro, sized to
    /// fill the bound, from brackets left open to the end to the most
    /// yields that fit: the type check's scan does not see past the prefix,
    /// the checker parses all of it on its own stack and answers, in either
    /// profile: not checked by its depth, or clean, since a script that
    /// does not parse is the worker's to report.
    #[test]
    fn exe_005_the_reviewers_hidden_text_within_the_byte_bound_is_answered_on_the_checkers_stack() {
        for yields in [0, 1_000, 5_000, 7_000] {
            let script = hidden_repro_of(BYTES, yields);
            assert_eq!(
                prescan(&script, &Bounds::TYPE_CHECK),
                Ok(()),
                "{yields}: the scan does not see past the prefix"
            );
            let answer =
                on_the_checkers_stack(|| Checker::default().check(&request(&script, STUBS)));
            assert!(
                answer == clean()
                    || answer
                        == CheckerMessage::Unchecked {
                            cause: Unchecked::Bounds
                        },
                "{yields} yields: {answer:?}"
            );
        }
    }

    /// The ruling 8110750378 on #580, finding 1, point 3, as amended by
    /// 8110955972: `Checker::check` refuses a script longer than the byte
    /// bound itself, before any lexer runs, whatever its caller checked: it
    /// is not checked, by the type check's bounds. (A stub section is no
    /// script, and keeps the scan's token count.)
    #[test]
    fn exe_005_a_script_past_the_byte_bound_is_not_parsed_by_the_checker() {
        for (name, text) in past_the_byte_bound() {
            assert!(text.len() > BYTES, "{name}");
            let answer = on_the_checkers_stack(|| Checker::default().check(&request(&text, STUBS)));
            assert_eq!(
                answer,
                CheckerMessage::Unchecked {
                    cause: Unchecked::Bounds
                },
                "{name}"
            );
        }
    }

    /// The architect's ruling 8110750378 on #580, point 5: the most the checker
    /// holds while it checks a script, in a process of its own: its peak RSS
    /// over the same process checking nothing. Behind the reviewer's prefix the
    /// scan sees nothing, so what the parse holds is set by the byte bound
    /// alone. The reviewer's repro filling 64 KiB, from brackets left open to
    /// the end (the costliest) to 7,000 yields, through [`Checker::check`] on
    /// the checker's stack, and an ordinary script beside them. Measured for
    /// #580, the costliest: 282 MiB in a debug build and 127 MiB in a release
    /// one (runtime.md, "Parsing stacks"). The bound is twice that or more
    /// (#488's rule): 320 MiB in a release build, 704 MiB in a debug one.
    #[cfg(target_os = "linux")]
    #[test]
    fn exe_005_a_script_within_the_byte_bound_holds_its_measured_memory_in_the_checker() {
        const NAME: &str = "check::tests::exe_005_a_script_within_the_byte_bound_holds_its_measured_memory_in_the_checker";
        const SHAPE: &str = "CALLGATE_TEST_CHECKER_PEAK_SHAPE";
        let room_kb: u64 = if cfg!(debug_assertions) { 704 } else { 320 } * 1024;
        if let Ok(shape) = std::env::var(SHAPE) {
            let script = match shape.strip_prefix("hidden ") {
                Some(yields) => Some(hidden_repro_of(BYTES, yields.parse().expect("a count"))),
                None if shape == "ordinary" => Some("repo.count(limit='7')\n".to_owned()),
                None => None,
            };
            if let Some(script) = script {
                let answer =
                    on_the_checkers_stack(|| Checker::default().check(&request(&script, STUBS)));
                std::hint::black_box(answer);
            }
            let status = std::fs::read_to_string("/proc/self/status").expect("status");
            let peak = status
                .lines()
                .find_map(|line| line.strip_prefix("VmHWM:"))
                .expect("VmHWM")
                .trim()
                .trim_end_matches(" kB")
                .to_owned();
            println!("\nPEAK_KB {peak}");
            return;
        }
        let peak_kb = |shape: &str| -> u64 {
            let run = std::process::Command::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", NAME, "--nocapture", "--test-threads", "1"])
                .env(SHAPE, shape)
                .output()
                .expect("the child");
            let out = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success(), "{shape}: {}\n{out}", run.status);
            out.lines()
                .find_map(|line| line.split_once("PEAK_KB ").map(|(_, kb)| kb))
                .and_then(|kb| kb.split_whitespace().next()?.parse().ok())
                .unwrap_or_else(|| panic!("{shape}: no peak in {out}"))
        };
        let none = peak_kb("none");
        let mut figures = Vec::new();
        for shape in [
            "ordinary",
            "hidden 0",
            "hidden 1000",
            "hidden 5000",
            "hidden 7000",
        ] {
            let peak = peak_kb(shape);
            figures.push((shape, peak.saturating_sub(none) / 1024));
        }
        println!("over {} MiB at rest, in MiB: {figures:?}", none / 1024);
        for (shape, mib) in &figures {
            assert!(
                mib * 1024 < room_kb,
                "{shape}: {mib} MiB, past {} MiB",
                room_kb / 1024
            );
        }
    }
}
