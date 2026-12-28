//! A parsed script's tree, measured and taken apart without recursion
//! (#486; the rule of the architect's comment 8045485017 on #251).
//!
//! The parser builds the whole tree of a script, syntax errors and all,
//! and some scripts with no bracket nesting make a tree as deep as the
//! script is long (`x = a.. .. ..`, `x = yield 1, yield 1, …`). Everything
//! that walks the tree recursively, its drop included, can then overflow
//! its thread's stack, which aborts the process. So a caller parses with
//! `parse_unchecked`, [`measure`]s the tree before anything recursive
//! touches it, refuses a tree past its depth bound, and hands any tree it
//! is done with to [`teardown`]. Both work with a list on the heap, never
//! with the call stack.

use ruff_python_ast::visitor::source_order::{SourceOrderVisitor, TraversalSignal};
use ruff_python_ast::{
    AnyNodeRef, Arguments, Comprehension, DictItem, ElifElseClause, ExceptHandler,
    ExceptHandlerExceptHandler, Expr, ExprAttribute, ExprAwait, ExprBinOp, ExprBoolOp, ExprCall,
    ExprCompare, ExprDict, ExprDictComp, ExprFString, ExprGenerator, ExprIf, ExprLambda, ExprList,
    ExprListComp, ExprNamed, ExprNoneLiteral, ExprSet, ExprSetComp, ExprSlice, ExprStarred,
    ExprSubscript, ExprTString, ExprTuple, ExprUnaryOp, ExprYield, ExprYieldFrom, FStringPartMut,
    InterpolatedElement, InterpolatedStringElement, InterpolatedStringElements, MatchCase,
    ModModule, Parameters, Pattern, PatternArguments, PatternMatchAs, PatternMatchClass,
    PatternMatchMapping, PatternMatchOr, PatternMatchSequence, PatternMatchValue, Stmt,
    StmtAnnAssign, StmtAssert, StmtAssign, StmtAugAssign, StmtClassDef, StmtDelete, StmtExpr,
    StmtFor, StmtFunctionDef, StmtIf, StmtMatch, StmtRaise, StmtReturn, StmtTry, StmtTypeAlias,
    StmtWhile, StmtWith, TypeParam, TypeParamParamSpec, TypeParamTypeVar, TypeParamTypeVarTuple,
    TypeParams, WithItem,
};

/// The deepest syntax tree a script may have, as [`measure`] counts it:
/// one depth rule for a script, whichever process meets the script first
/// (#495). The plan's extractor in `serve` refuses a deeper script before
/// any worker (#486), and the script worker refuses one before its
/// interpreter, on the paths that read no plan. Each proves the bound on
/// its own stack: the extractor's `plan/depth_tests.rs`, the worker's
/// `gather.rs` tests and `exe_003_a_deep_script_…` through `serve`.
pub const MAX_DEPTH: usize = 22_000;

/// The deepest tree [`measure`] can find in a script within the limits:
/// what a worker's `too_deep` may name (#567, criterion 7). Every path
/// refuses a script longer than [`crate::MAX_SCRIPT_BYTES`] before any
/// lexer runs (#580), and such a script puts fewer than
/// [`crate::MAX_TOKENS`] tokens under the parser, however it is lexed. A
/// tree is about as deep as its script has tokens: the deepest of #567's
/// 58 shapes are `-` and `[` repeated, one level a token, with the module
/// and the statement around them, tokens + 2. The bound is twice the token
/// bound, as the stack's figure is doubled, so a shape found later that
/// builds up to two levels a token is still named as it is.
pub const DEEPEST: usize = 2 * crate::MAX_TOKENS;

/// What [`measure`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    /// The most nodes on a path from the module down, the module counted:
    /// every node `ruff`'s source-order visitor enters, and an
    /// interpolation's format spec, which the visitor does not enter but
    /// a walk of the interpolation's parts recurses through, as one more.
    pub depth: usize,
    /// How many nodes the visitor enters, the module counted.
    pub nodes: usize,
}

/// The depth and the size of `module`'s tree, measured without recursion:
/// each node's children are collected one level at a time, and the nodes
/// still to visit are a list on the heap.
pub fn measure(module: &ModModule) -> Measured {
    /// Collects a node's children, and enters none of them.
    struct Children<'a>(Vec<AnyNodeRef<'a>>);
    impl<'a> SourceOrderVisitor<'a> for Children<'a> {
        fn enter_node(&mut self, node: AnyNodeRef<'a>) -> TraversalSignal {
            self.0.push(node);
            TraversalSignal::Skip
        }
    }
    let mut measured = Measured { depth: 0, nodes: 0 };
    let mut pending = vec![(AnyNodeRef::from(module), 1usize)];
    let mut children = Children(Vec::new());
    while let Some((node, at)) = pending.pop() {
        measured.depth = measured.depth.max(at);
        measured.nodes += 1;
        children.0.clear();
        node.visit_source_order(&mut children);
        // An interpolation's children are its expression, then its format
        // spec's parts; the spec is a level between it and its parts.
        let spec = match node {
            AnyNodeRef::InterpolatedElement(element) => element.format_spec.is_some(),
            _ => false,
        };
        for (index, child) in children.0.drain(..).enumerate() {
            let below = if spec && index > 0 { at + 2 } else { at + 1 };
            pending.push((child, below));
        }
    }
    measured
}

/// The depth of the tree the parser builds of `source`, errors included, as
/// [`measure`] counts it; the tree is then taken apart with [`teardown`].
/// For the tests and the fuzz targets, which hold a script's text and no
/// tree. [`measure`] and [`teardown`] use no recursion, but the parse does:
/// the parser grows its own stack only for its own calls (its `stacker`
/// feature, by 1 MiB once less than 100 KiB is left), and a subtree it
/// drops while it parses is dropped with plain recursion, inside such a
/// piece. In a sanitizer build that overflowed libFuzzer's 8 MiB thread,
/// on a script whose tree is 2,830 levels deep (#251). So call it on a
/// stack the size of the product's, [`crate::STACK_BYTES`], which every
/// thread that parses a script runs on.
///
/// `None` for a text longer than [`crate::MAX_SCRIPT_BYTES`], which that
/// stack is not sized for: it is refused before any lexer runs, as every
/// function that parses a script refuses it ([`crate::prescan::within_bytes`];
/// the architect's ruling 8110750378 on #580).
pub fn depth_of(source: &str) -> Option<usize> {
    crate::prescan::within_bytes(source).ok()?;
    let parsed =
        ruff_python_parser::parse_unchecked_source(source, ruff_python_ast::PySourceType::Python);
    let depth = measure(parsed.syntax()).depth;
    teardown(parsed.into_syntax());
    Some(depth)
}

/// Drops `module`'s tree without recursion, whatever its depth (rule 2 of
/// 8045485017): each node is taken out of its parent onto a list on the
/// heap, and dropped there once its own children are out, so no drop
/// reaches more than one level down. Nothing is leaked.
pub fn teardown(module: ModModule) {
    let mut work = Work(Vec::new());
    work.stmts(module.body);
    while let Some(part) = work.0.pop() {
        match part {
            Part::Stmt(stmt) => work.stmt(stmt),
            Part::Expr(expr) => work.expr(expr),
            Part::Pattern(pattern) => work.pattern(pattern),
            Part::Elements(elements) => work.elements(elements),
        }
    }
}

/// A part of a tree still to take apart.
enum Part {
    Stmt(Stmt),
    Expr(Expr),
    Pattern(Pattern),
    Elements(InterpolatedStringElements),
}

/// The parts still to take apart. Each method moves a node's children
/// onto the list and lets the node go, which drops nothing deeper than
/// its own leaves: names, operators, literals' text.
struct Work(Vec<Part>);

impl Work {
    fn stmts(&mut self, stmts: impl IntoIterator<Item = Stmt>) {
        self.0.extend(stmts.into_iter().map(Part::Stmt));
    }

    fn exprs(&mut self, exprs: impl IntoIterator<Item = Expr>) {
        self.0.extend(exprs.into_iter().map(Part::Expr));
    }

    /// Takes a parent's boxed child as the parent holds it, and frees the
    /// box once the child is on the list.
    #[allow(clippy::boxed_local)]
    fn boxed(&mut self, expr: Box<Expr>) {
        self.0.push(Part::Expr(*expr));
    }

    fn optional(&mut self, expr: Option<Box<Expr>>) {
        if let Some(expr) = expr {
            self.boxed(expr);
        }
    }

    fn patterns(&mut self, patterns: impl IntoIterator<Item = Pattern>) {
        self.0.extend(patterns.into_iter().map(Part::Pattern));
    }

    fn parameters(&mut self, parameters: Parameters) {
        let Parameters {
            posonlyargs,
            args,
            vararg,
            kwonlyargs,
            kwarg,
            ..
        } = parameters;
        for with_default in posonlyargs.into_iter().chain(args).chain(kwonlyargs) {
            self.optional(with_default.parameter.annotation);
            self.optional(with_default.default);
        }
        for parameter in vararg.into_iter().chain(kwarg) {
            self.optional(parameter.annotation);
        }
    }

    fn type_params(&mut self, type_params: Option<Box<TypeParams>>) {
        let Some(type_params) = type_params else {
            return;
        };
        for type_param in type_params.type_params {
            match type_param {
                TypeParam::TypeVar(TypeParamTypeVar { bound, default, .. }) => {
                    self.optional(bound);
                    self.optional(default);
                }
                TypeParam::TypeVarTuple(TypeParamTypeVarTuple { default, .. })
                | TypeParam::ParamSpec(TypeParamParamSpec { default, .. }) => {
                    self.optional(default);
                }
            }
        }
    }

    fn arguments(&mut self, arguments: Arguments) {
        let Arguments { args, keywords, .. } = arguments;
        self.exprs(args);
        self.exprs(keywords.into_iter().map(|keyword| keyword.value));
    }

    fn comprehensions(&mut self, generators: impl IntoIterator<Item = Comprehension>) {
        for Comprehension {
            target, iter, ifs, ..
        } in generators
        {
            self.exprs([target, iter]);
            self.exprs(ifs);
        }
    }

    fn stmt(&mut self, stmt: Stmt) {
        match stmt {
            Stmt::FunctionDef(StmtFunctionDef {
                decorator_list,
                type_params,
                parameters,
                returns,
                body,
                ..
            }) => {
                self.exprs(
                    decorator_list
                        .into_iter()
                        .map(|decorator| decorator.expression),
                );
                self.type_params(type_params);
                self.parameters(*parameters);
                self.optional(returns);
                self.stmts(body);
            }
            Stmt::ClassDef(StmtClassDef {
                decorator_list,
                type_params,
                arguments,
                body,
                ..
            }) => {
                self.exprs(
                    decorator_list
                        .into_iter()
                        .map(|decorator| decorator.expression),
                );
                self.type_params(type_params);
                if let Some(arguments) = arguments {
                    self.arguments(*arguments);
                }
                self.stmts(body);
            }
            Stmt::Return(StmtReturn { value, .. }) => self.optional(value),
            Stmt::Delete(StmtDelete { targets, .. }) => self.exprs(targets),
            Stmt::TypeAlias(StmtTypeAlias {
                name,
                type_params,
                value,
                ..
            }) => {
                self.boxed(name);
                self.type_params(type_params);
                self.boxed(value);
            }
            Stmt::Assign(StmtAssign { targets, value, .. }) => {
                self.exprs(targets);
                self.boxed(value);
            }
            Stmt::AugAssign(StmtAugAssign { target, value, .. }) => {
                self.boxed(target);
                self.boxed(value);
            }
            Stmt::AnnAssign(StmtAnnAssign {
                target,
                annotation,
                value,
                ..
            }) => {
                self.boxed(target);
                self.boxed(annotation);
                self.optional(value);
            }
            Stmt::For(StmtFor {
                target,
                iter,
                body,
                orelse,
                ..
            }) => {
                self.boxed(target);
                self.boxed(iter);
                self.stmts(body);
                self.stmts(orelse);
            }
            Stmt::While(StmtWhile {
                test, body, orelse, ..
            }) => {
                self.boxed(test);
                self.stmts(body);
                self.stmts(orelse);
            }
            Stmt::If(StmtIf {
                test,
                body,
                elif_else_clauses,
                ..
            }) => {
                self.boxed(test);
                self.stmts(body);
                for ElifElseClause { test, body, .. } in elif_else_clauses {
                    self.exprs(test);
                    self.stmts(body);
                }
            }
            Stmt::With(StmtWith { items, body, .. }) => {
                for WithItem {
                    context_expr,
                    optional_vars,
                    ..
                } in items
                {
                    self.exprs([context_expr]);
                    self.optional(optional_vars);
                }
                self.stmts(body);
            }
            Stmt::Match(StmtMatch { subject, cases, .. }) => {
                self.boxed(subject);
                for MatchCase {
                    pattern,
                    guard,
                    body,
                    ..
                } in cases
                {
                    self.patterns([pattern]);
                    self.optional(guard);
                    self.stmts(body);
                }
            }
            Stmt::Raise(StmtRaise { exc, cause, .. }) => {
                self.optional(exc);
                self.optional(cause);
            }
            Stmt::Try(StmtTry {
                body,
                handlers,
                orelse,
                finalbody,
                ..
            }) => {
                self.stmts(body);
                for ExceptHandler::ExceptHandler(ExceptHandlerExceptHandler {
                    type_, body, ..
                }) in handlers
                {
                    self.optional(type_);
                    self.stmts(body);
                }
                self.stmts(orelse);
                self.stmts(finalbody);
            }
            Stmt::Assert(StmtAssert { test, msg, .. }) => {
                self.boxed(test);
                self.optional(msg);
            }
            Stmt::Expr(StmtExpr { value, .. }) => self.boxed(value),
            Stmt::Import(_)
            | Stmt::ImportFrom(_)
            | Stmt::Global(_)
            | Stmt::Nonlocal(_)
            | Stmt::Pass(_)
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::IpyEscapeCommand(_) => {}
        }
    }

    fn expr(&mut self, expr: Expr) {
        match expr {
            Expr::BoolOp(ExprBoolOp { values, .. }) => self.exprs(values),
            Expr::Named(ExprNamed { target, value, .. }) => {
                self.boxed(target);
                self.boxed(value);
            }
            Expr::BinOp(ExprBinOp { left, right, .. }) => {
                self.boxed(left);
                self.boxed(right);
            }
            Expr::UnaryOp(ExprUnaryOp { operand, .. }) => self.boxed(operand),
            Expr::Lambda(ExprLambda {
                parameters, body, ..
            }) => {
                if let Some(parameters) = parameters {
                    self.parameters(*parameters);
                }
                self.boxed(body);
            }
            Expr::If(ExprIf {
                test, body, orelse, ..
            }) => {
                self.boxed(test);
                self.boxed(body);
                self.boxed(orelse);
            }
            Expr::Dict(ExprDict { items, .. }) => {
                for DictItem { key, value } in items {
                    self.exprs(key);
                    self.exprs([value]);
                }
            }
            Expr::Set(ExprSet { elts, .. })
            | Expr::List(ExprList { elts, .. })
            | Expr::Tuple(ExprTuple { elts, .. }) => self.exprs(elts),
            Expr::ListComp(ExprListComp {
                elt, generators, ..
            })
            | Expr::SetComp(ExprSetComp {
                elt, generators, ..
            })
            | Expr::Generator(ExprGenerator {
                elt, generators, ..
            }) => {
                self.boxed(elt);
                self.comprehensions(generators);
            }
            Expr::DictComp(ExprDictComp {
                key,
                value,
                generators,
                ..
            }) => {
                self.optional(key);
                self.boxed(value);
                self.comprehensions(generators.into_vec());
            }
            Expr::Await(ExprAwait { value, .. })
            | Expr::YieldFrom(ExprYieldFrom { value, .. })
            | Expr::Starred(ExprStarred { value, .. }) => self.boxed(value),
            Expr::Yield(ExprYield { value, .. }) => self.optional(value),
            Expr::Compare(ExprCompare { operands, .. }) => self.exprs(operands.into_vec()),
            Expr::Call(ExprCall {
                func, arguments, ..
            }) => {
                self.boxed(func);
                self.arguments(arguments);
            }
            Expr::FString(ExprFString { mut value, .. }) => {
                for part in value.iter_mut() {
                    if let FStringPartMut::FString(fstring) = part {
                        self.0
                            .push(Part::Elements(std::mem::take(&mut fstring.elements)));
                    }
                }
            }
            Expr::TString(ExprTString { mut value, .. }) => {
                for tstring in value.iter_mut() {
                    self.0
                        .push(Part::Elements(std::mem::take(&mut tstring.elements)));
                }
            }
            Expr::Attribute(ExprAttribute { value, .. }) => self.boxed(value),
            Expr::Subscript(ExprSubscript { value, slice, .. }) => {
                self.boxed(value);
                self.boxed(slice);
            }
            Expr::Slice(ExprSlice {
                lower, upper, step, ..
            }) => {
                self.optional(lower);
                self.optional(upper);
                self.optional(step);
            }
            Expr::StringLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::NumberLiteral(_)
            | Expr::BooleanLiteral(_)
            | Expr::NoneLiteral(_)
            | Expr::EllipsisLiteral(_)
            | Expr::Name(_)
            | Expr::IpyEscapeCommand(_) => {}
        }
    }

    fn pattern(&mut self, pattern: Pattern) {
        match pattern {
            Pattern::MatchValue(PatternMatchValue { value, .. }) => self.boxed(value),
            Pattern::MatchSequence(PatternMatchSequence { patterns, .. })
            | Pattern::MatchOr(PatternMatchOr { patterns, .. }) => self.patterns(patterns),
            Pattern::MatchMapping(PatternMatchMapping { keys, patterns, .. }) => {
                self.exprs(keys);
                self.patterns(patterns);
            }
            Pattern::MatchClass(PatternMatchClass { cls, arguments, .. }) => {
                self.boxed(cls);
                let PatternArguments {
                    patterns, keywords, ..
                } = arguments;
                self.patterns(patterns);
                self.patterns(keywords.into_iter().map(|keyword| keyword.pattern));
            }
            Pattern::MatchAs(PatternMatchAs { pattern, .. }) => {
                if let Some(pattern) = pattern {
                    self.patterns([*pattern]);
                }
            }
            Pattern::MatchSingleton(_) | Pattern::MatchStar(_) => {}
        }
    }

    /// An f-string's or a t-string's parts: each interpolation's
    /// expression, and its format spec's parts, are taken out first.
    fn elements(&mut self, mut elements: InterpolatedStringElements) {
        for element in elements.iter_mut() {
            if let InterpolatedStringElement::Interpolation(InterpolatedElement {
                expression,
                format_spec,
                ..
            }) = element
            {
                let taken = std::mem::replace(
                    &mut **expression,
                    Expr::NoneLiteral(ExprNoneLiteral::default()),
                );
                self.0.push(Part::Expr(taken));
                if let Some(spec) = format_spec.take() {
                    self.0.push(Part::Elements(spec.elements));
                }
            }
        }
    }
}
