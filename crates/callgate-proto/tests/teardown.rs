//! Test d of the architect's comment 8045485017 on #251 (#486): a parsed
//! script's tree is torn down without recursion and without a leak. The
//! deepest tree the largest script can make (shape 1, `x = a.. .. ..`,
//! about 700,000 levels in 1 MiB), deep trees of each kind of node, and a
//! deep chain in each field the teardown takes apart (point 2 of the
//! tester's read of #494, and #501 for every field the arms of
//! `callgate_proto::tree::Work` take apart) are torn down on a thread
//! with a small stack, and the bytes allocated after are back within
//! [`MARGIN`] of before.
//!
//! The allocator of this test binary counts the bytes it has handed out
//! and not taken back. The file holds one test, so nothing else allocates
//! in the process while it counts.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use callgate_proto::MAX_SCRIPT_BYTES;
use callgate_proto::tree::{measure, teardown};
use ruff_python_ast::{ModModule, PySourceType};

/// Counts the bytes allocated and not yet freed, and the most at once.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed to `System` unchanged; the counts are
// atomics updated beside it.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `System`'s.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is `System`'s.
        unsafe { System.dealloc(pointer, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract is `System`'s.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            let live = LIVE.fetch_add(new_size, Ordering::Relaxed) + new_size;
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// How far the bytes allocated after a teardown may be from before: a
/// thread's own bookkeeping, and nothing of a tree of tens of megabytes.
const MARGIN: usize = 64 * 1024;

/// The stack the teardown runs on: a fraction of what a recursive drop of
/// any of these trees needs.
const SMALL_STACK: usize = 256 * 1024;

/// `f` on a thread with a `stack`-byte stack, joined.
fn on_thread<T: Send>(stack: usize, f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(stack)
            .spawn_scoped(scope, f)
            .expect("a thread")
            .join()
            .expect("the thread ended")
    })
}

/// `code`'s tree, parsed on a thread whose stack holds the parse.
fn parse(code: &str) -> ModModule {
    on_thread(1 << 30, || {
        ruff_python_parser::parse_unchecked_source(code, PySourceType::Python).into_syntax()
    })
}

/// `head`, then `step` `n` times, then `tail` `n` times, after `x = `.
fn nested(head: &str, middle: &str, tail: &str, n: usize) -> String {
    format!("x = {}{middle}{}\n", head.repeat(n), tail.repeat(n))
}

#[test]
fn app_001_a_deep_tree_is_torn_down_without_recursion_or_a_leak() {
    // Shape 1 at the largest script, the byte bound (64 KiB since #580; 1 MiB
    // before): the deepest tree a script can make, two levels for each
    // three-byte step.
    let shape_1 = format!("x = a{}\n", ".. ".repeat((MAX_SCRIPT_BYTES - 7) / 3));
    assert!(shape_1.len() <= MAX_SCRIPT_BYTES);
    // Each kind of node that holds others, nested deep.
    let deep = 50_000;
    // F-strings nest less: the parser takes time quadratic in their nesting
    // (in a debug build, 50,000 levels took 151 s and 50,000 format specs
    // 695 s). A script never gets near that: the plan's scan counts each
    // f-string level twice in its bracket nesting and stops past 200. At
    // 5,000 levels a recursive drop still overflows `SMALL_STACK` in both
    // profiles.
    let strings = 5_000;
    let mut kinds = vec![
        ("shape 1 at the byte bound", shape_1),
        ("unary", nested("-", "1", "", deep)),
        ("binary", format!("x = 1{}\n", " + 1".repeat(deep))),
        ("calls", format!("x = f{}\n", "()".repeat(deep))),
        ("arguments", nested("f(a=", "1", ")", deep)),
        ("subscripts", format!("x = f{}\n", "[0:1:2]".repeat(deep))),
        ("lists", nested("[", "1", "]", deep)),
        ("tuples", nested("(1, ", "1", ")", deep)),
        ("sets", nested("{1, ", "1", "}", deep)),
        ("dicts", nested("{1: ", "1", "}", deep)),
        (
            "comprehensions",
            nested("[a for a in ", "b", " if c]", deep),
        ),
        (
            "dict comprehensions",
            nested("{a: b for a in ", "c", "}", deep),
        ),
        ("generators", nested("(a for a in ", "b", ")", deep)),
        (
            "lambdas",
            nested("lambda a=1, *b, c=2, **d: ", "1", "", deep),
        ),
        ("lambda defaults", nested("lambda a=", "1", ": 0", deep)),
        (
            "conditionals",
            format!("x = 1{}\n", " if c else 1".repeat(deep)),
        ),
        ("comparisons", nested("1 < (", "1", ")", deep)),
        ("boolean operators", nested("1 and (", "1", ")", deep)),
        ("walrus", nested("(a := ", "1", ")", deep)),
        ("await", nested("await ", "1", "", deep)),
        ("yield", nested("(yield ", "1", ")", deep)),
        ("yield from", nested("(yield from ", "1", ")", deep)),
        ("starred", nested("[*", "a", "]", deep)),
        ("f-strings", nested("f\"{", "1", "}\"", strings)),
        ("format specs", nested("f\"{a:{", "1", "}}\"", strings)),
        ("t-strings", nested("t\"{", "1", "}\"", deep)),
    ];
    let mut blocks = String::new();
    for (level, line) in ["if a:", "while a:", "for a in b:", "with a as b:", "try:"]
        .iter()
        .cycle()
        .take(1_000)
        .enumerate()
    {
        blocks.push_str(&" ".repeat(level));
        blocks.push_str(line);
        blocks.push('\n');
    }
    blocks.push_str(&" ".repeat(1_000));
    blocks.push_str("pass\n");
    kinds.push(("blocks", blocks));
    kinds.push((
        "a decorated function in a class",
        format!(
            "@d(a)\nclass C[T: int = str](B, metaclass=M):\n    @d\n    def f[U](a: {}1 = 2, *b: c, **d: e) -> {}1: pass\n",
            "-".repeat(deep),
            "-".repeat(deep)
        ),
    ));
    kinds.push((
        "match",
        format!(
            "match a:\n    case [1, *b] | {{1: c, **d}} | C(1, e=f) | (g as h) if {}1:\n        pass\n",
            "-".repeat(deep)
        ),
    ));
    // Point 2 of the tester's read of #494 (8054744989): a chain of `deep`
    // `-` in each field the teardown must take apart, one field a row. A
    // teardown that let any of these fields drop whole would recurse down
    // its chain and overflow `SMALL_STACK`. Patterns hold no `-` chain, so
    // their rows nest the pattern itself, or an attribute chain in a value
    // pattern.
    let chain = format!("{}1", "-".repeat(deep));
    let c = chain.as_str();
    let case = |pattern: String| format!("match a:\n    case {pattern}:\n        pass\n");
    kinds.extend([
        ("a decorator", format!("@{c}\ndef f(): pass\n")),
        (
            "a type parameter's bound",
            format!("def f[T: {c}](): pass\n"),
        ),
        (
            "a type parameter's default",
            format!("def f[T = {c}](): pass\n"),
        ),
        (
            "a `*` type parameter's default",
            format!("def f[*T = {c}](): pass\n"),
        ),
        (
            "a `**` type parameter's default",
            format!("def f[**T = {c}](): pass\n"),
        ),
        ("a type alias's value", format!("type T = {c}\n")),
        ("a class's base", format!("class C({c}): pass\n")),
        (
            "a class's keyword",
            format!("class C(metaclass={c}): pass\n"),
        ),
        (
            "a positional-only parameter's default",
            format!("def f(a={c}, /): pass\n"),
        ),
        (
            "a positional-only parameter's annotation",
            format!("def f(a: {c}, /): pass\n"),
        ),
        ("a parameter's default", format!("def f(a={c}): pass\n")),
        ("a parameter's annotation", format!("def f(a: {c}): pass\n")),
        ("`*args`'s annotation", format!("def f(*a: {c}): pass\n")),
        (
            "a keyword-only parameter's default",
            format!("def f(*, a={c}): pass\n"),
        ),
        (
            "a keyword-only parameter's annotation",
            format!("def f(*, a: {c}): pass\n"),
        ),
        (
            "`**kwargs`'s annotation",
            format!("def f(**a: {c}): pass\n"),
        ),
        ("a return annotation", format!("def f() -> {c}: pass\n")),
        ("a slice's lower part", format!("x[{c}:]\n")),
        ("a slice's upper part", format!("x[:{c}]\n")),
        ("a slice's step", format!("x[::{c}]\n")),
        ("a keyword argument", format!("f(k={c})\n")),
        ("a `*` argument", format!("f(*{c})\n")),
        ("a `**` argument", format!("f(**{c})\n")),
        ("a `with` item's context", format!("with {c}: pass\n")),
        (
            "a `with` item's target",
            format!("with a as b[{c}]: pass\n"),
        ),
        (
            "a handler's type",
            format!("try:\n    pass\nexcept {c}:\n    pass\n"),
        ),
        (
            "a comprehension's target",
            format!("x = [a for b[{c}] in d]\n"),
        ),
        (
            "a comprehension's iterable",
            format!("x = [a for b in {c}]\n"),
        ),
        (
            "a comprehension's condition",
            format!("x = [a for b in d if {c}]\n"),
        ),
        ("a dict's key", format!("x = {{{c}: 1}}\n")),
        ("a dict's value", format!("x = {{1: {c}}}\n")),
        (
            "a match subject",
            format!("match {c}:\n    case _:\n        pass\n"),
        ),
        ("a match guard", case(format!("_ if {c}"))),
        ("a value pattern", case(format!("b{}", ".c".repeat(deep)))),
        (
            "a class pattern's arguments",
            case(format!("{}b{}", "C(".repeat(deep), ")".repeat(deep))),
        ),
        (
            "a class pattern's keywords",
            case(format!("{}b{}", "C(k=".repeat(deep), ")".repeat(deep))),
        ),
    ]);
    // #501 (point 6 of the tester's read 8059241233 on #494): the rest of
    // the fields that the arms of `callgate_proto::tree::Work` take apart,
    // one field a row. A statement's or an expression's field holds `c`; a
    // pattern row nests the pattern itself, or holds an attribute chain
    // where a pattern takes a dotted name. The list is made from the arms:
    // a field that an earlier row already holds a deep chain in keeps that
    // row. A type alias's name and a walrus's target hold only a name, so
    // no script makes them deep.
    let body = |head: &str| format!("{head}\n    {c}\n");
    kinds.extend([
        // Statements.
        ("a function's body", body("def f():")),
        ("a class's decorator", format!("@{c}\nclass C: pass\n")),
        (
            "a class's type parameter",
            format!("class C[T: {c}]: pass\n"),
        ),
        ("`return`'s value", format!("def f():\n    return {c}\n")),
        ("`del`'s target", format!("del b[{c}]\n")),
        (
            "a type alias's type parameter",
            format!("type T[U: {c}] = int\n"),
        ),
        ("an assignment's target", format!("b[{c}] = 1\n")),
        ("`+=`'s target", format!("b[{c}] += 1\n")),
        ("`+=`'s value", format!("b += {c}\n")),
        (
            "an annotated assignment's target",
            format!("b[{c}]: int = 1\n"),
        ),
        (
            "an annotated assignment's annotation",
            format!("b: {c} = 1\n"),
        ),
        ("an annotated assignment's value", format!("b: int = {c}\n")),
        ("`for`'s target", format!("for b[{c}] in d: pass\n")),
        ("`for`'s iterable", format!("for a in {c}: pass\n")),
        ("`for`'s body", body("for a in b:")),
        ("`for`'s `else`", body("for a in b:\n    pass\nelse:")),
        ("`while`'s test", format!("while {c}: pass\n")),
        ("`while`'s body", body("while a:")),
        ("`while`'s `else`", body("while a:\n    pass\nelse:")),
        ("`if`'s test", format!("if {c}: pass\n")),
        ("`if`'s body", body("if a:")),
        (
            "`elif`'s test",
            format!("if a:\n    pass\nelif {c}:\n    pass\n"),
        ),
        ("`elif`'s body", body("if a:\n    pass\nelif b:")),
        ("`else`'s body", body("if a:\n    pass\nelse:")),
        ("`with`'s body", body("with a:")),
        (
            "a case's body",
            format!("match a:\n    case _:\n        {c}\n"),
        ),
        ("`raise`'s exception", format!("raise {c}\n")),
        ("`raise`'s cause", format!("raise a from {c}\n")),
        (
            "`try`'s body",
            format!("try:\n    {c}\nexcept:\n    pass\n"),
        ),
        ("a handler's body", body("try:\n    pass\nexcept:")),
        (
            "`try`'s `else`",
            body("try:\n    pass\nexcept:\n    pass\nelse:"),
        ),
        ("`try`'s `finally`", body("try:\n    pass\nfinally:")),
        ("`assert`'s test", format!("assert {c}\n")),
        ("`assert`'s message", format!("assert a, {c}\n")),
        // Expressions.
        ("a binary operator's right side", format!("x = 1 + {c}\n")),
        ("a conditional's test", format!("x = a if {c} else b\n")),
        ("a conditional's body", format!("x = {c} if a else b\n")),
        (
            "a list comprehension's element",
            format!("x = [{c} for a in b]\n"),
        ),
        (
            "a set comprehension's element",
            format!("x = {{{c} for a in b}}\n"),
        ),
        (
            "a set comprehension's iterable",
            format!("x = {{a for a in {c}}}\n"),
        ),
        ("a generator's element", format!("x = ({c} for a in b)\n")),
        (
            "a dict comprehension's key",
            format!("x = {{{c}: 1 for a in b}}\n"),
        ),
        (
            "a dict comprehension's value",
            format!("x = {{1: {c} for a in b}}\n"),
        ),
        // Patterns.
        (
            "a sequence pattern",
            case(format!("{}1{}", "[".repeat(deep), "]".repeat(deep))),
        ),
        (
            "an `|` pattern",
            case(format!("{}1{}", "(1 | ".repeat(deep), ")".repeat(deep))),
        ),
        (
            "a mapping pattern's key",
            case(format!("{{b{}: 1}}", ".c".repeat(deep))),
        ),
        (
            "a mapping pattern's value",
            case(format!("{}1{}", "{1: ".repeat(deep), "}".repeat(deep))),
        ),
        (
            "a class pattern's class",
            case(format!("b{}()", ".c".repeat(deep))),
        ),
        (
            "an `as` pattern",
            case(format!("{}1{}", "(".repeat(deep), " as b)".repeat(deep))),
        ),
    ]);
    let mut wrong = Vec::new();
    for (kind, code) in &kinds {
        let before = LIVE.load(Ordering::Relaxed);
        let module = parse(code);
        let depth = measure(&module).depth;
        let built = LIVE.load(Ordering::Relaxed).saturating_sub(before);
        on_thread(SMALL_STACK, move || teardown(module));
        let after = LIVE.load(Ordering::Relaxed);
        if after.abs_diff(before) > MARGIN {
            wrong.push(format!(
                "{kind} ({depth} deep, {built} bytes built): {} bytes allocated before, {after} after",
                before
            ));
        }
        if *kind == "shape 1 at the byte bound" && depth < (MAX_SCRIPT_BYTES - 7) / 3 * 2 {
            wrong.push(format!("shape 1 at the byte bound is only {depth} deep"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
