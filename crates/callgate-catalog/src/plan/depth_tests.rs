//! #486 (the rule of the architect's comment 8045485017 on #251): the
//! extractor bounds the real tree's depth, measured after the parse and
//! before anything recursive touches the tree, and a tree past the bound
//! is refused with [`PlanError::TooDeep`] and torn down without recursion.
//! The scan stays the first refusal; these tests run past it where they
//! show the depth bound working alone.

use ruff_python_ast::PySourceType;

use super::*;

/// The largest script that reaches the extractor: 64 KiB since #580 (the
/// architect's ruling 8110750378), 1 MiB before.
const BOUND: usize = callgate_proto::MAX_SCRIPT_BYTES;

fn shop() -> Tools {
    let mut tools = Tools::new();
    tools.insert(
        "shop".into(),
        ["refund", "get_order"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    );
    tools
}

/// `f` on a thread whose stack holds any parse and any drop these tests
/// make (a test's own measure, not the product's path).
fn roomy<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(scope, f)
            .expect("a thread")
            .join()
            .expect("measured")
    })
}

/// The real depth of `code`'s tree, as [`callgate_proto::tree::measure`]
/// counts it.
fn depth(code: &str) -> usize {
    roomy(|| {
        let parsed = ruff_python_parser::parse_unchecked_source(code, PySourceType::Python);
        let depth = callgate_proto::tree::measure(parsed.syntax()).depth;
        callgate_proto::tree::teardown(parsed.into_syntax());
        depth
    })
}

/// The fewest steps of `code` whose tree is deeper than [`MAX_DEPTH`]
/// (its depth grows with the steps).
fn past_the_bound(code: &dyn Fn(usize) -> String) -> usize {
    let mut high = 1;
    while depth(&code(high)) <= MAX_DEPTH {
        high *= 2;
    }
    let mut low = high / 2;
    // depth(code(low)) <= MAX_DEPTH < depth(code(high)), or low is 0.
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if depth(&code(middle)) <= MAX_DEPTH {
            low = middle;
        } else {
            high = middle;
        }
    }
    high
}

/// [`on_plan_thread`]'s answer without its plan, which is dropped on a
/// roomy thread rather than the test's own. A literal argument nested just
/// under [`MAX_DEPTH`] makes a plan whose JSON value is as deep, and a JSON
/// value's drop is recursive. Only a test can make one: it enters the plan
/// thread past the scan. Each level of a plan's value is a list, tuple or
/// dict, so in a real plan the scan's [`MAX_NESTING`] keeps its values
/// under 200 levels.
fn extracted(code: &str, tools: &Tools) -> Result<(), PlanError> {
    roomy(|| {
        on_plan_thread(code, tools)
            .expect("the plan thread starts")
            .map(drop)
    })
}

/// `step` repeated `n` times between `head` and `tail` (each repeated
/// `n` times too), on one line after `x = `.
fn nested(head: &str, middle: &str, tail: &str, n: usize) -> String {
    format!("x = {}{middle}{}\n", head.repeat(n), tail.repeat(n))
}

/// `head`, then `step` `n` times, `middle`, and `tail` `n` times: the
/// expression `nested` makes, without `x = ` around it.
fn around(head: &str, middle: &str, tail: &str, n: usize) -> String {
    format!("{}{middle}{}", head.repeat(n), tail.repeat(n))
}

/// A call `B(` deep `n` times, `B`: the deep expression of a row that
/// holds one in a statement's or a pattern's field.
fn calls(n: usize) -> String {
    around("B(", "B", ")", n)
}

/// The fewest steps of `code` whose tree is deeper than [`MAX_DEPTH`]. A
/// row whose depth grows by the same amount each step gets it from its
/// depths at 8 and 16 steps, checked at the answer and one fewer; any
/// other from [`past_the_bound`]'s search. A row whose tree does not
/// deepen with its steps fails here.
fn fewest_past_the_bound(row: &str, code: &dyn Fn(usize) -> String) -> usize {
    let (at_8, at_16) = (depth(&code(8)), depth(&code(16)));
    assert!(at_16 > at_8, "{row}: {at_16} deep at 16 steps, {at_8} at 8");
    if (at_16 - at_8) % 8 == 0 {
        let each = (at_16 - at_8) / 8;
        // The depth at no steps: what the row's text holds around them.
        if let Some(base) = at_8.checked_sub(8 * each).filter(|base| *base <= MAX_DEPTH) {
            let n = (MAX_DEPTH - base) / each + 1;
            if depth(&code(n)) > MAX_DEPTH && depth(&code(n - 1)) <= MAX_DEPTH {
                return n;
            }
        }
    }
    past_the_bound(code)
}

/// Each row at the fewest steps past [`MAX_DEPTH`] and one fewer: one
/// fewer is extracted on the extractor's own thread ([`on_plan_thread`]),
/// its walk and its teardown included, and the fewest are refused by
/// their real depth. Every row is valid Python, so the walk runs. What is
/// wrong, one line a row; each row's steps and depth go to stderr.
fn walked_at_the_bound(rows: &[(&str, &dyn Fn(usize) -> String)]) -> Vec<String> {
    let tools = shop();
    let mut wrong = Vec::new();
    for (row, code) in rows {
        let over = fewest_past_the_bound(row, code);
        let (under, over_code) = (code(over - 1), code(over));
        let under_depth = depth(&under);
        match extracted(&under, &tools) {
            Ok(()) => eprintln!("{row}: {} steps, {under_depth} deep, walked", over - 1),
            Err(error) => wrong.push(format!("{row}: {under_depth} deep is refused: {error}")),
        }
        let answer = extracted(&over_code, &tools);
        if answer != Err(PlanError::TooDeep) {
            wrong.push(format!(
                "{row}: {} deep answers {answer:?}",
                depth(&over_code)
            ));
        }
    }
    wrong
}

/// Test c of 8045485017, and the walk's bound on `main` (ruling
/// 8045617870 on #251): valid Python just under [`MAX_DEPTH`] is extracted
/// on the extractor's own thread, its walk and its drop included, and one
/// step deeper is refused by its real depth. The scan is out of the way
/// (the plan thread is entered past it), so only the depth bound refuses.
/// The shapes are the two-frames-a-level ones of the walk (unary
/// operators, calls, attributes, subscripts), an argument (a call inside a
/// call's arguments, and a tool's literal argument the extractor reads as
/// JSON), a lambda's default, nested f-strings and a conditional
/// expression.
#[test]
fn app_001_valid_python_is_refused_by_its_real_depth_past_max_depth() {
    let shapes: [(&str, &dyn Fn(usize) -> String); 10] = [
        ("unary", &|n| nested("-", "1", "", n)),
        ("calls", &|n| format!("x = f{}\n", "()".repeat(n))),
        ("attributes", &|n| format!("x = f{}\n", ".b".repeat(n))),
        ("subscripts", &|n| format!("x = f{}\n", "[0]".repeat(n))),
        ("arguments", &|n| nested("f(", "1", ")", n)),
        ("a literal argument", &|n| {
            format!("shop.refund(order={}1{})\n", "[".repeat(n), "]".repeat(n))
        }),
        ("lambda defaults", &|n| nested("lambda a=", "1", ": 0", n)),
        ("f-strings", &|n| nested("f\"{", "1", "}\"", n)),
        ("conditionals", &|n| {
            format!("x = 1{}\n", " if c else 1".repeat(n))
        }),
        ("not", &|n| nested("not ", "1", "", n)),
    ];
    let wrong = walked_at_the_bound(&shapes);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Point 1 of the tester's read of #494 (8054744989): [`depth`], the
/// product's own [`callgate_proto::tree::measure`], against depths worked
/// out by hand, so that a change to `measure` in either direction fails a
/// test that does not take its expected value from `measure`. A depth is
/// the most nodes on a path from the module down, the module counted as 1.
/// Operators, names given in a `def` and an f-string's literal text are not
/// nodes. A format spec is a level of its own.
#[test]
fn app_001_measure_counts_the_depths_worked_by_hand() {
    let rows: [(&str, String, usize); 5] = [
        // The module (1), the assignment (2), the one `-` (3), the `1` (4).
        // The target `x` is at 3.
        ("`x = -1`", "x = -1\n".to_owned(), 4),
        // The module and the assignment, `MAX_DEPTH - 3` `-`, the `1`:
        // 2 + (MAX_DEPTH - 3) + 1.
        (
            "`x = ` then `MAX_DEPTH - 3` `-` then `1`",
            format!("x = {}1\n", "-".repeat(MAX_DEPTH - 3)),
            MAX_DEPTH,
        ),
        // The module (1), three `if`s (2 to 4), the assignment (5), five
        // `-` (6 to 10), the `1` (11). Each `if`'s `a` is one below its `if`,
        // at most 5, and the target `x` is at 6.
        (
            "three `if` blocks around `x = -----1`",
            "if a:\n if a:\n  if a:\n   x = -----1\n".to_owned(),
            11,
        ),
        // The module (1), the assignment (2), the f-string expression (3),
        // its one f-string part (4), the interpolation `{a:{b}}` (5). Its
        // `a` is at 6. Its format spec is a level (6), so the spec's
        // interpolation `{b}` is at 7 and its `b` at 8.
        (
            "an f-string with a format spec",
            "x = f\"{a:{b}}\"\n".to_owned(),
            8,
        ),
        // The module (1), the `def` (2), its parameters (3), the `return`
        // (3), the `-` (4), the `1` (5).
        (
            "a `def` that returns `-1`",
            "def f():\n    return -1\n".to_owned(),
            5,
        ),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(_, code, by_hand)| depth(code) != *by_hand)
        .map(|(row, code, by_hand)| {
            format!("{row}: measured {} deep, {by_hand} by hand", depth(code))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Proof 1 of the architect's read of #494: test c's rows for every kind
/// of expression that holds others, beyond the ten above: operators,
/// arguments of each kind, slices, `:=`, lambdas, `await` and the yields.
/// Each is walked at the fewest steps past [`MAX_DEPTH`] less one, and
/// refused at the fewest, on the extractor's own thread, in the debug and
/// the release profile. `await` and the yields are inside a function, as
/// the parser takes them without an error. `await await a` is the parser's
/// error ("Await expression cannot be used here"), so its row is in
/// [`app_001_text_the_parser_builds_with_an_error_is_never_walked`], and
/// here each `await` holds the next in parentheses.
#[test]
fn app_001_every_operator_argument_and_lambda_is_walked_at_max_depth() {
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("binary operators", &|n| {
            format!("x = 1{}\n", " + 1".repeat(n))
        }),
        ("powers, deep on the right", &|n| {
            format!("x = 2{}\n", " ** 2".repeat(n))
        }),
        ("unary `~` and `+`", &|n| nested("~+", "1", "", n)),
        ("comparisons", &|n| nested("1 < (", "1", ")", n)),
        ("boolean operators", &|n| nested("1 and (", "1", ")", n)),
        ("conditionals in the test", &|n| {
            nested("(1 if ", "c", " else 1)", n)
        }),
        ("keyword arguments", &|n| nested("f(a=", "1", ")", n)),
        ("starred arguments", &|n| nested("f(*", "a", ")", n)),
        ("double-starred arguments", &|n| nested("f(**", "a", ")", n)),
        ("slices", &|n| nested("f[1:", "1", "]", n)),
        ("slice steps", &|n| nested("f[::", "1", "]", n)),
        ("`:=`", &|n| nested("(a := ", "1", ")", n)),
        ("lambda bodies", &|n| nested("lambda: ", "1", "", n)),
        ("lambdas with every kind of parameter", &|n| {
            nested("lambda a=1, *b, c=2, **d: ", "1", "", n)
        }),
        ("`await`, each in parentheses", &|n| {
            format!(
                "async def f():\n    return {}\n",
                around("await (", "a", ")", n)
            )
        }),
        ("`yield`", &|n| {
            format!("def f():\n    x = {}\n", around("(yield ", "1", ")", n))
        }),
        ("`yield` after a comma", &|n| {
            format!("def f():\n    x = {}\n", around("(yield 1, ", "1", ")", n))
        }),
        ("`yield from`", &|n| {
            format!(
                "def f():\n    x = {}\n",
                around("(yield from ", "a", ")", n)
            )
        }),
        ("starred", &|n| nested("[*", "a", "]", n)),
    ];
    let wrong = walked_at_the_bound(rows);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Proof 1 of the read of #494: displays, comprehensions and generators,
/// deep in each place one holds another, walked at [`MAX_DEPTH`] as test c
/// walks its rows.
#[test]
fn app_001_every_display_and_comprehension_is_walked_at_max_depth() {
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("lists", &|n| nested("[", "1", "]", n)),
        ("tuples", &|n| nested("(1, ", "1", ")", n)),
        ("sets", &|n| nested("{1, ", "1", "}", n)),
        ("dict values", &|n| nested("{1: ", "1", "}", n)),
        ("dict keys", &|n| nested("{", "1", ": 1}", n)),
        ("dict unpacking", &|n| nested("{**", "a", "}", n)),
        ("a comprehension's element", &|n| {
            nested("[", "a", " for a in b]", n)
        }),
        ("a comprehension's `for`", &|n| {
            nested("[a for a in ", "b", "]", n)
        }),
        ("a comprehension's `if`", &|n| {
            nested("[a for a in b if ", "c", "]", n)
        }),
        ("dict comprehensions", &|n| {
            nested("{a: b for a in ", "c", "}", n)
        }),
        ("set comprehensions", &|n| {
            nested("{a for a in ", "b", "}", n)
        }),
        ("generators", &|n| nested("(a for a in ", "b", ")", n)),
        ("a generator as the only argument", &|n| {
            nested("f(a for a in ", "b", ")", n)
        }),
    ];
    let wrong = walked_at_the_bound(rows);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Proof 1 of the read of #494: the strings test c does not have, an
/// f-string's format spec and a t-string, walked at [`MAX_DEPTH`]. The
/// parser's time grows with the square of an f-string's nesting (test d),
/// so these rows are the slow ones.
#[test]
fn app_001_format_specs_and_t_strings_are_walked_at_max_depth() {
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("format specs", &|n| nested("f\"{a:{", "1", "}}\"", n)),
        ("t-strings", &|n| nested("t\"{", "1", "}\"", n)),
    ];
    let wrong = walked_at_the_bound(rows);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Proof 1 of the read of #494: every field of a statement that holds an
/// expression, with a deep one in it (calls, `B(B(…))`), walked at
/// [`MAX_DEPTH`] as test c walks its rows: decorators, bases, type
/// parameters, parameters, annotations, tests, targets, handlers and the
/// rest.
#[test]
fn app_001_every_statement_field_is_walked_at_max_depth() {
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("function decorators", &|n| {
            format!("@{}\ndef f(): pass\n", calls(n))
        }),
        ("class decorators", &|n| {
            format!("@{}\nclass C: pass\n", calls(n))
        }),
        ("class bases", &|n| format!("class C({}): pass\n", calls(n))),
        ("class keywords", &|n| {
            format!("class C(metaclass={}): pass\n", calls(n))
        }),
        ("type parameter bounds", &|n| {
            format!("def f[T: {}](): pass\n", calls(n))
        }),
        ("type parameter defaults", &|n| {
            format!("def f[T = {}](): pass\n", calls(n))
        }),
        ("type aliases", &|n| format!("type X = {}\n", calls(n))),
        ("parameter annotations", &|n| {
            format!("def f(a: {}): pass\n", calls(n))
        }),
        ("parameter defaults", &|n| {
            format!("def f(a={}): pass\n", calls(n))
        }),
        ("keyword-only defaults", &|n| {
            format!("def f(*, a={}): pass\n", calls(n))
        }),
        ("return annotations", &|n| {
            format!("def f() -> {}: pass\n", calls(n))
        }),
        ("`if` tests", &|n| format!("if {}: pass\n", calls(n))),
        ("`elif` tests", &|n| {
            format!("if a: pass\nelif {}: pass\n", calls(n))
        }),
        ("`while` tests", &|n| format!("while {}: pass\n", calls(n))),
        ("`for` iterables", &|n| {
            format!("for a in {}: pass\n", calls(n))
        }),
        ("`for` targets", &|n| {
            format!("for a[{}] in b: pass\n", calls(n))
        }),
        ("`with` items", &|n| {
            format!("with {} as b: pass\n", calls(n))
        }),
        ("`except` types", &|n| {
            format!("try:\n    pass\nexcept {}:\n    pass\n", calls(n))
        }),
        ("`assert`", &|n| format!("assert {}\n", calls(n))),
        ("`return`", &|n| {
            format!("def f():\n    return {}\n", calls(n))
        }),
        ("`raise`", &|n| format!("raise {}\n", calls(n))),
        ("`del`", &|n| format!("del a[{}]\n", calls(n))),
        ("assignment targets", &|n| format!("a[{}] = 1\n", calls(n))),
        ("annotated assignments", &|n| {
            format!("x: {} = 1\n", calls(n))
        }),
        ("augmented assignments", &|n| format!("x += {}\n", calls(n))),
        ("`match` subjects", &|n| {
            format!("match {}:\n    case _:\n        pass\n", calls(n))
        }),
        ("`case` guards", &|n| {
            format!("match a:\n    case _ if {}:\n        pass\n", calls(n))
        }),
    ];
    let wrong = walked_at_the_bound(rows);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Proof 1 of the read of #494: every pattern that holds others, nested
/// deep in one `case`, walked at [`MAX_DEPTH`] as test c walks its rows:
/// class patterns (positional and keyword), sequences, mappings, `as`,
/// `|` and dotted value patterns.
#[test]
fn app_001_every_pattern_is_walked_at_max_depth() {
    let case = |pattern: String| format!("match a:\n    case {pattern}:\n        pass\n");
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("class patterns", &|n| case(around("C(", "1", ")", n))),
        ("class keyword patterns", &|n| {
            case(around("C(a=", "1", ")", n))
        }),
        ("sequence patterns", &|n| case(around("[", "1", "]", n))),
        ("mapping patterns", &|n| case(around("{1: ", "1", "}", n))),
        ("`as` patterns", &|n| {
            let names: String = (0..n).map(|name| format!(" as b{name})")).collect();
            case(format!("{}1{names}", "(".repeat(n)))
        }),
        ("`|` patterns", &|n| case(around("(1 | ", "1", ")", n))),
        ("value patterns", &|n| case(format!("a{}", ".b".repeat(n)))),
    ];
    let wrong = walked_at_the_bound(rows);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A block's line at a level of [`indented`] blocks.
type Line<'a> = &'a dyn Fn(usize) -> &'static str;

/// Blocks nested `n` deep by indentation, one space a level: `line(level)`
/// opens each, `innermost` is the deepest block's body, and `after(level)`,
/// when not empty, closes each on the way out (a `try`'s `except`), its
/// lines indented from that level.
fn indented(n: usize, line: Line<'_>, innermost: &str, after: Line<'_>) -> String {
    let mut text = String::new();
    for level in 0..n {
        text.push_str(&" ".repeat(level));
        text.push_str(line(level));
        text.push('\n');
    }
    text.push_str(&" ".repeat(n));
    text.push_str(innermost);
    text.push('\n');
    for level in (0..n).rev() {
        for closing in after(level).lines() {
            text.push_str(&" ".repeat(level));
            text.push_str(closing);
            text.push('\n');
        }
    }
    text
}

/// The most levels of `code` that fit in [`callgate_proto::MAX_SCRIPT_BYTES`].
/// The search doubles its levels until they no longer fit, then halves the
/// gap: an indented script grows with the square of its levels, so a search
/// that started at [`BOUND`] levels would build a text of terabytes.
fn most_that_fit(code: &dyn Fn(usize) -> String) -> usize {
    let mut high = 1;
    while code(high).len() <= BOUND {
        high *= 2;
    }
    let mut low = high / 2;
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if code(middle).len() <= BOUND {
            low = middle;
        } else {
            high = middle;
        }
    }
    low
}

/// Proof 1 of the read of #494, for statements. A statement holds another
/// only in a block, and a block nests by its indentation: one more
/// character a level, so the most a script of
/// [`callgate_proto::MAX_SCRIPT_BYTES`] can nest is about 1,400, and the
/// scan stops at [`MAX_NESTING`] first. Each compound statement nested as
/// deep as the largest script holds is walked on the extractor's thread
/// (its depth is printed). Then blocks of every kind, 1,000 deep, hold an
/// expression that reaches [`MAX_DEPTH`]: walked at the fewest steps past
/// it less one and refused at the fewest, so the walk's frames for
/// statements and expressions together fit [`STACK_BYTES`].
#[test]
fn app_001_statements_nest_as_deep_as_a_script_can_indent_them_and_are_walked() {
    let tools = shop();
    let none = |_: usize| "";
    let kinds: &[(&str, Line<'_>, Line<'_>)] = &[
        ("if", &|_| "if a:", &none),
        ("while", &|_| "while a:", &none),
        ("for", &|_| "for a in b:", &none),
        ("with", &|_| "with a:", &none),
        ("def", &|_| "def f():", &none),
        ("async def", &|_| "async def f():", &none),
        ("class", &|_| "class C:", &none),
        ("try", &|_| "try:", &|_| "except E:\n pass"),
        (
            "match and case",
            &|level| {
                if level % 2 == 0 {
                    "match a:"
                } else {
                    "case b:"
                }
            },
            &none,
        ),
    ];
    let mut wrong = Vec::new();
    for (kind, line, after) in kinds {
        let code = |n: usize| indented(n, *line, "pass", *after);
        let mut levels = most_that_fit(&code);
        if *kind == "match and case" {
            levels -= levels % 2;
        }
        let text = code(levels);
        let deep = depth(&text);
        match extracted(&text, &tools) {
            Ok(()) if deep <= MAX_DEPTH => {
                eprintln!(
                    "{kind}: {levels} levels in {} bytes, {deep} deep, walked",
                    text.len()
                );
            }
            answer => wrong.push(format!(
                "{kind}: {levels} levels, {deep} deep, answers {answer:?}"
            )),
        }
    }
    let cycle = [
        "if a:",
        "while a:",
        "for a in b:",
        "with a:",
        "def f():",
        "class C:",
    ];
    let line = |level: usize| cycle[level % cycle.len()];
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("1,000 blocks around unary operators", &|n| {
            indented(1_000, &line, &format!("x = {}1", "-".repeat(n)), &none)
        }),
        ("1,000 blocks around lambdas", &|n| {
            indented(
                1_000,
                &line,
                &format!("x = {}1", "lambda: ".repeat(n)),
                &none,
            )
        }),
        ("1,000 blocks around calls", &|n| {
            indented(1_000, &line, &format!("x = {}", calls(n)), &none)
        }),
    ];
    wrong.extend(walked_at_the_bound(rows));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Proof 1 of the read of #494, for text the parser builds a tree for with
/// an error: compound statements nested on one line (`if a: if a: …`),
/// which Python does not allow, `await await a`, and shapes 2 and 4 of
/// 8045485017 (`yield`s
/// after commas; `or`, `and` and `<` under lambdas). The walk never sees
/// them: [`extract`] measures the tree, refuses one past [`MAX_DEPTH`],
/// and answers the parser's error for any other before a walk. Each is
/// shown at one line of the largest script, the deepest tree its text can
/// make (printed), and at the fewest steps past the bound and one fewer.
#[test]
fn app_001_text_the_parser_builds_with_an_error_is_never_walked() {
    let tools = shop();
    let one_line = |head: &'static str| move |n: usize| format!("{}pass\n", head.repeat(n));
    let rows: &[(&str, &dyn Fn(usize) -> String)] = &[
        ("`if` on one line", &one_line("if a: ")),
        ("`while` on one line", &one_line("while a: ")),
        ("`for` on one line", &one_line("for a in b: ")),
        ("`with` on one line", &one_line("with a: ")),
        ("`def` on one line", &one_line("def f(): ")),
        ("`class` on one line", &one_line("class C: ")),
        ("`try` on one line", &one_line("try: ")),
        (
            "`match` and `case` on one line",
            &one_line("match a: case b: "),
        ),
        ("`await await`", &|n| {
            format!("async def f():\n    return {}a\n", "await ".repeat(n))
        }),
        ("shape 2: `yield`s after commas", &|n| {
            format!("x = yield 1{}\n", ", yield 1".repeat(n))
        }),
        ("shape 4: `or`, `and` and `<` under lambdas", &|n| {
            nested("1 or 1 and 1 < lambda: ", "1", "", n)
        }),
    ];
    let mut wrong = Vec::new();
    for (row, code) in rows {
        let has_error = |text: &str| {
            roomy(|| {
                let parsed = ruff_python_parser::parse_unchecked_source(text, PySourceType::Python);
                let error = !parsed.errors().is_empty();
                callgate_proto::tree::teardown(parsed.into_syntax());
                error
            })
        };
        let largest = code(most_that_fit(code));
        let deep = depth(&largest);
        let answer = extracted(&largest, &tools);
        let expected_too_deep = deep > MAX_DEPTH;
        match (&answer, expected_too_deep) {
            (Err(PlanError::TooDeep), true) | (Err(PlanError::Syntax { .. }), false)
                if has_error(&largest) =>
            {
                eprintln!("{row}: at the byte bound {deep} deep, answers {answer:?}");
            }
            _ => wrong.push(format!(
                "{row}: at the byte bound {deep} deep, answers {answer:?}"
            )),
        }
        if !expected_too_deep {
            continue;
        }
        let over = fewest_past_the_bound(row, code);
        let (under, over) = (code(over - 1), code(over));
        if !has_error(&under) || !matches!(extracted(&under, &tools), Err(PlanError::Syntax { .. }))
        {
            wrong.push(format!(
                "{row}: {} deep, just under the bound, is not the parser's error",
                depth(&under)
            ));
        }
        if extracted(&over, &tools) != Err(PlanError::TooDeep) {
            wrong.push(format!(
                "{row}: {} deep is not refused as too deep",
                depth(&over)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Test e of 8045485017: the shapes #251's scan undercounted by about a
/// level a bracket, as table rows. Each is accepted (a plan, or the
/// parser's error) just under [`MAX_DEPTH`] and refused by its real depth
/// just over it, with the scan out of the way. The last row is a bracket
/// left open: the parser then reads the lines after it as statements, with
/// their indents, which the scan's lexer does not.
#[test]
fn app_001_each_undercounted_shape_is_decided_by_its_real_depth() {
    let tools = shop();
    let blocks: String = (0..1_000)
        .map(|level| format!("{}if a:\n", " ".repeat(level)))
        .collect();
    let rows: [(&str, &dyn Fn(usize) -> String); 6] = [
        ("a comprehension after a comma", &|n| {
            nested("[a for a in (b, ", "c", ")]", n)
        }),
        ("a yield after a comma", &|n| {
            nested("(yield 1, ", "1", ")", n)
        }),
        ("a dict's `:` after a comma", &|n| {
            nested("{a: (b, ", "1", ")}", n)
        }),
        ("a hard keyword called", &|n| nested("else(", "1", ")", n)),
        ("an attribute with no name", &|n| {
            nested("[a. for a in ", "b", "]", n)
        }),
        ("an unclosed bracket's blocks", &|n| {
            format!(
                "x = (\n{blocks}{}y = {}1\n",
                " ".repeat(1_000),
                "-".repeat(n)
            )
        }),
    ];
    let mut wrong = Vec::new();
    for (row, code) in rows {
        let over = past_the_bound(code);
        let (under, over) = (code(over - 1), code(over));
        let answer = on_plan_thread(&under, &tools).expect("the plan thread starts");
        if answer == Err(PlanError::TooDeep) {
            wrong.push(format!("{row}: {} deep is refused", depth(&under)));
        }
        let answer = on_plan_thread(&over, &tools).expect("the plan thread starts");
        if answer != Err(PlanError::TooDeep) {
            wrong.push(format!("{row}: {} deep answers {answer:?}", depth(&over)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The four shapes of 8045485017, each a syntax error the parser still
/// builds a whole tree for: one line of `step`s after `head`.
fn shapes() -> [(&'static str, &'static str, &'static str); 6] {
    [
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
    ]
}

/// `head` and as many `step`s as fit in one line of `bytes` bytes.
fn line_of(head: &str, step: &str, bytes: usize) -> String {
    let steps = (bytes - head.len() - 1) / step.len();
    format!("{head}{}\n", step.repeat(steps))
}

/// The most `step`s after `head` the scan lets one line have.
fn most_the_scan_passes(head: &str, step: &str) -> usize {
    let line = |n: usize| format!("{head}{}\n", step.repeat(n));
    let (mut low, mut high) = (0, BOUND / step.len());
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if prescan(&line(middle)).is_ok() {
            low = middle;
        } else {
            high = middle;
        }
    }
    low
}

/// What [`extract`] answers `code` by its bounds: the byte bound's refusal
/// past [`BOUND`] (#580), the scan's refusal when the scan refuses it, the
/// depth refusal when its tree is deeper than [`MAX_DEPTH`], and otherwise
/// the parser's error (every script here is a syntax error).
fn by_its_bounds(code: &str) -> Result<(), PlanError> {
    if code.len() > BOUND {
        return Err(PlanError::TooManyBytes);
    }
    match prescan(code) {
        Err(error) => Err(error),
        Ok(()) if depth(code) > MAX_DEPTH => Err(PlanError::TooDeep),
        Ok(()) => Ok(()),
    }
}

/// Test a of 8045485017, on `main`'s plan path, and test b's plan thread:
/// each shape at the largest script that reaches the extractor
/// ([`callgate_proto::MAX_SCRIPT_BYTES`]), as one line and as lines of as
/// many steps as the scan lets one line have, and one line just past
/// the depth bound, is answered by its bounds through [`extract`], on the
/// extractor's own thread ([`STACK_BYTES`]), without an abort. A shape
/// that reaches the depth bound only past the byte bound (`yield`s after
/// commas, about two levels for nine bytes) is refused by its length
/// there (#580). Run in the debug and the release profile, under
/// `timeout`.
#[test]
fn app_001_the_four_shapes_are_answered_by_their_bounds_at_the_largest_script() {
    let tools = shop();
    let mut wrong = Vec::new();
    for (shape, head, step) in shapes() {
        let one_line = line_of(head, step, BOUND);
        let short = format!("{head}{}\n", step.repeat(most_the_scan_passes(head, step)));
        let lines = short.repeat(BOUND / short.len());
        let past = past_the_bound(&|n| format!("{head}{}\n", step.repeat(n)));
        let past = format!("{head}{}\n", step.repeat(past));
        for (size, code) in [
            ("the byte bound, one line", one_line),
            ("the byte bound of the longest lines the scan passes", lines),
            ("past the bound", past),
        ] {
            let expected = by_its_bounds(&code);
            let answer = extract(&code, &tools).map(|_| ());
            let answer = match answer {
                Err(PlanError::Syntax { .. }) => Ok(()),
                other => other,
            };
            if answer != expected {
                wrong.push(format!(
                    "shape {shape}, {size}: answers {answer:?}, its bounds say {expected:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
