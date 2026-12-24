//! #486 (the rule of the architect's comment 8045485017 on #251): the
//! extractor bounds the real tree's depth, measured after the parse and
//! before anything recursive touches the tree, and a tree past the bound
//! is refused with [`PlanError::TooDeep`] and torn down without recursion.
//! The scan stays the first refusal; these tests run past it where they
//! show the depth bound working alone.

use ruff_python_ast::PySourceType;

use super::*;

const MIB: usize = callgate_proto::MAX_SCRIPT_BYTES;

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
    roomy(|| on_plan_thread(code, tools).map(drop))
}

/// `step` repeated `n` times between `head` and `tail` (each repeated
/// `n` times too), on one line after `x = `.
fn nested(head: &str, middle: &str, tail: &str, n: usize) -> String {
    format!("x = {}{middle}{}\n", head.repeat(n), tail.repeat(n))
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
    let tools = shop();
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
    let mut wrong = Vec::new();
    for (shape, code) in shapes {
        let over = past_the_bound(code);
        let (under, over) = (code(over - 1), code(over));
        if let Err(error) = extracted(&under, &tools) {
            wrong.push(format!(
                "{shape}: {} deep is refused: {error}",
                depth(&under)
            ));
        }
        let answer = extracted(&over, &tools);
        if answer != Err(PlanError::TooDeep) {
            wrong.push(format!("{shape}: {} deep answers {answer:?}", depth(&over)));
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
        let answer = on_plan_thread(&under, &tools);
        if answer == Err(PlanError::TooDeep) {
            wrong.push(format!("{row}: {} deep is refused", depth(&under)));
        }
        let answer = on_plan_thread(&over, &tools);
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
    let (mut low, mut high) = (0, MIB / step.len());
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

/// What [`extract`] answers `code` by its bounds: the scan's refusal when
/// the scan refuses it, the depth refusal when its tree is deeper than
/// [`MAX_DEPTH`], and otherwise the parser's error (every script here is
/// a syntax error).
fn by_its_bounds(code: &str) -> Result<(), PlanError> {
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
/// extractor's own 64 MiB thread, without an abort. Run in the debug and
/// the release profile, under `timeout`.
#[test]
fn app_001_the_four_shapes_are_answered_by_their_bounds_at_the_largest_script() {
    let tools = shop();
    let mut wrong = Vec::new();
    for (shape, head, step) in shapes() {
        let one_line = line_of(head, step, MIB);
        let short = format!("{head}{}\n", step.repeat(most_the_scan_passes(head, step)));
        let lines = short.repeat(MIB / short.len());
        let past = past_the_bound(&|n| format!("{head}{}\n", step.repeat(n)));
        let past = format!("{head}{}\n", step.repeat(past));
        for (size, code) in [
            ("1 MiB, one line", one_line),
            ("1 MiB of the longest lines the scan passes", lines),
            ("past the bound", past),
        ] {
            assert!(code.len() <= MIB, "{shape}, {size}: {} bytes", code.len());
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
