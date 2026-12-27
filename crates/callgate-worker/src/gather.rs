//! Which calls of a script are futures (EXE-006; ruling 2 on #229).
//!
//! Monty's host answers each external call at the call: with a value, or with
//! a pending future that the script awaits. Monty gives no signal for which
//! the script needs, so the worker reads it from the script's syntax, once:
//!
//! - a call that is a direct argument of `asyncio.gather(...)`, or an item of
//!   a list, tuple or comprehension starred into it (`gather(*[...])`), is a
//!   future: `gather` takes nothing else;
//! - so is a call that is the operand of `await`;
//! - every other call is a value, as in Phase 1, so a script that never
//!   gathers is unchanged.
//!
//! `gather` is found by name: `asyncio.gather` through any name `asyncio`
//! is imported or assigned as, and any name bound to it (`from asyncio
//! import gather as g`, `g = asyncio.gather`). The names are collected over
//! the whole script, whatever the scope: a misread call can only raise in
//! the script (Monty's `TypeError`, or a future where a value was meant), and
//! never bypasses the gate, since every call, value or future, is decided by
//! the host alike.
//!
//! The documented limit: a call made first and gathered later
//! (`t = svc.a(); await asyncio.gather(t)`) is a value, which `gather`
//! refuses with Monty's `TypeError`.

use std::collections::HashSet;

use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{Expr, ModModule, PySourceType, Stmt};
use ruff_text_size::Ranged;

/// The byte ranges of a script's calls whose value is a future.
#[derive(Debug, Default)]
pub(crate) struct FutureCalls {
    ranges: HashSet<(u32, u32)>,
    /// The script's tree depth, when it is deeper than [`crate::MAX_DEPTH`]
    /// (#495): such a tree is not walked, and the worker refuses the script.
    too_deep: Option<usize>,
    /// The bound the script is past: its byte bound, or one of the
    /// pre-scan's (#518). Such a script is never parsed, and the worker
    /// refuses it.
    past: Option<callgate_proto::prescan::Exceeded>,
}

impl FutureCalls {
    /// The future calls of `code`. A script longer than
    /// `callgate_proto::MAX_SCRIPT_BYTES` is refused first, before any lexer
    /// runs, whatever the host checked: the worker's stack rests on that
    /// bound (the architect's ruling 8110750378 on #580). It is then
    /// pre-scanned at the plan's bounds (#518, `callgate_proto::prescan`),
    /// an early exit. A script past either is never parsed, and keeps the
    /// bound for the worker's answer. Otherwise it is [`FutureCalls::read`].
    pub(crate) fn of(code: &str) -> Self {
        let bounds = callgate_proto::prescan::Bounds::PLAN;
        if let Err(exceeded) = callgate_proto::prescan::within_bytes(code)
            .and_then(|()| callgate_proto::prescan::prescan(code, &bounds))
        {
            return Self {
                past: Some(exceeded),
                ..Self::default()
            };
        }
        Self::read(code)
    }

    /// The future calls of `code`, parsed. Its tree is measured before
    /// anything walks it (#495, with `callgate_proto::tree`): a tree deeper
    /// than [`crate::MAX_DEPTH`] is not walked, and keeps its depth for the
    /// worker's answer. A script that does not parse has no futures: Monty
    /// refuses it before any call. Every tree is then taken apart without
    /// recursion, whatever its depth.
    fn read(code: &str) -> Self {
        let parsed = ruff_python_parser::parse_unchecked_source(code, PySourceType::Python);
        let depth = callgate_proto::tree::measure(parsed.syntax()).depth;
        let read = if depth > crate::MAX_DEPTH {
            Self {
                too_deep: Some(depth),
                ..Self::default()
            }
        } else if parsed.errors().is_empty() {
            Self::walked(parsed.syntax())
        } else {
            Self::default()
        };
        callgate_proto::tree::teardown(parsed.into_syntax());
        read
    }

    /// The future calls of `module`, a tree within [`crate::MAX_DEPTH`]
    /// with no syntax error: two walks, which recurse once per level.
    fn walked(module: &ModModule) -> Self {
        let body = &module.body;
        let mut names = Names::default();
        for stmt in body {
            names.visit_stmt(stmt);
        }
        let mut found = Found {
            names: &names,
            ranges: HashSet::new(),
        };
        for stmt in body {
            found.visit_stmt(stmt);
        }
        Self {
            ranges: found.ranges,
            too_deep: None,
            past: None,
        }
    }

    /// The script's tree depth, if it is deeper than [`crate::MAX_DEPTH`]:
    /// then it has no futures, and the worker answers it with its depth.
    pub(crate) fn too_deep(&self) -> Option<usize> {
        self.too_deep
    }

    /// The bound the script is past, when it is: its byte bound, or one of
    /// the pre-scan's (#518).
    pub(crate) fn past_bound(&self) -> Option<callgate_proto::prescan::Exceeded> {
        self.past
    }

    /// Whether the call at bytes `start..end` is a future.
    pub(crate) fn contains(&self, start: u32, end: u32) -> bool {
        self.ranges.contains(&(start, end))
    }
}

/// The names `asyncio` and its `gather` are bound to anywhere in a script.
#[derive(Debug, Default)]
struct Names {
    modules: HashSet<String>,
    gathers: HashSet<String>,
}

impl Names {
    /// Whether `func` names `asyncio.gather`.
    fn is_gather(&self, func: &Expr) -> bool {
        match func {
            Expr::Name(name) => self.gathers.contains(name.id.as_str()),
            Expr::Attribute(attribute) => {
                attribute.attr.as_str() == "gather"
                    && matches!(&*attribute.value, Expr::Name(module)
                        if self.modules.contains(module.id.as_str()))
            }
            _ => false,
        }
    }
}

impl<'a> Visitor<'a> for Names {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Import(import) => {
                for alias in &import.names {
                    if alias.name.as_str() == "asyncio" {
                        let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                        self.modules.insert(bound.as_str().to_owned());
                    }
                }
            }
            Stmt::ImportFrom(from) => {
                if from
                    .module
                    .as_ref()
                    .is_some_and(|m| m.as_str() == "asyncio")
                {
                    for alias in &from.names {
                        if alias.name.as_str() == "gather" {
                            let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                            self.gathers.insert(bound.as_str().to_owned());
                        }
                    }
                }
            }
            Stmt::Assign(assign) => {
                // `g = asyncio.gather`, `aio = asyncio`.
                let gather = self.is_gather(&assign.value);
                let module = matches!(&*assign.value, Expr::Name(name)
                    if self.modules.contains(name.id.as_str()));
                for target in &assign.targets {
                    if let Expr::Name(name) = target {
                        if gather {
                            self.gathers.insert(name.id.as_str().to_owned());
                        }
                        if module {
                            self.modules.insert(name.id.as_str().to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

/// The future calls, found with the script's [`Names`].
struct Found<'n> {
    names: &'n Names,
    ranges: HashSet<(u32, u32)>,
}

impl Found<'_> {
    fn mark(&mut self, expr: &Expr) {
        if let Expr::Call(call) = expr {
            let range = call.range();
            self.ranges
                .insert((range.start().to_u32(), range.end().to_u32()));
        }
    }

    /// An argument of `gather`: a call, or the items of what is starred.
    fn gathered(&mut self, arg: &Expr) {
        match arg {
            Expr::Starred(starred) => match &*starred.value {
                Expr::List(list) => list.elts.iter().for_each(|item| self.mark(item)),
                Expr::Tuple(tuple) => tuple.elts.iter().for_each(|item| self.mark(item)),
                Expr::ListComp(comp) => self.mark(&comp.elt),
                Expr::Generator(comp) => self.mark(&comp.elt),
                Expr::SetComp(comp) => self.mark(&comp.elt),
                _ => {}
            },
            other => self.mark(other),
        }
    }
}

impl<'a> Visitor<'a> for Found<'_> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            // An awaited `gather` is Monty's own, never an external call.
            Expr::Await(awaited) if !matches!(&*awaited.value, Expr::Call(call) if self.names.is_gather(&call.func)) =>
            {
                self.mark(&awaited.value);
            }
            Expr::Call(call) if self.names.is_gather(&call.func) => {
                for arg in &call.arguments.args {
                    self.gathered(arg);
                }
            }
            _ => {}
        }
        walk_expr(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The source text of each future call of `code`, in order.
    fn futures(code: &str) -> Vec<String> {
        let found = FutureCalls::of(code);
        let mut ranges: Vec<(u32, u32)> = found.ranges.into_iter().collect();
        ranges.sort_unstable();
        ranges
            .into_iter()
            .map(|(start, end)| code[start as usize..end as usize].to_owned())
            .collect()
    }

    #[test]
    fn exe_006_gathered_and_awaited_calls_are_futures() {
        let code = "import asyncio\n\
                    x = svc.a(n=1)\n\
                    r = await asyncio.gather(svc.b(), svc.c(n=2))\n\
                    y = await svc.d()\n";
        assert_eq!(futures(code), ["svc.b()", "svc.c(n=2)", "svc.d()"]);
    }

    #[test]
    fn exe_006_a_nested_gather_and_a_coroutine() {
        let code = "import asyncio\n\
                    async def later():\n\
                    \x20   await svc.probe()\n\
                    \x20   return await svc.send(to='x')\n\
                    await asyncio.gather(asyncio.gather(svc.a(), svc.b()), later(), svc.c())\n";
        let found = futures(code);
        for call in [
            "svc.probe()",
            "svc.send(to='x')",
            "svc.a()",
            "svc.b()",
            "svc.c()",
        ] {
            assert!(found.iter().any(|f| f == call), "{call}: {found:?}");
        }
        // A coroutine call is marked too; the worker never sees it as a call.
        assert!(found.iter().any(|f| f == "later()"), "{found:?}");
    }

    #[test]
    fn exe_006_await_in_a_comprehension_and_a_starred_list() {
        let code = "import asyncio\n\
                    r = [await svc.a(n=i) for i in range(3)]\n\
                    s = await asyncio.gather(*[svc.b(n=i) for i in range(3)])\n\
                    t = await asyncio.gather(*(svc.c(), svc.d()))\n";
        assert_eq!(
            futures(code),
            ["svc.a(n=i)", "svc.b(n=i)", "svc.c()", "svc.d()"]
        );
    }

    #[test]
    fn exe_006_gather_through_an_alias() {
        for code in [
            "import asyncio\ng = asyncio.gather\nawait g(svc.a())\n",
            "from asyncio import gather as g\nawait g(svc.a())\n",
            "from asyncio import gather\nawait gather(svc.a())\n",
            "import asyncio as aio\nawait aio.gather(svc.a())\n",
            "import asyncio\naio = asyncio\nawait aio.gather(svc.a())\n",
        ] {
            assert_eq!(futures(code), ["svc.a()"], "{code}");
        }
    }

    #[test]
    fn exe_006_a_call_made_first_and_gathered_later_is_a_value() {
        // The documented limit: `t` is a value, which gather refuses.
        let code = "import asyncio\nt = svc.a()\nawait asyncio.gather(t)\n";
        assert!(futures(code).is_empty());
    }

    #[test]
    fn exe_006_a_gather_of_another_module_is_not_asyncio() {
        let code = "import other\nother.gather(svc.a())\nx = svc.b()\n";
        assert!(futures(code).is_empty());
    }

    #[test]
    fn exe_006_a_script_that_does_not_parse_has_no_futures() {
        assert!(futures("def (:\n").is_empty());
    }

    // ---- #495: a tree is measured before anything walks it --------------

    /// The shapes of #495's step 1 (its table, 8070611016), `n` steps
    /// each: #486's four error-recovery shapes, shape 1 with each of its
    /// three steps, and six shapes of valid Python.
    fn deep(name: &str, n: usize) -> String {
        match name {
            "1 .. " => format!("x = a{}\n", ".. ".repeat(n)),
            "1 .()" => format!("x = a{}\n", ".()".repeat(n)),
            "1 .[0]" => format!("x = a{}\n", ".[0]".repeat(n)),
            "2 yield" => format!("x = yield 1{}\n", ", yield 1".repeat(n)),
            "3 f(]," => format!("x = {}\n", "f(],".repeat(n)),
            "4 lambda" => format!("x = {}\n", "1 or 1 and 1 < lambda: ".repeat(n)),
            "unary" => format!("x = {}1\n", "-".repeat(n)),
            "calls" => format!("x = {}1{}\n", "f(".repeat(n), ")".repeat(n)),
            "attributes" => format!("x = a{}\n", ".b".repeat(n)),
            "lambdas" => format!("x = {}1\n", "lambda: ".repeat(n)),
            "not" => format!("x = {}x\n", "not ".repeat(n)),
            "conditionals" => format!("x = {}c\n", "a if b else ".repeat(n)),
            _ => unreachable!("{name}"),
        }
    }

    const DEEP: [&str; 12] = [
        "1 .. ",
        "1 .()",
        "1 .[0]",
        "2 yield",
        "3 f(],",
        "4 lambda",
        "unary",
        "calls",
        "attributes",
        "lambdas",
        "not",
        "conditionals",
    ];

    /// #518, criterion 2: the worker pre-scans a script, at the plan's
    /// bounds, before it parses it. A script past one is refused with that
    /// bound, and is never parsed, measured or walked: it has no depth and
    /// no futures. A script within them is read as before.
    #[test]
    fn exe_003_a_script_past_a_pre_scan_bound_is_refused_before_it_is_parsed() {
        use callgate_proto::prescan::{Bounds, Exceeded, prescan};

        let cases = [
            (
                "brackets",
                format!("x = {}1{}\n", "(".repeat(201), ")".repeat(201)),
                Exceeded::Nesting,
            ),
            (
                "operators",
                format!("x = {}1\n", "1+".repeat(10_001)),
                Exceeded::Operators,
            ),
            (
                "attributes",
                format!("x = a{}\n", ".b".repeat(10_001)),
                Exceeded::Postfix,
            ),
            // #517's worst shape at the largest script, the byte bound
            // (#580; 1 MiB before it): brackets left open to the end.
            (
                "open brackets, at the byte bound",
                format!("x = {}", "(".repeat(callgate_proto::MAX_SCRIPT_BYTES - 4)),
                Exceeded::Nesting,
            ),
        ];
        for (name, code, exceeded) in cases {
            let read = on_stack(crate::STACK_BYTES, move || {
                let read = FutureCalls::of(&code);
                (read.past_bound(), read.too_deep(), read.ranges.len())
            });
            assert_eq!(read, (Some(exceeded), None, 0), "{name}");
        }
        let within = "x = (1 + 2)\nf(a.b)\n";
        assert_eq!(prescan(within, &Bounds::PLAN), Ok(()));
        assert_eq!(FutureCalls::of(within).past_bound(), None);
    }

    /// #518, criterion 5: the worker's memory on #517's worst shape at
    /// 1 MiB, brackets left open to the end, as the worker reads a script
    /// before it runs it, in a process of its own: its peak RSS over a
    /// plain script's. Without the pre-scan the parse holds about 1 GB in a
    /// release build and 2.2 GB in a debug one (#517's table), outside
    /// `memory_mb`. With it the script was refused at its 201st bracket;
    /// since #580 it is refused by its length, before the scan. The bound,
    /// 64 MiB, leaves room both ways (#488's rule): the refusal holds about
    /// the script's own 1 MiB, and the parse it saves is more than fifteen
    /// times the bound. Within the byte bound, behind a prefix the scan
    /// reads otherwise, see the test after this one.
    #[cfg(target_os = "linux")]
    #[test]
    fn exe_003_the_worst_shape_at_1_mib_holds_little_memory_in_the_worker() {
        const SHAPE: &str = "CALLGATE_TEST_WORKER_SHAPE";
        const ROOM_KB: u64 = 64 * 1024;
        const NAME: &str =
            "gather::tests::exe_003_the_worst_shape_at_1_mib_holds_little_memory_in_the_worker";
        if let Ok(shape) = std::env::var(SHAPE) {
            // The child: read the script as the worker does, then say its
            // own peak.
            let code = if shape == "plain" {
                "x = 1\n".to_owned()
            } else {
                format!("x = {}", "(".repeat(1024 * 1024 - 4))
            };
            let read = on_stack(crate::STACK_BYTES, move || {
                FutureCalls::of(&code).ranges.len()
            });
            std::hint::black_box(read);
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
        let plain = peak_kb("plain");
        let worst = peak_kb("open brackets");
        assert!(
            worst.saturating_sub(plain) < ROOM_KB,
            "the worst shape peaked at {worst} kB, a plain script at {plain} kB"
        );
    }

    /// The architect's ruling 8110750378 on #580, point 5: the most the worker
    /// holds while it reads a script before it runs it, in a process of its
    /// own: its peak RSS over the same process reading nothing. Behind the
    /// reviewer's prefix the scan sees nothing, so what the parse holds is set
    /// by the byte bound alone. The reviewer's repro filling 64 KiB, from
    /// brackets left open to the end (the costliest) to 7,000 yields, read as
    /// the worker reads it (`FutureCalls::of` on `STACK_BYTES`). Measured for
    /// #580, the costliest: 266 MiB in a debug build and 119 MiB in a release
    /// one (runtime.md, "Memory"). The bound is twice that or more (#488's
    /// rule): 320 MiB in a release build, 704 MiB in a debug one.
    #[cfg(target_os = "linux")]
    #[test]
    fn exe_003_a_script_within_the_byte_bound_holds_its_measured_memory_in_the_worker() {
        const NAME: &str = "gather::tests::exe_003_a_script_within_the_byte_bound_holds_its_measured_memory_in_the_worker";
        let room_kb: u64 = if cfg!(debug_assertions) { 704 } else { 320 } * 1024;
        if let Ok(shape) = std::env::var(PEAK_SHAPE) {
            if let Some(yields) = shape.strip_prefix("hidden ") {
                let yields = yields.parse().expect("a count");
                let code = hidden_repro(BYTES - hidden_repro(0, yields).len(), yields);
                assert_eq!(code.len(), BYTES);
                let read = on_stack(crate::STACK_BYTES, move || {
                    let of = FutureCalls::of(&code);
                    (of.past_bound().is_some(), of.too_deep())
                });
                std::hint::black_box(read);
            }
            print_peak();
            return;
        }
        let none = peak_kb(NAME, "none");
        let mut figures = Vec::new();
        for yields in [0, 1_000, 5_000, 7_000] {
            let shape = format!("hidden {yields}");
            let peak = peak_kb(NAME, &shape);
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

    /// The child process's name for the shape it reads, for the tests of
    /// peak memory.
    #[cfg(target_os = "linux")]
    const PEAK_SHAPE: &str = "CALLGATE_TEST_WORKER_PEAK_SHAPE";

    /// In a child process: its peak RSS, for the parent.
    #[cfg(target_os = "linux")]
    fn print_peak() {
        let status = std::fs::read_to_string("/proc/self/status").expect("status");
        let peak = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .expect("VmHWM")
            .trim()
            .trim_end_matches(" kB")
            .to_owned();
        println!("\nPEAK_KB {peak}");
    }

    /// Test `name` run again in a child process reading `shape`: the
    /// child's peak RSS in kB.
    #[cfg(target_os = "linux")]
    fn peak_kb(name: &str, shape: &str) -> u64 {
        let run = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args(["--exact", name, "--nocapture", "--test-threads", "1"])
            .env(PEAK_SHAPE, shape)
            .output()
            .expect("the child");
        let out = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "{shape}: {}\n{out}", run.status);
        out.lines()
            .find_map(|line| line.split_once("PEAK_KB ").map(|(_, kb)| kb))
            .and_then(|kb| kb.split_whitespace().next()?.parse().ok())
            .unwrap_or_else(|| panic!("{shape}: no peak in {out}"))
    }

    /// `f` on a thread of exactly `bytes` of stack.
    fn on_stack<T: Send + 'static>(bytes: usize, f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(bytes)
            .spawn(f)
            .expect("a thread")
            .join()
            .expect("no panic")
    }

    /// `code`'s tree depth as `callgate_proto::tree::measure` counts it,
    /// on the worker's stack.
    fn depth(code: &str) -> usize {
        let code = code.to_owned();
        on_stack(crate::STACK_BYTES, move || {
            let parsed = ruff_python_parser::parse_unchecked_source(
                &code,
                ruff_python_ast::PySourceType::Python,
            );
            let depth = callgate_proto::tree::measure(parsed.syntax()).depth;
            callgate_proto::tree::teardown(parsed.into_syntax());
            depth
        })
    }

    /// The most steps of `name` whose script fits in the byte bound.
    fn most_steps(name: &str) -> usize {
        let (mut low, mut high) = (1, callgate_proto::MAX_SCRIPT_BYTES);
        while low < high {
            let mid = (low + high).div_ceil(2);
            if deep(name, mid).len() <= callgate_proto::MAX_SCRIPT_BYTES {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    /// The most steps of `name` whose tree is at most `most` deep. Each
    /// step adds a level at least, so `most + 1` steps are past it.
    fn steps_within(name: &str, most: usize) -> usize {
        let (mut low, mut high) = (0, most + 1);
        assert!(
            depth(&deep(name, high)) > most,
            "{name}: a step adds no level"
        );
        while low < high {
            let mid = (low + high).div_ceil(2);
            if depth(&deep(name, mid)) <= most {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    #[test]
    fn exe_003_a_tree_at_the_bound_is_read_on_the_workers_stack() {
        // #495: each shape at the deepest tree the worker reads, within
        // `MAX_DEPTH`, on a thread of exactly the worker's own stack: read
        // whole, and not refused. Since #518 the pre-scan in front refuses
        // most of these shapes before the parse, so this reads below it
        // (`read`): the depth bound still holds for a tree the pre-scan
        // passes, as an error-recovery shape's can be.
        for name in DEEP {
            let code = deep(name, steps_within(name, crate::MAX_DEPTH));
            let measured = depth(&code);
            assert!(
                measured + 25 > crate::MAX_DEPTH,
                "{name}: {measured} levels is not at the bound"
            );
            let read = on_stack(crate::STACK_BYTES, move || {
                FutureCalls::read(&code).too_deep()
            });
            assert_eq!(read, None, "{name} at {measured} levels");
        }
    }

    #[test]
    fn exe_003_a_tree_past_the_bound_names_its_depth_and_is_not_walked() {
        // #495: one step past the bound, and the most steps that fit in
        // the byte bound: the tree's depth is named, and nothing walks or
        // drops it with recursion, so it is read on 8 MiB, the stack a
        // worker inherits from a `serve` started with the usual `ulimit -s`.
        // Since #518 this reads below the pre-scan (`read`), and `of`
        // refuses each one way or the other: its length or a pre-scan bound
        // before the parse, or the depth after it. A shape that passes the
        // depth bound only past the byte bound (`yield`s after commas, two
        // levels for nine bytes) has no most steps past it: one step past
        // the bound is refused by its length (#580; 1 MiB held both before).
        for name in DEEP {
            let past = steps_within(name, crate::MAX_DEPTH) + 1;
            let most = most_steps(name);
            let codes = if past <= most {
                vec![deep(name, past), deep(name, most)]
            } else {
                vec![deep(name, past)]
            };
            for code in codes {
                let measured = depth(&code);
                assert!(measured > crate::MAX_DEPTH, "{name}: {measured}");
                let read = on_stack(8 * 1024 * 1024, move || {
                    let below = FutureCalls::read(&code).too_deep();
                    let of = FutureCalls::of(&code);
                    (below, of.past_bound(), of.too_deep())
                });
                assert_eq!(read.0, Some(measured), "{name}");
                assert!(
                    read.1.is_some() || read.2 == Some(measured),
                    "{name}: `of` read it: {read:?}"
                );
            }
        }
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

    /// The ruling 8110750378 on #580, finding 1: the worker's stack rests on
    /// the byte bound, not on the scan. The reviewer's repro, sized to fill
    /// the bound, from brackets left open to the end to the most yields
    /// that fit: the scan does not see past the prefix, the worker parses
    /// all of it on its own stack and answers, in either profile (the
    /// release run is the nightly's `release-depth`). It does not parse, so
    /// it has no futures.
    #[test]
    fn exe_003_the_reviewers_hidden_text_within_the_byte_bound_is_read_on_the_workers_stack() {
        for yields in [0, 1_000, 5_000, 7_000] {
            let code = hidden_repro_of(BYTES, yields);
            let read = on_stack(crate::STACK_BYTES, move || {
                let read = FutureCalls::of(&code);
                (read.past_bound(), read.ranges.len())
            });
            assert_eq!(read, (None, 0), "{yields} yields");
        }
    }

    /// The ruling 8110750378 on #580, finding 1, point 3: the worker's
    /// gather refuses a text longer than the byte bound itself, before any
    /// lexer runs, whatever the host checked: it is never parsed, measured
    /// or walked, so it has no depth and no futures, and the worker refuses
    /// it.
    #[test]
    fn exe_003_a_text_past_the_byte_bound_is_refused_before_it_is_parsed_in_the_worker() {
        for (name, code) in past_the_byte_bound() {
            assert!(code.len() > BYTES, "{name}");
            let read = on_stack(crate::STACK_BYTES, move || {
                let read = FutureCalls::of(&code);
                (
                    read.past_bound().is_some(),
                    read.too_deep(),
                    read.ranges.len(),
                )
            });
            assert_eq!(read, (true, None, 0), "{name}");
        }
    }
}
