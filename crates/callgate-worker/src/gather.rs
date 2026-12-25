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
use ruff_python_ast::{Expr, Stmt};
use ruff_text_size::Ranged;

/// The byte ranges of a script's calls whose value is a future.
#[derive(Debug, Default)]
pub(crate) struct FutureCalls {
    ranges: HashSet<(u32, u32)>,
    /// The script's tree depth, when it is deeper than [`crate::MAX_DEPTH`]
    /// (#495): such a tree is not walked, and the worker refuses the script.
    too_deep: Option<usize>,
}

impl FutureCalls {
    /// The future calls of `code`. A script that does not parse has none:
    /// Monty refuses it before any call.
    pub(crate) fn of(code: &str) -> Self {
        let Ok(parsed) = ruff_python_parser::parse_module(code) else {
            return Self::default();
        };
        let body = &parsed.syntax().body;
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
        }
    }

    /// The script's tree depth, if it is deeper than [`crate::MAX_DEPTH`]:
    /// then it has no futures, and the worker answers it with its depth.
    pub(crate) fn too_deep(&self) -> Option<usize> {
        self.too_deep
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
}
