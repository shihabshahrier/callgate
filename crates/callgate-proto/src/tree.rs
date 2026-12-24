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
use ruff_python_ast::{AnyNodeRef, ModModule};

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

/// Drops `module`'s tree.
pub fn teardown(module: ModModule) {
    drop(module);
}
