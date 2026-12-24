//! fuzzes: callgate_catalog::Plan
//!
//! TRU-003, APP-001 (#213): a script's text, which a model wrote, is read
//! for its tool call sites before it runs. Any text either gives a plan or
//! one of the extractor's errors, without a panic, a stack overflow or an
//! unbounded walk, and a plan keeps its bounds: at most `MAX_SITES` sites,
//! each with a line and column inside the text, its tool one the script can
//! call, and a dynamic argument's text cut at `MAX_DYNAMIC_CHARS`. A text
//! the pre-scan lets through has a tree within the scan's depth bound.
#![no_main]

use callgate_catalog::plan::{Argument, MAX_DYNAMIC_CHARS, MAX_SITES, Tools, extract};
use callgate_proto::prescan::{Bounds, prescan, tree_depth};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    depth_within_bounds(source);
    let mut tools = Tools::new();
    tools.insert(
        "shop".into(),
        ["refund", "list_orders"].into_iter().map(str::to_owned).collect(),
    );
    tools.insert("repo".into(), ["get_issue"].into_iter().map(str::to_owned).collect());
    let Ok(plan) = extract(source, &tools) else {
        return;
    };
    assert!(plan.sites.len() <= MAX_SITES);
    let lines = source.split('\n').count();
    for site in &plan.sites {
        assert!(site.line >= 1 && site.line <= lines, "{site:?}");
        assert!(site.column >= 1, "{site:?}");
        let (server, tool) = site.tool.split_once('.').expect("server.tool");
        assert!(tools.get(server).is_some_and(|t| t.contains(tool)), "{site:?}");
        for (_, argument) in &site.arguments {
            if let Argument::Dynamic(text) = argument {
                assert!(text.chars().count() <= MAX_DYNAMIC_CHARS + 1, "{text}");
            }
        }
    }
});

/// D-1 of the delta read of #251 at `23a1ae57`: a script the pre-scan lets
/// through, at either caller's bounds, has a tree within those bounds'
/// depth, measured without recursion on a stack that holds the parse. A
/// deeper tree is a crash of this target.
fn depth_within_bounds(source: &str) {
    let passed: Vec<Bounds> = [Bounds::TYPE_CHECK, Bounds::PLAN]
        .into_iter()
        .filter(|bounds| prescan(source, bounds).is_ok())
        .collect();
    let Some(deepest_bound) = passed.iter().map(|bounds| bounds.depth).max() else {
        return;
    };
    let depth = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn_scoped(scope, || tree_depth(source))
            .expect("a thread")
            .join()
            .expect("measured")
    });
    for bounds in &passed {
        assert!(
            depth <= bounds.depth,
            "a tree {depth} deep passed the scan at {bounds:?} (bound {deepest_bound})"
        );
    }
}
