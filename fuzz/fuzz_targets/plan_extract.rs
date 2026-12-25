//! fuzzes: callgate_catalog::Plan
//!
//! TRU-003, APP-001 (#213): a script's text, which a model wrote, is read
//! for its tool call sites before it runs. Any text either gives a plan or
//! one of the extractor's errors, without a panic, a stack overflow or an
//! unbounded walk, and a plan keeps its bounds: at most `MAX_SITES` sites,
//! each with a line and column inside the text, its tool one the script can
//! call, and a dynamic argument's text cut at `MAX_DYNAMIC_CHARS`. A tree
//! deeper than `MAX_DEPTH`, as `callgate_proto::tree` measures it, is never
//! walked: whatever its syntax errors, the answer is the depth refusal, or
//! the scan's first (test f of 8045485017).
#![no_main]

use callgate_catalog::plan::{
    Argument, MAX_DEPTH, MAX_DYNAMIC_CHARS, MAX_SITES, PlanError, Tools, extract,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let mut tools = Tools::new();
    tools.insert(
        "shop".into(),
        ["refund", "list_orders"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    );
    tools.insert(
        "repo".into(),
        ["get_issue"].into_iter().map(str::to_owned).collect(),
    );
    let answer = extract(source, &tools);
    let depth = callgate_proto::tree::depth_of(source);
    if depth > MAX_DEPTH {
        assert!(
            matches!(answer, Err(PlanError::TooDeep | PlanError::TooLong)),
            "a tree {depth} deep reached the walk or its errors: {answer:?}"
        );
    }
    let Ok(plan) = answer else {
        return;
    };
    assert!(plan.sites.len() <= MAX_SITES);
    let lines = source.split('\n').count();
    for site in &plan.sites {
        assert!(site.line >= 1 && site.line <= lines, "{site:?}");
        assert!(site.column >= 1, "{site:?}");
        let (server, tool) = site.tool.split_once('.').expect("server.tool");
        assert!(
            tools.get(server).is_some_and(|t| t.contains(tool)),
            "{site:?}"
        );
        for (_, argument) in &site.arguments {
            if let Argument::Dynamic(text) = argument {
                assert!(text.chars().count() <= MAX_DYNAMIC_CHARS + 1, "{text}");
            }
        }
    }
});
