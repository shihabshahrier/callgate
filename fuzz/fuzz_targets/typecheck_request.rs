//! fuzzes: callgate_proto::CheckRequest
//!
//! EXE-005 / TRU-003 (the rulings on #228): the type checker parses the
//! model's script with a large parser and type engine. Any byte stream
//! decodes to requests or an error, and any text checked as a script, under
//! a server's stubs, gives an answer: no panic, no hang past the pre-scan's
//! bounds, whatever the script holds. A script the pre-scan lets through
//! has a tree within the scan's depth bound.
#![no_main]

use callgate_proto::prescan::{Bounds, prescan, tree_depth};
use callgate_proto::typecheck::{CheckRequest, decode_check_request};
use libfuzzer_sys::fuzz_target;

const STUBS: &str = "# server: repo · 2 tools\n\
                     \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                     from typing import Any\n\n\
                     def list_issues(*, owner: str, repo: str) -> Any: ...\n\
                     def count(*, limit: int) -> Any: ...\n";

fuzz_target!(|data: &[u8]| {
    let mut checker = callgate_typecheck::Checker::default();
    // As frames, as the checker reads its stdin.
    let mut rest = data;
    while let Ok(Some((request, used))) = decode_check_request(rest) {
        let _ = checker.check(&request);
        rest = &rest[used..];
    }
    // As a script, checked against a server's stubs.
    if let Ok(script) = std::str::from_utf8(data) {
        depth_within_bounds(script);
        let _ = checker.check(&CheckRequest {
            script: script.to_owned(),
            stubs: STUBS.to_owned(),
            callable: vec!["repo.list_issues".into(), "repo.count".into()],
        });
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
