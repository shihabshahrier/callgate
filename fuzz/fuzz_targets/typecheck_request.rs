//! fuzzes: callgate_proto::CheckRequest
//!
//! EXE-005 / TRU-003 (the rulings on #228): the type checker parses the
//! model's script with a large parser and type engine. Any byte stream
//! decodes to requests or an error, and any text checked as a script, under
//! a server's stubs, gives an answer: no panic, no hang past the pre-scan's
//! bounds, whatever the script holds. A tree deeper than the type check's
//! depth bound, as `callgate_proto::tree` measures it, never reaches ty:
//! the answer is "not checked (bounds)" (test f of 8045485017).
#![no_main]

use callgate_proto::prescan::Bounds;
use callgate_proto::typecheck::{CheckRequest, CheckerMessage, Unchecked, decode_check_request};
use libfuzzer_sys::fuzz_target;

const STUBS: &str = "# server: repo · 2 tools\n\
                     \"\"\"Server `repo` is `repo` in scripts.\"\"\"\n\
                     from typing import Any\n\n\
                     def list_issues(*, owner: str, repo: str) -> Any: ...\n\
                     def count(*, limit: int) -> Any: ...\n";

fuzz_target!(|data: &[u8]| {
    // On the checker's own stack, as `serve` checks (serve.rs grows it to
    // `STACK_BYTES` before anything else): ty's inference needs more than
    // libFuzzer's 8 MiB thread has under the sanitizer, and the product
    // never checks on a smaller stack.
    stacker::grow(callgate_typecheck::STACK_BYTES, || checked(data));
});

/// The target's work: `data` as frames, then as a script.
fn checked(data: &[u8]) {
    let mut checker = callgate_typecheck::Checker::default();
    // As frames, as the checker reads its stdin.
    let mut rest = data;
    while let Ok(Some((request, used))) = decode_check_request(rest) {
        let answer = checker.check(&request);
        checked_within_the_bound(&request.script, &answer);
        rest = &rest[used..];
    }
    // As a script, checked against a server's stubs.
    if let Ok(script) = std::str::from_utf8(data) {
        let answer = checker.check(&CheckRequest {
            script: script.to_owned(),
            stubs: STUBS.to_owned(),
            callable: vec!["repo.list_issues".into(), "repo.count".into()],
        });
        checked_within_the_bound(script, &answer);
    }
}

/// Test f of 8045485017: a script whose tree is deeper than the type
/// check's depth bound is not checked, so its tree never reaches ty.
fn checked_within_the_bound(script: &str, answer: &CheckerMessage) {
    let depth = callgate_proto::tree::depth_of(script);
    if depth > Bounds::TYPE_CHECK.depth {
        assert!(
            matches!(
                answer,
                CheckerMessage::Unchecked {
                    cause: Unchecked::Bounds
                }
            ),
            "a tree {depth} deep was checked: {answer:?}"
        );
    }
}
