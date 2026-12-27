//! fuzzes: callgate_proto::CheckRequest
//!
//! EXE-005 / TRU-003 (the rulings on #228): the type checker parses the
//! model's script with a large parser and type engine. Any byte stream
//! decodes to requests or an error, and any text checked as a script, under
//! a server's stubs, gives an answer: no panic, no hang past the pre-scan's
//! bounds, whatever the script holds. A tree deeper than the type check's
//! depth bound, as `callgate_proto::tree` measures it, never reaches ty:
//! the answer is "not checked (bounds)" (test f of 8045485017). Nor does a
//! stub section past the type check's bounds: a checked answer names it in
//! `left_out` (F2 of the architect's read of `6b650915` on #251). The input
//! is also read as a server's stub section, under a script that calls it.
#![no_main]

use callgate_proto::prescan::{Bounds, prescan};
use callgate_proto::python::stub_sections;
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

/// The target's work: `data` as frames, then as a script, then as a stub
/// section.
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
        // As a server's stub section, under a script that calls it.
        let stubs = format!("{STUBS}# server: fuzzed · 1 tool\n{script}");
        let answer = checker.check(&CheckRequest {
            script: "print(fuzzed.pick(choice='v1'))\nrepo.count(limit=1)\n".into(),
            stubs: stubs.clone(),
            callable: vec!["repo.count".into(), "fuzzed.pick".into()],
        });
        sections_within_the_bounds(&stubs, &answer);
    }
}

/// The depth of a stub section's tree, as the checker's `read_section`
/// measures it. A section is no script and has no byte bound (the
/// architect's amendment 8110955972 on #580), so it is parsed whatever its
/// length; the scan's token count holds it.
fn section_depth(source: &str) -> usize {
    let parsed =
        ruff_python_parser::parse_unchecked_source(source, ruff_python_ast::PySourceType::Python);
    let depth = callgate_proto::tree::measure(parsed.syntax()).depth;
    callgate_proto::tree::teardown(parsed.into_syntax());
    depth
}

/// F2 of the architect's read of `6b650915` on #251: a stub section past
/// the type check's bounds never reaches the signatures' parse or ty, so a
/// checked answer names its module in `left_out`. For a script the checker
/// reads whole, as the fixed one here is: a script past its bounds, or
/// one that does not parse, is answered before any section is read.
fn sections_within_the_bounds(stubs: &str, answer: &CheckerMessage) {
    let CheckerMessage::Checked { left_out, .. } = answer else {
        return;
    };
    for section in stub_sections(stubs) {
        let past = prescan(&section.source, &Bounds::TYPE_CHECK).is_err()
            || section_depth(&section.source) > Bounds::TYPE_CHECK.depth;
        assert!(
            !past || left_out.contains(&section.module),
            "section {} past the bounds was read: {answer:?}",
            section.module
        );
    }
}

/// Test f of 8045485017: a script whose tree is deeper than the type
/// check's depth bound is not checked, so its tree never reaches ty.
fn checked_within_the_bound(script: &str, answer: &CheckerMessage) {
    // A script past the byte bound is not parsed, by the oracle either.
    let depth = callgate_proto::tree::depth_of(script).unwrap_or(usize::MAX);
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
