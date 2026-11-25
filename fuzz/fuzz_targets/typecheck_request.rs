//! fuzzes: callgate_proto::CheckRequest
//!
//! EXE-005 / TRU-003 (the rulings on #228): the type checker parses the
//! model's script with a large parser and type engine. Any byte stream
//! decodes to requests or an error, and any text checked as a script, under
//! a server's stubs, gives an answer: no panic, no hang past the pre-scan's
//! bounds, whatever the script holds.
#![no_main]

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
        let _ = checker.check(&CheckRequest {
            script: script.to_owned(),
            stubs: STUBS.to_owned(),
            callable: vec!["repo.list_issues".into(), "repo.count".into()],
        });
    }
});
