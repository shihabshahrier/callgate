//! fuzzes: callgate_proto::CheckerMessage
//!
//! EXE-005 / TRU-003 (OQ3 on #228): the host reads the type checker's
//! answers as untrusted, since the checker parses the model's text. Any
//! byte stream decodes to messages that keep every bound, or to an error,
//! without panics or allocating past 16 times its size plus 64 KiB,
//! whatever a length prefix claims.
//!
//! C2 of the architect's review of #251: each decoded answer is also read
//! against a fixed request (`check_answer`), without panics, and one it
//! lets through holds only what the request can: lines of the script,
//! tools of its stubs, their parameters and `**` parameters, calls the
//! script may make, and names of identifier shape. An answer names no type
//! (A-2 of the delta read of #251), so the oracle has none to read. Its
//! count is within `findings_total`'s bound and at least the findings sent,
//! and the modules it left out are its request's, each once (F8 of the
//! architect's read of `6b650915` on #251).
#![no_main]

use std::sync::LazyLock;

use callgate_proto::typecheck::{
    CheckRequest, CheckerMessage, FindingKind, Functions, LONG_NAME, MAX_CANDIDATES, MAX_FINDINGS,
    MAX_FINDINGS_COUNTED, MAX_NAME_BYTES, Signature, check_answer, decode_checker_message,
};
use libfuzzer_sys::fuzz_target;

/// The modules of the request's stubs: what an answer may leave out.
const MODULES: [&str; 2] = ["repo", "alpha"];

/// The request every answer is read against: three lines, two tools, in
/// two stub sections.
static REQUEST: LazyLock<(CheckRequest, Functions)> = LazyLock::new(|| {
    (
        CheckRequest {
            script: "a = repo.list_issues(owner=1)\nb = alpha.lookup()\nlookup(key=2)\n".into(),
            stubs: "# server: repo · 1 tool\nfrom typing import Any\n\n\
                    def list_issues(*, owner: str, repo: str, **kwargs: Any) -> Any: ...\n\
                    # server: alpha · 1 tool\nfrom typing import Any\n\n\
                    def lookup(*, key: str) -> Any: ...\n"
                .into(),
            callable: vec!["repo.list_issues".into(), "alpha.lookup".into()],
        },
        Functions::from([
            (
                "repo.list_issues".to_owned(),
                Signature {
                    parameters: vec![
                        ("owner".to_owned(), "str".to_owned()),
                        ("repo".to_owned(), "str".to_owned()),
                    ],
                    keywords: Some(("kwargs".to_owned(), "Any".to_owned())),
                },
            ),
            (
                "alpha.lookup".to_owned(),
                Signature {
                    parameters: vec![("key".to_owned(), "str".to_owned())],
                    keywords: None,
                },
            ),
        ]),
    )
});

/// An identifier, as Python's tokenizer and ruff's lexer test one and the
/// host does, written apart from `check_answer`'s: the raw characters, with
/// no normalization, `XID_Start` or `_`, then `XID_Continue` (item 1 of the
/// architect's delta read of #251 at `24a8732a`).
fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || unicode_ident::is_xid_start(first))
        && chars.all(unicode_ident::is_xid_continue)
}

/// An identifier, or the marker of a name over the bound (C3).
fn name(name: &str) -> bool {
    name == LONG_NAME || identifier(name)
}

// Ruling 3 on #232: what one input may make the parser allocate.
#[global_allocator]
static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    loop {
        let (decoded, peak) = callgate_fuzz::peak_during(|| decode_checker_message(rest));
        assert!(
            peak <= 16 * rest.len() + 64 * 1024,
            "decoding {} bytes allocated {peak}",
            rest.len()
        );
        let Ok(Some((message, used))) = decoded else {
            return;
        };
        if let CheckerMessage::Checked { findings, .. } = &message {
            assert!(findings.len() <= MAX_FINDINGS);
            for finding in findings {
                assert!(finding.line >= 1 && finding.column >= 1);
                assert!(finding.tool.len() <= MAX_NAME_BYTES);
                assert!(finding.candidates.len() <= MAX_CANDIDATES);
            }
        }
        let (request, functions) = &*REQUEST;
        if check_answer(request, functions, &message).is_ok() {
            if let CheckerMessage::Checked {
                findings,
                findings_total,
                left_out,
            } = &message
            {
                assert!(!findings.is_empty() || *findings_total == 0);
                // F8: the count's bound, one past it saying "at least".
                assert!(*findings_total <= MAX_FINDINGS_COUNTED + 1);
                assert!(*findings_total as usize >= findings.len());
                // F8: the modules left out are the request's, each once;
                // item 1 of the delta read at `24a8732a`: names within the
                // bound, of identifier shape, no more than its sections.
                assert!(left_out.len() <= MODULES.len());
                for (n, module) in left_out.iter().enumerate() {
                    assert!(module.len() <= MAX_NAME_BYTES && identifier(module));
                    assert!(MODULES.contains(&module.as_str()), "{module}");
                    assert!(!left_out[..n].contains(module), "{module} twice");
                }
                for finding in findings {
                    assert!(finding.line <= 4, "line {}", finding.line);
                    assert!(finding.argument.as_deref().is_none_or(name));
                    match finding.kind {
                        FindingKind::UnknownTool => {
                            assert!(
                                finding.tool == LONG_NAME
                                    || finding.tool.split('.').all(identifier)
                            );
                            assert!(finding.expected.is_empty());
                        }
                        FindingKind::BareName => {
                            assert!(name(&finding.tool));
                            assert!(finding.expected.is_empty());
                            assert!(
                                finding
                                    .candidates
                                    .iter()
                                    .all(|c| c == LONG_NAME || request.callable.contains(c))
                            );
                        }
                        _ => {
                            let tool = finding.tool.strip_prefix("tools.").unwrap_or(&finding.tool);
                            let signature = functions.get(tool).expect("a tool of the stubs");
                            for expected in &finding.expected {
                                // A `**` parameter is the stub's own (A-2 of the
                                // delta read of #251).
                                let own = |keyword: &str| {
                                    signature
                                        .keywords
                                        .as_ref()
                                        .is_some_and(|(name, _)| name == keyword)
                                };
                                assert!(
                                    expected == LONG_NAME
                                        || signature.has(expected)
                                        || expected.strip_prefix("**").is_some_and(own),
                                    "{expected}"
                                );
                            }
                        }
                    }
                }
            }
        }
        rest = &rest[used..];
    }
});
