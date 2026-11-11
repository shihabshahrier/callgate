//! fuzzes: callgate::AnswerForm
//!
//! APP-005 criterion 9 (#217): an approval answer comes from outside
//! callgate, through the local callback's listener, `approvals watch
//! --json`'s stdin or an MCP client, and every channel parses it the same
//! way. Any bytes must either parse into an answer or be refused with
//! `invalid_answer`, never panic; an answer that parses names an approval
//! id of letters, digits and `_`, at most 64 characters, carries at most
//! 100 grants, and parses the same again from its own JSON form.
#![no_main]

use callgate::AnswerForm;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match AnswerForm::parse(data) {
        Ok(form) => {
            assert!(data.len() <= callgate::MAX_ANSWER_BYTES);
            assert!(!form.id.is_empty() && form.id.chars().count() <= 64);
            assert!(form.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
            if let callgate::AnswerVerdict::Approve(grants) = &form.verdict {
                assert!(grants.len() <= 100);
            }
            let again = AnswerForm::parse(&form.to_json().to_string().into_bytes())
                .expect("an answer's own form parses");
            assert_eq!(again, form);
        }
        Err(refused) => assert_eq!(refused.code(), "invalid_answer"),
    }
});
