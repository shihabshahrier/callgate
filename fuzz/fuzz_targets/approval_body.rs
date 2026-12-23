//! fuzzes: callgate::RequestBody
//!
//! APP-005, #428 criterion 8: the approval request's body, which the
//! callback receives and `approvals watch --json` prints, renders arguments
//! a model or a script wrote. For any arguments, as a call's item, a plan's
//! bound site and a plan's listed site, the body is built without a panic
//! and within the callback's `MAX_REQUEST_BYTES`.
//! - A call's item and a bound site have `arguments_json` exactly when the
//!   arguments' compact JSON is at most `MAX_ARGUMENTS_JSON_BYTES`, and it
//!   is then the arguments, value for value, and hashes, by the gate's own
//!   function, to the item's `args_hash`. Past the bound, they have
//!   `"arguments_json_omitted": "too_large"` instead.
//! - A listed site has neither.
#![no_main]

use callgate::{MAX_ARGUMENTS_JSON_BYTES, MAX_REQUEST_BYTES, RequestBody};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

fuzz_target!(|data: &[u8]| {
    let Ok(arguments) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let hash = callgate_gate::args_hash(&arguments).to_string();
    let fits = arguments.to_string().len() <= MAX_ARGUMENTS_JSON_BYTES;
    for (kind, bound) in [("call", true), ("plan", true), ("plan", false)] {
        let detail = json!({
            "arguments": arguments,
            "sequence": 1,
            "labels": ["egress"],
            "rule": "needs-a-person",
            "reason": "A person decides.",
            "why": [],
            "bound": bound,
            "site": {"line": 1, "column": 1},
            "dynamic": [],
            "plan": {"sites_total": 1, "sites_shown": 1, "unresolved": 0},
        });
        let body = RequestBody::of(kind, vec![("svc.send".to_owned(), format!("sha256 {hash}"), detail)]);
        assert!(body.to_string().len() <= MAX_REQUEST_BYTES);
        let item = &body["items"][0];
        let listed = kind == "plan" && !bound;
        if listed {
            assert!(item.get("arguments_json").is_none());
            assert!(item.get("arguments_json_omitted").is_none());
        } else if fits {
            assert_eq!(item["arguments_json"], arguments);
            assert!(item.get("arguments_json_omitted").is_none());
            assert_eq!(
                item["args_hash"],
                json!(callgate_gate::args_hash(&item["arguments_json"]).to_string())
            );
        } else {
            assert!(item.get("arguments_json").is_none());
            assert_eq!(item["arguments_json_omitted"], "too_large");
        }
    }
});
