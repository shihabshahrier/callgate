//! A request as its JSON body shows it (interface.md, "Approval callback";
//! APP-005): what the callback receives, and what `approvals watch --json`
//! writes, one line per request. It holds what the stored request holds,
//! already redacted, with every argument escaped and cut as the text's
//! are (`callgate_gate::approvals::shown_arguments`).

use callgate_gate::approvals::{BoundArgs, Taint, shown_arguments};
use callgate_journal::ApprovalRow;
use serde_json::{Map, Value, json};

use super::answer::{Scope, offer, offered_scopes};

/// `row`'s body: `id`, `kind`, `run_id`, `expires_at` (RFC 3339 UTC),
/// `items` and `text`. Each item has `item`, `tool`, `arguments`, the
/// binding (`args_hash`, or `args_mac` when anything in the arguments is
/// redacted: R7.2 on #241), `labels`, `rule`, `reason`, `why` and `offer`,
/// and a call's item its `seq`.
pub(crate) fn request_body(row: &ApprovalRow) -> Value {
    let items: Vec<Value> = row
        .items
        .iter()
        .map(|item| {
            let detail = &item.detail;
            let arguments = &detail["arguments"];
            let mut fields = Map::new();
            fields.insert("item".into(), json!(item.item));
            if let Some(seq) = detail["sequence"].as_u64() {
                fields.insert("seq".into(), json!(seq));
            }
            fields.insert("tool".into(), json!(item.tool));
            fields.insert("arguments".into(), shown_arguments(arguments));
            match item.args.parse::<BoundArgs>() {
                Ok(BoundArgs::Hash(hash)) => {
                    fields.insert("args_hash".into(), json!(hash.to_string()));
                }
                Ok(BoundArgs::Mac(mac)) => {
                    fields.insert("args_mac".into(), json!(mac.to_string()));
                }
                // A binding that does not parse is refused before any
                // channel shows the request.
                Err(_) => {}
            }
            fields.insert("labels".into(), detail["labels"].clone());
            fields.insert("rule".into(), detail["rule"].clone());
            // APP-004: the rules a grant of this item answers.
            fields.insert("rules".into(), detail["asking"].clone());
            fields.insert("reason".into(), detail["reason"].clone());
            fields.insert("why".into(), why_text(&detail["why"], &row.run_id));
            // APP-004: the scopes a grant may take, and the equalities it
            // may keep; no scopes and no `offer` when the item offers no
            // grant (F5 to F7 of the review of #289, and the tester's
            // finding at `27bc922d`).
            fields.insert(
                "scopes".into(),
                json!(
                    offered_scopes(detail)
                        .into_iter()
                        .map(|scope| match scope {
                            Scope::Run => "run",
                            Scope::Conversation => "conversation",
                        })
                        .collect::<Vec<_>>()
                ),
            );
            if let Some(offered) = offer(detail) {
                fields.insert("offer".into(), shown_arguments(&Value::Object(offered)));
            }
            Value::Object(fields)
        })
        .collect();
    json!({
        "id": row.approval_id,
        "kind": row.kind,
        "run_id": row.run_id,
        "expires_at": crate::runs::rfc3339(row.expires_at_ms),
        "items": items,
        "text": row.text,
    })
}

/// `why` as one line: the call that first added each label, as the text
/// says it.
fn why_text(why: &Value, run_id: &str) -> Value {
    let taints: Vec<Taint> = why
        .as_array()
        .map(|why| why.iter().filter_map(Taint::from_json).collect())
        .unwrap_or_default();
    if taints.is_empty() {
        Value::Null
    } else {
        Value::String(callgate_gate::approvals::why_text(&taints, run_id))
    }
}
