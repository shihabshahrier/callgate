//! A request as its JSON body shows it (interface.md, "Approval callback";
//! APP-005): what the callback receives, and what `approvals watch --json`
//! writes, one line per request. It holds what the stored request holds,
//! already redacted, with every argument escaped and cut as the text's
//! are (`callgate_gate::approvals::shown_arguments`).

use callgate_gate::approvals::{BoundArgs, Taint, shown_arguments};
use callgate_journal::ApprovalRow;
use serde_json::{Map, Value, json};

use super::answer::offer;

/// `row`'s body: `id`, `kind`, `run_id`, `expires_at` (RFC 3339 UTC),
/// `items` and `text`. Each item has `item`, `tool`, `arguments`, the
/// binding (`args_hash`, or `args_mac` when anything in the arguments is
/// redacted: R7.2 on #241), `labels`, `rule`, `reason`, `why` and `offer`,
/// and a call's item its `seq`.
///
/// A plan's (APP-001; data.md, the `approval` record) also has
/// `sites_total`, `sites_shown` and `unresolved`, and each item its
/// `verdict`, `rules`, `site` (`line`, `column`), `context` and `depends`.
/// Only a site whose arguments are all literal has a binding.
pub(crate) fn request_body(row: &ApprovalRow) -> Value {
    let plan = row.kind == "plan";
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
            // A plan's site with a dynamic argument binds nothing.
            let bound = if plan && detail["literal"] != json!(true) {
                Err(())
            } else {
                item.args.parse::<BoundArgs>().map_err(|_| ())
            };
            match bound {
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
            fields.insert("reason".into(), detail["reason"].clone());
            fields.insert("why".into(), why_text(&detail["why"], &row.run_id, plan));
            fields.insert(
                "offer".into(),
                shown_arguments(&Value::Object(offer(detail))),
            );
            if plan {
                for key in ["verdict", "rules", "site", "context", "depends"] {
                    fields.insert(key.into(), detail[key].clone());
                }
            }
            Value::Object(fields)
        })
        .collect();
    let mut body = json!({
        "id": row.approval_id,
        "kind": row.kind,
        "run_id": row.run_id,
        "expires_at": crate::runs::rfc3339(row.expires_at_ms),
        "items": items,
        "text": row.text,
    });
    if plan && let Some(first) = row.items.first() {
        for key in ["sites_total", "sites_shown", "unresolved"] {
            body[key] = first.detail["plan"][key].clone();
        }
    }
    body
}

/// `why` as one line: the call that first added each label, as the text
/// says it; for a plan's item, what the script may read (APP-001).
fn why_text(why: &Value, run_id: &str, plan: bool) -> Value {
    let taints: Vec<Taint> = why
        .as_array()
        .map(|why| {
            why.iter()
                .filter_map(|taint| {
                    Some(Taint {
                        label: taint["label"].as_str()?.to_owned(),
                        tool: taint["tool"].as_str()?.to_owned(),
                        run_id: taint["run_id"].as_str().map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if taints.is_empty() {
        Value::Null
    } else if plan {
        Value::String(callgate_gate::approvals::plan_why_text(&taints, run_id))
    } else {
        Value::String(callgate_gate::approvals::why_text(&taints, run_id))
    }
}
