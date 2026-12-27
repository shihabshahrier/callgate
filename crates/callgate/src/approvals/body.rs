//! A request as its JSON body shows it (interface.md, "Approval callback";
//! APP-005): what the callback receives, and what `approvals watch --json`
//! writes, one line per request. It holds what the stored request holds,
//! already redacted, with every argument escaped and cut as the text's
//! are (`callgate_gate::approvals::shown_arguments`), and, for a program to
//! decide from, each bound item's arguments as JSON values
//! (`arguments_json`, #428).

use callgate_gate::approvals::{
    BoundArgs, Taint, shown_argument_value, shown_arguments, shown_arguments_within, shown_key,
};
use callgate_journal::{ApprovalItem, ApprovalRow, ApprovalState};
use serde_json::{Map, Value, json};

use super::answer::{Scope, offer, offered_scopes};

/// Most bytes of compact JSON a listed plan site's `arguments` take in the
/// body (ruling 9 of the review of #288). Its `offer` is never cut: it is
/// whole or absent (G3 of the review of `8d148ea7` on #289).
pub(crate) const LISTED_ARGUMENT_BYTES: usize = 256;

/// Most bytes of compact JSON an item's `arguments_json` takes (#428).
/// Arguments past it are left out of the body, and the item says so with
/// `"arguments_json_omitted": "too_large"`. A bound plan site's arguments
/// are at most `MAX_BOUND_ARGUMENT_BYTES` shown whole, so only a call's
/// item can be past it; a call's request is answered as before.
pub const MAX_ARGUMENTS_JSON_BYTES: usize = 8_192;

/// `row`'s body: `id`, `kind`, `run_id`, `expires_at` (RFC 3339 UTC),
/// `items` and `text`. Each item has `item`, `tool`, `arguments`, the
/// binding (`args_hash`, or `args_mac` when anything in the arguments is
/// redacted: R7.2 on #241), `labels`, `rule`, `reason`, `why` and `offer`,
/// and a call's item its `seq`. A call's item and a plan's bound site also
/// have `arguments_json` (#428): the arguments as the stored detail holds
/// them, redacted as the journal's are, never cut or escaped, nested
/// values as values, so that their canonical JSON hashes to `args_hash`.
/// Past [`MAX_ARGUMENTS_JSON_BYTES`] of compact JSON they are left out and
/// the item has `"arguments_json_omitted": "too_large"`.
///
/// A plan's (APP-001; data.md, the `approval` record) also has
/// `sites_total`, `sites_shown` and `unresolved`, and each item its
/// `verdict`, `rules`, `site` (`line`, `column`), `context`, `depends`,
/// `bound`, `dynamic` (the names of the arguments it shows that are known
/// only when it runs, as `arguments` names them) and `literal`. Only a site
/// the plan binds has a binding (finding 10 of the review of #288). A site it does not bind is listed on one line, so its
/// `arguments` are shown in at most [`LISTED_ARGUMENT_BYTES`], keys in
/// sorted order, with `more_arguments` counting the keys left out (ruling
/// 9): the body stays under the callback's 1 MiB. Its `offer` is whole, or
/// absent: an offer is bounded by `MAX_OFFER_BYTES` when it is made (G2 of
/// the review of `8d148ea7` on #289). A site with positions or mappings
/// (#403) also has `positional` and `mapping`, each `{"value", "dynamic"}`
/// with the value shown as a keyword's is, together in at most
/// [`LISTED_ARGUMENT_BYTES`], in order, with `more_positional` and
/// `more_mapping` counting the ones left out.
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
            // A plan's site that it does not bind: a dynamic one, one in a
            // loop, one not asked about, or one past the plan's bounds.
            let listed = plan && detail["bound"] != json!(true);
            if listed {
                let (shown, more) = shown_arguments_within(arguments, LISTED_ARGUMENT_BYTES);
                fields.insert("arguments".into(), shown);
                if more > 0 {
                    fields.insert("more_arguments".into(), json!(more));
                }
            } else {
                fields.insert("arguments".into(), shown_arguments(arguments));
            }
            let bound = if listed {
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
            // The arguments as values, for a program to decide from (#428):
            // a listed site's are not known, so it has neither key.
            if !listed {
                if arguments.to_string().len() <= MAX_ARGUMENTS_JSON_BYTES {
                    fields.insert("arguments_json".into(), arguments.clone());
                } else {
                    fields.insert("arguments_json_omitted".into(), json!("too_large"));
                }
            }
            fields.insert("labels".into(), detail["labels"].clone());
            fields.insert("rule".into(), detail["rule"].clone());
            // Every rule that matched (#288's meaning), and, apart, the rules
            // a grant of this item answers (APP-004), as the text names them
            // (item 5 of the review of `2d47678b` on #289).
            fields.insert("rules".into(), detail["rules"].clone());
            fields.insert("answering".into(), detail["asking"].clone());
            fields.insert("reason".into(), detail["reason"].clone());
            fields.insert("why".into(), why_text(&detail["why"], &row.run_id, plan));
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
            // The offer the text shows and the engine takes, whole: a plan
            // site's is shown whole or not made (G2 and G3 of the review of
            // `8d148ea7` on #289), so it is never cut here.
            if let Some(offered) = offer(detail) {
                fields.insert("offer".into(), shown_arguments(&Value::Object(offered)));
            }
            if plan {
                for key in ["verdict", "site", "context", "depends", "bound", "literal"] {
                    fields.insert(key.into(), detail[key].clone());
                }
                // `dynamic` and `literal` tell a dynamic argument from a
                // literal string of its form (N4 of the re-check of #288).
                // Each dynamic argument is named as `arguments` names it,
                // and only one it shows: a listed site's are bounded.
                let shown = fields.get("arguments").and_then(Value::as_object);
                let dynamic: Vec<Value> = detail["dynamic"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(shown_key)
                    .filter(|name| shown.is_some_and(|shown| shown.contains_key(name)))
                    .map(Value::String)
                    .collect();
                fields.insert("dynamic".into(), Value::Array(dynamic));
                // Its positions and mappings, apart from its keywords
                // (#403), only when it has any: each `{"value", "dynamic"}`,
                // the value shown as a keyword's is, and all of them in at
                // most `LISTED_ARGUMENT_BYTES`, in order while they fit,
                // with `more_positional` and `more_mapping` counting the
                // ones left out, so the body stays bounded (F1 of the
                // tester's read of #509).
                let lists = ["positional", "mapping"];
                let has = |key: &str| detail[key].as_array().is_some_and(|had| !had.is_empty());
                // The `[]` of each list the site has, reserved before any
                // entry is fitted, so a list left empty still fits (item 4
                // of the architect's source read of #509); then each entry
                // and a comma.
                let mut used = 2 * lists.iter().filter(|key| has(key)).count();
                for key in lists {
                    let Some(entries) = detail[key].as_array().filter(|had| !had.is_empty()) else {
                        continue;
                    };
                    let mut shown = Vec::new();
                    let mut more = 0usize;
                    for entry in entries {
                        let entry = json!({
                            "value": shown_argument_value(&entry["value"]),
                            "dynamic": entry["dynamic"].as_bool().unwrap_or(false),
                        });
                        let width = entry.to_string().len() + 1;
                        if more > 0 || used + width > LISTED_ARGUMENT_BYTES {
                            more += 1;
                            continue;
                        }
                        used += width;
                        shown.push(entry);
                    }
                    fields.insert(key.into(), Value::Array(shown));
                    if more > 0 {
                        fields.insert(format!("more_{key}"), json!(more));
                    }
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
    // The offers the request's size left out, when it left any (the
    // architect's addition on #289, 15:30).
    let left_out = row
        .items
        .iter()
        .filter(|item| item.detail["offer_left_out"] == Value::Bool(true))
        .count();
    if left_out > 0 {
        body["offers_left_out"] = json!(left_out);
    }
    body
}

/// The body of a request made of `items` (`tool`, binding, detail), as
/// [`request_body`] builds it: what TRU-003's fuzz target `approval_body`
/// drives (#428). The body renders arguments a model or a script wrote,
/// so it is fuzzed as their parsers are.
#[doc(hidden)]
pub struct RequestBody;

impl callgate_proto::UntrustedParser for RequestBody {}

impl RequestBody {
    /// The body of a pending `kind` request (`call` or `plan`) whose items
    /// are `items`, numbered from 1.
    pub fn of(kind: &str, items: Vec<(String, String, Value)>) -> Value {
        let row = ApprovalRow {
            approval_id: "apr_fuzz".to_owned(),
            run_id: "run_fuzz".to_owned(),
            user: "fuzz".to_owned(),
            kind: kind.to_owned(),
            text: String::new(),
            created_ms: 0,
            expires_at_ms: 0,
            items: items
                .into_iter()
                .zip(1..)
                .map(|((tool, args, detail), item)| ApprovalItem {
                    item,
                    tool,
                    args,
                    seal: String::new(),
                    detail,
                    grant_expiry: None,
                })
                .collect(),
            state: ApprovalState::Pending,
            tokens: std::collections::BTreeMap::new(),
            approver: None,
            channel: None,
            decided_ms: None,
        };
        request_body(&row)
    }
}

/// `why` as one line: the call that first added each label, as the text
/// says it; for a plan's item, what the script may read (APP-001).
fn why_text(why: &Value, run_id: &str, plan: bool) -> Value {
    let taints: Vec<Taint> = why
        .as_array()
        .map(|why| why.iter().filter_map(Taint::from_json).collect())
        .unwrap_or_default();
    if taints.is_empty() {
        Value::Null
    } else if plan {
        Value::String(callgate_gate::approvals::plan_why_text(&taints, run_id))
    } else {
        Value::String(callgate_gate::approvals::why_text(&taints, run_id))
    }
}
