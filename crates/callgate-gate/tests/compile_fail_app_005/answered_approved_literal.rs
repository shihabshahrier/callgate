// APP-005, finding 11 of the architect's review of #273: an approved answer
// carries a proof that only `callgate_gate::approvals` makes, once it has
// verified and spent the item's token, bound to the tool, the arguments and
// the run. A crate outside the gate cannot build one, so it cannot turn an
// ask into a permit without a token.
fn main() {
    let _answered = callgate_gate::Answered::Approved(callgate_gate::approvals::Approval {
        approval_id: "apr_1".to_owned(),
        tool: "svc.refund".to_owned(),
        args_hash: callgate_gate::args_hash(&serde_json::json!({"order": "o-1"})),
        run_id: "run_1".to_owned(),
    });
}
