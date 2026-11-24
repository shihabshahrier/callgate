// APP-005, finding 11 of the architect's review of #273: a proof of an
// approval is spent with the item it proves. It cannot be copied, so one
// approval allows one ask, once.
fn copy(approval: &callgate_gate::approvals::Approval) -> callgate_gate::approvals::Approval {
    approval.clone()
}

fn main() {}
