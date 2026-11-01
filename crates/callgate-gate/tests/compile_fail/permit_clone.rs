// A Permit cannot be copied: one permit, one call.
fn copy(permit: &callgate_gate::Permit) -> callgate_gate::Permit {
    permit.clone()
}

fn main() {}
