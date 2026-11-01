// A Permit cannot be built with a struct literal outside callgate-gate.
fn main() {
    let _permit = callgate_gate::Permit {};
}
