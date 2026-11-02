// A permit is moved into the first call, so the second call does not compile.
async fn twice(
    dispatcher: &callgate_mcp::Dispatcher,
    permit: callgate_gate::Permit,
    call: callgate_gate::Call,
) {
    let _ = dispatcher.call(permit, call.clone()).await;
    let _ = dispatcher.call(permit, call).await;
}

fn main() {}
