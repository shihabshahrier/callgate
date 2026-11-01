//! End-to-end layer placeholder (assert_cmd against the real binary). It checks
//! only that the `callgate` binary starts and exits on its own, without a crash
//! or a signal; real end-to-end tests of its behaviour come with each feature.

#[test]
fn layer_e2e_placeholder() {
    let output = assert_cmd::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .env_clear()
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("start the callgate binary");

    assert!(
        output.status.code().is_some(),
        "callgate was killed by a signal or timed out: {:?}",
        output.status
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panicked"),
        "callgate panicked"
    );
}
