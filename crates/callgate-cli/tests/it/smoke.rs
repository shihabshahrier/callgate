//! End-to-end layer placeholder (assert_cmd against the real binary). Replace
//! it with the first real end-to-end test.

#[test]
fn layer_e2e_placeholder() {
    assert_cmd::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .arg("--version")
        .env_clear()
        .timeout(std::time::Duration::from_secs(60))
        .assert()
        .success();
}
