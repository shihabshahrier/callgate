//! Red-team tests: sandbox escape attempts, credential leak probes, injection
//! scenarios (TRU-002). Every test in a module named `redteam` is selected by
//! `cargo nextest run --profile redteam`.

/// Red-team layer placeholder. A process started with a cleared environment
/// sees none of its parent's variables: the pattern workers will rely on to
/// start without secrets (CRD-002). Replace it with the first real red-team test.
#[cfg(unix)]
#[test]
fn layer_redteam_placeholder() {
    let output = std::process::Command::new("/usr/bin/env")
        .env_clear()
        .output()
        .expect("run env");

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "",
        "the child saw variables"
    );
}
