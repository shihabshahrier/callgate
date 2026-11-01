//! DX-001 (part): `callgate --version`.

use crate::support::callgate;

#[test]
fn dx_001_version_prints_name_and_version() {
    let dir = tempfile::tempdir().expect("temporary directory");

    let run = callgate(dir.path(), &["--version"]);

    assert_eq!(run.code, Some(0), "stderr:\n{}", run.stderr);
    assert_eq!(
        run.stdout,
        format!("callgate {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(run.stderr, "");
}
