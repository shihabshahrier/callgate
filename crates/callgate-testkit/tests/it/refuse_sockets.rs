//! The `refuse-sockets` helper: the program it becomes gets the errno asked
//! for from `socket` for the family named, and runs as before otherwise.

use std::process::Command;

use callgate_testkit::refuse_sockets::refuse_sockets_path;

#[test]
fn refuse_sockets_passes_the_programs_output_and_exit_code_on() {
    let out = Command::new(refuse_sockets_path())
        .args([
            "af_alg=1",
            "vsock=13",
            "--",
            "/bin/sh",
            "-c",
            "echo ran; exit 7",
        ])
        .output()
        .expect("refuse-sockets");
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ran\n");
}

#[test]
fn refuse_sockets_without_a_known_family_or_a_program_is_a_usage_error() {
    for bad in [
        &["af_alg=1"][..],
        &["af_alg=1", "--"],
        &["af_alg", "--", "/bin/true"],
        &["inet6=1", "--", "/bin/true"],
        &["af_alg=x", "--", "/bin/true"],
    ] {
        let out = Command::new(refuse_sockets_path())
            .args(bad)
            .output()
            .expect("refuse-sockets");
        assert_eq!(out.status.code(), Some(2), "{bad:?}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("usage: refuse-sockets"),
            "{bad:?}: {out:?}"
        );
    }
}
