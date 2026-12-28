//! The `refuse-sockets` helper: runs a program under a seccomp filter that
//! refuses chosen families of sockets (see the binary). Tests use it for a
//! host whose container or security module refuses them (#620). Linux only.

use std::path::PathBuf;
use std::sync::OnceLock;

/// The `refuse-sockets` binary cargo built next to the test executable (the
/// nextest setup script `mock-server` builds it), or `CALLGATE_REFUSE_SOCKETS`.
pub fn refuse_sockets_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_REFUSE_SOCKETS") {
            return PathBuf::from(path);
        }
        let name = format!("refuse-sockets{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().expect("the path of the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "{name} is not next to {}: run the tests with `cargo nextest run`, build it \
                     with `cargo build -p callgate-testkit --bin refuse-sockets`, or set \
                     CALLGATE_REFUSE_SOCKETS",
                    exe.display()
                )
            })
    })
    .clone()
}
