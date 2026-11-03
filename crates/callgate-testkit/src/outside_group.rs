//! The `outside-group` helper: starts a program in a process group of its
//! own and exits (see the binary). Tests use it for a server child that
//! leaves the server's process group (#140).

use std::path::PathBuf;
use std::sync::OnceLock;

/// The `outside-group` binary cargo built next to the test executable (the
/// nextest setup script `mock-server` builds it), or `CALLGATE_OUTSIDE_GROUP`.
pub fn outside_group_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_OUTSIDE_GROUP") {
            return PathBuf::from(path);
        }
        let name = format!("outside-group{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().expect("the path of the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "{name} is not next to {}: run the tests with `cargo nextest run`, build it \
                     with `cargo build -p callgate-testkit --bin outside-group`, or set \
                     CALLGATE_OUTSIDE_GROUP",
                    exe.display()
                )
            })
    })
    .clone()
}
