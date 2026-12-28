//! Shared helpers: where the worker binary is.

use std::path::PathBuf;
use std::sync::OnceLock;

/// The `callgate-worker` binary the tests start.
///
/// `CALLGATE_WORKER` names it if set. Otherwise it is the one cargo built next
/// to this test executable: the nextest setup script `worker`
/// (`.config/nextest.toml`) builds it before the tests of any crate that
/// starts workers, so no test runs cargo and none starts a stale worker.
pub(crate) fn worker_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_WORKER") {
            return PathBuf::from(path);
        }
        let name = format!("callgate-worker{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().expect("the path of the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "{name} is not next to {}: run the tests with `cargo nextest run`, build it \
                     with `cargo build -p callgate-cli --bin callgate-worker`, or set \
                     CALLGATE_WORKER",
                    exe.display()
                )
            })
    })
    .clone()
}

/// The `callgate-schema-worker` binary the tests start (#347):
/// `CALLGATE_SCHEMA_WORKER` if set, else the one the nextest setup script
/// `worker` built next to this test executable.
pub(crate) fn schema_worker_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_SCHEMA_WORKER") {
            return PathBuf::from(path);
        }
        let name = format!("callgate-schema-worker{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().expect("the path of the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "{name} is not next to {}: run the tests with `cargo nextest run`, build it \
                     with `cargo build -p callgate-schema --bin callgate-schema-worker`, or set \
                     CALLGATE_SCHEMA_WORKER",
                    exe.display()
                )
            })
    })
    .clone()
}
