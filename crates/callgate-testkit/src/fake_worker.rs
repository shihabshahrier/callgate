//! The scripted fake worker (`fake-worker`): a stand-in for
//! `callgate-worker` that misbehaves on purpose, for tests of how the host
//! treats a compromised worker. `callgate serve` takes it through
//! `CALLGATE_WORKER`.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The `fake-worker` binary cargo built next to the test executable (the
/// nextest setup script `mock-server` builds it), or `CALLGATE_FAKE_WORKER`.
pub fn fake_worker_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_FAKE_WORKER") {
            return PathBuf::from(path);
        }
        let name = format!("fake-worker{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().expect("the path of the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "{name} is not next to {}: run the tests with `cargo nextest run`, build it \
                     with `cargo build -p callgate-testkit --bin fake-worker`, or set \
                     CALLGATE_FAKE_WORKER",
                    exe.display()
                )
            })
    })
    .clone()
}

/// Copies the fake worker to `<dir>/<mode>/callgate-worker` and returns that
/// path. The host starts workers without arguments or environment, so the
/// directory's name is the mode, and the file's name is the real worker's,
/// so process listings find it as one. Modes: `log-flood`, `unknown-name`,
/// `bad-seq`, `oversized`, `malformed` (see the binary).
pub fn install(mode: &str, dir: &Path) -> PathBuf {
    let home = dir.join(mode);
    std::fs::create_dir_all(&home).expect("the fake worker's directory");
    let path = home.join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(fake_worker_path(), &path).expect("copy the fake worker");
    path
}
