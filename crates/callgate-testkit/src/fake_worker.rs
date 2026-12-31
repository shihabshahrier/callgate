//! The scripted fake worker (`fake-worker`): a stand-in for
//! `callgate-worker` that misbehaves on purpose, for tests of how the host
//! treats a compromised worker. `callgate serve` takes it through
//! `CALLGATE_WORKER`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The last 8 bytes of a scripted fake worker's binary. Before them: the
/// script's length in bytes (`u64`, little-endian), and before that the
/// script itself, as JSON: `{"startup": [<step>…], "messages": [<step>…]}`. The binary reads its script back from its own
/// executable, which a sandbox lets a worker read, so it needs no other
/// file (#201: Seatbelt lets a worker read only its own binary).
pub const SCRIPT_MARKER: &[u8; 8] = b"CGSCRIPT";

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
/// `bad-seq`, `oversized`, `malformed`, `scripted`, `allowed-probes` and `abort` (see the binary;
/// [`install_scripted`] adds the script).
pub fn install(mode: &str, dir: &Path) -> PathBuf {
    let home = dir.join(mode);
    std::fs::create_dir_all(&home).expect("the fake worker's directory");
    let path = home.join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(fake_worker_path(), &path).expect("copy the fake worker");
    path
}

/// Installs the fake worker in mode `scripted`, sending `messages` for every
/// script the host starts (worker protocol messages as JSON; `call`s with
/// `seq`, `tool`, `arguments` and `position`). The script is appended to the
/// worker's own copy of the binary ([`SCRIPT_MARKER`]), so no other file is
/// written beside it.
pub fn install_scripted(dir: &Path, messages: &[serde_json::Value]) -> PathBuf {
    install_scripted_start(dir, &[], messages)
}

/// [`install_scripted`], with `startup` steps the worker takes when it starts,
/// before it sends `ready`. A step, here or in `messages`, is a protocol
/// message (it has a `type`), `{"stderr": "<line>"}`, which writes the line
/// and a `\n` to the worker's stderr, `{"together": [<messages>]}`, which
/// sends them in one write, of at most 512 bytes with their frames' lengths
/// (what a pipe takes whole on macOS too), and waits for no `result`, so that
/// the host has the others once it has the first (#784), or `{"exit":
/// <code>}`, which ends the worker with that exit code (#201: a compiled
/// worker that writes on stderr, since the macOS sandbox runs no shell script
/// as a worker). In `messages`, `{"end": true}` ends the script with no `done`
/// after it, for a run the worker ended with a `failed`; the worker then waits
/// for its next `start`.
pub fn install_scripted_start(
    dir: &Path,
    startup: &[serde_json::Value],
    messages: &[serde_json::Value],
) -> PathBuf {
    let path = install("scripted", dir);
    let script = serde_json::to_vec(&serde_json::json!({"startup": startup, "messages": messages}))
        .expect("the script as JSON");
    let length = u64::try_from(script.len()).expect("a script's length fits in u64");
    let mut binary = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open the fake worker's copy");
    binary
        .write_all(&script)
        .and_then(|()| binary.write_all(&length.to_le_bytes()))
        .and_then(|()| binary.write_all(SCRIPT_MARKER))
        .and_then(|()| binary.sync_all())
        .expect("append the script to the fake worker's copy");
    path
}
