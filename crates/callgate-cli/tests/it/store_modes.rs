//! #299: the store's files are private. One SQLite database holds the
//! journal, the approvals, the sealed results, the pending tools, the
//! budget counters and the observed types, so on Unix:
//!
//! 1. every store file is created mode 600: `journal.db`, and the `-wal`
//!    and `-shm` files SQLite creates later, whichever command opens the
//!    database first (`serve`, `tools list`);
//! 2. `serve` refuses to start, and `doctor` fails, when an existing
//!    journal directory is group- or world-accessible (any of mode 077),
//!    naming the directory and the fix, `chmod 700 <dir>`;
//! 3. both hold under umask 022.
//!
//! The architect's rulings on #299's open questions:
//!
//! 4. an existing store file wider than 600 (`journal.db` and its `-wal`,
//!    `-shm` and `-journal` files) is refused, naming the file and
//!    `chmod 600 <file>`, and never tightened silently;
//! 5. every other command that opens the store (`runs`, `tools`,
//!    `approvals`) refuses an open directory and a wide store file too;
//! 6. Unix only, as `insecure_file` is: on Windows the check is skipped,
//!    with a line in data.md. `doctor` fails its config check.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::callgate_with_env;

const LIMIT: Duration = Duration::from_secs(60);

/// The keys every command here may need, from the `env` backend: the
/// journal MAC key and the approval key (`approvals` reads it before the
/// store).
const KEYS: [(&str, &str); 2] = [
    (
        "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
    ),
    (
        "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
        "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=",
    ),
];

fn svc() -> Scenario {
    Scenario::from_json(
        &json!({"name": "svc",
                "tools": [{"name": "ping", "description": "Pings.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"ping": {"text": "pong"}}})
        .to_string(),
    )
    .expect("svc")
}

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    /// `svc` in passthrough, `svc.ping` allowed, the journal at
    /// `<dir>/state/journal.db`. The `state` directory is not made here.
    fn new() -> Setup {
        Self::with_journal("state/journal.db")
    }

    /// The same, the journal at `<dir>/<journal>`.
    fn with_journal(journal: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&svc());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"ping\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join(journal).display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _svc: svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn state(&self) -> PathBuf {
        self.path().join("state")
    }

    /// `callgate <args>` under umask 022, through `sh`, so every file it
    /// makes would be 644 unless callgate sets its mode.
    fn under_umask(&self, args: &[&str]) -> Command {
        let dir = self.path();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("umask 022 && exec \"$0\" \"$@\"")
            .arg(env!("CARGO_BIN_EXE_callgate"))
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .envs(KEYS)
            .kill_on_drop(true);
        command
    }

    /// `serve --stdio` under umask 022.
    async fn serve(&self) -> (Child, Client) {
        let mut child = self
            .under_umask(&["serve", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// `callgate <args>` under umask 022, to its end: its exit code and
    /// what it printed.
    async fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let output = tokio::time::timeout(
            LIMIT,
            self.under_umask(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .expect("in time")
        .expect("run callgate");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output.status.code(), said)
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn ping(client: &Client) -> Value {
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("svc__ping")),
    )
    .await
    .expect("in time")
    .expect("svc__ping");
    serde_json::to_value(answer).expect("json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_serve_creates_the_store_files_mode_600() {
    // Criteria 1 and 3: under umask 022, `serve` makes the journal's
    // directory 700 and `journal.db`, `journal.db-wal` and
    // `journal.db-shm` 600, the side files while the database is open.
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let answer = ping(&client).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    let state = setup.state();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !(state.join("journal.db-wal").exists() && state.join("journal.db-shm").exists()) {
        assert!(
            Instant::now() < deadline,
            "no -wal and -shm while serve runs"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let open: Vec<(String, u32)> = ["journal.db", "journal.db-wal", "journal.db-shm"]
        .iter()
        .map(|name| ((*name).to_owned(), mode(&state.join(name))))
        .collect();
    stop(child, client).await;
    assert_eq!(mode(&state), 0o700, "the journal's directory");
    for (name, found) in &open {
        assert_eq!(*found, 0o600, "{name} is mode {found:03o}");
    }
    for name in ["journal.db", "journal.db-wal", "journal.db-shm"] {
        let path = state.join(name);
        if path.exists() {
            assert_eq!(mode(&path), 0o600, "{name} after serve stopped");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_store_that_tools_opens_first_is_600() {
    // Criterion 1: the first opener need not be `serve`. `callgate tools
    // list` records the pending tools (CON-004) in the store, and creates
    // it: every store file it leaves is 600. (`approvals list` reads a
    // missing store and creates nothing, so it is not tested here.)
    let setup = Setup::new();
    std::fs::create_dir_all(setup.state()).expect("state");
    std::fs::set_permissions(setup.state(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let (_code, said) = setup.run(&["tools", "list"]).await;
    let mut found = Vec::new();
    for entry in std::fs::read_dir(setup.state()).expect("state").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("journal.db") {
            found.push((name, mode(&entry.path())));
        }
    }
    assert!(
        found.iter().any(|(name, _)| name == "journal.db"),
        "`callgate tools list` made no store: {found:?}\n{said}"
    );
    for (name, m) in &found {
        assert_eq!(*m, 0o600, "{name} is {m:03o}\n{said}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_serve_refuses_an_open_journal_directory() {
    // Criterion 2: an existing journal directory that group or others can
    // use (any of 077) makes `serve` refuse to start, naming the
    // directory and the fix. No store file is created in it.
    for open in [0o755, 0o750, 0o701, 0o770] {
        let setup = Setup::new();
        std::fs::create_dir_all(setup.state()).expect("state");
        std::fs::set_permissions(setup.state(), std::fs::Permissions::from_mode(open))
            .expect("chmod");
        let (code, said) = setup.run(&["serve", "--stdio"]).await;
        let state = setup.state().display().to_string();
        assert_ne!(code, Some(0), "mode {open:03o}: serve started:\n{said}");
        assert!(
            said.contains(&state),
            "mode {open:03o}: the directory is not named:\n{said}"
        );
        assert!(
            said.contains(&format!("chmod 700 {state}")),
            "mode {open:03o}: the fix is not named:\n{said}"
        );
        assert!(
            !setup.state().join("journal.db").exists(),
            "mode {open:03o}: a store was made in an open directory"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_fails_on_an_open_journal_directory() {
    // Criterion 2: `doctor` fails a check, naming the directory and the
    // fix, and exits non-zero; with the directory at 700 no check fails
    // for it.
    let setup = Setup::new();
    std::fs::create_dir_all(setup.state()).expect("state");
    std::fs::set_permissions(setup.state(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let doctor = callgate_with_env(
        setup.path(),
        setup.path(),
        &KEYS,
        &["doctor", "--json", "--timeout", "10s"],
    );
    let report: Value = serde_json::from_str(&doctor.stdout).expect("doctor --json");
    // `callgate_with_env` shows the setup's directory as `[DIR]`.
    let state = "[DIR]/state";
    let failed: Vec<&Value> = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .filter(|check| check["status"] == "fail")
        .collect();
    assert_ne!(doctor.code, Some(0), "{}", doctor.stdout);
    assert!(
        failed.iter().any(|check| {
            let text = check.to_string();
            text.contains(state) && text.contains("chmod 700")
        }),
        "no failed check names the directory and the fix: {}",
        doctor.stdout
    );

    std::fs::set_permissions(setup.state(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let doctor = callgate_with_env(
        setup.path(),
        setup.path(),
        &KEYS,
        &["doctor", "--json", "--timeout", "10s"],
    );
    assert!(
        !doctor.stdout.contains("chmod 700"),
        "a private directory is still reported: {}",
        doctor.stdout
    );
}

/// A store made by `serve` (one call journaled) in a 700 `state`
/// directory, every store file then set to 600: what a private store looks
/// like.
async fn private_store(setup: &Setup) {
    std::fs::create_dir_all(setup.state()).expect("state");
    std::fs::set_permissions(setup.state(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let (child, client) = setup.serve().await;
    let answer = ping(&client).await;
    stop(child, client).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(
        setup.state().join("journal.db").exists(),
        "`serve` made no store"
    );
    for entry in std::fs::read_dir(setup.state()).expect("state").flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("journal.db")
        {
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
        }
    }
}

/// `file` in `state`, made (empty) if missing, set to `wide`.
fn widen(setup: &Setup, file: &str, wide: u32) -> PathBuf {
    let path = setup.state().join(file);
    if !path.exists() {
        std::fs::write(&path, b"").expect("side file");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(wide)).expect("chmod");
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_serve_refuses_a_store_file_wider_than_600() {
    // Ruling 4: a store file group or others can access is refused, naming
    // the file and `chmod 600 <file>`. Its mode stays as it was: tightening
    // it silently would hide that it was readable. An empty `-wal`, `-shm`
    // or `-journal` file stands for one SQLite left behind.
    for (file, wide) in [
        ("journal.db", 0o644),
        ("journal.db", 0o640),
        ("journal.db", 0o604),
        ("journal.db-wal", 0o644),
        ("journal.db-shm", 0o660),
        ("journal.db-journal", 0o644),
    ] {
        let setup = Setup::new();
        private_store(&setup).await;
        let path = widen(&setup, file, wide);
        let (code, said) = setup.run(&["serve", "--stdio"]).await;
        let shown = path.display().to_string();
        assert_ne!(
            code,
            Some(0),
            "{file} at {wide:03o}: serve started:\n{said}"
        );
        assert!(
            said.contains(&format!("chmod 600 {shown}")),
            "{file} at {wide:03o}: the file and the fix are not named:\n{said}"
        );
        assert_eq!(
            mode(&path),
            wide,
            "{file} at {wide:03o}: its mode was changed"
        );
    }
}

/// Commands other than `serve` that open the store, with what they need.
const STORE_COMMANDS: [&[&str]; 7] = [
    &["runs", "list"],
    &["runs", "show", "run_01JBX7Q2W9ABCDEFGHJKMNPQRS"],
    &["replay", "run_01JBX7Q2W9ABCDEFGHJKMNPQRS"],
    &["tools", "list"],
    &["tools", "diff"],
    &["approvals", "list"],
    &["approvals", "deny", "apr_01JBX7Q2W9ABCDEFGHJKMNPQRS"],
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_every_command_that_opens_the_store_refuses_an_open_directory() {
    // Ruling 5: no command reads a store `serve` would refuse. Each one
    // that opens it refuses an open directory, naming it and `chmod 700`,
    // and leaves the directory's mode alone.
    let setup = Setup::new();
    private_store(&setup).await;
    std::fs::set_permissions(setup.state(), std::fs::Permissions::from_mode(0o750)).expect("chmod");
    let state = setup.state().display().to_string();
    let mut wrong = Vec::new();
    for args in STORE_COMMANDS {
        let (code, said) = setup.run(args).await;
        if code == Some(0) || !said.contains(&format!("chmod 700 {state}")) {
            wrong.push(format!("{args:?} (exit {code:?}):\n{said}"));
        }
    }
    assert_eq!(
        mode(&setup.state()),
        0o750,
        "the directory's mode was changed"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_every_command_that_opens_the_store_refuses_a_wide_store_file() {
    // Ruling 5, for a store file: each command refuses it, naming the file
    // and `chmod 600`, and leaves its mode alone.
    let setup = Setup::new();
    private_store(&setup).await;
    let path = widen(&setup, "journal.db", 0o644);
    let shown = path.display().to_string();
    let mut wrong = Vec::new();
    for args in STORE_COMMANDS {
        let (code, said) = setup.run(args).await;
        if code == Some(0) || !said.contains(&format!("chmod 600 {shown}")) {
            wrong.push(format!("{args:?} (exit {code:?}):\n{said}"));
        }
    }
    assert_eq!(mode(&path), 0o644, "journal.db's mode was changed");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_fails_on_a_wide_store_file() {
    // Ruling 4, in `doctor`: its config check fails, naming the file and
    // `chmod 600`, and doctor exits non-zero; at 600 nothing is reported.
    let setup = Setup::new();
    private_store(&setup).await;
    let path = widen(&setup, "journal.db", 0o640);
    let doctor = callgate_with_env(
        setup.path(),
        setup.path(),
        &KEYS,
        &["doctor", "--json", "--timeout", "10s"],
    );
    let report: Value = serde_json::from_str(&doctor.stdout).expect("doctor --json");
    let config = report["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|check| check["name"] == "config")
        .cloned()
        .unwrap_or_else(|| panic!("no config check: {}", doctor.stdout));
    assert_ne!(doctor.code, Some(0), "{}", doctor.stdout);
    assert_eq!(config["status"], "fail", "{config}");
    let text = config.to_string();
    assert!(
        text.contains("[DIR]/state/journal.db") && text.contains("chmod 600"),
        "the config check does not name the file and the fix: {config}"
    );
    assert_eq!(mode(&path), 0o640, "doctor changed the mode");

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let doctor = callgate_with_env(
        setup.path(),
        setup.path(),
        &KEYS,
        &["doctor", "--json", "--timeout", "10s"],
    );
    assert!(
        !doctor.stdout.contains("chmod 600"),
        "a private store file is still reported: {}",
        doctor.stdout
    );
}

#[test]
fn jrn_001_data_md_says_the_store_is_private_on_unix_only() {
    // Ruling 6: data.md says, in one paragraph, that the store's directory
    // is 700 and its files 600, with the fixes, and that Windows skips the
    // check (its ACLs are Phase 5's).
    let data = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/data.md"),
    )
    .expect("data.md");
    let paragraph = data
        .split("\n\n")
        .find(|paragraph| paragraph.contains("chmod 700"))
        .unwrap_or_else(|| panic!("data.md never names `chmod 700`"));
    assert!(
        paragraph.contains("chmod 600") && paragraph.contains("Windows"),
        "data.md's paragraph on the store's modes names neither `chmod 600` nor Windows: \
         {paragraph}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_journal_beside_the_project_config_is_checked_by_its_files() {
    // Ruling (B) on #299: a journal kept beside the config sits in the
    // project's directory, which is shared (ruling (B) on #297): its mode
    // is not callgate's to refuse, so `serve` starts in a 755 or 775
    // project, and the store's files are 600 there as anywhere. A store
    // file wider than 600 is still refused, naming `chmod 600`.
    for project in [0o755, 0o775] {
        let setup = Setup::with_journal("journal.db");
        std::fs::set_permissions(setup.path(), std::fs::Permissions::from_mode(project))
            .expect("chmod");
        let (child, client) = setup.serve().await;
        let answer = ping(&client).await;
        assert_ne!(answer["isError"], json!(true), "{project:03o}: {answer}");
        stop(child, client).await;
        assert_eq!(mode(setup.path()), project, "the project is left as it was");
        for name in ["journal.db", "journal.db-wal", "journal.db-shm"] {
            let path = setup.path().join(name);
            if path.exists() {
                assert_eq!(mode(&path), 0o600, "{project:03o}: {name}");
            }
        }

        let journal = setup.path().join("journal.db");
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let (code, said) = setup.run(&["serve", "--stdio"]).await;
        assert_ne!(code, Some(0), "{project:03o}: serve started:\n{said}");
        assert!(
            said.contains(&format!("chmod 600 {}", journal.display())),
            "{project:03o}: the fix is not named:\n{said}"
        );
        assert_eq!(mode(&journal), 0o644, "never tightened silently");
    }
}
