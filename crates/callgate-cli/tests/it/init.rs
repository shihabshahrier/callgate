//! CON-002: `callgate init` imports servers from Claude Code and Cursor
//! (Phase 1), writes `callgate.toml`, rewires the client to a single
//! callgate entry with a timestamped backup, and `--undo` restores the
//! client config byte for byte. Sources, output, backups and idempotency as
//! proposed on #17. The fixtures hold no literal secrets: how `init` moves
//! secrets into the secret store waits on #17 and #32.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};
use toml::de::{DeTable, DeValue};

use crate::support::{Run, assert_valid, callgate};

/// A project directory and a home directory, with each client's files.
struct Machine {
    home: tempfile::TempDir,
    project: tempfile::TempDir,
}

impl Machine {
    fn new() -> Machine {
        Machine {
            home: tempfile::tempdir().expect("home"),
            project: tempfile::tempdir().expect("project"),
        }
    }

    /// The project directory as callgate sees it (canonical, for macOS's
    /// `/private/var`).
    fn project_path(&self) -> PathBuf {
        self.project.path().canonicalize().expect("canonical")
    }

    fn claude_user(&self) -> PathBuf {
        self.home.path().join(".claude.json")
    }

    fn claude_project(&self) -> PathBuf {
        self.project.path().join(".mcp.json")
    }

    fn cursor_user(&self) -> PathBuf {
        self.home.path().join(".cursor/mcp.json")
    }

    fn cursor_project(&self) -> PathBuf {
        self.project.path().join(".cursor/mcp.json")
    }

    /// Claude Desktop's one file (#17, Phase 3), where its documentation
    /// puts it (modelcontextprotocol.io, "Connect to local MCP servers",
    /// read on 27 Dec 2026): `~/Library/Application Support/Claude/` on
    /// macOS, `%APPDATA%\Claude\` on Windows, `~/.config/Claude/` on Linux
    /// (the harness sets `XDG_CONFIG_HOME` to `~/.config`).
    fn claude_desktop(&self) -> PathBuf {
        self.config_dir().join("Claude/claude_desktop_config.json")
    }

    fn callgate_toml(&self) -> PathBuf {
        self.project.path().join("callgate.toml")
    }

    /// Claude Code: a user-scope server, a local-scope server for this
    /// project, another project's server (never touched) and unrelated state;
    /// plus a project `.mcp.json` with a stdio and an HTTP server.
    fn with_claude_code(self) -> Machine {
        let user = json!({
            "numStartups": 42,
            "theme": "dark",
            "mcpServers": {
                "filesystem": {
                    "type": "stdio",
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/notes"],
                    "env": {}
                }
            },
            "projects": {
                self.project_path().display().to_string(): {
                    "allowedTools": ["Bash"],
                    "mcpServers": {"shop-local": {"command": "bikroy-mcp", "args": ["--stdio"]}}
                },
                "/some/other/project": {"mcpServers": {"untouched": {"command": "other-mcp"}}}
            }
        });
        let project = json!({"mcpServers": {
            "github": {"command": "github-mcp-server", "args": ["stdio"]},
            "linear": {"type": "http", "url": "https://mcp.linear.app/mcp"}
        }});
        write_json(&self.claude_user(), &user);
        write_json(&self.claude_project(), &project);
        self
    }

    /// Cursor: a global file with a stdio and a URL server, and a project file.
    fn with_cursor(self) -> Machine {
        write_json(
            &self.cursor_user(),
            &json!({"mcpServers": {
                "slack": {"command": "slack-mcp", "args": []},
                "docs": {"url": "https://docs.example/mcp"}
            }}),
        );
        write_json(
            &self.cursor_project(),
            &json!({"mcpServers": {"db": {"command": "db-mcp", "args": ["--readonly"]}}}),
        );
        self
    }

    /// Claude Desktop: two stdio servers among the app's other settings,
    /// written by hand in a layout no serializer gives, so that a file
    /// written back whole shows. The servers part is [`DESKTOP_SERVERS`];
    /// what is around it is [`DESKTOP_BEFORE`] and [`DESKTOP_AFTER`].
    fn with_claude_desktop(self) -> Machine {
        let path = self.claude_desktop();
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
        std::fs::write(
            &path,
            format!("{DESKTOP_BEFORE}{DESKTOP_SERVERS}{DESKTOP_AFTER}"),
        )
        .expect("write");
        self
    }

    fn init(&self, args: &[&str]) -> Run {
        self.init_with_env(&[], args)
    }

    /// The `file` store's path, as `init --secrets file` names it when it
    /// stops for lines the store lacks (#201): callgate's own resolution of
    /// the user config directory, which is `~/.config` on Linux and
    /// `~/Library/Application Support` on macOS. The machine needs a secret
    /// to move; the run changes nothing.
    fn file_store(&self) -> PathBuf {
        let run = self.init(&["--secrets", "file"]);
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        file_store_named(&run.stderr)
    }

    /// `callgate init` with extra environment variables. The mock keychain
    /// (#32: `CALLGATE_TEST_KEYCHAIN=mock`, builds with `test-hooks` only)
    /// keeps secrets out of the machine's real keychain.
    fn init_with_env(&self, env: &[(&str, &str)], args: &[&str]) -> Run {
        let mut all = vec!["init"];
        all.extend_from_slice(args);
        let mut vars = vec![("CALLGATE_TEST_KEYCHAIN", "mock")];
        vars.extend_from_slice(env);
        crate::support::callgate_with_env(self.project.path(), self.home.path(), &vars, &all)
    }

    /// Every client file that exists, with its bytes.
    fn client_files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        [
            self.claude_user(),
            self.claude_project(),
            self.cursor_user(),
            self.cursor_project(),
            self.claude_desktop(),
        ]
        .into_iter()
        .filter(|p| p.exists())
        .map(|p| {
            let bytes = std::fs::read(&p).expect("read");
            (p, bytes)
        })
        .collect()
    }

    /// Backup files next to `file`.
    fn backups(&self, file: &Path) -> Vec<PathBuf> {
        let name = file
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        let mut found: Vec<PathBuf> = std::fs::read_dir(file.parent().expect("a parent"))
            .expect("read dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| {
                let n = p.file_name().expect("name").to_string_lossy().into_owned();
                n != name && n.starts_with(&format!("{name}.callgate-")) && n.ends_with(".bak")
            })
            .collect();
        found.sort();
        found
    }
}

/// Claude Desktop's file before its servers: the app's own settings, in
/// an order and a spacing of their own.
const DESKTOP_BEFORE: &str = "{\n\t\"globalShortcut\" : \"Ctrl+Space\",\n\t\"mcpServers\" : ";

/// Claude Desktop's servers, as its documentation shows them (`command`,
/// `args`, `env`).
const DESKTOP_SERVERS: &str = "{\n\t\t\"desktop-files\": {\"command\": \"npx\", \"args\": [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"/home/me/Desktop\"]},\n\t\t\"weather\": {\"command\": \"weather-mcp\", \"args\": [], \"env\": {\"UNITS\": \"si\"}}\n\t}";

/// Claude Desktop's file after its servers.
const DESKTOP_AFTER: &str =
    ",\n\t\"preferences\" : {\"menuBarEnabled\": true,  \"quickEntryShortcut\": \"off\"}\n}\n";

fn write_json(path: &Path, value: &Value) {
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, serde_json::to_vec_pretty(value).expect("json")).expect("write");
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON")
}

fn toml_value(value: &DeValue<'_>) -> Value {
    match value {
        DeValue::String(s) => json!(s),
        DeValue::Boolean(b) => json!(b),
        DeValue::Array(items) => {
            Value::Array(items.iter().map(|i| toml_value(i.get_ref())).collect())
        }
        DeValue::Table(table) => Value::Object(
            table
                .iter()
                .map(|(k, v)| (k.get_ref().to_string(), toml_value(v.get_ref())))
                .collect(),
        ),
        other => json!(format!("{other:?}")),
    }
}

/// The `[server.*]` tables of a `callgate.toml`, as JSON.
fn servers(path: &Path) -> BTreeMap<String, Value> {
    let text = std::fs::read_to_string(path).expect("read callgate.toml");
    let root = DeTable::parse(&text).expect("callgate.toml is TOML");
    let Some(server) = root.get_ref().get("server") else {
        return BTreeMap::new();
    };
    let Value::Object(map) = toml_value(server.get_ref()) else {
        panic!("[server] is not a table");
    };
    map.into_iter().collect()
}

/// The entry `init` puts in a client config: this callgate, serving
/// `config` by its canonical path (#178).
fn assert_callgate_entry(servers: &Value, config: &Path) {
    let Value::Object(map) = servers else {
        panic!("mcpServers is not an object: {servers}");
    };
    assert_eq!(map.keys().collect::<Vec<_>>(), ["callgate"], "{servers}");
    let entry = &map["callgate"];
    let command = PathBuf::from(entry["command"].as_str().expect("a command"));
    let expected = PathBuf::from(env!("CARGO_BIN_EXE_callgate"));
    assert_eq!(
        command.canonicalize().expect("the command exists"),
        expected.canonicalize().expect("callgate exists"),
        "{entry}"
    );
    let config = config.canonicalize().expect("the config exists");
    assert_eq!(
        entry["args"],
        json!(["serve", "--stdio", "--config", config.display().to_string()]),
        "{entry}"
    );
}

#[test]
fn con_002_dry_run_lists_servers_and_files_and_changes_nothing() {
    let machine = Machine::new().with_claude_code().with_cursor();
    let before = machine.client_files();

    let result = machine.init(&["--dry-run"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    for server in [
        "filesystem",
        "shop-local",
        "github",
        "linear",
        "slack",
        "docs",
        "db",
    ] {
        assert!(
            result.stdout.contains(server),
            "{server} not listed:\n{}",
            result.stdout
        );
    }
    assert!(
        !result.stdout.contains("untouched"),
        "another project's server:\n{}",
        result.stdout
    );
    for file in [
        ".claude.json",
        ".mcp.json",
        ".cursor/mcp.json",
        "callgate.toml",
    ] {
        assert!(
            result.stdout.contains(file),
            "{file} not named:\n{}",
            result.stdout
        );
    }
    assert_eq!(
        machine.client_files(),
        before,
        "a dry run changed a client file"
    );
    assert!(
        !machine.callgate_toml().exists(),
        "a dry run wrote callgate.toml"
    );
    for file in before.keys() {
        assert!(
            machine.backups(file).is_empty(),
            "a dry run made a backup of {}",
            file.display()
        );
    }
}

#[test]
fn con_002_imports_claude_code_servers_into_a_valid_callgate_toml() {
    let machine = Machine::new().with_claude_code();

    let result = machine.init(&["--client", "claude-code"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["filesystem", "github", "linear", "shop-local"]
    );
    assert_eq!(servers["filesystem"]["command"], "npx");
    assert_eq!(
        servers["filesystem"]["args"],
        json!([
            "-y",
            "@modelcontextprotocol/server-filesystem",
            "/srv/notes"
        ])
    );
    assert_eq!(servers["github"]["command"], "github-mcp-server");
    assert_eq!(servers["github"]["args"], json!(["stdio"]));
    assert_eq!(servers["linear"]["url"], "https://mcp.linear.app/mcp");
    assert_eq!(servers["shop-local"]["command"], "bikroy-mcp");
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[test]
fn con_002_imports_cursor_servers() {
    let machine = Machine::new().with_cursor();

    let result = machine.init(&["--client", "cursor"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["db", "docs", "slack"]
    );
    assert_eq!(servers["db"]["args"], json!(["--readonly"]));
    assert_eq!(servers["docs"]["url"], "https://docs.example/mcp");
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[test]
fn con_002_rewires_each_client_to_a_single_callgate_entry_and_keeps_the_rest() {
    let machine = Machine::new().with_claude_code().with_cursor();
    let user_before = read_json(&machine.claude_user());

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let user = read_json(&machine.claude_user());
    let project_key = machine.project_path().display().to_string();
    let config = machine.callgate_toml();
    assert_callgate_entry(&user["mcpServers"], &config);
    assert_callgate_entry(&user["projects"][&project_key]["mcpServers"], &config);
    assert_callgate_entry(&read_json(&machine.claude_project())["mcpServers"], &config);
    assert_callgate_entry(&read_json(&machine.cursor_user())["mcpServers"], &config);
    assert_callgate_entry(&read_json(&machine.cursor_project())["mcpServers"], &config);
    // Everything else in ~/.claude.json keeps its content.
    assert_eq!(user["numStartups"], user_before["numStartups"]);
    assert_eq!(user["theme"], user_before["theme"]);
    assert_eq!(
        user["projects"][&project_key]["allowedTools"],
        user_before["projects"][&project_key]["allowedTools"]
    );
    assert_eq!(
        user["projects"]["/some/other/project"], user_before["projects"]["/some/other/project"],
        "another project was changed"
    );
}

/// #178: the entry holds the config's canonical path, however `--config`
/// names it: here relative to the project, and on Unix through a symlinked
/// directory.
#[test]
fn con_002_the_client_entry_names_the_config_by_its_canonical_path() {
    let machine = Machine::new().with_claude_code();
    let real = machine.project.path().join("conf");
    std::fs::create_dir(&real).expect("mkdir");
    #[cfg(unix)]
    let given = {
        std::os::unix::fs::symlink(&real, machine.project.path().join("link")).expect("symlink");
        "link/gate.toml"
    };
    #[cfg(not(unix))]
    let given = "conf/gate.toml";

    let result = machine.init(&["--config", given]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let written = real.join("gate.toml");
    assert!(written.exists(), "no config at {}", written.display());
    assert_callgate_entry(&read_json(&machine.claude_user())["mcpServers"], &written);
    assert_callgate_entry(
        &read_json(&machine.claude_project())["mcpServers"],
        &written,
    );
}

/// #178: a client starts the entry in whatever directory it runs in (a
/// user-scope server, in any project). Started from another directory, it
/// serves the config `init` wrote, with the default path and with
/// `--config` outside the places `serve` looks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_002_the_client_entry_serves_its_config_from_any_directory() {
    let repo = StdioMock::new(&Scenario::builtin("repo"));
    for outside in [false, true] {
        let machine = Machine::new();
        write_json(
            &machine.claude_user(),
            &json!({"mcpServers": {"repo": {
                "command": repo.program().display().to_string(), "args": repo.args()}}}),
        );
        let config = machine.home.path().join("gate").join("callgate.toml");
        let given = config.display().to_string();
        let args: &[&str] = if outside {
            std::fs::create_dir(config.parent().expect("a parent")).expect("mkdir");
            &["--config", &given]
        } else {
            &[]
        };
        let result = machine.init(args);
        assert_eq!(result.code, Some(0), "{}", result.stderr);
        let entry = read_json(&machine.claude_user())["mcpServers"]["callgate"].clone();

        let elsewhere = tempfile::tempdir().expect("another directory");
        let (_child, client) = start_entry(&entry, elsewhere.path(), machine.home.path()).await;
        let mut query = serde_json::Map::new();
        query.insert("query".into(), json!("issues"));
        let found = tokio::time::timeout(
            Duration::from_secs(30),
            client.call_tool(CallToolRequestParams::new("search_tools").with_arguments(query)),
        )
        .await
        .expect("an answer in time")
        .expect("search_tools answers");

        let text = serde_json::to_string(&found.content).expect("json");
        assert!(
            text.contains("repo.list_issues"),
            "--config given: {outside}; the imported server is not served: {text}"
        );
    }
}

/// `entry` (a client's `mcpServers` entry) started as a client starts it:
/// its `command` and `args`, in `cwd`, with `home` as the home directory;
/// then an MCP handshake on its pipes.
async fn start_entry(entry: &Value, cwd: &Path, home: &Path) -> (Child, Client) {
    let command = entry["command"].as_str().expect("a command");
    let args: Vec<&str> = entry["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|arg| arg.as_str().expect("a string"))
        .collect();
    let mut child = Command::new(command)
        .args(&args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("TMPDIR", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("CALLGATE_TEST_KEYCHAIN", "mock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("start the client entry");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client = tokio::time::timeout(
        Duration::from_secs(30),
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .unwrap_or_else(|error| panic!("{args:?} from another directory does not serve: {error}"));
    (child, client)
}

/// The `file` store's path in `init --secrets file`'s message: "the `file`
/// store needs these lines in <path> (...".
fn file_store_named(stderr: &str) -> PathBuf {
    stderr
        .split("needs these lines in ")
        .nth(1)
        .and_then(|rest| rest.split(" (").next())
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("init names no `file` store:\n{stderr}"))
}

/// #183: `--config` into directories that do not exist yet (the user
/// config directory on a new machine): `init` creates them, readable only
/// by the user on Unix, and writes the config there.
#[test]
fn con_002_init_creates_the_config_directory() {
    let machine = Machine::new().with_claude_code();
    let config = machine
        .home
        .path()
        .join(".config")
        .join("callgate")
        .join("callgate.toml");
    let given = config.display().to_string();

    let result = machine.init(&["--config", &given]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_valid(
        &callgate(machine.project.path(), &["check", &given]),
        "callgate.toml",
    );
    assert_callgate_entry(&read_json(&machine.claude_user())["mcpServers"], &config);
    #[cfg(unix)]
    for created in [
        machine.home.path().join(".config"),
        machine.home.path().join(".config").join("callgate"),
    ] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&created)
            .expect("created")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "{} is {:o}",
            created.display(),
            mode & 0o777
        );
    }
}

/// #183: `--dry-run` creates no directory; it says it would.
#[test]
fn con_002_dry_run_creates_no_config_directory() {
    let machine = Machine::new().with_claude_code();
    let dir = machine.home.path().join("new");
    let given = dir.join("callgate.toml").display().to_string();

    let result = machine.init(&["--dry-run", "--config", &given]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(!dir.exists(), "--dry-run created {}", dir.display());
    assert!(
        result
            .stdout
            .contains(&format!("would create: {}", dir.display())),
        "{}",
        result.stdout
    );
}

/// #183: an `init` that stops changes nothing, so it leaves no directory
/// behind: here the `env` store is missing its variables.
#[test]
fn con_002_a_failed_init_leaves_no_config_directory() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let dir = machine.home.path().join("new");
    let given = dir
        .join("deeper")
        .join("callgate.toml")
        .display()
        .to_string();

    let result = machine.init(&["--secrets", "env", "--config", &given]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(!dir.exists(), "a failed init created {}", dir.display());
}

/// #183: a directory that cannot be created (a file is in the way) stops
/// `init` before the config is written, names the directory, and keeps no
/// secret it stored.
#[test]
fn con_002_a_config_directory_that_cannot_be_created_stops_init() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let before = machine.client_files();
    let file = machine.home.path().join("a-file");
    std::fs::write(&file, "not a directory").expect("write");
    let given = file.join("callgate.toml").display().to_string();

    let result = machine.init(&["--config", &given]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains(&file.display().to_string()),
        "the directory is not named: {}",
        result.stderr
    );
    assert_eq!(machine.client_files(), before, "a client changed");
    assert!(mock_keychain(&machine).is_empty(), "a secret was kept");
}

/// #183, the directories that were already there: `init` creates only the
/// missing ones. One that existed keeps its mode when `init` succeeds, and
/// stays, empty as it is, when `init` stops; only what `init` created is
/// removed. Here `~/.config` exists (mode 755, empty) and
/// `~/.config/callgate` does not.
#[test]
fn con_002_init_leaves_the_directories_that_were_there_as_they_were() {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    for succeeds in [false, true] {
        let machine = Machine::new();
        with_literal_tokens(&machine);
        let existing = machine.home.path().join(".config");
        std::fs::create_dir(&existing).expect("mkdir ~/.config");
        #[cfg(unix)]
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 755");
        let created = existing.join("callgate");
        let given = created.join("callgate.toml").display().to_string();

        // The `env` store without its variables stops `init` after the
        // directory is made; the keychain lets it finish.
        let store = if succeeds { "keychain" } else { "env" };
        let result = machine.init(&["--secrets", store, "--config", &given]);

        let what = format!("--secrets {store}");
        assert_eq!(
            result.code,
            Some(if succeeds { 0 } else { 1 }),
            "{what}: {}",
            result.stderr
        );
        assert!(existing.is_dir(), "{what}: ~/.config was removed");
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&existing)
                .expect("~/.config")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o755,
                "{what}: ~/.config is now {:o}",
                mode & 0o777
            );
        }
        if succeeds {
            assert!(created.is_dir(), "{what}: no {}", created.display());
            assert!(
                result
                    .stdout
                    .contains(&format!("created: {}", created.display())),
                "{what}: {}",
                result.stdout
            );
            assert!(
                !result
                    .stdout
                    .contains(&format!("created: {}\n", existing.display())),
                "{what}: names ~/.config as created: {}",
                result.stdout
            );
        } else {
            assert!(
                !created.exists(),
                "{what}: a failed init left {}",
                created.display()
            );
        }
    }
}

/// An entry an earlier `init` wrote, without `--config`, is still callgate's:
/// it is not imported again.
#[test]
fn con_002_an_entry_from_an_earlier_init_is_not_imported() {
    let machine = Machine::new();
    write_json(
        &machine.claude_user(),
        &json!({"mcpServers": {"callgate": {
            "command": env!("CARGO_BIN_EXE_callgate"), "args": ["serve", "--stdio"]}}}),
    );
    let before = machine.client_files();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains("nothing to import"),
        "{}",
        result.stderr
    );
    assert_eq!(machine.client_files(), before);
}

#[test]
fn con_002_each_changed_file_gets_a_timestamped_byte_identical_backup() {
    let machine = Machine::new().with_claude_code().with_cursor();
    let before = machine.client_files();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    for (file, bytes) in &before {
        let backups = machine.backups(file);
        assert_eq!(backups.len(), 1, "{}: {backups:?}", file.display());
        let name = backups[0]
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let stamp = name
            .rsplit_once(".callgate-")
            .and_then(|(_, rest)| rest.strip_suffix(".bak"))
            .expect("<file>.callgate-<timestamp>.bak");
        assert!(
            stamp.len() == 16
                && stamp.as_bytes()[8] == b'T'
                && stamp.ends_with('Z')
                && stamp[..8].bytes().all(|b| b.is_ascii_digit())
                && stamp[9..15].bytes().all(|b| b.is_ascii_digit()),
            "the timestamp is YYYYmmddTHHMMSSZ: {stamp}"
        );
        assert_eq!(
            &std::fs::read(&backups[0]).expect("read"),
            bytes,
            "{}",
            file.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
            // #17: the backup holds the original's literal tokens, so it is
            // private whatever the original's mode.
            assert_eq!(mode(&backups[0]), 0o600, "{}", file.display());
        }
    }
}

#[test]
fn con_002_undo_restores_every_client_file_byte_for_byte() {
    let machine = Machine::new().with_claude_code().with_cursor();
    let before = machine.client_files();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    assert_ne!(machine.client_files(), before, "init changed nothing");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        machine.client_files(),
        before,
        "undo did not restore every byte"
    );
    for file in [".claude.json", ".mcp.json", ".cursor/mcp.json"] {
        assert!(
            undone.stdout.contains(file),
            "{file} not reported:\n{}",
            undone.stdout
        );
    }
    // #17: once restored, the backups (which hold literal tokens) are gone.
    for file in before.keys() {
        assert!(
            machine.backups(file).is_empty(),
            "{} kept its backup",
            file.display()
        );
    }
}

#[test]
fn con_002_undo_without_a_previous_init_fails_and_changes_nothing() {
    let machine = Machine::new().with_claude_code();
    let before = machine.client_files();

    let result = machine.init(&["--undo"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(!result.stderr.is_empty(), "says why");
    assert_eq!(machine.client_files(), before);
}

#[test]
fn con_002_an_existing_callgate_toml_is_not_overwritten() {
    let machine = Machine::new().with_claude_code();
    std::fs::write(machine.callgate_toml(), "version = 1\n# mine\n").expect("write");
    let before = machine.client_files();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(result.stderr.contains("callgate.toml"), "{}", result.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.callgate_toml()).expect("read"),
        "version = 1\n# mine\n"
    );
    assert_eq!(
        machine.client_files(),
        before,
        "a client was rewired anyway"
    );
    for file in before.keys() {
        assert!(machine.backups(file).is_empty(), "{}", file.display());
    }
}

#[test]
fn con_002_a_second_init_changes_nothing() {
    let machine = Machine::new().with_claude_code();
    let first = machine.init(&[]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    let after_first = machine.client_files();
    let toml_after_first = std::fs::read(machine.callgate_toml()).expect("read");

    machine.init(&[]);

    assert_eq!(
        machine.client_files(),
        after_first,
        "the second init changed a client file"
    );
    assert_eq!(
        std::fs::read(machine.callgate_toml()).expect("read"),
        toml_after_first
    );
    for file in after_first.keys() {
        assert_eq!(
            machine.backups(file).len(),
            1,
            "a second backup of {}",
            file.display()
        );
    }
}

#[test]
fn con_002_server_names_are_made_valid_and_collisions_get_a_suffix() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {"My Notes": {"command": "notes-mcp"}}}),
    );
    write_json(
        &machine.cursor_project(),
        &json!({"mcpServers": {"My-Notes": {"command": "other-notes-mcp"}}}),
    );

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(servers.len(), 2, "{servers:?}");
    let commands: Vec<&Value> = servers.values().map(|s| &s["command"]).collect();
    assert!(
        commands.contains(&&json!("notes-mcp")) && commands.contains(&&json!("other-notes-mcp"))
    );
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[test]
fn con_002_with_no_client_config_there_is_nothing_to_import() {
    let machine = Machine::new();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(!machine.callgate_toml().exists());
}

// --- secrets in client configs (#17) ------------------------------------------------

/// Claude Code's project file with literal tokens: an `env` value and an
/// `Authorization` header.
fn with_literal_tokens(machine: &Machine) {
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {
            "github": {
                "command": "github-mcp-server",
                "args": ["stdio"],
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_CANARYinit0123456789"}
            },
            "linear": {
                "type": "http",
                "url": "https://mcp.linear.app/mcp",
                "headers": {"Authorization": "Bearer lin_CANARYinit987"}
            }
        }}),
    );
}

#[test]
fn con_002_literal_tokens_become_secret_references_and_are_never_printed() {
    let machine = Machine::new();
    with_literal_tokens(&machine);

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(
        !toml.contains("CANARY"),
        "callgate.toml holds a token:\n{toml}"
    );
    for reference in [
        "secret:github-github-personal-access-token",
        "secret:linear-authorization",
    ] {
        assert!(toml.contains(reference), "{reference} missing:\n{toml}");
        assert!(
            dry.stdout.contains(&reference["secret:".len()..]),
            "the dry run does not name {reference}:\n{}",
            dry.stdout
        );
    }
    for run in [&dry, &result] {
        assert!(
            !run.stdout.contains("CANARY"),
            "a token was printed:\n{}",
            run.stdout
        );
        assert!(
            !run.stderr.contains("CANARY"),
            "a token was printed:\n{}",
            run.stderr
        );
    }
    // The backup still holds the original (with its tokens), so it is
    // private and the output says so.
    let backups = machine.backups(&machine.claude_project());
    assert_eq!(backups.len(), 1);
    let said = result.stdout.to_lowercase();
    assert!(
        said.contains("backup") && (said.contains("token") || said.contains("secret")),
        "{}",
        result.stdout
    );
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[test]
fn con_002_a_variable_reference_is_resolved_at_import() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {"shop": {"command": "shop-mcp", "env": {"API_KEY": "${SHOP_KEY}"}}}}),
    );

    let result = machine.init_with_env(&[("SHOP_KEY", "shop-CANARY-key-42")], &[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(toml.contains("secret:shop-api-key"), "{toml}");
    assert!(
        !toml.contains("CANARY") && !toml.contains("${SHOP_KEY}"),
        "{toml}"
    );
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
}

#[test]
fn con_002_an_unset_variable_reference_stops_the_import() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {"shop": {"command": "shop-mcp", "env": {"API_KEY": "${SHOP_KEY}"}}}}),
    );
    let before = machine.client_files();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains("SHOP_KEY"),
        "the variable is not named:\n{}",
        result.stderr
    );
    assert_eq!(machine.client_files(), before, "a client changed");
    assert!(!machine.callgate_toml().exists());
    assert!(machine.backups(&machine.claude_project()).is_empty());
}

/// What the mock keychain holds, by account: the file the mock keeps under
/// the test's home (#32), `<service>/<account><TAB><hex value>` lines.
fn mock_keychain(machine: &Machine) -> BTreeMap<String, String> {
    fn find(dir: &Path) -> Option<PathBuf> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.file_name().is_some_and(|n| n == "test-keychain") {
                return Some(path);
            }
            if path.is_dir()
                && let Some(found) = find(&path)
            {
                return Some(found);
            }
        }
        None
    }
    let Some(file) = find(machine.home.path()) else {
        return BTreeMap::new();
    };
    let text = std::fs::read_to_string(file).expect("the mock keychain");
    text.lines()
        .filter_map(|line| {
            let (key, hex) = line.split_once('\t')?;
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .filter_map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
                .collect();
            let account = key.strip_prefix("callgate/").unwrap_or(key);
            Some((
                account.to_owned(),
                String::from_utf8_lossy(&bytes).into_owned(),
            ))
        })
        .collect()
}

#[test]
fn con_002_headers_become_auth_or_header_secrets_with_the_right_values() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {
            "linear": {
                "type": "http",
                "url": "https://mcp.linear.app/mcp",
                "headers": {"Authorization": "Bearer lin_CANARYbearer987"}
            },
            "shop": {
                "type": "http",
                "url": "https://shop.example.com/mcp",
                "headers": {
                    "X-Api-Key": "key-CANARY-555",
                    "Authorization": "Basic CANARYbasic=="
                }
            }
        }}),
    );

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    let config: DeTable = DeTable::parse(&toml).expect("TOML").into_inner();
    let server = |name: &str| match config["server"].get_ref() {
        DeValue::Table(servers) => servers[name].get_ref().clone(),
        other => panic!("[server] is {other:?}"),
    };
    // `Authorization: Bearer <token>` is `auth`; the token is stored without
    // its scheme, because `auth` sends `Bearer ` itself.
    let DeValue::Table(linear) = server("linear") else {
        panic!("{toml}")
    };
    assert!(
        matches!(
            linear.get("auth").map(|v| v.get_ref()),
            Some(DeValue::String(auth)) if auth == "secret:linear-authorization"
        ),
        "{toml}"
    );
    assert!(linear.get("headers").is_none(), "{toml}");
    // Any other header or scheme is a `headers` entry with its own secret,
    // stored as it was.
    let DeValue::Table(shop) = server("shop") else {
        panic!("{toml}")
    };
    assert!(shop.get("auth").is_none(), "{toml}");
    let Some(DeValue::Table(headers)) = shop.get("headers").map(|v| v.get_ref().clone()) else {
        panic!("shop has no headers table:\n{toml}")
    };
    let header = |name: &str| match headers[name].get_ref() {
        DeValue::String(value) => value.to_string(),
        other => panic!("{name} is {other:?}"),
    };
    assert_eq!(header("X-Api-Key"), "secret:shop-x-api-key");
    assert_eq!(header("Authorization"), "secret:shop-authorization");
    let stored = mock_keychain(&machine);
    assert_eq!(
        stored.get("linear-authorization").map(String::as_str),
        Some("lin_CANARYbearer987")
    );
    assert_eq!(
        stored.get("shop-x-api-key").map(String::as_str),
        Some("key-CANARY-555")
    );
    assert_eq!(
        stored.get("shop-authorization").map(String::as_str),
        Some("Basic CANARYbasic==")
    );
    for run in [&dry, &result] {
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed:\n{}{}",
            run.stdout,
            run.stderr
        );
    }
    assert!(!toml.contains("CANARY"), "{toml}");
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

#[test]
fn con_002_short_literal_env_values_stay_literal_and_the_split_is_listed_by_name() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {"shop": {
            "command": "shop-mcp",
            "env": {
                "DEBUG": "1",
                "LOG_LEVEL": "dbg",
                "REGION": "bd-1",
                "SHOP_TOKEN": "tok-CANARY-long-0123"
            }
        }}}),
    );

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    let config: DeTable = DeTable::parse(&toml).expect("TOML").into_inner();
    let DeValue::Table(servers) = config["server"].get_ref() else {
        panic!("{toml}")
    };
    let DeValue::Table(shop) = servers["shop"].get_ref() else {
        panic!("{toml}")
    };
    let DeValue::Table(env) = shop["env"].get_ref() else {
        panic!("{toml}")
    };
    let value = |name: &str| match env[name].get_ref() {
        DeValue::String(value) => value.to_string(),
        other => panic!("{name} is {other:?}"),
    };
    // Under 4 characters: not a credential, and the store would refuse it.
    assert_eq!(value("DEBUG"), "1");
    assert_eq!(value("LOG_LEVEL"), "dbg");
    // 4 characters or more: a secret.
    assert_eq!(value("REGION"), "secret:shop-region");
    assert_eq!(value("SHOP_TOKEN"), "secret:shop-shop-token");
    // Both runs list the split by name, so the user can review it.
    for run in [&dry, &result] {
        let out = run.stdout.to_lowercase();
        for name in ["debug", "log_level", "region", "shop_token"] {
            assert!(out.contains(name), "{name} is not listed:\n{}", run.stdout);
        }
        assert!(
            out.contains("literal") && out.contains("secret"),
            "the split is not said:\n{}",
            run.stdout
        );
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed:\n{}",
            run.stdout
        );
    }
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

// --- choosing the secret store: `init --secrets <keychain|env|file>` (#17) -------------

#[test]
fn con_002_the_default_store_is_the_keychain_and_is_written_into_the_config() {
    let machine = Machine::new();
    with_literal_tokens(&machine);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(
        toml.contains("[secrets]") && toml.contains(r#"backend = "keychain""#),
        "{toml}"
    );
}

#[test]
fn con_002_with_the_env_store_init_lists_the_variables_to_export_and_changes_nothing() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let before = machine.client_files();

    let result = machine.init(&["--secrets", "env"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    let said = format!("{}{}", result.stdout, result.stderr);
    for name in [
        "CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN",
        "CALLGATE_SECRET_LINEAR_AUTHORIZATION",
    ] {
        assert!(said.contains(name), "{name} is not listed:\n{said}");
    }
    assert!(!said.contains("CANARY"), "a value was printed:\n{said}");
    assert_eq!(machine.client_files(), before, "a client changed");
    assert!(
        !machine.callgate_toml().exists(),
        "callgate.toml was written"
    );
    assert!(
        machine.backups(&machine.claude_project()).is_empty(),
        "a backup was made"
    );
}

#[test]
fn con_002_with_the_env_store_init_succeeds_once_the_variables_exist() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let env = [
        (
            "CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN",
            "ghp_CANARYset0123456789",
        ),
        ("CALLGATE_SECRET_LINEAR_AUTHORIZATION", "lin_CANARYset987"),
        // The config refers to secrets, so `serve` needs the journal MAC key.
        (
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "aW5pdC1qb3VybmFsLW1hYy1rZXktY29uLTAwMi0xNzk=",
        ),
        // It sends approval requests in code mode, so `serve` needs the
        // approval, resume and result keys too (Q5 on #280).
        ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEYS[0].1),
        ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", APPROVAL_KEYS[1].1),
        ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", APPROVAL_KEYS[2].1),
    ];

    let result = machine.init_with_env(&env, &["--secrets", "env"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(toml.contains(r#"backend = "env""#), "{toml}");
    for reference in [
        "secret:github-github-personal-access-token",
        "secret:linear-authorization",
    ] {
        assert!(toml.contains(reference), "{reference} missing:\n{toml}");
    }
    assert!(!toml.contains("CANARY"), "{toml}");
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
}

#[test]
fn con_002_with_the_file_store_init_prints_the_lines_without_values_and_changes_nothing() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let before = machine.client_files();

    let result = machine.init(&["--secrets", "file"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    let said = format!("{}{}", result.stdout, result.stderr);
    for name in [
        "github-github-personal-access-token",
        "linear-authorization",
        "secrets.toml",
    ] {
        assert!(said.contains(name), "{name} is not named:\n{said}");
    }
    assert!(!said.contains("CANARY"), "a value was printed:\n{said}");
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// #179: once the config refers to a secret, `serve` needs the journal
/// MAC key, which the `env` and `file` stores cannot create. `init` lists
/// it with what to add, and how to create it (data.md, "Journal"), until it
/// is there.
#[test]
fn con_002_the_env_and_file_stores_list_the_journal_key() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let before = machine.client_files();

    // `env`: the server secrets are exported, the key is not.
    let env = [
        (
            "CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN",
            "ghp_CANARYset0123456789",
        ),
        ("CALLGATE_SECRET_LINEAR_AUTHORIZATION", "lin_CANARYset987"),
    ];
    let result = machine.init_with_env(&env, &["--secrets", "env"]);
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains(
            r#"export CALLGATE_SECRET_CALLGATE_JOURNAL_MAC="$(head -c 32 /dev/urandom | base64)""#
        ),
        "{}",
        result.stderr
    );
    assert!(
        !result
            .stderr
            .contains("CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN"),
        "a variable that is set is listed:\n{}",
        result.stderr
    );
    assert!(!machine.callgate_toml().exists());
    assert_eq!(machine.client_files(), before);

    // `file`: the server secrets are in the file, the key is not.
    let file = machine.file_store();
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("mkdir");
    let mut text = "github-github-personal-access-token = \"ghp_CANARYfile0123456789\"\n\
                    linear-authorization = \"lin_CANARYfile987\"\n"
        .to_owned();
    std::fs::write(&file, &text).expect("write secrets");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let result = machine.init(&["--secrets", "file"]);
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result
            .stderr
            .contains(r#""callgate.journal-mac" = "<base64>""#),
        "{}",
        result.stderr
    );
    assert!(
        !result.stderr.contains("linear-authorization ="),
        "a secret the file holds is listed:\n{}",
        result.stderr
    );
    assert!(!machine.callgate_toml().exists());
    assert!(!result.stderr.contains("CANARY"), "{}", result.stderr);

    // With the key in the file, and the approval, resume and result keys
    // its config needs (Q5 on #280), `init` writes the config.
    text.push_str("\"callgate.journal-mac\" = \"aW5pdC1qb3VybmFsLW1hYy1rZXktY29uLTAwMi0xNzk=\"\n");
    for (name, value) in APPROVAL_KEYS {
        text.push_str(&format!("\"{name}\" = \"{value}\"\n"));
    }
    std::fs::write(&file, &text).expect("write secrets");
    let result = machine.init(&["--secrets", "file"]);
    assert_eq!(result.code, Some(0), "{}", result.stderr);
}

/// #179: a key the store holds that is not 32 bytes of base64 is listed
/// too, since `serve` refuses it.
#[test]
fn con_002_a_journal_key_that_is_not_a_key_is_listed() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let env = [
        (
            "CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN",
            "ghp_CANARYset0123456789",
        ),
        ("CALLGATE_SECRET_LINEAR_AUTHORIZATION", "lin_CANARYset987"),
        ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", "not-a-journal-key"),
    ];

    let result = machine.init_with_env(&env, &["--secrets", "env"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result
            .stderr
            .contains("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC")
            && result.stderr.contains("32 bytes"),
        "{}",
        result.stderr
    );
    assert!(!machine.callgate_toml().exists());
}

/// #179, review: a journal MAC key that is not one may still be a real key
/// (64 hex characters, base64 of 31 bytes). `init` lists it with why it is
/// refused, never with what it holds, from the `env` store and from the
/// `file` store.
#[cfg(unix)]
#[test]
fn con_002_a_journal_key_that_is_not_a_key_is_never_printed() {
    use std::os::unix::fs::PermissionsExt;

    for wrong in crate::doctor::NOT_JOURNAL_KEYS {
        // `env`.
        let machine = Machine::new();
        with_literal_tokens(&machine);
        let env = [
            (
                "CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN",
                "ghp_CANARYset0123456789",
            ),
            ("CALLGATE_SECRET_LINEAR_AUTHORIZATION", "lin_CANARYset987"),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", wrong),
        ];
        let from_env = machine.init_with_env(&env, &["--secrets", "env"]);

        // `file`.
        let machine = Machine::new();
        with_literal_tokens(&machine);
        let file = machine.file_store();
        std::fs::create_dir_all(file.parent().expect("a parent")).expect("mkdir");
        std::fs::write(
            &file,
            format!(
                "\"github-github-personal-access-token\" = \"ghp_CANARYfile0123456789\"\n\
                 \"linear-authorization\" = \"lin_CANARYfile987\"\n\
                 \"callgate.journal-mac\" = \"{wrong}\"\n"
            ),
        )
        .expect("write secrets");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let from_file = machine.init(&["--secrets", "file"]);

        for (store, result) in [("env", &from_env), ("file", &from_file)] {
            let what = format!("--secrets {store}, {wrong}");
            assert_eq!(result.code, Some(1), "{what}: {}", result.stderr);
            assert!(
                result.stderr.contains("callgate.journal-mac")
                    || result
                        .stderr
                        .contains("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC"),
                "{what}: the key is not listed:\n{}",
                result.stderr
            );
            assert!(
                result.stderr.contains("32 bytes"),
                "{what}: does not say why:\n{}",
                result.stderr
            );
            for shown in [wrong, &wrong[..12]] {
                assert!(
                    !result.stdout.contains(shown) && !result.stderr.contains(shown),
                    "{what}: `{shown}` was printed:\n{}\n{}",
                    result.stdout,
                    result.stderr
                );
            }
            assert!(
                !result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"),
                "{what}: a secret was printed:\n{}\n{}",
                result.stdout,
                result.stderr
            );
        }
    }
}

/// #179: a config without secrets needs no journal key. It sends
/// approval requests in code mode, so `serve` needs the approval, resume
/// and result keys (Q5 on #280): the `env` store lists those, and not the
/// journal key, and writes the config once they are exported.
#[test]
fn con_002_without_secrets_the_env_store_needs_no_journal_key() {
    let machine = Machine::new().with_claude_code();

    let result = machine.init(&["--secrets", "env"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    for (name, _) in APPROVAL_KEYS {
        let variable = format!(
            "export CALLGATE_SECRET_{}=",
            name.to_uppercase().replace(['.', '-'], "_")
        );
        assert!(
            result.stderr.contains(&variable),
            "{variable}:\n{}",
            result.stderr
        );
    }
    assert!(
        !result.stderr.contains("JOURNAL_MAC"),
        "the journal key is asked for:\n{}",
        result.stderr
    );
    assert!(!machine.callgate_toml().exists());

    let env = [
        ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEYS[0].1),
        ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", APPROVAL_KEYS[1].1),
        ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", APPROVAL_KEYS[2].1),
    ];
    let result = machine.init_with_env(&env, &["--secrets", "env"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(machine.callgate_toml().exists());
}

/// The approval, resume and result keys `serve` needs for the config
/// `init` writes, which sends approval requests in code mode (Q5 on #280):
/// each 32 bytes as base64, the first two one-line rings.
const APPROVAL_KEYS: [(&str, &str); 3] = [
    (
        "callgate.approval-key",
        "aW5pdC1hcHByb3ZhbC1rZXktcTUtb24tIzI4MC0zMmI=",
    ),
    (
        "callgate.resume-key",
        "aW5pdC1yZXN1bWUta2V5LXE1LW9uLSMyODAtMzJieXQ=",
    ),
    (
        "callgate.result-key",
        "aW5pdC1yZXN1bHQta2V5LXE1LW9uLSMyODAtMzJieXQ=",
    ),
];

/// #179: "run `callgate init …` again" repeats the flags given, so
/// following it writes the same config, quoted for a shell.
#[test]
fn con_002_the_rerun_hint_repeats_the_flags_given() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    for store in ["env", "file"] {
        let result = machine.init(&[
            "--client",
            "claude-code",
            "--secrets",
            store,
            "--config",
            "my gate.toml",
        ]);

        assert_eq!(result.code, Some(1), "{}", result.stderr);
        let hint = format!(
            "`callgate init --client claude-code --secrets {store} --config 'my gate.toml'`"
        );
        assert!(
            result.stderr.contains(&hint),
            "no {hint}:\n{}",
            result.stderr
        );
    }
}

/// #180: the lines `init --secrets file` says to add, filled in with values
/// and written to the secrets file as they are, give a file the store reads,
/// so `init` then succeeds. Each names its secret in quotes, as TOML needs
/// for a name with a `.`.
#[cfg(unix)]
#[test]
fn crd_001_the_file_stores_lines_filled_in_let_init_succeed() {
    use std::os::unix::fs::PermissionsExt;

    let machine = Machine::new();
    with_literal_tokens(&machine);
    let first = machine.init(&["--secrets", "file"]);
    assert_eq!(first.code, Some(1), "{}", first.stderr);
    let lines: Vec<&str> = first
        .stderr
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .collect();
    assert_eq!(
        lines.len(),
        6,
        "two secrets, the journal key, and the approval, resume and result keys (Q5 on \
         #280):\n{}",
        first.stderr
    );
    for line in &lines {
        assert!(line.starts_with('"'), "the name is not quoted: {line}");
    }

    let filled: String = lines
        .iter()
        .map(|line| {
            let line = line.replace("\"…\"", "\"value-CANARY-180-file\"").replace(
                "\"<base64>\"",
                "\"aW5pdC1qb3VybmFsLW1hYy1rZXktY29uLTAwMi0xNzk=\"",
            );
            format!("{line}\n")
        })
        .collect();
    let file = file_store_named(&first.stderr);
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&file, filled).expect("write secrets");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let second = machine.init(&["--secrets", "file"]);

    assert_eq!(second.code, Some(0), "{}", second.stderr);
    assert!(!second.stderr.contains("CANARY") && !second.stdout.contains("CANARY"));
}

#[test]
fn con_002_an_unknown_store_is_a_usage_error() {
    let machine = Machine::new().with_claude_code();
    let before = machine.client_files();

    let result = machine.init(&["--secrets", "vault"]);

    assert_eq!(result.code, Some(2), "{}", result.stderr);
    assert_eq!(machine.client_files(), before);
}

// --- Claude Desktop (#17, Phase 3) ----------------------------------------------------
//
// Paths, format and fields as Claude Desktop's documentation gives them:
// modelcontextprotocol.io, "Connect to local MCP servers", read on
// 27 Dec 2026 (the page names no Claude Desktop version). One file,
// `claude_desktop_config.json`, servers under `mcpServers` with `command`,
// `args` and `env`. The ruling on #17: `--client claude-desktop`; everything
// outside the imported entries kept byte for byte; `--undo` by today's rule.

/// The `--json` document a run printed.
fn document(run: &Run) -> Value {
    serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
        panic!(
            "not a JSON document ({e}):\n{}\nstderr:\n{}",
            run.stdout, run.stderr
        )
    })
}

#[test]
fn con_002_imports_claude_desktop_servers_into_a_valid_callgate_toml() {
    let machine = Machine::new().with_claude_code().with_claude_desktop();
    let claude_code_before = [
        std::fs::read(machine.claude_user()).expect("read"),
        std::fs::read(machine.claude_project()).expect("read"),
    ];

    let result = machine.init(&["--client", "claude-desktop"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["desktop-files", "weather"],
        "only Claude Desktop's servers"
    );
    assert_eq!(servers["desktop-files"]["command"], "npx");
    assert_eq!(
        servers["desktop-files"]["args"],
        json!([
            "-y",
            "@modelcontextprotocol/server-filesystem",
            "/home/me/Desktop"
        ])
    );
    assert_eq!(servers["weather"]["command"], "weather-mcp");
    assert_eq!(servers["weather"]["env"]["UNITS"], "si");
    assert_eq!(
        [
            std::fs::read(machine.claude_user()).expect("read"),
            std::fs::read(machine.claude_project()).expect("read"),
        ],
        claude_code_before,
        "--client claude-desktop changed Claude Code's files"
    );
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

/// The default is every client that has a config (#17): Claude Desktop's
/// servers and file are in the plan beside Claude Code's.
#[test]
fn con_002_dry_run_lists_claude_desktop_beside_the_other_clients_and_changes_nothing() {
    let machine = Machine::new().with_claude_code().with_claude_desktop();
    let before = machine.client_files();

    let result = machine.init(&["--dry-run"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    for server in ["desktop-files", "weather", "filesystem", "github"] {
        assert!(
            result.stdout.contains(server),
            "{server} not listed:\n{}",
            result.stdout
        );
    }
    assert!(
        result.stdout.contains("Claude/claude_desktop_config.json"),
        "Claude Desktop's file is not named:\n{}",
        result.stdout
    );
    assert_eq!(machine.client_files(), before, "a dry run changed a file");
    assert!(machine.backups(&machine.claude_desktop()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// The JSON form of the plan names Claude Desktop's file among the files
/// to change.
#[test]
fn con_002_the_json_plan_names_claude_desktops_file() {
    let machine = Machine::new().with_claude_desktop();

    let result = machine.init(&["--dry-run", "--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let files: Vec<PathBuf> = document(&result)["files"]
        .as_array()
        .expect("files")
        .iter()
        .map(|f| machine.reported(f["file"].as_str().expect("a file")))
        .collect();
    let desktop = machine.claude_desktop().canonicalize().expect("canonical");
    assert!(files.contains(&desktop), "{files:?}");
}

/// Everything outside `mcpServers` keeps its bytes: the hand-written
/// spacing, the tabs, the key order and the settings after the servers.
#[test]
fn con_002_rewiring_claude_desktop_keeps_everything_outside_its_servers_byte_for_byte() {
    let machine = Machine::new().with_claude_desktop();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.claude_desktop()).expect("read");
    let servers = text
        .strip_prefix(DESKTOP_BEFORE)
        .and_then(|rest| rest.strip_suffix(DESKTOP_AFTER))
        .unwrap_or_else(|| panic!("the text around the servers changed:\n{text}"));
    let servers: Value = serde_json::from_str(servers).expect("the servers part is JSON");
    assert_callgate_entry(&servers, &machine.callgate_toml());
    let whole: Value = serde_json::from_str(&text).expect("the file is JSON");
    assert_eq!(whole["globalShortcut"], "Ctrl+Space");
}

#[test]
fn con_002_claude_desktops_file_gets_a_byte_identical_backup_and_undo_restores_it() {
    let machine = Machine::new().with_claude_desktop();
    let before = std::fs::read(machine.claude_desktop()).expect("read");
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let backups = machine.backups(&machine.claude_desktop());
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(std::fs::read(&backups[0]).expect("read"), before);

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read(machine.claude_desktop()).expect("read"),
        before,
        "undo did not restore every byte"
    );
    assert!(
        undone.stdout.contains("claude_desktop_config.json"),
        "{}",
        undone.stdout
    );
    assert!(machine.backups(&machine.claude_desktop()).is_empty());
}

/// The ruling's answer 5: `--undo` puts the servers back and leaves what
/// the app changed since `init` outside them as it is now.
#[test]
fn con_002_undo_keeps_what_claude_desktop_changed_outside_its_servers() {
    let machine = Machine::new().with_claude_desktop();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let path = machine.claude_desktop();
    let rewired = std::fs::read_to_string(&path).expect("read");
    let changed = rewired.replacen("Ctrl+Space", "Alt+Space", 1);
    assert_ne!(changed, rewired);
    std::fs::write(&path, &changed).expect("the app changes a setting");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format!(
            "{}{DESKTOP_SERVERS}{DESKTOP_AFTER}",
            DESKTOP_BEFORE.replacen("Ctrl+Space", "Alt+Space", 1)
        )
    );
}

#[test]
fn con_002_undo_refuses_when_claude_desktops_servers_changed_since_init() {
    let machine = Machine::new().with_claude_desktop();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let path = machine.claude_desktop();
    let edited =
        std::fs::read_to_string(&path)
            .expect("read")
            .replacen("\"callgate\"", "\"mine\"", 1);
    std::fs::write(&path, &edited).expect("the user edits the servers");

    let undone = machine.init(&["--undo", "--json"]);

    assert_eq!(undone.code, Some(1), "{}", undone.stderr);
    let document = document(&undone);
    assert_eq!(document["error"]["code"], "servers_changed", "{document}");
    let backup = machine.backups(&path);
    assert_eq!(backup.len(), 1, "the backup is kept: {backup:?}");
    let name = backup[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(
        document.to_string().contains(&name),
        "the backup is not named: {document}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("read"), edited);
}

#[test]
fn con_002_a_second_init_leaves_claude_desktop_as_it_is() {
    let machine = Machine::new().with_claude_desktop();
    let first = machine.init(&[]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    let after_first = std::fs::read(machine.claude_desktop()).expect("read");

    machine.init(&["--config", "second.toml"]);

    assert_eq!(
        std::fs::read(machine.claude_desktop()).expect("read"),
        after_first
    );
    assert_eq!(machine.backups(&machine.claude_desktop()).len(), 1);
    assert!(
        !machine.project.path().join("second.toml").exists(),
        "callgate's own entry was imported"
    );
}

/// `mcpServers` that is not an object is a client file callgate cannot
/// read: `invalid_client_file`, naming the file, and nothing changes.
#[test]
fn con_002_a_claude_desktop_file_whose_servers_are_not_an_object_is_invalid() {
    let machine = Machine::new();
    let path = machine.claude_desktop();
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&path, "{\"mcpServers\": [\"npx\"]}\n").expect("write");

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    let document = document(&result);
    assert_eq!(
        document["error"]["code"], "invalid_client_file",
        "{document}"
    );
    assert!(
        document.to_string().contains("claude_desktop_config.json"),
        "{document}"
    );
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "{\"mcpServers\": [\"npx\"]}\n"
    );
    assert!(!machine.callgate_toml().exists());
}

/// On Linux the app's config directory is `$XDG_CONFIG_HOME/Claude/` when
/// the variable is set, `~/.config/Claude/` (the page's path) otherwise
/// (ruled on #17, 8111388586).
#[cfg(target_os = "linux")]
#[test]
fn con_002_claude_desktop_on_linux_follows_xdg_config_home() {
    let machine = Machine::new();
    let xdg = machine.home.path().join("elsewhere");
    let path = xdg.join("Claude/claude_desktop_config.json");
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(
        &path,
        format!("{DESKTOP_BEFORE}{DESKTOP_SERVERS}{DESKTOP_AFTER}"),
    )
    .expect("write");
    let xdg_text = xdg.display().to_string();

    let result = machine.init_with_env(&[("XDG_CONFIG_HOME", &xdg_text)], &["--dry-run"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains("weather"), "{}", result.stdout);
}

/// `nothing_to_import` names no client (#17); it lists the files looked
/// at, Claude Desktop's among them.
#[test]
fn con_002_nothing_to_import_names_no_client_and_lists_claude_desktops_file() {
    let machine = Machine::new();

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    let document = document(&result);
    assert_eq!(document["error"]["code"], "nothing_to_import", "{document}");
    let message = document["error"]["message"]
        .as_str()
        .expect("a message")
        .to_owned();
    // The paths name some clients (`goose/config.yaml`); the words around
    // them name none.
    let words = outside_paths(&message);
    for client in [
        "Claude Code",
        "Cursor",
        "Claude Desktop",
        "Codex",
        "VS Code",
        "Copilot",
        "goose",
    ] {
        assert!(!words.contains(client), "names {client}: {message}");
    }
    assert!(
        message.contains("claude_desktop_config.json"),
        "Claude Desktop's file is not among those looked at: {message}"
    );
}

/// The `warnings` of a `--json` document.
fn warnings(document: &Value) -> Vec<String> {
    document["warnings"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|w| w.as_str().expect("a warning is text").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `warning` is the first lock's, for a server that did not list its
/// tools (CON-004, `write_first_lock`), matched by the product's own words.
fn is_first_lock_warning(warning: &str) -> bool {
    warning.starts_with("server `") && warning.contains("did not list its tools, so none is pinned")
}

/// `warnings`, less the first lock's entries for servers that did not list
/// their tools. A fixture's servers never start, so each gets one; the
/// tests that count warnings or expect none read this (8151063400 on #17).
/// `con_002_the_first_lock_warns_once_for_each_imported_server_that_cannot_list_its_tools`
/// keeps those entries in view.
fn warnings_outside_first_lock(document: &Value) -> Vec<String> {
    warnings(document)
        .into_iter()
        .filter(|w| !is_first_lock_warning(w))
        .collect()
}

fn write_text(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, text).expect("write");
}

/// A whole TOML text, as JSON.
fn toml_json(text: &str) -> Value {
    let root = DeTable::parse(text).unwrap_or_else(|e| panic!("not TOML ({e}):\n{text}"));
    Value::Object(
        root.get_ref()
            .iter()
            .map(|(k, v)| (k.get_ref().to_string(), toml_value(v.get_ref())))
            .collect(),
    )
}

/// The run failed with `code`, as a `--json` document.
fn assert_failed_with(run: &Run, code: &str) -> Value {
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let document = document(run);
    assert_eq!(document["error"]["code"], code, "{document}");
    document
}

// --- Codex (#17, Phase 3) -------------------------------------------------------------
//
// Codex's documentation: learn.chatgpt.com/docs/extend/mcp and
// learn.chatgpt.com/docs/config-file/config-reference (where
// developers.openai.com/codex now redirects), read on 27 Dec 2026; the
// newest release then was 0.181.0-alpha.25 (no stable release was shown).
// Servers are `[mcp_servers.<name>]` tables in `$CODEX_HOME/config.toml`
// (default `~/.codex/config.toml`) and in a project's `.codex/config.toml`.
// Rulings on #17: 8109468138 and 8111388586.

impl Machine {
    /// A path as the output names it: the harness writes the project
    /// directory as `[DIR]`.
    fn reported(&self, text: &str) -> PathBuf {
        match text.strip_prefix("[DIR]") {
            Some(rest) => PathBuf::from(format!("{}{rest}", self.project_path().display())),
            None => PathBuf::from(text),
        }
        .canonicalize()
        .unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn codex_user(&self) -> PathBuf {
        self.home.path().join(".codex/config.toml")
    }

    fn codex_project(&self) -> PathBuf {
        self.project.path().join(".codex/config.toml")
    }

    /// Codex's user file, hand-written: settings with comments, two
    /// servers ([`CODEX_SERVERS`]), and a table after them.
    fn with_codex(self) -> Machine {
        write_text(
            &self.codex_user(),
            &format!("{CODEX_BEFORE}{CODEX_SERVERS}{CODEX_AFTER}"),
        );
        self
    }

    /// Codex's user file with one server, `[mcp_servers.<name>]` followed
    /// by `body`.
    fn with_codex_server(self, name: &str, body: &str) -> Machine {
        write_text(
            &self.codex_user(),
            &format!("{CODEX_BEFORE}[mcp_servers.{name}]\n{body}\n{CODEX_AFTER}"),
        );
        self
    }
}

const CODEX_BEFORE: &str = "# Codex's own settings.\nmodel = \"o4-mini\"   # the default model\napproval_policy = \"on-request\"\n\n";

/// A stdio server with an `env` sub-table and an HTTP server, with fields
/// about Codex's own handling (timeouts) that are not imported, silently.
const CODEX_SERVERS: &str = r#"[mcp_servers.docs]
# pinned to stdio: this comment goes with its entry
command = "docs-mcp"
args = ["--stdio"]
startup_timeout_sec = 20

[mcp_servers.docs.env]
LANG = "C"

[mcp_servers.figma]
url = "https://mcp.figma.example/mcp"
tool_timeout_sec = 90

"#;

const CODEX_AFTER: &str = "[tui]\nnotifications = true   # kept\n";

/// The servers part of a rewired Codex file: the text left once the text
/// before and after the servers is taken away, which must be intact.
fn codex_servers_part(text: &str) -> String {
    let rest = text
        .strip_prefix(CODEX_BEFORE)
        .unwrap_or_else(|| panic!("the text before the servers changed:\n{text}"));
    assert_eq!(
        rest.matches(CODEX_AFTER).count(),
        1,
        "the text after the servers changed:\n{text}"
    );
    rest.replacen(CODEX_AFTER, "", 1)
}

/// The entry `init` puts in a Codex file, `[mcp_servers.callgate]`, as the
/// only server.
fn assert_codex_entry(servers_part: &str, config: &Path) {
    let parsed = toml_json(servers_part);
    assert_eq!(
        parsed
            .as_object()
            .expect("a table")
            .keys()
            .collect::<Vec<_>>(),
        ["mcp_servers"],
        "{servers_part}"
    );
    assert_callgate_entry(&parsed["mcp_servers"], config);
}

/// The entry `init` puts in a Codex file is TOML put together by hand:
/// with a `--config` path that holds quotes and a backslash, it still
/// parses to exactly that path (8114147416). On Windows, which allows no
/// `"` in a name, a `'` and the path's own backslashes.
#[test]
fn con_002_a_config_path_with_a_quote_and_a_backslash_is_written_to_codex_as_that_path() {
    let machine = Machine::new().with_codex();
    let name = if cfg!(windows) {
        "conf 'q'"
    } else {
        "conf \"q\" 'sq' back\\slash"
    };
    let dir = machine.project.path().join(name);
    std::fs::create_dir(&dir).expect("mkdir");
    let config = dir.join("gate.toml");
    let given = config.display().to_string();

    let result = machine.init(&["--client", "codex", "--config", &given]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(config.exists(), "no config at {given}");
    let text = std::fs::read_to_string(machine.codex_user()).expect("read");
    assert_codex_entry(&codex_servers_part(&text), &config);
}

#[test]
fn con_002_imports_codex_servers_into_a_valid_callgate_toml() {
    let machine = Machine::new().with_claude_code().with_codex();

    let result = machine.init(&["--client", "codex", "--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["docs", "figma"],
        "only Codex's servers"
    );
    assert_eq!(servers["docs"]["command"], "docs-mcp");
    assert_eq!(servers["docs"]["args"], json!(["--stdio"]));
    assert_eq!(servers["docs"]["env"]["LANG"], "C");
    assert_eq!(servers["figma"]["url"], "https://mcp.figma.example/mcp");
    // Codex's own timeouts are not imported, and silently (8111388586).
    for field in ["startup_timeout_sec", "tool_timeout_sec"] {
        assert!(servers["docs"].get(field).is_none() && servers["figma"].get(field).is_none());
        let named: Vec<String> = warnings_outside_first_lock(&document(&result))
            .into_iter()
            .filter(|w| w.contains(field))
            .collect();
        assert!(named.is_empty(), "{field} is warned about: {named:?}");
    }
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

/// Everything outside the `mcp_servers` tables keeps its bytes, comments
/// included; a comment inside a removed entry goes with it.
#[test]
fn con_002_rewiring_codex_keeps_everything_outside_its_servers_byte_for_byte() {
    let machine = Machine::new().with_codex();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.codex_user()).expect("read");
    assert_codex_entry(&codex_servers_part(&text), &machine.callgate_toml());
    assert!(
        !text.contains("pinned to stdio"),
        "a comment inside a removed entry stayed:\n{text}"
    );
    let whole = toml_json(&text);
    assert_eq!(whole["model"], "o4-mini");
    assert_eq!(whole["tui"]["notifications"], true);
}

#[test]
fn con_002_codex_home_moves_codexs_user_file() {
    let machine = Machine::new().with_codex_server("stale", "command = \"stale-mcp\"\n");
    let codex_home = machine.home.path().join("codex-home");
    write_text(
        &codex_home.join("config.toml"),
        &format!("{CODEX_BEFORE}{CODEX_SERVERS}{CODEX_AFTER}"),
    );
    let codex_home = codex_home.display().to_string();

    let result = machine.init_with_env(
        &[("CODEX_HOME", &codex_home)],
        &["--client", "codex", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(
        result.stdout.contains("docs") && result.stdout.contains("figma"),
        "{}",
        result.stdout
    );
    assert!(
        !result.stdout.contains("stale"),
        "~/.codex was read although CODEX_HOME is set:\n{}",
        result.stdout
    );
}

/// The project's `.codex/config.toml` is read, and the plan names the file
/// each server came from, before anything is written (8111388586).
#[test]
fn con_002_codexs_project_file_is_read_and_each_server_names_its_file() {
    let machine = Machine::new().with_codex();
    write_text(
        &machine.codex_project(),
        "[mcp_servers.repo-tools]\ncommand = \"repo-mcp\"\n",
    );

    let dry = machine.init(&["--client", "codex", "--dry-run", "--json"]);

    assert_eq!(dry.code, Some(0), "{}", dry.stderr);
    let document = document(&dry);
    let from = |name: &str| -> (String, String) {
        let server = document["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .find(|s| s["name"] == name || s["original"] == name)
            .unwrap_or_else(|| panic!("{name} is not in the plan: {document}"));
        (
            server["client"].as_str().expect("a client").to_owned(),
            server["file"].as_str().expect("a file").to_owned(),
        )
    };
    let (client, file) = from("repo-tools");
    assert_eq!(client, "codex");
    assert_eq!(
        machine.reported(&file),
        machine.codex_project().canonicalize().expect("exists")
    );
    let (_, file) = from("docs");
    assert_eq!(
        machine.reported(&file),
        machine.codex_user().canonicalize().expect("exists")
    );

    let result = machine.init(&["--client", "codex"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(servers(&machine.callgate_toml()).contains_key("repo-tools"));
    let project = toml_json(&std::fs::read_to_string(machine.codex_project()).expect("read"));
    assert_callgate_entry(&project["mcp_servers"], &machine.callgate_toml());
}

#[test]
fn con_002_codexs_files_get_byte_identical_backups_and_undo_restores_them() {
    let machine = Machine::new().with_codex();
    write_text(
        &machine.codex_project(),
        "# the repository's servers\n[mcp_servers.repo-tools]\ncommand = \"repo-mcp\"\n",
    );
    let before: Vec<Vec<u8>> = [machine.codex_user(), machine.codex_project()]
        .iter()
        .map(|p| std::fs::read(p).expect("read"))
        .collect();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    for (path, bytes) in [machine.codex_user(), machine.codex_project()]
        .iter()
        .zip(&before)
    {
        let backups = machine.backups(path);
        assert_eq!(backups.len(), 1, "{}: {backups:?}", path.display());
        assert_eq!(&std::fs::read(&backups[0]).expect("read"), bytes);
    }

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    for (path, bytes) in [machine.codex_user(), machine.codex_project()]
        .iter()
        .zip(&before)
    {
        assert_eq!(
            &std::fs::read(path).expect("read"),
            bytes,
            "{} not restored byte for byte",
            path.display()
        );
        assert!(machine.backups(path).is_empty(), "{}", path.display());
    }
    assert!(undone.stdout.contains("config.toml"), "{}", undone.stdout);
}

/// `--undo` puts Codex's servers back and keeps what changed outside them
/// since `init` (answer 5 of 8109468138).
#[test]
fn con_002_undo_keeps_what_changed_in_codexs_file_outside_its_servers() {
    let machine = Machine::new().with_codex();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let path = machine.codex_user();
    let rewired = std::fs::read_to_string(&path).expect("read");
    std::fs::write(&path, rewired.replacen("o4-mini", "o5", 1)).expect("Codex changes a setting");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format!(
            "{}{CODEX_SERVERS}{CODEX_AFTER}",
            CODEX_BEFORE.replacen("o4-mini", "o5", 1)
        )
    );
}

#[test]
fn con_002_undo_refuses_when_codexs_servers_changed_since_init() {
    let machine = Machine::new().with_codex();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let path = machine.codex_user();
    let edited = std::fs::read_to_string(&path).expect("read").replacen(
        "[mcp_servers.callgate]",
        "[mcp_servers.mine]",
        1,
    );
    std::fs::write(&path, &edited).expect("the user edits the servers");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let backups = machine.backups(&path);
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(document.to_string().contains(&name), "{document}");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), edited);
}

/// A disabled server (`enabled = false`) is neither imported nor removed:
/// it stays in the file, still disabled, and is listed as skipped (answer
/// 3 of 8109468138).
#[test]
fn con_002_a_disabled_codex_server_stays_where_it_is_and_is_listed_as_skipped() {
    const PAUSED: &str = "[mcp_servers.paused]\ncommand = \"paused-mcp\"\nenabled = false\n\n";
    let machine = Machine::new();
    let original = format!("{CODEX_BEFORE}{CODEX_SERVERS}{PAUSED}{CODEX_AFTER}");
    write_text(&machine.codex_user(), &original);

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(!servers(&machine.callgate_toml()).contains_key("paused"));
    let text = std::fs::read_to_string(machine.codex_user()).expect("read");
    assert_eq!(text.matches(PAUSED).count(), 1, "{text}");
    assert_codex_entry(
        &codex_servers_part(&text).replacen(PAUSED, "", 1),
        &machine.callgate_toml(),
    );
    let document = document(&result);
    let skipped = document["skipped"].as_array().expect("skipped");
    assert_eq!(skipped.len(), 1, "{document}");
    assert_eq!(skipped[0]["name"], "paused");
    assert_eq!(skipped[0]["client"], "codex");
    assert_eq!(
        machine.reported(skipped[0]["file"].as_str().expect("a file")),
        machine.codex_user().canonicalize().expect("exists")
    );
    let reason = skipped[0]["reason"].as_str().expect("a reason");
    assert!(!reason.is_empty(), "{document}");
    // The dry run's line for it says it is skipped, and why.
    let line = dry
        .stdout
        .lines()
        .find(|l| l.contains("paused"))
        .unwrap_or_else(|| panic!("the paused server is not listed:\n{}", dry.stdout));
    assert!(
        line.to_lowercase().contains("skip") && line.contains(reason),
        "{line}"
    );

    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.codex_user()).expect("read"),
        original
    );
}

/// A disabled Codex server (`enabled = false`) that is named `callgate`, or
/// is callgate's own from an earlier `init` under any name: `init` does not
/// turn it on and does not add a second entry, so it stops with a message
/// that names the file and the server, before it writes, stores or backs up
/// anything. The dry run stops the same way. Once the entry is gone, `init`
/// runs (second read of #678, finding 1; 8158499372).
#[rstest::rstest]
#[case::callgates_own(
    "callgate",
    "command = \"callgate\"\nargs = [\"serve\", \"--stdio\"]\n",
    true
)]
#[case::callgates_own_under_another_name(
    "gate",
    "command = \"callgate\"\nargs = [\"serve\", \"--stdio\"]\n",
    true
)]
#[case::another_server_named_callgate("callgate", "command = \"other-mcp\"\n", false)]
fn con_002_a_disabled_codex_server_named_callgate_stops_init_before_anything_is_written(
    #[case] name: &str,
    #[case] body: &str,
    #[case] own: bool,
) {
    let machine = Machine::new();
    let disabled = format!("[mcp_servers.{name}]\n{body}enabled = false\n\n");
    let original = format!(
        "{CODEX_BEFORE}{disabled}[mcp_servers.figma]\nurl = \"https://mcp.figma.example/mcp\"\n\
         bearer_token_env_var = \"FIGMA_TOKEN\"\n\n{CODEX_AFTER}"
    );
    write_text(&machine.codex_user(), &original);
    let env = [("FIGMA_TOKEN", "figd_CANARYbearer0123")];

    let dry = machine.init_with_env(&env, &["--dry-run", "--json"]);
    let result = machine.init_with_env(&env, &["--json"]);

    for run in [&dry, &result] {
        let document = assert_failed_with(run, "invalid_client_file");
        let message = document["error"]["message"].as_str().expect("a message");
        assert!(
            message.contains("config.toml")
                && message.contains(&format!("server `{name}`"))
                && message.contains("enabled = false"),
            "{message}"
        );
        assert_eq!(message.contains("own entry"), own, "{message}");
        assert!(!message.contains("plain layout"), "{message}");
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed"
        );
    }
    assert_eq!(
        std::fs::read_to_string(machine.codex_user()).expect("read"),
        original
    );
    assert!(machine.backups(&machine.codex_user()).is_empty());
    assert!(
        !machine.callgate_toml().exists(),
        "callgate.toml was written"
    );
    assert!(
        !machine.project.path().join("callgate.lock").exists(),
        "callgate.lock was written"
    );
    assert!(mock_keychain(&machine).is_empty(), "a secret was stored");

    write_text(&machine.codex_user(), &original.replacen(&disabled, "", 1));
    let again = machine.init_with_env(&env, &[]);
    assert_eq!(again.code, Some(0), "{}", again.stderr);
}

/// A Codex file whose every server is disabled: nothing is imported, and
/// each is listed as skipped, with its reason, in the text and in `--json`,
/// before `nothing_to_import`, whose message names it (cli.md; second read
/// of #678, finding 2).
#[test]
fn con_002_when_every_codex_server_is_disabled_init_lists_them_as_skipped() {
    const PAUSED: &str = "[mcp_servers.paused]\ncommand = \"paused-mcp\"\nenabled = false\n\n";
    let machine = Machine::new();
    let original = format!("{CODEX_BEFORE}{PAUSED}{CODEX_AFTER}");
    write_text(&machine.codex_user(), &original);

    let text = machine.init(&[]);
    let result = machine.init(&["--json"]);

    assert_eq!(text.code, Some(1), "{}\n{}", text.stdout, text.stderr);
    let line = text
        .stdout
        .lines()
        .find(|l| l.contains("paused"))
        .unwrap_or_else(|| panic!("the paused server is not listed:\n{}", text.stdout));
    assert!(line.to_lowercase().contains("skip"), "{line}");
    let document = assert_failed_with(&result, "nothing_to_import");
    let skipped = document["skipped"].as_array().expect("skipped");
    assert_eq!(skipped.len(), 1, "{document}");
    assert_eq!(skipped[0]["name"], "paused");
    assert_eq!(skipped[0]["client"], "codex");
    let reason = skipped[0]["reason"].as_str().expect("a reason");
    assert!(!reason.is_empty() && line.contains(reason), "{line}");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("`paused`"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.codex_user()).expect("read"),
        original
    );
    assert!(!machine.callgate_toml().exists());
}

/// #679: the config `init` would write is loaded before anything is
/// written. One bad URL beside a good server stops `init` and its dry run,
/// naming the server and its client file, and nothing changes: no
/// `callgate.toml`, no lock, no backup, and the client file as it was.
#[test]
fn con_002_a_server_the_written_config_would_not_accept_stops_init_before_anything_is_written() {
    let machine = Machine::new();
    write_json(
        &machine.claude_user(),
        &json!({"mcpServers": {
            "docs": {"type": "http", "url": "docs.example/mcp"},
            "notes": {"command": "notes-mcp", "args": []}
        }}),
    );
    let before = std::fs::read(machine.claude_user()).expect("read");

    let dry = machine.init(&["--client", "claude-code", "--dry-run", "--json"]);
    let result = machine.init(&["--client", "claude-code", "--json"]);

    for run in [&dry, &result] {
        let document = assert_failed_with(run, "invalid_server");
        let message = document["error"]["message"].as_str().expect("a message");
        assert!(
            message.contains("`docs`") && message.contains(".claude.json"),
            "{message}"
        );
        assert!(!message.contains("`notes`"), "{message}");
    }
    assert_eq!(std::fs::read(machine.claude_user()).expect("read"), before);
    assert!(machine.backups(&machine.claude_user()).is_empty());
    assert!(
        !machine.callgate_toml().exists(),
        "callgate.toml was written"
    );
    assert!(
        !machine.project.path().join("callgate.lock").exists(),
        "callgate.lock was written"
    );
}

/// A client file that starts with a byte order mark is refused with a
/// message that names the mark, and nothing changes (the second read of
/// #678, its notes; 8158499372).
#[rstest::rstest]
#[case::claude_desktop_json("claude-desktop")]
#[case::vscode_jsonc("vscode")]
fn con_002_a_client_file_that_starts_with_a_byte_order_mark_is_refused_naming_the_mark(
    #[case] client: &str,
) {
    let machine = Machine::new();
    let (path, servers) = match client {
        "claude-desktop" => (machine.claude_desktop(), "mcpServers"),
        _ => (machine.vscode_workspace(), "servers"),
    };
    write_text(
        &path,
        &format!("\u{feff}{{\"{servers}\": {{\"notes\": {{\"command\": \"notes-mcp\"}}}}}}\n"),
    );
    let before = std::fs::read(&path).expect("read");

    let result = machine.init(&["--client", client, "--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("byte order mark"), "{message}");
    assert_eq!(std::fs::read(&path).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// A Codex `config.toml` that starts with a byte order mark is refused
/// with the same words as a JSON or JSONC file that does, naming the mark,
/// and nothing changes (the architect's read of #678 at `60e8b99f`).
#[test]
fn con_002_a_codex_file_that_starts_with_a_byte_order_mark_is_refused_naming_the_mark() {
    let machine = Machine::new();
    write_text(
        &machine.codex_user(),
        "\u{feff}[mcp_servers.notes]\ncommand = \"notes-mcp\"\n",
    );
    let before = std::fs::read(machine.codex_user()).expect("read");

    let result = machine.init(&["--client", "codex", "--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("config.toml") && message.contains("byte order mark"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.codex_user()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// The dry run makes every check `init` makes before its first write
/// (8161570990): over a config that is already there, both stop with
/// `config_exists` and the same message, and nothing is created, stored or
/// changed.
#[test]
fn con_002_a_dry_run_over_an_existing_config_stops_as_init_does() {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    write_text(&machine.callgate_toml(), "# mine\nversion = 1\n");
    let before = machine.client_files();

    let dry = machine.init(&["--dry-run", "--json"]);
    let result = machine.init(&["--json"]);

    let said: Vec<Value> = [&dry, &result]
        .into_iter()
        .map(|run| assert_failed_with(run, "config_exists")["error"]["message"].clone())
        .collect();
    assert_eq!(
        said[0], said[1],
        "the dry run and init say different things"
    );
    assert_eq!(
        std::fs::read_to_string(machine.callgate_toml()).expect("read"),
        "# mine\nversion = 1\n"
    );
    assert_eq!(machine.client_files(), before, "a client file changed");
    assert!(machine.backups(&machine.claude_project()).is_empty());
    assert!(!machine.project.path().join("callgate.lock").exists());
    assert!(mock_keychain(&machine).is_empty(), "a secret was stored");
}

/// The dry run makes every check `init` makes before its first write
/// (8161570990): with `--secrets env` or `file` and a secret the store does
/// not hold, both stop with `secret_missing` and the same message, and
/// nothing is created or changed.
#[rstest::rstest]
#[case::env("env")]
#[case::file("file")]
fn con_002_a_dry_run_with_a_secret_the_store_lacks_stops_as_init_does(#[case] store: &str) {
    let machine = Machine::new();
    with_literal_tokens(&machine);
    let before = machine.client_files();

    let dry = machine.init(&["--secrets", store, "--dry-run", "--json"]);
    let result = machine.init(&["--secrets", store, "--json"]);

    let said: Vec<Value> = [&dry, &result]
        .into_iter()
        .map(|run| assert_failed_with(run, "secret_missing")["error"]["message"].clone())
        .collect();
    assert_eq!(
        said[0], said[1],
        "the dry run and init say different things"
    );
    for run in [&dry, &result] {
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed"
        );
    }
    assert!(
        !machine.callgate_toml().exists(),
        "callgate.toml was written"
    );
    assert_eq!(machine.client_files(), before, "a client file changed");
    assert!(machine.backups(&machine.claude_project()).is_empty());
    assert!(!machine.project.path().join("callgate.lock").exists());
}

/// The dry run makes every check `init` makes before its first write
/// (8161570990, 8162199809): with the keychain store and a VS Code input
/// whose secret is not stored, both stop with `secret_missing` and the same
/// message, and nothing is created or stored.
#[test]
fn con_002_a_dry_run_with_a_vscode_input_the_keychain_lacks_stops_as_init_does() {
    let machine = Machine::new();
    write_json(
        &machine.vscode_workspace(),
        &json!({"servers": {
            "shop": {"type": "stdio", "command": "shop-mcp", "env": {"API_KEY": "${input:shop-token}"}},
            "notes": {"type": "stdio", "command": "notes-mcp", "env": {"TOKEN": "tok_CANARYvscode0123456"}}
        }}),
    );
    let before = std::fs::read(machine.vscode_workspace()).expect("read");

    let dry = machine.init(&["--client", "vscode", "--dry-run", "--json"]);
    let result = machine.init(&["--client", "vscode", "--json"]);

    let said: Vec<Value> = [&dry, &result]
        .into_iter()
        .map(|run| assert_failed_with(run, "secret_missing")["error"]["message"].clone())
        .collect();
    assert_eq!(
        said[0], said[1],
        "the dry run and init say different things"
    );
    assert!(
        said[0]
            .to_string()
            .contains("callgate secrets set shop-api-key"),
        "{}",
        said[0]
    );
    for run in [&dry, &result] {
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed"
        );
    }
    assert!(mock_keychain(&machine).is_empty(), "a secret was stored");
    assert!(
        !machine.callgate_toml().exists(),
        "callgate.toml was written"
    );
    assert_eq!(
        std::fs::read(machine.vscode_workspace()).expect("read"),
        before
    );
    assert!(machine.backups(&machine.vscode_workspace()).is_empty());
    assert!(!machine.project.path().join("callgate.lock").exists());
}

/// `env_vars`, a list of names to pass through, becomes `env_inherit`.
#[test]
fn con_002_codexs_env_vars_become_env_inherit() {
    let machine = Machine::new().with_codex_server(
        "docs",
        "command = \"docs-mcp\"\nenv_vars = [\"LOCAL_TOKEN\", { name = \"REGION\", source = \"local\" }]\n",
    );

    let result = machine.init(&["--client", "codex"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["docs"]["env_inherit"],
        json!(["LOCAL_TOKEN", "REGION"])
    );
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

/// `bearer_token_env_var` and `env_http_headers` name variables: their
/// values become the secrets, by today's secret rules, and are never
/// printed.
#[test]
fn con_002_codexs_header_variables_become_secrets_with_their_values() {
    let machine = Machine::new().with_codex_server(
        "figma",
        "url = \"https://mcp.figma.example/mcp\"\nbearer_token_env_var = \"FIGMA_TOKEN\"\nenv_http_headers = { \"X-Api-Key\" = \"FIGMA_KEY\" }\n",
    );
    let env = [
        ("FIGMA_TOKEN", "figd_CANARYbearer0123"),
        ("FIGMA_KEY", "key-CANARY-777"),
    ];

    let result = machine.init_with_env(&env, &["--client", "codex"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    let figma = &servers(&machine.callgate_toml())["figma"];
    assert_eq!(figma["auth"], "secret:figma-authorization", "{toml}");
    assert_eq!(
        figma["headers"]["X-Api-Key"], "secret:figma-x-api-key",
        "{toml}"
    );
    let stored = mock_keychain(&machine);
    assert_eq!(
        stored.get("figma-authorization").map(String::as_str),
        Some("figd_CANARYbearer0123")
    );
    assert_eq!(
        stored.get("figma-x-api-key").map(String::as_str),
        Some("key-CANARY-777")
    );
    assert!(!toml.contains("CANARY"), "{toml}");
    assert!(
        !result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"),
        "a value was printed"
    );
}

#[test]
fn con_002_an_unset_codex_header_variable_stops_the_import() {
    let machine = Machine::new().with_codex_server(
        "figma",
        "url = \"https://mcp.figma.example/mcp\"\nbearer_token_env_var = \"FIGMA_TOKEN\"\n",
    );
    let before = std::fs::read(machine.codex_user()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    assert!(document.to_string().contains("FIGMA_TOKEN"), "{document}");
    assert_eq!(std::fs::read(machine.codex_user()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// A field that changes how the server starts, or that confined it, and
/// that callgate cannot keep stops the import, naming the server and the
/// field (8111388586).
#[rstest::rstest]
#[case::cwd("cwd", "command = \"guarded-mcp\"\ncwd = \"/srv/guarded\"\n")]
#[case::http_headers_helper(
    "http_headers_helper",
    "url = \"https://guarded.example/mcp\"\nhttp_headers_helper = \"print-headers\"\n"
)]
#[case::remote_env_vars(
    "env_vars",
    "command = \"guarded-mcp\"\nenv_vars = [{ name = \"TOKEN\", source = \"remote\" }]\n"
)]
#[case::environment_id(
    "environment_id",
    "command = \"guarded-mcp\"\nenvironment_id = \"devbox\"\n"
)]
#[case::auth_chatgpt("auth", "url = \"https://guarded.example/mcp\"\nauth = \"chatgpt\"\n")]
#[case::oauth(
    "oauth",
    "url = \"https://guarded.example/mcp\"\n\n[mcp_servers.guarded.oauth]\nclient_id = \"guarded-client\"\n"
)]
#[case::scopes(
    "scopes",
    "url = \"https://guarded.example/mcp\"\nscopes = [\"read\"]\n"
)]
#[case::oauth_resource(
    "oauth_resource",
    "url = \"https://guarded.example/mcp\"\noauth_resource = \"https://guarded.example\"\n"
)]
#[case::env_inherit_refuses_the_name(
    "CALLGATE_TOKEN",
    "command = \"guarded-mcp\"\nenv_vars = [\"CALLGATE_TOKEN\"]\n"
)]
fn con_002_a_codex_field_callgate_cannot_keep_stops_the_import(
    #[case] field: &str,
    #[case] body: &str,
) {
    let machine = Machine::new().with_codex_server("guarded", body);
    let before = std::fs::read(machine.codex_user()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("guarded") && message.contains(field),
        "server or {field} not named: {message}"
    );
    assert_eq!(std::fs::read(machine.codex_user()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// A field that limits which tools the model gets is not imported (the
/// policy has that part) and is named in `warnings`, with the server
/// (8111388586).
#[rstest::rstest]
#[case::enabled_tools("enabled_tools", "enabled_tools = [\"search\"]\n")]
#[case::disabled_tools("disabled_tools", "disabled_tools = [\"delete\"]\n")]
#[case::tools(
    "tools",
    "\n[mcp_servers.limited.tools.search]\napproval_mode = \"approve\"\n"
)]
#[case::default_tools_approval_mode(
    "default_tools_approval_mode",
    "default_tools_approval_mode = \"prompt\"\n"
)]
fn con_002_a_codex_tool_limit_is_not_imported_and_is_named_in_warnings(
    #[case] field: &str,
    #[case] body: &str,
) {
    let machine =
        Machine::new().with_codex_server("limited", &format!("command = \"limited-mcp\"\n{body}"));

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let limited = &servers(&machine.callgate_toml())["limited"];
    assert_eq!(limited["command"], "limited-mcp");
    assert!(limited.get(field).is_none(), "{limited}");
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("limited") && w.contains(field))
        .collect();
    assert_eq!(named.len(), 1, "{field}: {named:?}");
    assert!(result.stderr.contains(field), "{}", result.stderr);
}

// --- VS Code (#17, Phase 3) -----------------------------------------------------------
//
// VS Code's documentation: code.visualstudio.com/docs/copilot/customization/
// mcp-servers and …/docs/copilot/reference/mcp-configuration, read on
// 27 Dec 2026 (page date 12/15/2026; no VS Code version on the pages). Two
// sets of files (ruled on #17, 8111388586):
// - the editor's `servers` files: the workspace `.vscode/mcp.json`, and the
//   default profile's `mcp.json`, whose path is the application's layout
//   (`Code/User/mcp.json` under the platform's config directory), not the
//   page's: the page names only the command that opens it;
// - the Copilot harness's `mcpServers` files: `~/.copilot/mcp-config.json`
//   (or `$COPILOT_HOME/mcp-config.json`), which GitHub Copilot CLI reads as
//   well, and the workspace `.mcp.json`, which Claude Code reads too: one
//   file, read, imported and rewired once.

impl Machine {
    /// The platform's config directory, as the harness sets it up: on
    /// Windows it leaves `APPDATA` unset, so the roaming profile under the
    /// home directory, as callgate finds its own data directory there.
    fn config_dir(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home.path().join("Library/Application Support")
        } else if cfg!(windows) {
            self.home.path().join("AppData/Roaming")
        } else {
            self.home.path().join(".config")
        }
    }

    fn vscode_workspace(&self) -> PathBuf {
        self.project.path().join(".vscode/mcp.json")
    }

    fn vscode_user(&self) -> PathBuf {
        self.config_dir().join("Code/User/mcp.json")
    }

    fn vscode_settings(&self) -> PathBuf {
        self.config_dir().join("Code/User/settings.json")
    }

    fn copilot(&self) -> PathBuf {
        self.home.path().join(".copilot/mcp-config.json")
    }

    /// The workspace file, hand-written with comments and trailing commas
    /// (JSONC); its servers are [`VSCODE_SERVERS`].
    fn with_vscode_workspace(self) -> Machine {
        write_text(
            &self.vscode_workspace(),
            &format!("{VSCODE_BEFORE}{VSCODE_SERVERS}{VSCODE_AFTER}"),
        );
        self
    }

    /// The default profile's `mcp.json` and the Copilot harness's file,
    /// one server each.
    fn with_vscode_user_files(self) -> Machine {
        write_json(
            &self.vscode_user(),
            &json!({"servers": {"notes": {"type": "stdio", "command": "notes-mcp"}}}),
        );
        write_json(
            &self.copilot(),
            &json!({"mcpServers": {"tracker": {"type": "http", "url": "https://tracker.example/mcp"}}}),
        );
        self
    }

    /// The workspace file with one server, `entry`.
    fn with_vscode_server(self, name: &str, entry: Value) -> Machine {
        write_json(&self.vscode_workspace(), &json!({"servers": {name: entry}}));
        self
    }

    fn vscode_files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        [
            self.vscode_workspace(),
            self.vscode_user(),
            self.copilot(),
            self.claude_project(),
        ]
        .into_iter()
        .filter(|p| p.exists())
        .map(|p| {
            let bytes = std::fs::read(&p).expect("read");
            (p, bytes)
        })
        .collect()
    }
}

const VSCODE_BEFORE: &str = "// Workspace MCP servers, edited by hand.\n{\n\t\"inputs\": [\n\t\t{\"type\": \"promptString\", \"id\": \"unused\", \"description\": \"not used here\"},\n\t],\n\t/* the servers */\n\t\"servers\": ";

/// A stdio and an HTTP server, as the page shows them, with a trailing
/// comma and a comment inside an entry.
const VSCODE_SERVERS: &str = "{\n\t\t\"playwright\": {\"type\": \"stdio\", \"command\": \"npx\", \"args\": [\"-y\", \"@playwright/mcp@latest\"],},\n\t\t\"context7\": {/* hosted */ \"type\": \"http\", \"url\": \"https://mcp.context7.example/mcp\"},\n\t}";

const VSCODE_AFTER: &str = ",\n\t// the end\n}\n";

#[test]
fn con_002_imports_every_vscode_file_into_a_valid_callgate_toml() {
    let machine = Machine::new()
        .with_claude_code()
        .with_vscode_workspace()
        .with_vscode_user_files();

    let result = machine.init(&["--client", "vscode"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    // `.mcp.json` is VS Code's as well as Claude Code's; `~/.claude.json`
    // is Claude Code's alone.
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "context7",
            "github",
            "linear",
            "notes",
            "playwright",
            "tracker"
        ]
    );
    assert_eq!(servers["playwright"]["command"], "npx");
    assert_eq!(
        servers["playwright"]["args"],
        json!(["-y", "@playwright/mcp@latest"])
    );
    assert_eq!(
        servers["context7"]["url"],
        "https://mcp.context7.example/mcp"
    );
    assert_eq!(servers["notes"]["command"], "notes-mcp");
    assert_eq!(servers["tracker"]["url"], "https://tracker.example/mcp");
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

/// The workspace file is JSONC: everything outside `servers` keeps its
/// bytes, comments and trailing commas included. The entry has the `type`
/// the page requires.
#[test]
fn con_002_rewiring_vscode_keeps_everything_outside_its_servers_byte_for_byte() {
    let machine = Machine::new().with_vscode_workspace();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.vscode_workspace()).expect("read");
    let servers = text
        .strip_prefix(VSCODE_BEFORE)
        .and_then(|rest| rest.strip_suffix(VSCODE_AFTER))
        .unwrap_or_else(|| panic!("the text around the servers changed:\n{text}"));
    // Read as JSONC: a comma after the last entry is outside every entry,
    // so it may stay.
    let servers = jsonc_json(servers);
    assert_callgate_entry(&servers, &machine.callgate_toml());
    assert_eq!(servers["callgate"]["type"], "stdio", "{servers}");
}

#[test]
fn con_002_vscodes_files_get_byte_identical_backups_and_undo_restores_them() {
    let machine = Machine::new()
        .with_vscode_workspace()
        .with_vscode_user_files();
    let before = machine.vscode_files();
    assert_eq!(before.len(), 3);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    for (path, bytes) in &before {
        let backups = machine.backups(path);
        assert_eq!(backups.len(), 1, "{}: {backups:?}", path.display());
        assert_eq!(&std::fs::read(&backups[0]).expect("read"), bytes);
    }
    let user = read_json(&machine.vscode_user());
    assert_callgate_entry(&user["servers"], &machine.callgate_toml());
    assert_eq!(user["servers"]["callgate"]["type"], "stdio", "{user}");
    let copilot = read_json(&machine.copilot());
    assert_callgate_entry(&copilot["mcpServers"], &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        machine.vscode_files(),
        before,
        "undo did not restore every byte"
    );
    for path in before.keys() {
        assert!(machine.backups(path).is_empty(), "{}", path.display());
    }
}

/// `~/.copilot/mcp-config.json` is GitHub Copilot CLI's file too: the
/// output says it is rewired for both (8111388586).
#[test]
fn con_002_the_copilot_file_is_named_with_both_programs_that_read_it() {
    let machine = Machine::new().with_vscode_user_files();

    let result = machine.init(&["--client", "vscode", "--dry-run"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let line = result
        .stdout
        .lines()
        .find(|l| l.contains("mcp-config.json") && l.contains("would change"))
        .unwrap_or_else(|| panic!("the Copilot file is not named:\n{}", result.stdout));
    assert!(
        line.contains("VS Code") && line.contains("Copilot CLI"),
        "{line}"
    );
}

#[test]
fn con_002_copilot_home_moves_the_copilot_file() {
    let machine = Machine::new();
    let copilot_home = machine.home.path().join("copilot-home");
    write_json(
        &copilot_home.join("mcp-config.json"),
        &json!({"mcpServers": {"tracker": {"url": "https://tracker.example/mcp"}}}),
    );
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {"stale": {"command": "stale-mcp"}}}),
    );
    let copilot_home = copilot_home.display().to_string();

    let result = machine.init_with_env(
        &[("COPILOT_HOME", &copilot_home)],
        &["--client", "vscode", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains("tracker"), "{}", result.stdout);
    assert!(!result.stdout.contains("stale"), "{}", result.stdout);
}

/// `.mcp.json` belongs to Claude Code and VS Code: with both chosen (the
/// default), it is read, imported and rewired once, the output names both,
/// and `--undo` restores it once (8111388586).
#[test]
fn con_002_the_workspace_mcp_json_is_imported_and_rewired_once_for_claude_code_and_vscode() {
    let machine = Machine::new().with_claude_code().with_vscode_workspace();
    let before = std::fs::read(machine.claude_project()).expect("read");

    let dry = machine.init(&["--dry-run", "--json"]);

    assert_eq!(dry.code, Some(0), "{}", dry.stderr);
    let plan = document(&dry);
    let mcp_json = machine.claude_project().canonicalize().expect("exists");
    let named = |items: &Value| -> usize {
        items
            .as_array()
            .expect("a list")
            .iter()
            .filter(|f| machine.reported(f["file"].as_str().expect("a file")) == mcp_json)
            .count()
    };
    assert_eq!(named(&plan["files"]), 1, "{plan}");
    assert_eq!(
        named(&plan["servers"]),
        2,
        "github and linear, once each: {plan}"
    );
    let text = machine.init(&["--dry-run"]);
    let line = text
        .stdout
        .lines()
        .find(|l| l.contains(".mcp.json") && l.contains("would change"))
        .unwrap_or_else(|| panic!(".mcp.json is not named:\n{}", text.stdout));
    assert!(
        line.contains("Claude Code") && line.contains("VS Code"),
        "{line}"
    );

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "context7",
            "filesystem",
            "github",
            "linear",
            "playwright",
            "shop-local"
        ],
        "a server of .mcp.json was imported twice"
    );
    assert_eq!(machine.backups(&machine.claude_project()).len(), 1);
    assert_callgate_entry(
        &read_json(&machine.claude_project())["mcpServers"],
        &machine.callgate_toml(),
    );

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read(machine.claude_project()).expect("read"),
        before
    );
    assert_eq!(
        undone
            .stdout
            .lines()
            .filter(|l| l.contains(".mcp.json"))
            .count(),
        1,
        "restored once:\n{}",
        undone.stdout
    );
}

/// With `--client vscode` alone, `.mcp.json` is still VS Code's: its
/// servers are imported and the file is rewired.
#[test]
fn con_002_vscode_alone_imports_and_rewires_the_workspace_mcp_json() {
    let machine = Machine::new().with_claude_code();

    let result = machine.init(&["--client", "vscode"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["github", "linear"]
    );
    assert_callgate_entry(
        &read_json(&machine.claude_project())["mcpServers"],
        &machine.callgate_toml(),
    );
}

/// `${workspaceFolder}` (the directory holding `.vscode`), `${userHome}` and
/// `${env:VAR}` are expanded when `init` runs (answer 2 of 8109468138).
#[test]
fn con_002_vscodes_variables_are_expanded_at_import() {
    let machine = Machine::new().with_vscode_server(
        "shop",
        json!({
            "type": "stdio",
            "command": "shop-mcp",
            "args": ["--root", "${workspaceFolder}/data", "--cache", "${userHome}/.cache/shop"],
            "env": {"REGION": "${env:SHOP_REGION}"}
        }),
    );

    let result = machine.init_with_env(&[("SHOP_REGION", "bd")], &["--client", "vscode"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let shop = &servers(&machine.callgate_toml())["shop"];
    let args: Vec<&str> = shop["args"]
        .as_array()
        .expect("args")
        .iter()
        .map(|a| a.as_str().expect("text"))
        .collect();
    let either = |dir: &Path, rest: &str| -> Vec<String> {
        vec![
            format!("{}{rest}", dir.display()),
            format!("{}{rest}", dir.canonicalize().expect("exists").display()),
        ]
    };
    assert!(
        either(machine.project.path(), "/data").contains(&args[1].to_owned()),
        "{args:?}"
    );
    assert!(
        either(machine.home.path(), "/.cache/shop").contains(&args[3].to_owned()),
        "{args:?}"
    );
    assert_eq!(shop["env"]["REGION"], "bd");
}

/// The Copilot harness's `${NAME}` and `${NAME:-default}`, as its page
/// gives them: the default when the variable is unset, the variable when
/// it is set.
#[test]
fn con_002_the_copilot_files_variables_are_expanded_with_their_defaults() {
    let machine = Machine::new();
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {"tracker": {
            "command": "tracker-mcp",
            "env": {
                "REGION": "${TRACKER_REGION:-bd}",
                "MODE": "${TRACKER_MODE}",
                "ZONE": "${TRACKER_ZONE:-north}"
            }
        }}}),
    );

    let result = machine.init_with_env(
        &[("TRACKER_MODE", "ro"), ("TRACKER_ZONE", "sth")],
        &["--client", "vscode"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let tracker = &servers(&machine.callgate_toml())["tracker"];
    assert_eq!(tracker["env"]["REGION"], "bd");
    assert_eq!(tracker["env"]["MODE"], "ro");
    assert_eq!(tracker["env"]["ZONE"], "sth", "the set variable wins");
}

/// An unset variable without a default stops the import, naming the server
/// and the variable (`invalid_server`).
#[test]
fn con_002_an_unset_copilot_variable_without_a_default_stops_the_import() {
    let machine = Machine::new();
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {"tracker": {
            "command": "tracker-mcp",
            "env": {"MODE": "${TRACKER_MODE}"}
        }}}),
    );
    let before = std::fs::read(machine.copilot()).expect("read");

    let result = machine.init(&["--client", "vscode", "--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("tracker") && message.contains("TRACKER_MODE"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.copilot()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// What stops a VS Code import, naming the server and what it cannot keep:
/// an unset `${env:VAR}`, `${workspaceFolder}` outside the workspace file,
/// `${input:id}` inside a longer string, and any other variable.
///
/// Where a VS Code variable's name is also a possible environment
/// variable's, the case sets one: a variable is not looked up in the
/// environment.
#[rstest::rstest]
#[case::unset_env_variable("SHOP_REGION", false, &[], json!({"type": "stdio", "command": "shop-mcp", "env": {"REGION": "${env:SHOP_REGION}"}}))]
#[case::workspace_folder_in_the_user_file("workspaceFolder", true, &[("workspaceFolder", "/srv/elsewhere")], json!({"type": "stdio", "command": "shop-mcp", "args": ["${workspaceFolder}"]}))]
#[case::input_inside_a_longer_string("input:shop-token", false, &[], json!({"type": "http", "url": "https://shop.example/mcp", "headers": {"Authorization": "Bearer ${input:shop-token}"}}))]
#[case::another_variable("workspaceFolderBasename", false, &[("workspaceFolderBasename", "shop")], json!({"type": "stdio", "command": "shop-mcp", "args": ["${workspaceFolderBasename}"]}))]
#[case::a_command_variable("command:pickPort", false, &[], json!({"type": "stdio", "command": "shop-mcp", "args": ["${command:pickPort}"]}))]
fn con_002_a_vscode_variable_callgate_cannot_expand_stops_the_import(
    #[case] named: &str,
    #[case] in_user_file: bool,
    #[case] env: &[(&str, &str)],
    #[case] entry: Value,
) {
    let machine = Machine::new();
    let file = if in_user_file {
        write_json(&machine.vscode_user(), &json!({"servers": {"shop": entry}}));
        machine.vscode_user()
    } else {
        let machine_file = machine.vscode_workspace();
        write_json(&machine_file, &json!({"servers": {"shop": entry}}));
        machine_file
    };
    let before = std::fs::read(&file).expect("read");

    let result = machine.init_with_env(env, &["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("shop") && message.contains(named),
        "server or {named} not named: {message}"
    );
    assert_eq!(std::fs::read(&file).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// A whole-value `${input:id}` has no value in the file: it becomes a
/// secret `init` cannot fill, named `<server>-<key>` (not by the input's
/// id), listed under what to add, and `init` stops with `secret_missing`
/// until the store holds it (answer 2 of 8109468138).
#[test]
fn con_002_a_whole_value_vscode_input_is_a_secret_to_add_before_init_goes_on() {
    let machine = Machine::new().with_vscode_server(
        "shop",
        json!({"type": "stdio", "command": "shop-mcp", "env": {"API_KEY": "${input:shop-token}"}}),
    );
    let before = std::fs::read(machine.vscode_workspace()).expect("read");

    let stopped = machine.init(&["--json"]);

    let document = assert_failed_with(&stopped, "secret_missing");
    assert!(
        document
            .to_string()
            .contains("callgate secrets set shop-api-key"),
        "{document}"
    );
    assert_eq!(
        std::fs::read(machine.vscode_workspace()).expect("read"),
        before
    );
    assert!(!machine.callgate_toml().exists());

    let set = crate::support::callgate_with_stdin(
        machine.project.path(),
        machine.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        &["secrets", "set", "shop-api-key"],
        "key-CANARY-input-0123\n",
    );
    assert_eq!(set.code, Some(0), "{}", set.stderr);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["shop"]["env"]["API_KEY"],
        "secret:shop-api-key"
    );
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
}

/// A field that changes how the server starts or that confined it, and
/// that callgate cannot keep, stops the import naming the field
/// (8111388586).
#[rstest::rstest]
#[case::cwd("cwd", json!({"type": "stdio", "command": "guarded-mcp", "cwd": "/srv/guarded"}))]
#[case::env_file("envFile", json!({"type": "stdio", "command": "guarded-mcp", "envFile": "${workspaceFolder}/.env"}))]
#[case::oauth("oauth", json!({"type": "http", "url": "https://guarded.example/mcp", "oauth": {"clientId": "guarded-client"}}))]
#[case::unix_socket("unix://", json!({"type": "http", "url": "unix:///tmp/guarded.sock"}))]
#[case::named_pipe("pipe://", json!({"type": "http", "url": "pipe:///pipe/guarded"}))]
#[case::sandbox_enabled("sandboxEnabled", json!({"type": "stdio", "command": "guarded-mcp", "sandboxEnabled": true}))]
#[case::sandbox_table("sandbox", json!({"type": "stdio", "command": "guarded-mcp", "sandbox": {"filesystem": {"allowWrite": ["${workspaceFolder}"]}}}))]
fn con_002_a_vscode_field_callgate_cannot_keep_stops_the_import(
    #[case] field: &str,
    #[case] entry: Value,
) {
    let machine = Machine::new().with_vscode_server("guarded", entry);
    let before = std::fs::read(machine.vscode_workspace()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("guarded") && message.contains(field),
        "server or {field} not named: {message}"
    );
    assert_eq!(
        std::fs::read(machine.vscode_workspace()).expect("read"),
        before
    );
    assert!(!machine.callgate_toml().exists());
}

/// `dev` and a `false` `sandboxEnabled` are the editor's own handling: not
/// imported, silently.
#[test]
fn con_002_vscodes_dev_and_an_unset_sandbox_are_not_imported_silently() {
    let machine = Machine::new().with_vscode_server(
        "plain",
        json!({
            "type": "stdio",
            "command": "plain-mcp",
            "dev": {"watch": "src/**/*.ts"},
            "sandboxEnabled": false
        }),
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let plain = &servers(&machine.callgate_toml())["plain"];
    assert_eq!(plain["command"], "plain-mcp");
    // Silently: the server has only silent fields, so no warning at all.
    assert_eq!(
        warnings_outside_first_lock(&document(&result)),
        Vec::<String>::new()
    );
    for field in ["dev", "sandboxEnabled"] {
        assert!(plain.get(field).is_none(), "{plain}");
        assert!(!result.stderr.contains(field), "{field}: {}", result.stderr);
    }
}

/// The user `settings.json` holding `mcp.servers` is not imported, but
/// `init` warns, naming the file and the count (answer 4 of 8109468138).
#[test]
fn con_002_vscode_servers_left_in_settings_json_are_warned_about_and_not_imported() {
    let machine = Machine::new().with_vscode_workspace();
    write_text(
        &machine.vscode_settings(),
        "// user settings\n{\n\t\"editor.fontSize\": 14,\n\t\"mcp\": {\"servers\": {\n\t\t\"old-a\": {\"command\": \"old-a-mcp\"},\n\t\t\"old-b\": {\"command\": \"old-b-mcp\"},\n\t\t\"old-c\": {\"command\": \"old-c-mcp\"},\n\t}},\n}\n",
    );
    let settings_before = std::fs::read(machine.vscode_settings()).expect("read");

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("settings.json"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    // The count of servers (three), not a digit in the temporary home's
    // path, nor the count of the file's top-level keys (two).
    assert!(
        outside_paths(&named[0])
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n == "3"),
        "the count: {}",
        named[0]
    );
    let servers = servers(&machine.callgate_toml());
    assert!(
        ["old-a", "old-b", "old-c"]
            .iter()
            .all(|k| !servers.contains_key(*k))
    );
    assert_eq!(
        std::fs::read(machine.vscode_settings()).expect("read"),
        settings_before
    );
}

#[test]
fn con_002_an_unreadable_vscode_settings_json_is_one_warning_not_a_failure() {
    let machine = Machine::new().with_vscode_workspace();
    std::fs::create_dir_all(machine.vscode_settings()).expect("a directory where the file is");

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("settings.json"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(servers(&machine.callgate_toml()).contains_key("playwright"));
}

// --- #17: the architect's read of the red tests (8111972963) ---------------------------
//
// The rulings there, and the points of 8109468138 and 8111388586 that had
// no test.

/// `text` without its paths: each word holding `/` or `\` taken out, so that
/// a check for a name or a number is not passed by a temporary directory.
fn outside_paths(text: &str) -> String {
    text.split_whitespace()
        .filter(|word| !word.contains('/') && !word.contains('\\'))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A JSONC text, as VS Code reads it (`//` and `/* */` comments, trailing
/// commas), as JSON.
fn jsonc_json(text: &str) -> Value {
    // The comments out, outside strings.
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                plain.push(c);
                while let Some(c) = chars.next() {
                    plain.push(c);
                    match c {
                        '\\' => plain.extend(chars.next()),
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        plain.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = '\0';
                for c in chars.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
                plain.push(' ');
            }
            _ => plain.push(c),
        }
    }
    // Then each comma whose next character, past white space, closes an
    // object or an array.
    let mut json = String::with_capacity(plain.len());
    let mut in_string = false;
    let mut escaped = false;
    for (at, c) in plain.char_indices() {
        if in_string {
            json.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                json.push(c);
            }
            ',' if plain[at + 1..].trim_start().starts_with(['}', ']']) => {}
            _ => json.push(c),
        }
    }
    serde_json::from_str(&json).unwrap_or_else(|e| panic!("not JSONC ({e}):\n{text}"))
}

/// Ruling 1: a servers key that is present and not an object is
/// `invalid_client_file` for every client, Phase 1's included, naming the
/// file, and nothing changes.
#[rstest::rstest]
#[case::a_list(json!(["github"]))]
#[case::a_string(json!("github"))]
fn con_002_a_phase_1_file_whose_servers_are_not_an_object_is_invalid(#[case] servers: Value) {
    let machine = Machine::new().with_claude_code();
    write_json(&machine.claude_project(), &json!({"mcpServers": servers}));
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains(".mcp.json"), "{message}");
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// Ruling 1: a servers key that is `null` holds no servers. The file is
/// passed over, unchanged, and the other files are imported.
#[test]
fn con_002_a_servers_key_that_is_null_holds_no_servers() {
    let machine = Machine::new().with_claude_code().with_claude_desktop();
    write_json(&machine.claude_project(), &json!({"mcpServers": null}));
    write_json(&machine.vscode_workspace(), &json!({"servers": null}));
    let untouched = [machine.claude_project(), machine.vscode_workspace()];
    let before: Vec<Vec<u8>> = untouched
        .iter()
        .map(|p| std::fs::read(p).expect("read"))
        .collect();

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["desktop-files", "filesystem", "shop-local", "weather"]
    );
    for (path, bytes) in untouched.iter().zip(&before) {
        assert_eq!(
            &std::fs::read(path).expect("read"),
            bytes,
            "{}",
            path.display()
        );
        assert!(machine.backups(path).is_empty(), "{}", path.display());
    }
}

/// Ruling 2: one `warnings` entry for each server and field, so a server
/// with two tool limits gives two.
#[test]
fn con_002_a_codex_server_with_two_tool_limits_gives_one_warning_for_each() {
    let machine = Machine::new().with_codex_server(
        "limited",
        "command = \"limited-mcp\"\nenabled_tools = [\"search\"]\ndisabled_tools = [\"delete\"]\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("limited"))
        .collect();
    assert_eq!(named.len(), 2, "{named:?}");
    for field in ["enabled_tools", "disabled_tools"] {
        assert_eq!(
            named.iter().filter(|w| w.contains(field)).count(),
            1,
            "{field}: {named:?}"
        );
    }
}

/// Ruling 2: a file read for two clients gives each of its warnings once.
/// `.mcp.json` is Claude Code's and VS Code's; its legacy SSE server is
/// warned about once.
#[test]
fn con_002_a_shared_files_warnings_are_given_once() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {"old-events": {"type": "sse", "url": "https://events.example/sse"}}}),
    );

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let line = dry
        .stdout
        .lines()
        .find(|l| l.contains(".mcp.json") && l.contains("would change"))
        .unwrap_or_else(|| panic!(".mcp.json is not named:\n{}", dry.stdout));
    assert!(
        line.contains("Claude Code") && line.contains("VS Code"),
        "read for one client only: {line}"
    );
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("old-events"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
}

/// Ruling 3 of 8111972963, as 8112692341 restates it from Copilot CLI's
/// page ("enable all tools by including `*` in the array"): a `tools` list
/// that holds `"*"` is every tool, whatever stands beside it, so nothing is
/// dropped or warned; any other list, the empty one included, limits the
/// model's tools, so it is not imported and gives one warning naming the
/// server and the field; no list gives none.
#[rstest::rstest]
#[case::a_list_of_names(Some(json!(["search", "read"])), true)]
#[case::an_empty_list(Some(json!([])), true)]
#[case::every_tool(Some(json!(["*"])), false)]
#[case::every_tool_beside_names(Some(json!(["search", "*"])), false)]
#[case::no_list(None, false)]
fn con_002_the_copilot_files_tool_list_is_warned_about_unless_it_is_every_tool(
    #[case] tools: Option<Value>,
    #[case] warned: bool,
) {
    let machine = Machine::new();
    let mut entry = json!({"type": "local", "command": "tracker-mcp", "args": []});
    if let Some(tools) = tools {
        entry["tools"] = tools;
    }
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {"tracker": entry}}),
    );

    let result = machine.init(&["--client", "vscode", "--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let tracker = &servers(&machine.callgate_toml())["tracker"];
    assert_eq!(tracker["command"], "tracker-mcp");
    assert!(tracker.get("tools").is_none(), "{tracker}");
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("tools"))
        .collect();
    if warned {
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(named[0].contains("tracker"), "{}", named[0]);
    } else {
        assert!(named.is_empty(), "{named:?}");
    }
}

/// Ruling 3: the Copilot file's `type` values, as its page maps them.
/// `local` and `stdio` start a process, and `http` is Streamable HTTP.
/// `sse` is legacy SSE, imported by today's rule for it: as Streamable
/// HTTP, with a warning naming the server.
#[test]
fn con_002_the_copilot_files_types_are_imported_as_its_page_maps_them() {
    let machine = Machine::new();
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {
            "playwright": {"type": "local", "command": "npx", "args": ["@playwright/mcp@latest"], "env": {}, "tools": ["*"]},
            "notes": {"type": "stdio", "command": "notes-mcp", "args": []},
            "context7": {"type": "http", "url": "https://mcp.context7.example/mcp"},
            "events": {"type": "sse", "url": "https://events.example/sse"}
        }}),
    );

    let result = machine.init(&["--client", "vscode", "--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(servers["playwright"]["command"], "npx");
    assert_eq!(
        servers["playwright"]["args"],
        json!(["@playwright/mcp@latest"])
    );
    assert_eq!(servers["notes"]["command"], "notes-mcp");
    assert_eq!(
        servers["context7"]["url"],
        "https://mcp.context7.example/mcp"
    );
    assert_eq!(servers["events"]["url"], "https://events.example/sse");
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("events"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].contains("SSE"), "{}", named[0]);
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

/// VS Code's `type: "sse"`, by today's rule for legacy SSE.
#[test]
fn con_002_a_vscode_sse_server_is_imported_by_todays_legacy_sse_rule() {
    let machine = Machine::new().with_vscode_server(
        "events",
        json!({"type": "sse", "url": "https://events.example/sse"}),
    );

    let result = machine.init(&["--client", "vscode", "--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["events"]["url"],
        "https://events.example/sse"
    );
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("events"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].contains("SSE"), "{}", named[0]);
}

/// `--undo` puts the JSONC file's servers back and keeps what changed
/// outside them since `init`, as for Claude Desktop and Codex.
#[test]
fn con_002_undo_keeps_what_changed_in_vscodes_file_outside_its_servers() {
    let machine = Machine::new().with_vscode_workspace();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.vscode_workspace()).expect("read");
    let edited = rewired.replacen("// the end", "// the end, edited", 1);
    assert_ne!(edited, rewired, "{rewired}");
    std::fs::write(machine.vscode_workspace(), edited).expect("the user edits a comment");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.vscode_workspace()).expect("read"),
        format!(
            "{VSCODE_BEFORE}{VSCODE_SERVERS}{}",
            VSCODE_AFTER.replacen("// the end", "// the end, edited", 1)
        )
    );
}

#[test]
fn con_002_undo_refuses_when_vscodes_servers_changed_since_init() {
    let machine = Machine::new().with_vscode_workspace();
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let path = machine.vscode_workspace();
    let rewired = std::fs::read_to_string(&path).expect("read");
    let edited = rewired.replacen("\"callgate\"", "\"mine\"", 1);
    assert_ne!(edited, rewired, "{rewired}");
    std::fs::write(&path, &edited).expect("the user edits the servers");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let backups = machine.backups(&path);
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(document.to_string().contains(&name), "{document}");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), edited);
}

/// "Anything between entries stays" (8109468138, "Comments"), as
/// 8112692341 defines an entry for every format: its lines from its key
/// (JSONC) or header (TOML) through the last line of its last value. A
/// comment outside those lines stays, with or without a blank line: directly
/// above the next entry's key, between two entries with blank lines around
/// it, or after the last entry's value. It is kept once when both entries
/// go, and `--undo` gives the original back byte for byte, the comment in it
/// once (a kept comment that is also in the backup's servers part would come
/// back twice).
#[rstest::rstest]
#[case::directly_above_a_key(
    "{\n\t\"servers\": {\n\t\t\"alpha\": {\"type\": \"stdio\", \"command\": \"alpha-mcp\"},\n\t\t// the comment\n\t\t\"beta\": {\"type\": \"stdio\", \"command\": \"beta-mcp\"}\n\t}\n}\n"
)]
#[case::between_blank_lines(
    "{\n\t\"servers\": {\n\t\t\"alpha\": {\"type\": \"stdio\", \"command\": \"alpha-mcp\"},\n\n\t\t// the comment\n\n\t\t\"beta\": {\"type\": \"stdio\", \"command\": \"beta-mcp\"}\n\t}\n}\n"
)]
#[case::after_the_last_value(
    "{\n\t\"servers\": {\n\t\t\"alpha\": {\"type\": \"stdio\", \"command\": \"alpha-mcp\"},\n\t\t\"beta\": {\"type\": \"stdio\", \"command\": \"beta-mcp\"}\n\t\t// the comment\n\t}\n}\n"
)]
fn con_002_a_comment_outside_the_vscode_entries_stays(#[case] original: &str) {
    let machine = Machine::new();
    write_text(&machine.vscode_workspace(), original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.vscode_workspace()).expect("read");
    assert_eq!(text.matches("// the comment").count(), 1, "{text}");
    assert_callgate_entry(&jsonc_json(&text)["servers"], &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.vscode_workspace()).expect("read"),
        original
    );
}

/// The same in TOML: a comment line directly above a table's header,
/// between two tables with blank lines around it, or after the last table's
/// last value, stays once when both tables go, and `--undo` gives the
/// original back (8112692341, note 3). A splice by span, not by
/// `toml_edit`'s model, which counts a comment above a header as that
/// table's.
#[rstest::rstest]
#[case::directly_above_a_header(
    "[mcp_servers.alpha]\ncommand = \"alpha-mcp\"\n# the comment\n[mcp_servers.beta]\ncommand = \"beta-mcp\"\n\n"
)]
#[case::between_blank_lines(
    "[mcp_servers.alpha]\ncommand = \"alpha-mcp\"\n\n# the comment\n\n[mcp_servers.beta]\ncommand = \"beta-mcp\"\n\n"
)]
#[case::after_the_last_value(
    "[mcp_servers.alpha]\ncommand = \"alpha-mcp\"\n\n[mcp_servers.beta]\ncommand = \"beta-mcp\"\n# the comment\n\n"
)]
fn con_002_a_comment_outside_the_codex_entries_stays(#[case] servers: &str) {
    let machine = Machine::new();
    let original = format!("{CODEX_BEFORE}{servers}{CODEX_AFTER}");
    write_text(&machine.codex_user(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.codex_user()).expect("read");
    assert_eq!(text.matches("# the comment").count(), 1, "{text}");
    assert_codex_entry(&codex_servers_part(&text), &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.codex_user()).expect("read"),
        original
    );
}

/// A servers table in a form the scanner does not cover is
/// `invalid_client_file`, naming the file, and nothing changes (8109468138,
/// answer 1): Codex's `mcp_servers` as an inline table or as dotted keys,
/// and a file that is not TOML.
#[rstest::rstest]
#[case::inline_table("mcp_servers = { docs = { command = \"docs-mcp\" } }\n\n")]
#[case::dotted_keys("mcp_servers.docs.command = \"docs-mcp\"\n\n")]
#[case::not_toml("[mcp_servers.docs\ncommand = \"docs-mcp\"\n\n")]
fn con_002_a_codex_file_the_scanner_does_not_cover_is_refused(#[case] servers: &str) {
    let machine = Machine::new().with_claude_code();
    write_text(
        &machine.codex_user(),
        &format!("{CODEX_BEFORE}{servers}{CODEX_AFTER}"),
    );
    let codex = std::fs::read(machine.codex_user()).expect("read");
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.toml"), "{message}");
    assert_eq!(std::fs::read(machine.codex_user()).expect("read"), codex);
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// A VS Code file that is not JSONC is `invalid_client_file`, naming the
/// file, and nothing changes.
#[test]
fn con_002_a_vscode_file_that_is_not_jsonc_is_refused() {
    let machine = Machine::new().with_claude_code();
    let text =
        "{\n\t\"servers\": {\n\t\t\"alpha\": {\"type\": \"stdio\", \"command\": \"alpha-mcp\"}\n";
    write_text(&machine.vscode_workspace(), text);
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains(".vscode"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.vscode_workspace()).expect("read"),
        text
    );
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// The bounds of today's client files apply to the new readers
/// (8109468138, "Bounds and fuzzing"), with today's codes: a file over
/// 64 MiB (`io_error`), more than 1,000 servers (`invalid_client_file`),
/// and a text over 64 KiB (`invalid_server`). Each stops the import, naming
/// the file or the server, and nothing changes.
#[rstest::rstest]
#[case::codex_size("codex", "size")]
#[case::codex_servers("codex", "servers")]
#[case::codex_text("codex", "text")]
#[case::vscode_size("vscode", "size")]
#[case::vscode_servers("vscode", "servers")]
#[case::vscode_text("vscode", "text")]
fn con_002_the_new_readers_keep_todays_bounds(#[case] client: &str, #[case] bound: &str) {
    const MAX_FILE: u64 = 64 * 1024 * 1024;
    let machine = Machine::new().with_claude_code();
    let long = "x".repeat(64 * 1024 + 1);
    let (path, named) = if client == "codex" {
        let servers = match bound {
            "servers" => (0..1001)
                .map(|i| format!("[mcp_servers.s{i}]\ncommand = \"s-mcp\"\n\n"))
                .collect::<String>(),
            "text" => format!("[mcp_servers.docs]\ncommand = \"{long}\"\n\n"),
            _ => "[mcp_servers.docs]\ncommand = \"docs-mcp\"\n\n".to_owned(),
        };
        write_text(
            &machine.codex_user(),
            &format!("{CODEX_BEFORE}{servers}{CODEX_AFTER}"),
        );
        (machine.codex_user(), "config.toml")
    } else {
        let servers: serde_json::Map<String, Value> = match bound {
            "servers" => (0..1001)
                .map(|i| {
                    (
                        format!("s{i}"),
                        json!({"type": "stdio", "command": "s-mcp"}),
                    )
                })
                .collect(),
            "text" => [("docs".to_owned(), json!({"type": "stdio", "command": long}))]
                .into_iter()
                .collect(),
            _ => [(
                "docs".to_owned(),
                json!({"type": "stdio", "command": "docs-mcp"}),
            )]
            .into_iter()
            .collect(),
        };
        write_json(&machine.vscode_workspace(), &json!({"servers": servers}));
        (machine.vscode_workspace(), ".vscode")
    };
    if bound == "size" {
        // Padded past the bound with NUL bytes (a sparse file where the
        // file system allows).
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(MAX_FILE + 1)
            .expect("grow the file");
    }
    let (code, named) = match bound {
        "size" => ("io_error", named),
        "servers" => ("invalid_client_file", named),
        _ => ("invalid_server", "docs"),
    };
    let length = std::fs::metadata(&path).expect("exists").len();
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, code);
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains(named), "{named} not named: {message}");
    assert!(!message.contains(&long), "the long text is printed");
    assert_eq!(std::fs::metadata(&path).expect("exists").len(), length);
    assert!(machine.backups(&path).is_empty());
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// Codex's own handling is not imported, silently: the six fields with no
/// test yet, and `environment_id = "local"`, accepted, since that is where
/// the server runs anyway (8111388586).
#[test]
fn con_002_codexs_other_own_fields_are_not_imported_silently() {
    const FIELDS: [&str; 7] = [
        "required",
        "startup_readiness",
        "startup_timeout_ms",
        "supports_parallel_tool_calls",
        "tool_input_schema_max_bytes",
        "omit_tools_from",
        "environment_id",
    ];
    let machine = Machine::new().with_codex_server(
        "plain",
        "command = \"plain-mcp\"\nrequired = true\nstartup_readiness = \"tools\"\nstartup_timeout_ms = 20000\nsupports_parallel_tool_calls = true\ntool_input_schema_max_bytes = 65536\nomit_tools_from = [\"review\"]\nenvironment_id = \"local\"\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let plain = &servers(&machine.callgate_toml())["plain"];
    assert_eq!(plain["command"], "plain-mcp");
    // Silently: the server has only silent fields, so no warning at all.
    assert_eq!(
        warnings_outside_first_lock(&document(&result)),
        Vec::<String>::new()
    );
    for field in FIELDS {
        assert!(plain.get(field).is_none(), "{plain}");
        assert!(!result.stderr.contains(field), "{field}: {}", result.stderr);
    }
}

/// An unset variable in `env_http_headers` stops the import, naming it.
#[test]
fn con_002_an_unset_variable_in_codexs_env_http_headers_stops_the_import() {
    let machine = Machine::new().with_codex_server(
        "figma",
        "url = \"https://mcp.figma.example/mcp\"\nenv_http_headers = { \"X-Api-Key\" = \"FIGMA_KEY\" }\n",
    );
    let before = std::fs::read(machine.codex_user()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("figma") && message.contains("FIGMA_KEY"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.codex_user()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Codex's `http_headers`, VS Code's literal `headers`, and a literal token
/// in `env`, in each new format, by today's rules: every header value is a
/// secret, `Authorization: Bearer` becomes `auth`, and an `env` value of
/// four characters or more is a secret. Each becomes a `secret:` reference
/// and is stored, and none is printed or written into callgate.toml.
#[test]
fn con_002_literal_headers_and_tokens_in_the_new_formats_become_secrets() {
    let machine = Machine::new();
    write_text(
        &machine.codex_user(),
        &format!(
            "{CODEX_BEFORE}[mcp_servers.figma]\nurl = \"https://mcp.figma.example/mcp\"\nhttp_headers = {{ \"Authorization\" = \"Bearer figd_CANARYcodex0123\", \"X-Team\" = \"team-CANARY-42\" }}\n\n[mcp_servers.docs]\ncommand = \"docs-mcp\"\n\n[mcp_servers.docs.env]\nDOCS_TOKEN = \"dt-CANARY-codex\"\n\n{CODEX_AFTER}"
        ),
    );
    write_json(
        &machine.vscode_workspace(),
        &json!({"servers": {
            "shop": {"type": "http", "url": "https://shop.example/mcp", "headers": {"X-Api-Key": "key-CANARY-vscode"}},
            "local": {"type": "stdio", "command": "local-mcp", "env": {"API_TOKEN": "tok-CANARY-vscode"}}
        }}),
    );
    write_json(
        &machine.claude_desktop(),
        &json!({"mcpServers": {"weather": {"command": "weather-mcp", "env": {"WEATHER_KEY": "wk-CANARY-desktop"}}}}),
    );
    const STORED: [(&str, &str); 6] = [
        ("figma-authorization", "figd_CANARYcodex0123"),
        ("figma-x-team", "team-CANARY-42"),
        ("docs-docs-token", "dt-CANARY-codex"),
        ("shop-x-api-key", "key-CANARY-vscode"),
        ("local-api-token", "tok-CANARY-vscode"),
        ("weather-weather-key", "wk-CANARY-desktop"),
    ];

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(servers["figma"]["auth"], "secret:figma-authorization");
    assert_eq!(servers["figma"]["headers"]["X-Team"], "secret:figma-x-team");
    assert_eq!(
        servers["docs"]["env"]["DOCS_TOKEN"],
        "secret:docs-docs-token"
    );
    assert_eq!(
        servers["shop"]["headers"]["X-Api-Key"],
        "secret:shop-x-api-key"
    );
    assert_eq!(
        servers["local"]["env"]["API_TOKEN"],
        "secret:local-api-token"
    );
    assert_eq!(
        servers["weather"]["env"]["WEATHER_KEY"],
        "secret:weather-weather-key"
    );
    let stored = mock_keychain(&machine);
    for (name, value) in STORED {
        assert_eq!(stored.get(name).map(String::as_str), Some(value), "{name}");
    }
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(!toml.contains("CANARY"), "{toml}");
    for run in [&dry, &result] {
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed:\n{}{}",
            run.stdout,
            run.stderr
        );
    }
}

/// Not read: VS Code's other profiles, Insiders and forks (8109468138),
/// and Codex's profile files, `$CODEX_HOME/<profile>.config.toml`, which
/// `codex --profile <profile>` lays over `config.toml` since 0.134.0 (its
/// "Advanced configuration" page, read on 27 Dec 2026). Their servers are
/// neither imported nor changed.
#[test]
fn con_002_other_vscode_profiles_and_builds_and_codex_profile_files_are_not_read() {
    let machine = Machine::new().with_vscode_workspace();
    let mut others: Vec<PathBuf> = [
        "Code/User/profiles/1a2b3c4d/mcp.json",
        "Code - Insiders/User/mcp.json",
        "VSCodium/User/mcp.json",
    ]
    .iter()
    .map(|rest| machine.config_dir().join(rest))
    .collect();
    for (i, path) in others.iter().enumerate() {
        write_json(
            path,
            &json!({"servers": {format!("other-{i}"): {"type": "stdio", "command": "other-mcp"}}}),
        );
    }
    let codex_profile = machine.home.path().join(".codex/review.config.toml");
    write_text(
        &codex_profile,
        "model = \"o3\"\n\n[mcp_servers.review-only]\ncommand = \"review-mcp\"\n",
    );
    others.push(codex_profile);
    let before: Vec<Vec<u8>> = others
        .iter()
        .map(|p| std::fs::read(p).expect("read"))
        .collect();

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert!(
        servers
            .keys()
            .all(|k| !k.starts_with("other-") && k != "review-only"),
        "{:?}",
        servers.keys().collect::<Vec<_>>()
    );
    for (path, bytes) in others.iter().zip(&before) {
        assert_eq!(
            &std::fs::read(path).expect("read"),
            bytes,
            "{}",
            path.display()
        );
        assert!(machine.backups(path).is_empty(), "{}", path.display());
    }
}

/// With `XDG_CONFIG_HOME` unset, Claude Desktop's file is under
/// `~/.config/Claude/` (8111388586). The harness always sets the variable,
/// so this test takes it out.
#[cfg(target_os = "linux")]
#[test]
fn con_002_claude_desktop_on_linux_without_xdg_config_home_is_under_dot_config() {
    let machine = Machine::new().with_claude_desktop();

    let result = crate::support::callgate_with_env_removed(
        machine.project.path(),
        machine.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        &["XDG_CONFIG_HOME"],
        &["init", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains("weather"), "{}", result.stdout);
    assert!(
        result.stdout.contains("claude_desktop_config.json"),
        "{}",
        result.stdout
    );
}

/// On Windows the app's directory is `%APPDATA%\Claude\` (its page). The
/// harness leaves `APPDATA` unset, which every other Claude Desktop test
/// covers through the roaming profile under the home directory; this one
/// sets it.
#[cfg(windows)]
#[test]
fn con_002_claude_desktop_on_windows_follows_appdata() {
    let machine = Machine::new();
    let appdata = machine.home.path().join("roaming-elsewhere");
    write_text(
        &appdata.join("Claude/claude_desktop_config.json"),
        &format!("{DESKTOP_BEFORE}{DESKTOP_SERVERS}{DESKTOP_AFTER}"),
    );
    let appdata_text = appdata.display().to_string();

    let result = machine.init_with_env(&[("APPDATA", &appdata_text)], &["--dry-run"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains("weather"), "{}", result.stdout);
}

/// "Every program known to read it" (8111388586), in `--json` too: each
/// server of `.mcp.json` is listed for Claude Code and VS Code.
#[test]
fn con_002_the_json_plan_lists_a_shared_files_servers_for_every_client_that_reads_it() {
    let machine = Machine::new().with_claude_code();

    let dry = machine.init(&["--dry-run", "--json"]);

    assert_eq!(dry.code, Some(0), "{}", dry.stderr);
    let plan = document(&dry);
    let mcp_json = machine.claude_project().canonicalize().expect("exists");
    let from_it: Vec<&Value> = plan["servers"]
        .as_array()
        .expect("a list")
        .iter()
        .filter(|s| machine.reported(s["file"].as_str().expect("a file")) == mcp_json)
        .collect();
    assert_eq!(from_it.len(), 2, "github and linear: {plan}");
    for server in from_it {
        let text = server.to_string();
        assert!(
            text.contains("claude-code") && text.contains("vscode"),
            "{server}"
        );
    }
}

/// On a real run as in the dry run, the line for `.mcp.json` names both
/// programs; with `--client vscode` alone it still says that Claude Code
/// reads the file being rewired.
#[rstest::rstest]
#[case::both_by_default(&[])]
#[case::vscode_alone(&["--client", "vscode"])]
fn con_002_rewiring_a_shared_file_names_every_program_that_reads_it(#[case] args: &[&str]) {
    let machine = Machine::new().with_claude_code();
    let mut dry_args = args.to_vec();
    dry_args.push("--dry-run");

    let dry = machine.init(&dry_args);
    let result = machine.init(args);

    for (run, verb) in [(&dry, "would change"), (&result, "rewired")] {
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        let line = run
            .stdout
            .lines()
            .find(|l| l.contains(verb) && l.contains(".mcp.json"))
            .unwrap_or_else(|| panic!("no `{verb}` line for .mcp.json:\n{}", run.stdout));
        assert!(
            line.contains("Claude Code") && line.contains("VS Code"),
            "{line}"
        );
    }
}

/// A user `settings.json` with no `mcp.servers` entry gives no warning: no
/// `mcp.servers` at all, or an empty one.
#[rstest::rstest]
#[case::no_servers(
    "// user settings\n{\n\t\"editor.fontSize\": 14,\n\t\"mcp\": {\"discovery\": {\"enabled\": false}},\n}\n"
)]
#[case::empty_servers(
    "// user settings\n{\n\t\"editor.fontSize\": 14,\n\t\"mcp\": {\"servers\": {}},\n}\n"
)]
fn con_002_a_settings_json_without_mcp_servers_gives_no_warning(#[case] settings: &str) {
    let machine = Machine::new().with_vscode_workspace();
    write_text(&machine.vscode_settings(), settings);

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings_outside_first_lock(&document(&result))
        .into_iter()
        .filter(|w| w.contains("settings.json"))
        .collect();
    assert!(named.is_empty(), "{named:?}");
    assert_eq!(
        std::fs::read_to_string(machine.vscode_settings()).expect("read"),
        settings
    );
}

/// A whole-value `${input:id}` under the `env` and `file` stores: `init`
/// stops with `secret_missing`, naming what to add by the server and the
/// key (`shop-api-key`, not `shop-shop-token`) and no value, and changes
/// nothing (8109468138, answer 2).
#[rstest::rstest]
#[case::env("env", "CALLGATE_SECRET_SHOP_API_KEY")]
#[case::file("file", "shop-api-key")]
fn con_002_a_whole_value_vscode_input_under_the_env_and_file_stores_stops_init(
    #[case] store: &str,
    #[case] named: &str,
) {
    let machine = Machine::new().with_vscode_server(
        "shop",
        json!({"type": "stdio", "command": "shop-mcp", "env": {"API_KEY": "${input:shop-token}"}}),
    );
    let before = machine.vscode_files();

    let result = machine.init(&["--secrets", store, "--json"]);

    let document = assert_failed_with(&result, "secret_missing");
    assert!(document.to_string().contains(named), "{document}");
    assert!(
        !document
            .to_string()
            .to_lowercase()
            .contains("shop-shop-token")
            && !document.to_string().contains("SHOP_SHOP_TOKEN"),
        "named by the input's id: {document}"
    );
    assert_eq!(machine.vscode_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// Under the `env` store, `init` goes on once the variable is there.
#[test]
fn con_002_a_whole_value_vscode_input_under_the_env_store_is_imported_once_it_is_set() {
    let machine = Machine::new().with_vscode_server(
        "shop",
        json!({"type": "stdio", "command": "shop-mcp", "env": {"API_KEY": "${input:shop-token}"}}),
    );
    let env = [
        ("CALLGATE_SECRET_SHOP_API_KEY", "key-CANARY-env-0123"),
        (
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "aW5pdC1qb3VybmFsLW1hYy1rZXktY29uLTAwMi0xNzk=",
        ),
        ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEYS[0].1),
        ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", APPROVAL_KEYS[1].1),
        ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", APPROVAL_KEYS[2].1),
    ];

    let result = machine.init_with_env(&env, &["--secrets", "env"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(toml.contains(r#"backend = "env""#), "{toml}");
    assert_eq!(
        servers(&machine.callgate_toml())["shop"]["env"]["API_KEY"],
        "secret:shop-api-key"
    );
    assert!(!toml.contains("CANARY"), "{toml}");
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
}

// --- #17: the architect's read of 6a03e6c2 (8112692341) --------------------------------

/// The bounds at the limit as well as over it: exactly 1,000 servers in one
/// of the new readers' files are imported (1,001 are not, above).
#[test]
fn con_002_a_vscode_file_with_exactly_a_thousand_servers_is_imported() {
    let machine = Machine::new();
    let entries: serde_json::Map<String, Value> = (0..1000)
        .map(|i| {
            (
                format!("s{i}"),
                json!({"type": "stdio", "command": "s-mcp"}),
            )
        })
        .collect();
    write_json(&machine.vscode_workspace(), &json!({"servers": entries}));

    let result = machine.init(&["--client", "vscode"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(servers(&machine.callgate_toml()).len(), 1000);
}

/// A second `init` finds callgate's own entry in Codex's TOML and VS Code's
/// JSONC, as it does in Claude Desktop's file: it imports nothing and
/// changes nothing.
#[rstest::rstest]
#[case::codex("codex")]
#[case::vscode("vscode")]
fn con_002_a_second_init_leaves_codex_and_vscode_as_they_are(#[case] client: &str) {
    let (machine, path) = if client == "codex" {
        let machine = Machine::new().with_codex();
        let path = machine.codex_user();
        (machine, path)
    } else {
        let machine = Machine::new().with_vscode_workspace();
        let path = machine.vscode_workspace();
        (machine, path)
    };
    let first = machine.init(&[]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    let after_first = std::fs::read(&path).expect("read");

    let second = machine.init(&["--config", "second.toml", "--json"]);

    assert_failed_with(&second, "nothing_to_import");
    assert_eq!(std::fs::read(&path).expect("read"), after_first);
    assert_eq!(machine.backups(&path).len(), 1);
    assert!(
        !machine.project.path().join("second.toml").exists(),
        "callgate's own entry was imported"
    );
}

/// Note 1 of 8112692341: in the Copilot file, a bare `$NAME` is a reference
/// only for names that start `COPILOT_MCP_`, as the fields page Copilot
/// CLI's page links gives it. It is expanded when `init` runs; any other
/// bare `$NAME` (a shell's `$HOME`) is kept as written.
#[test]
fn con_002_the_copilot_files_bare_copilot_mcp_variables_are_expanded_and_others_kept() {
    let machine = Machine::new();
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {"tracker": {
            "command": "tracker-mcp",
            "args": ["--cache", "$HOME/.cache/tracker"],
            "env": {"MODE": "$COPILOT_MCP_MODE"}
        }}}),
    );

    let result = machine.init_with_env(&[("COPILOT_MCP_MODE", "ro")], &["--client", "vscode"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let tracker = &servers(&machine.callgate_toml())["tracker"];
    assert_eq!(tracker["env"]["MODE"], "ro");
    assert_eq!(tracker["args"], json!(["--cache", "$HOME/.cache/tracker"]));
}

/// An unset bare `$COPILOT_MCP_…` stops the import, like `${…}`.
#[test]
fn con_002_an_unset_bare_copilot_mcp_variable_stops_the_import() {
    let machine = Machine::new();
    write_json(
        &machine.copilot(),
        &json!({"mcpServers": {"tracker": {
            "command": "tracker-mcp",
            "env": {"MODE": "$COPILOT_MCP_MODE"}
        }}}),
    );
    let before = std::fs::read(machine.copilot()).expect("read");

    let result = machine.init(&["--client", "vscode", "--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("tracker") && message.contains("COPILOT_MCP_MODE"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.copilot()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Note 1 of 8112692341: `.github/mcp.json` is named by Copilot CLI's page
/// only, not by VS Code's (its two MCP pages, dated 12/15/2026, list
/// `.vscode/mcp.json`, the profile's `mcp.json`, `.mcp.json` and the
/// Copilot file). So no client of `init` reads it: it is not imported and
/// not changed, and when it holds a server `init` warns, naming the file and
/// the count, on every run that chooses `vscode`, as for `settings.json`.
#[test]
fn con_002_a_github_mcp_json_is_warned_about_on_a_vscode_run_and_not_imported() {
    let machine = Machine::new().with_claude_code();
    let github = machine.project.path().join(".github/mcp.json");
    write_json(
        &github,
        &json!({"mcpServers": {
            "gh-a": {"command": "gh-a-mcp"},
            "gh-b": {"command": "gh-b-mcp"},
            "gh-c": {"command": "gh-c-mcp"}
        }}),
    );
    let before = std::fs::read(&github).expect("read");
    let about_it = |run: &Run| -> Vec<String> {
        warnings_outside_first_lock(&document(run))
            .into_iter()
            .filter(|w| w.contains(".github"))
            .collect()
    };

    let claude_code_only = machine.init(&["--client", "claude-code", "--dry-run", "--json"]);
    let vscode = machine.init(&["--client", "vscode", "--json"]);

    assert_eq!(
        claude_code_only.code,
        Some(0),
        "{}",
        claude_code_only.stderr
    );
    assert!(
        about_it(&claude_code_only).is_empty(),
        "vscode is not chosen"
    );
    assert_eq!(vscode.code, Some(0), "{}", vscode.stderr);
    let named = about_it(&vscode);
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(
        outside_paths(&named[0])
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n == "3"),
        "the count: {}",
        named[0]
    );
    let servers = servers(&machine.callgate_toml());
    assert!(
        ["gh-a", "gh-b", "gh-c"]
            .iter()
            .all(|k| !servers.contains_key(*k))
    );
    assert_eq!(std::fs::read(&github).expect("read"), before);
    assert!(machine.backups(&github).is_empty());
}

/// Note 2 of 8112692341: a Codex profile file (`<name>.config.toml` beside
/// `config.toml`, laid over it by `codex --profile <name>`) is not read and
/// not changed, but one that holds servers is warned about, naming the file
/// and the count; one that cannot be read is one warning, not a failure.
/// The old `[profiles.<name>]` tables, which Codex no longer reads, are
/// ignored without a word.
#[test]
fn con_002_codex_profile_files_with_servers_are_warned_about_and_not_read() {
    let machine = Machine::new();
    write_text(
        &machine.codex_user(),
        &format!(
            "{CODEX_BEFORE}{CODEX_SERVERS}[profiles.legacy]\nmodel = \"o3\"\n\n[profiles.legacy.mcp_servers.old-profile]\ncommand = \"old-mcp\"\n\n{CODEX_AFTER}"
        ),
    );
    let review = machine.home.path().join(".codex/review.config.toml");
    write_text(
        &review,
        "model = \"o3\"\n\n[mcp_servers.review-a]\ncommand = \"review-a-mcp\"\n\n[mcp_servers.review-b]\ncommand = \"review-b-mcp\"\n\n[mcp_servers.review-c]\ncommand = \"review-c-mcp\"\n",
    );
    let quiet = machine.home.path().join(".codex/fast.config.toml");
    write_text(&quiet, "model = \"o4-mini\"\n");
    let broken = machine.home.path().join(".codex/broken.config.toml");
    std::fs::create_dir_all(&broken).expect("a directory where the file is");
    let before: Vec<Vec<u8>> = [&review, &quiet]
        .iter()
        .map(|p| std::fs::read(p).expect("read"))
        .collect();

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["docs", "figma"]
    );
    let all = warnings_outside_first_lock(&document(&result));
    let about = |name: &str| -> Vec<&String> { all.iter().filter(|w| w.contains(name)).collect() };
    let review_named = about("review.config.toml");
    assert_eq!(review_named.len(), 1, "{all:?}");
    assert!(
        outside_paths(review_named[0])
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n == "3"),
        "the count: {}",
        review_named[0]
    );
    assert_eq!(about("broken.config.toml").len(), 1, "{all:?}");
    assert!(about("fast.config.toml").is_empty(), "no servers: {all:?}");
    assert!(
        about("legacy").is_empty()
            && about("old-profile").is_empty()
            && about("profiles").is_empty(),
        "the old profile tables are ignored without a word: {all:?}"
    );
    for (path, bytes) in [&review, &quiet].iter().zip(&before) {
        assert_eq!(
            &std::fs::read(path).expect("read"),
            bytes,
            "{}",
            path.display()
        );
        assert!(machine.backups(path).is_empty(), "{}", path.display());
    }
}

/// #588, criterion 3: a client's config file that holds serde_json's own key
/// for a number is refused at its place, and nothing is written: read, that
/// object would be a number, and the client's file would be written back
/// changed.
#[test]
fn dx_001_a_client_file_with_the_number_key_is_refused_unchanged() {
    for object in [
        r#"{"$serde_json::private::Number": "12"}"#,
        r#"{"a": 1, "$serde_json::private::Number": "12"}"#,
    ] {
        let machine = Machine::new().with_claude_code();
        let text = format!(
            "{{\"mcpServers\": {{\"db\": {{\"command\": \"db-mcp\"}}}},\n \"mine\": {object}}}\n"
        );
        std::fs::write(machine.claude_project(), text).expect("write");
        let before = machine.client_files();
        let run = machine.init(&[]);
        assert_ne!(run.code, Some(0), "{object}: {}", run.stdout);
        assert!(
            run.stderr.contains(".mcp.json") && run.stderr.contains("line 2"),
            "{object}: no place: {}",
            run.stderr
        );
        assert_eq!(machine.client_files(), before, "{object}");
        assert!(!machine.callgate_toml().exists(), "{object}");
    }
}

/// 8151063400 on #17: the first lock's warning has a row of its own, since
/// the tests that count warnings leave it out. Two imported servers that
/// cannot start: `warnings` holds exactly one first-lock entry for each,
/// naming it and the three commands that pin its tools once it starts.
#[test]
fn con_002_the_first_lock_warns_once_for_each_imported_server_that_cannot_list_its_tools() {
    let machine = Machine::new();
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {
            "alpha": {"command": "callgate-test-no-such-alpha"},
            "beta": {"command": "callgate-test-no-such-beta"}
        }}),
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let first_lock: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| is_first_lock_warning(w))
        .collect();
    assert_eq!(first_lock.len(), 2, "{first_lock:?}");
    for name in ["alpha", "beta"] {
        let about: Vec<&String> = first_lock
            .iter()
            .filter(|w| w.contains(&format!("`{name}`")))
            .collect();
        assert_eq!(about.len(), 1, "{name}: {first_lock:?}");
        for command in [
            "callgate tools list",
            "callgate tools diff",
            "callgate tools accept",
        ] {
            assert!(
                about[0].contains(command),
                "{name}, {command}: {}",
                about[0]
            );
        }
    }
}

// --- goose (#17, Phase 3, the second pull request) -------------------------------------
//
// goose's documentation, from its repository (the old site now answers
// 404): `documentation/docs/guides/config-files.md` and
// `documentation/docs/getting-started/using-extensions.md` in
// aaif-goose/goose, read on 27 Dec 2026; the newest release then was
// v1.64.0 (17 Dec 2026). The file is `~/.config/goose/config.yaml` on macOS
// and Linux, `%APPDATA%\Block\goose\config\config.yaml` on Windows.
// Extensions sit under the top-level `extensions` key, keyed by an id, each
// with `type` (`builtin`, `platform`, `stdio`, `streamable_http`; "SSE is
// not supported"), `name`, `enabled`, and `cmd`, `args`, `envs`, `env_keys`
// (stdio) or `uri`, `headers` (HTTP). Rulings on #17: 8109468138,
// 8111388586 and 8112692341.
//
// From goose's source on the same day (`crates/goose/src/config/`, and
// `crates/oi-kit-agent/src/extension.rs` for the extension types):
// - goose writes the whole file with `serde_yaml` 0.9 (`base.rs`), whose
//   writer puts a list's `- ` lines at its key's own indentation
//   (`args:\n- a`; serde-yaml's `tests/test_serde.rs`, `test_value`) and a
//   mapping's lines two spaces deeper, and writes an empty list or mapping
//   in flow style (`[]`, `{}`). The page writes `args` and `envs` in flow
//   style, and its OAuth example a block list two spaces deeper than its key
//   (`scopes`). The fixtures have all three.
// - An entry is `ExtensionEntry { enabled: bool, #[serde(flatten)] config }`;
//   a `stdio` entry needs `type`, `enabled`, `cmd` and `args` (no default);
//   `name` is filled from the key when it is missing, and when goose writes
//   an entry back its key is `name_to_key(name)` (lowercase, spaces taken
//   out, other characters but `_` and `-` made `_`).
// - The directory is etcetera's `choose_app_strategy` (`paths.rs`): the XDG
//   rules on every system but Windows, so `$XDG_CONFIG_HOME/goose` when it is
//   set and `~/.config/goose` when not. goose's file of secrets, when it
//   keeps them outside the keyring, is `secrets.yaml` in the same
//   directory. `GOOSE_PATH_ROOT`, when it is an absolute path, moves the
//   directory to `$GOOSE_PATH_ROOT/config`; an empty or relative one is
//   ignored (`validated_path_root`).
// - goose reads three layers, in order, and writes only the last: the system
//   file (`/etc/goose/config.yaml` on every Unix-like system,
//   `%PROGRAMDATA%\goose\config.yaml` on Windows), the files in
//   `GOOSE_ADDITIONAL_CONFIG_FILES` (split as a path list), and the user
//   file (`base.rs`). `extensions` are merged by id, and within an id field
//   by field, the later layer winning (`merge_nested_entries`).
// - In a `streamable_http` entry, `$NAME` and `${NAME}` in `uri`, a header
//   or `client_id` take the value of an `envs` entry or of an `env_keys`
//   entry; any other is left as written, never read from the environment.
//   A `stdio` entry's `cmd` and `args` are never substituted, only its
//   `cwd` (`substitute_env_vars` and the `unknown_left_alone` test in
//   `oi-kit-agent/src/extension.rs`).

/// A YAML text as JSON (one document).
fn yaml_json(text: &str) -> Value {
    use saphyr::{LoadableYamlNode, ScalarOwned, YamlOwned};
    fn value(node: &YamlOwned) -> Value {
        match node {
            YamlOwned::Value(ScalarOwned::Null) => Value::Null,
            YamlOwned::Value(ScalarOwned::Boolean(b)) => json!(b),
            YamlOwned::Value(ScalarOwned::Integer(i)) => json!(i),
            YamlOwned::Value(ScalarOwned::FloatingPoint(f)) => json!(f.0),
            YamlOwned::Value(ScalarOwned::String(s)) | YamlOwned::Representation(s, _, _) => {
                json!(s)
            }
            YamlOwned::Sequence(items) => Value::Array(items.iter().map(value).collect()),
            YamlOwned::Mapping(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| match value(k) {
                        Value::String(key) => (key, value(v)),
                        other => (other.to_string(), value(v)),
                    })
                    .collect(),
            ),
            YamlOwned::Tagged(_, inner) => value(inner),
            other => panic!("not a plain YAML value: {other:?}"),
        }
    }
    let documents =
        YamlOwned::load_from_str(text).unwrap_or_else(|e| panic!("not YAML ({e}):\n{text}"));
    assert_eq!(documents.len(), 1, "{text}");
    value(&documents[0])
}

impl Machine {
    /// `~/.config/goose/config.yaml` on macOS and Linux;
    /// `%APPDATA%\Block\goose\config\config.yaml` on Windows, where the
    /// harness leaves `APPDATA` unset, so the roaming profile under the
    /// home directory.
    fn goose(&self) -> PathBuf {
        if cfg!(windows) {
            self.home
                .path()
                .join("AppData/Roaming/Block/goose/config/config.yaml")
        } else {
            self.home.path().join(".config/goose/config.yaml")
        }
    }

    /// goose's file of secrets, beside its config file on every system.
    fn goose_secrets(&self) -> PathBuf {
        self.goose().with_file_name("secrets.yaml")
    }

    /// goose's file: [`GOOSE_BEFORE`], `entries` under `extensions`, and
    /// [`GOOSE_AFTER`].
    fn with_goose(self, entries: &str) -> Machine {
        write_text(
            &self.goose(),
            &format!("{GOOSE_BEFORE}{entries}{GOOSE_AFTER}"),
        );
        self
    }
}

const GOOSE_BEFORE: &str = "# goose's settings, edited by hand.\nGOOSE_PROVIDER: anthropic   # the provider\nGOOSE_MODEL: claude-sonnet\nextensions:\n";

/// goose's own extension, as the page shows it: it stays, and is not
/// listed.
const GOOSE_BUILTIN: &str = "  developer:\n    bundled: true\n    enabled: true\n    name: developer\n    timeout: 300\n    type: builtin\n";

/// A stdio and a Streamable HTTP extension, as the page shows them; the
/// stdio one's id (`github`) is not its `name` (`GitHub`).
const GOOSE_SERVERS: &str = "  github:\n    # the GitHub server: this comment goes with its entry\n    name: GitHub\n    cmd: npx\n    args: [\"-y\", \"@modelcontextprotocol/server-github\"]\n    enabled: true\n    envs: { \"LANG\": \"C\" }\n    env_keys: []\n    type: stdio\n    timeout: 300\n  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp\"\n    headers: {}\n    env_keys: []\n    envs: {}\n    enabled: true\n";

const GOOSE_AFTER: &str = "GOOSE_MODE: smart_approve   # kept\n";

/// The `extensions` part of a rewired goose file, the text before and
/// after it intact.
fn goose_extensions_part(text: &str) -> &str {
    text.strip_prefix(GOOSE_BEFORE)
        .and_then(|rest| rest.strip_suffix(GOOSE_AFTER))
        .unwrap_or_else(|| panic!("the text around `extensions` changed:\n{text}"))
}

/// A rewired goose file, `text`: the text around `extensions` is intact;
/// what is left of `extensions` once each of `kept` (entries that stay,
/// byte for byte) is taken out is `init`'s own entry and nothing else; and
/// the whole file, parsed, has under `extensions` the kept entries, each
/// reading as before, and `callgate`, so that an entry written under a kept
/// entry's indentation fails (8112692341).
fn assert_goose_entry_alone(text: &str, kept: &[&str], config: &Path) {
    // A YAML reader may fold a repeated key into one (8114147416).
    let keyed = text
        .lines()
        .filter(|line| ["callgate:", "'callgate':", "\"callgate\":"].contains(&line.trim()))
        .count();
    assert_eq!(keyed, 1, "`callgate` is not an entry's key once:\n{text}");
    let part = goose_extensions_part(text);
    let mut rest = part.to_owned();
    for entry in kept {
        assert_eq!(
            rest.matches(entry).count(),
            1,
            "not kept as it was:\n{entry}\nin:\n{part}"
        );
        rest = rest.replacen(entry, "", 1);
    }
    let left = yaml_json(&format!("extensions:\n{rest}"));
    let left = left["extensions"].as_object().expect("a mapping");
    assert_eq!(left.keys().collect::<Vec<_>>(), ["callgate"], "{rest}");

    let whole = yaml_json(text);
    let extensions = whole["extensions"].as_object().expect("a mapping");
    let mut expected: BTreeMap<String, Value> = kept
        .iter()
        .flat_map(|entry| {
            yaml_json(&format!("extensions:\n{entry}"))["extensions"]
                .as_object()
                .expect("a mapping")
                .clone()
        })
        .collect();
    expected.insert("callgate".to_owned(), left["callgate"].clone());
    let found: BTreeMap<String, Value> = extensions
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(found, expected, "the whole file:\n{text}");

    let entry = &left["callgate"];
    // A `stdio` entry needs `type`, `enabled`, `cmd` and `args`; a `name`, if
    // written, is one whose key by goose's `name_to_key` is `callgate`, so
    // that goose writes the entry back under the same key.
    assert_eq!(entry["type"], "stdio", "{entry}");
    assert_eq!(entry["enabled"], true, "{entry}");
    if let Some(name) = entry.get("name") {
        let key: String = name
            .as_str()
            .unwrap_or_else(|| panic!("`name` is not text: {entry}"))
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_lowercase();
        assert_eq!(key, "callgate", "{entry}");
    }
    let command = PathBuf::from(entry["cmd"].as_str().expect("a cmd"));
    assert_eq!(
        command.canonicalize().expect("the command exists"),
        PathBuf::from(env!("CARGO_BIN_EXE_callgate"))
            .canonicalize()
            .expect("callgate exists"),
        "{entry}"
    );
    let config = config.canonicalize().expect("the config exists");
    assert_eq!(
        entry["args"],
        json!(["serve", "--stdio", "--config", config.display().to_string()]),
        "{entry}"
    );
}

#[test]
fn con_002_imports_goose_servers_into_a_valid_callgate_toml() {
    let machine = Machine::new()
        .with_claude_code()
        .with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));

    let result = machine.init(&["--client", "goose", "--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    // The id is the server's name; `name` is a display name. goose's own
    // `builtin` is not imported.
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["github", "remote-tools"]
    );
    assert_eq!(servers["github"]["command"], "npx");
    assert_eq!(
        servers["github"]["args"],
        json!(["-y", "@modelcontextprotocol/server-github"])
    );
    assert_eq!(servers["github"]["env"]["LANG"], "C");
    assert_eq!(servers["remote-tools"]["url"], "https://example.com/mcp");
    let document = document(&result);
    let skipped = document["skipped"].as_array().cloned().unwrap_or_default();
    assert!(
        skipped.is_empty(),
        "goose's own entry is listed: {document}"
    );
    let named: Vec<String> = warnings(&document)
        .into_iter()
        .filter(|w| w.contains("timeout") || w.contains("developer"))
        .collect();
    assert!(named.is_empty(), "{named:?}");
    assert_valid(
        &callgate(machine.project.path(), &["check", "callgate.toml"]),
        "callgate.toml",
    );
}

/// Everything outside the imported entries keeps its bytes: the settings
/// around `extensions` with their comments, and goose's own entry; a
/// comment inside a removed entry goes with it.
#[test]
fn con_002_rewiring_goose_keeps_everything_outside_its_servers_byte_for_byte() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[GOOSE_BUILTIN], &machine.callgate_toml());
    assert!(!text.contains("this comment goes with its entry"), "{text}");
    let whole = yaml_json(&text);
    assert_eq!(whole["GOOSE_MODEL"], "claude-sonnet");
    assert_eq!(whole["GOOSE_MODE"], "smart_approve");
}

#[test]
fn con_002_gooses_file_gets_a_byte_identical_backup_and_undo_restores_it() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let before = std::fs::read(machine.goose()).expect("read");
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let backups = machine.backups(&machine.goose());
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(std::fs::read(&backups[0]).expect("read"), before);

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(undone.stdout.contains("config.yaml"), "{}", undone.stdout);
    assert!(machine.backups(&machine.goose()).is_empty());
}

/// `--undo` puts goose's servers back and keeps what changed outside them
/// since `init` (answer 5 of 8109468138).
#[test]
fn con_002_undo_keeps_what_changed_in_gooses_file_outside_its_servers() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    std::fs::write(
        machine.goose(),
        rewired.replacen("claude-sonnet", "claude-opus", 1),
    )
    .expect("goose changes a setting");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        format!(
            "{}{GOOSE_BUILTIN}{GOOSE_SERVERS}{GOOSE_AFTER}",
            GOOSE_BEFORE.replacen("claude-sonnet", "claude-opus", 1)
        )
    );
}

/// The `callgate` entry's key renamed, or one of its values changed with
/// the key left (8114147416).
#[rstest::rstest]
#[case::its_key("  callgate:", "  mine:")]
#[case::a_value_in_it("--stdio", "--stdout")]
fn con_002_undo_refuses_when_gooses_servers_changed_since_init(
    #[case] from: &str,
    #[case] to: &str,
) {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    assert_eq!(rewired.matches(from).count(), 1, "{rewired}");
    let edited = rewired.replacen(from, to, 1);
    std::fs::write(machine.goose(), &edited).expect("the user edits the servers");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let backups = machine.backups(&machine.goose());
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(document.to_string().contains(&name), "{document}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        edited
    );
}

/// A disabled extension stays, still disabled, and is listed as skipped;
/// goose's `platform` entry stays too and is not listed (answer 3 of
/// 8109468138).
#[test]
fn con_002_a_disabled_goose_server_stays_and_is_skipped_and_platform_entries_stay_unlisted() {
    const PLATFORM: &str = "  computercontroller:\n    type: platform\n    name: computercontroller\n    display_name: Computer Controller\n    enabled: true\n    bundled: true\n";
    const PAUSED: &str = "  paused:\n    type: stdio\n    name: paused\n    cmd: paused-mcp\n    args: []\n    enabled: false\n";
    let original = format!("{GOOSE_BEFORE}{PLATFORM}{GOOSE_SERVERS}{PAUSED}{GOOSE_AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert!(!servers.contains_key("paused") && !servers.contains_key("computercontroller"));
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[PLATFORM, PAUSED], &machine.callgate_toml());
    let document = document(&result);
    let skipped = document["skipped"].as_array().expect("skipped");
    assert_eq!(skipped.len(), 1, "{document}");
    assert_eq!(skipped[0]["name"], "paused");
    assert_eq!(skipped[0]["client"], "goose");
    assert_eq!(
        machine.reported(skipped[0]["file"].as_str().expect("a file")),
        machine.goose().canonicalize().expect("exists")
    );
    let reason = skipped[0]["reason"].as_str().expect("a reason");
    assert!(!reason.is_empty(), "{document}");
    // The dry run's line for it says it is skipped, and why.
    let line = dry
        .stdout
        .lines()
        .find(|l| l.contains("paused"))
        .unwrap_or_else(|| panic!("the paused server is not listed:\n{}", dry.stdout));
    assert!(
        line.to_lowercase().contains("skip") && line.contains(reason),
        "{line}"
    );

    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// `env_keys` name values goose keeps in its own keyring: each becomes a
/// secret `init` cannot fill, and `init` stops with `secret_missing` until
/// the store holds it. It never reads goose's keyring or secrets file
/// (answer 2 of 8109468138).
#[test]
fn con_002_gooses_env_keys_are_secrets_to_add_and_its_own_secrets_are_never_read() {
    let machine = Machine::new().with_goose(
        "  github:\n    type: stdio\n    name: GitHub\n    cmd: github-mcp-server\n    args: [stdio]\n    enabled: true\n    env_keys: [GITHUB_PERSONAL_ACCESS_TOKEN]\n    envs: {}\n",
    );
    write_text(
        &machine.goose_secrets(),
        "GITHUB_PERSONAL_ACCESS_TOKEN: ghp_CANARYgoose0123456789\n",
    );
    let before = std::fs::read(machine.goose()).expect("read");

    let stopped = machine.init(&["--json"]);

    let document = assert_failed_with(&stopped, "secret_missing");
    assert!(
        document
            .to_string()
            .contains("callgate secrets set github-github-personal-access-token"),
        "{document}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());

    let set = crate::support::callgate_with_stdin(
        machine.project.path(),
        machine.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        &["secrets", "set", "github-github-personal-access-token"],
        "ghp-set-by-the-user-0123\n",
    );
    assert_eq!(set.code, Some(0), "{}", set.stderr);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["github"]["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"],
        "secret:github-github-personal-access-token"
    );
    assert_eq!(
        mock_keychain(&machine)
            .get("github-github-personal-access-token")
            .map(String::as_str),
        Some("ghp-set-by-the-user-0123"),
        "goose's secrets file was read"
    );
    for run in [&stopped, &result] {
        assert!(!run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"));
    }
}

/// goose no longer runs `sse`: such an entry is neither imported nor
/// rewired, and is named in `warnings` with the page's advice (8111388586).
#[test]
fn con_002_a_goose_sse_entry_stays_and_is_named_in_warnings() {
    const LEGACY: &str = "  old-sse:\n    type: sse\n    name: old-sse\n    uri: \"https://old.example/sse\"\n    enabled: true\n";
    let machine = Machine::new().with_goose(&format!("{GOOSE_SERVERS}{LEGACY}"));

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(!servers(&machine.callgate_toml()).contains_key("old-sse"));
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[LEGACY], &machine.callgate_toml());
    let named: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| w.contains("old-sse"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].contains("streamable_http"), "{}", named[0]);
}

/// goose's OAuth fields: callgate.toml holds no OAuth client for a server,
/// so the import stops naming the field (8111388586).
#[rstest::rstest]
#[case::client_id("client_id", "    client_id: guarded-client\n")]
#[case::client_secret_key("client_secret_key", "    client_secret_key: GUARDED_SECRET\n")]
#[case::scopes("scopes", "    scopes: [read]\n")]
fn con_002_a_goose_oauth_field_stops_the_import(#[case] field: &str, #[case] line: &str) {
    let machine = Machine::new().with_goose(&format!(
        "  guarded:\n    type: streamable_http\n    name: guarded\n    uri: \"https://guarded.example/mcp\"\n    enabled: true\n{line}"
    ));
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("guarded") && message.contains(field),
        "server or {field} not named: {message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// `available_tools` limits which tools the model gets: not imported, and
/// named in `warnings` with the server (8111388586).
#[test]
fn con_002_gooses_available_tools_is_not_imported_and_is_named_in_warnings() {
    let machine = Machine::new().with_goose(
        "  limited:\n    type: stdio\n    name: limited\n    cmd: limited-mcp\n    args: []\n    enabled: true\n    available_tools: [search]\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let limited = &servers(&machine.callgate_toml())["limited"];
    assert_eq!(limited["command"], "limited-mcp");
    assert!(limited.get("available_tools").is_none(), "{limited}");
    let named: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| w.contains("limited") && w.contains("available_tools"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
}

/// goose's own handling (`timeout`, `description`, `display_name`,
/// `bundled`) is not imported, silently.
#[test]
fn con_002_gooses_own_fields_are_not_imported_silently() {
    let machine = Machine::new().with_goose(
        "  plain:\n    type: stdio\n    name: plain\n    display_name: Plain Tools\n    description: plain tools\n    cmd: plain-mcp\n    args: []\n    enabled: true\n    bundled: false\n    timeout: 120\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let plain = &servers(&machine.callgate_toml())["plain"];
    assert_eq!(plain["command"], "plain-mcp");
    // Silently: the server has only silent fields, so no warning but the
    // first lock's, which says its command did not start.
    assert_eq!(
        warnings_outside_first_lock(&document(&result)),
        Vec::<String>::new()
    );
    for field in ["timeout", "description", "display_name", "bundled"] {
        assert!(plain.get(field).is_none(), "{plain}");
        assert!(!result.stderr.contains(field), "{field}: {}", result.stderr);
    }
}

/// A shape the splice cannot prove safe is refused with
/// `invalid_client_file`, naming the file, and nothing changes: flow style
/// for `extensions` itself or for an entry under it, an anchor, alias or
/// tag in or on it or inside an entry, more than one document (answer 1 of
/// 8109468138), and a flow value over several lines with a line not
/// indented deeper than its entry's key (8112692341).
#[rstest::rstest]
#[case::flow_entry(
    "extensions:\n  github: {type: stdio, name: GitHub, cmd: npx, args: [], enabled: true}\n"
)]
#[case::anchor_in_an_entry(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n    envs: &env {LANG: C}\n"
)]
#[case::tag_in_an_entry(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: !!str npx\n    args: []\n    enabled: true\n"
)]
#[case::flow_value_back_at_its_entrys_key(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: [\"-y\",\n  \"@modelcontextprotocol/server-github\"]\n    enabled: true\n"
)]
#[case::flow_value_at_the_margin(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: [\"-y\",\n\"@modelcontextprotocol/server-github\"]\n    enabled: true\n"
)]
#[case::flow_extensions(
    "extensions: {github: {type: stdio, name: GitHub, cmd: npx, args: [], enabled: true}}\n"
)]
#[case::anchor_on_extensions(
    "extensions: &all\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n"
)]
#[case::alias_in_an_entry(
    "common: &common\n  LANG: C\nextensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n    envs: *common\n"
)]
#[case::tag_on_extensions(
    "extensions: !!map\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n"
)]
#[case::two_documents(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n---\nGOOSE_MODE: auto\n"
)]
fn con_002_a_goose_file_the_splice_cannot_prove_safe_is_refused(#[case] text: &str) {
    let machine = Machine::new();
    write_text(&machine.goose(), text);

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        text
    );
    assert!(!machine.callgate_toml().exists());
}

#[test]
fn con_002_nothing_to_import_lists_gooses_file() {
    let machine = Machine::new();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "nothing_to_import");
    let message = document["error"]["message"].as_str().expect("a message");
    // The path for this system (on Windows, under `Block\goose\config`).
    let goose = machine.goose().display().to_string().replace('\\', "/");
    assert!(
        message.replace('\\', "/").contains(&goose),
        "{goose} not among those looked at: {message}"
    );
}

// --- goose: the architect's read of 97911be6 (8112692341) ------------------------------

/// goose's file with `text` under `extensions`, around a kept entry, as
/// [`Machine::with_goose`] writes it.
fn goose_file(entries: &str) -> String {
    format!("{GOOSE_BEFORE}{entries}{GOOSE_AFTER}")
}

/// `text` with `\` as `/`, so that a path compares the same on Windows.
fn slashes(text: &str) -> String {
    text.replace('\\', "/")
}

/// Block style inside an entry: `args` as a block list, `envs` and
/// `headers` as block mappings. goose's own writer (`serde_yaml`) puts a
/// list's `- ` lines at its key's indentation; the page's OAuth example puts
/// them two spaces deeper. Each entry's last value is a block, and a kept
/// entry follows the first, so that where an entry ends matters. The values
/// are imported, each entry is removed whole, and `--undo` gives the
/// original back.
#[rstest::rstest]
#[case::as_goose_writes_it("    args:\n    - -y\n    - '@modelcontextprotocol/server-github'\n")]
#[case::two_spaces_deeper("    args:\n      - -y\n      - '@modelcontextprotocol/server-github'\n")]
fn con_002_goose_entries_in_block_style_are_imported_and_removed_whole(#[case] args: &str) {
    let github = format!(
        "  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    enabled: true\n    envs:\n      LANG: C\n{args}"
    );
    const REMOTE: &str = "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: https://example.com/mcp\n    enabled: true\n    headers:\n      X-Team: team-CANARY-block\n";
    let original = goose_file(&format!("{github}{GOOSE_BUILTIN}{REMOTE}"));
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["github", "remote-tools"]
    );
    assert_eq!(
        servers["github"]["args"],
        json!(["-y", "@modelcontextprotocol/server-github"])
    );
    assert_eq!(servers["github"]["env"]["LANG"], "C");
    assert_eq!(
        servers["remote-tools"]["headers"]["X-Team"],
        "secret:remote-tools-x-team"
    );
    assert_eq!(
        mock_keychain(&machine)
            .get("remote-tools-x-team")
            .map(String::as_str),
        Some("team-CANARY-block")
    );
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    for said in [&result.stdout, &result.stderr, &toml] {
        assert!(
            !said.contains("CANARY"),
            "the header's value is shown: {said}"
        );
    }
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[GOOSE_BUILTIN], &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// A flow value over several lines, each indented deeper than its entry's
/// key, is allowed (8112692341): imported, and the entry removed whole.
#[test]
fn con_002_a_goose_flow_value_over_several_lines_under_its_entry_is_imported() {
    const GITHUB: &str = "  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: [\"-y\",\n      \"@modelcontextprotocol/server-github\"]\n    enabled: true\n";
    let original = goose_file(&format!("{GITHUB}{GOOSE_BUILTIN}"));
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["github"]["args"],
        json!(["-y", "@modelcontextprotocol/server-github"])
    );
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[GOOSE_BUILTIN], &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// A literal token in `envs` and the values of a non-empty `headers` become
/// secrets by today's rules: an `envs` value of four characters or more,
/// every header value, `Authorization: Bearer` as `auth`. Each is stored,
/// and none is printed or written into callgate.toml.
#[test]
fn con_002_literal_values_in_goose_envs_and_headers_become_secrets() {
    let machine = Machine::new().with_goose(
        "  github:\n    type: stdio\n    name: GitHub\n    cmd: github-mcp-server\n    args: [stdio]\n    enabled: true\n    envs: {GITHUB_PERSONAL_ACCESS_TOKEN: ghp-CANARY-goose-0123, LANG: C}\n  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp\"\n    headers: {Authorization: \"Bearer rt-CANARY-goose-0123\", X-Team: team-CANARY-goose}\n    enabled: true\n",
    );
    const STORED: [(&str, &str); 3] = [
        (
            "github-github-personal-access-token",
            "ghp-CANARY-goose-0123",
        ),
        ("remote-tools-authorization", "rt-CANARY-goose-0123"),
        ("remote-tools-x-team", "team-CANARY-goose"),
    ];

    let dry = machine.init(&["--dry-run"]);
    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers["github"]["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"],
        "secret:github-github-personal-access-token"
    );
    assert_eq!(servers["github"]["env"]["LANG"], "C");
    assert_eq!(
        servers["remote-tools"]["auth"],
        "secret:remote-tools-authorization"
    );
    assert_eq!(
        servers["remote-tools"]["headers"]["X-Team"],
        "secret:remote-tools-x-team"
    );
    let stored = mock_keychain(&machine);
    for (name, value) in STORED {
        assert_eq!(stored.get(name).map(String::as_str), Some(value), "{name}");
    }
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(!toml.contains("CANARY"), "{toml}");
    for run in [&dry, &result] {
        assert!(
            !run.stdout.contains("CANARY") && !run.stderr.contains("CANARY"),
            "a value was printed:\n{}{}",
            run.stdout,
            run.stderr
        );
    }
}

/// `env_keys` under the `env` and `file` stores: `init` stops with
/// `secret_missing`, naming what to add by the server and the key, and no
/// value, and changes nothing; goose's file of secrets is never read
/// (answer 2 of 8109468138).
#[rstest::rstest]
#[case::env("env", "CALLGATE_SECRET_GITHUB_GITHUB_PERSONAL_ACCESS_TOKEN")]
#[case::file("file", "github-github-personal-access-token")]
fn con_002_gooses_env_keys_under_the_env_and_file_stores_stop_init(
    #[case] store: &str,
    #[case] named: &str,
) {
    let machine = Machine::new().with_goose(
        "  github:\n    type: stdio\n    name: GitHub\n    cmd: github-mcp-server\n    args: [stdio]\n    enabled: true\n    env_keys: [GITHUB_PERSONAL_ACCESS_TOKEN]\n    envs: {}\n",
    );
    write_text(
        &machine.goose_secrets(),
        "GITHUB_PERSONAL_ACCESS_TOKEN: ghp_CANARYgoose0123456789\n",
    );
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--secrets", store, "--json"]);

    let document = assert_failed_with(&result, "secret_missing");
    assert!(document.to_string().contains(named), "{document}");
    assert!(
        !result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"),
        "goose's secrets were read"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// `extensions` that is null or absent holds no servers (ruling 1 of
/// 8111972963, for every client), nor does `{}`, as goose writes an empty
/// mapping (8114147416): with no other client, `nothing_to_import`, naming
/// goose's file among those looked at (so it was read, not passed over),
/// and the file is not changed.
#[rstest::rstest]
#[case::empty("GOOSE_MODEL: claude-sonnet\nextensions:\nGOOSE_MODE: auto\n")]
#[case::null("GOOSE_MODEL: claude-sonnet\nextensions: ~\n")]
#[case::absent("GOOSE_MODEL: claude-sonnet\n")]
#[case::an_empty_mapping("GOOSE_MODEL: claude-sonnet\nextensions: {}\nGOOSE_MODE: auto\n")]
fn con_002_a_goose_extensions_key_that_is_null_or_absent_holds_no_servers(#[case] text: &str) {
    let machine = Machine::new();
    write_text(&machine.goose(), text);

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "nothing_to_import");
    let message = document["error"]["message"].as_str().expect("a message");
    let goose = slashes(&machine.goose().display().to_string());
    assert!(
        slashes(message).contains(&goose),
        "{goose} not among those looked at: {message}"
    );
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        text
    );
    assert!(machine.backups(&machine.goose()).is_empty());
}

/// `extensions` that is not a mapping, and a file that is not YAML, are
/// `invalid_client_file`, naming the file, and nothing changes (ruling 1 of
/// 8111972963).
#[rstest::rstest]
#[case::a_list("extensions:\n- github\n")]
#[case::text("extensions: github\n")]
#[case::not_yaml("extensions:\n  github: [unclosed\n    type: stdio\n")]
#[case::not_yaml_outside_extensions(
    "GOOSE_MODEL: [unclosed\nextensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n"
)]
fn con_002_a_goose_file_whose_extensions_are_not_a_mapping_or_not_yaml_is_invalid(
    #[case] text: &str,
) {
    let machine = Machine::new().with_claude_code();
    write_text(&machine.goose(), text);
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        text
    );
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// Today's bounds, with today's codes, for goose's file too: a file over
/// 64 MiB (`io_error`), more than 1,000 servers (`invalid_client_file`), a
/// text over 64 KiB (`invalid_server`).
#[rstest::rstest]
#[case::size("size")]
#[case::servers("servers")]
#[case::text("text")]
fn con_002_gooses_file_keeps_todays_bounds(#[case] bound: &str) {
    const MAX_FILE: u64 = 64 * 1024 * 1024;
    let long = "x".repeat(64 * 1024 + 1);
    let entry = |id: &str, cmd: &str| {
        format!(
            "  {id}:\n    type: stdio\n    name: {id}\n    cmd: {cmd}\n    args: []\n    enabled: true\n"
        )
    };
    let entries = match bound {
        "servers" => (0..1001)
            .map(|i| entry(&format!("s{i}"), "s-mcp"))
            .collect(),
        "text" => entry("docs", &long),
        _ => entry("docs", "docs-mcp"),
    };
    let machine = Machine::new().with_claude_code().with_goose(&entries);
    if bound == "size" {
        std::fs::OpenOptions::new()
            .write(true)
            .open(machine.goose())
            .expect("open")
            .set_len(MAX_FILE + 1)
            .expect("grow the file");
    }
    let (code, named) = match bound {
        "size" => ("io_error", "config.yaml"),
        "servers" => ("invalid_client_file", "config.yaml"),
        _ => ("invalid_server", "docs"),
    };
    let length = std::fs::metadata(machine.goose()).expect("exists").len();
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, code);
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains(named), "{named} not named: {message}");
    assert!(!message.contains(&long), "the long text is printed");
    assert_eq!(
        std::fs::metadata(machine.goose()).expect("exists").len(),
        length
    );
    assert!(machine.backups(&machine.goose()).is_empty());
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// A comment outside the entries stays, as 8112692341 defines an entry (its
/// lines from its key through the last line of its last value): directly
/// above the next entry's key, between two entries with blank lines around
/// it, or after the last entry's value. It is kept once when both entries
/// go, and `--undo` gives the original back byte for byte.
#[rstest::rstest]
#[case::directly_above_a_key("  # the comment\n", "")]
#[case::between_blank_lines("\n  # the comment\n\n", "")]
#[case::after_the_last_value("", "    # the comment\n")]
fn con_002_a_comment_outside_the_goose_entries_stays(#[case] between: &str, #[case] after: &str) {
    const ALPHA: &str = "  alpha:\n    type: stdio\n    name: alpha\n    cmd: alpha-mcp\n    args: []\n    enabled: true\n";
    const BETA: &str = "  beta:\n    type: stdio\n    name: beta\n    cmd: beta-mcp\n    args: []\n    enabled: true\n";
    let original = goose_file(&format!("{ALPHA}{between}{BETA}{after}"));
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_eq!(text.matches("# the comment").count(), 1, "{text}");
    assert_goose_entry_alone(&text, &[], &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

#[test]
fn con_002_dry_run_lists_gooses_servers_and_file_and_changes_nothing() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--dry-run"]);

    assert_eq!(result.code, Some(0), "{}", result.stdout);
    for server in ["github", "remote-tools"] {
        assert!(
            result.stdout.contains(server),
            "{server}:\n{}",
            result.stdout
        );
    }
    let goose = slashes(&machine.goose().display().to_string());
    assert!(
        slashes(&result.stdout).contains(&goose),
        "goose's file is not named:\n{}",
        result.stdout
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// A second `init` finds callgate's own entry in goose's YAML: it imports
/// nothing and changes nothing.
#[test]
fn con_002_a_second_init_leaves_goose_as_it_is() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let first = machine.init(&[]);
    assert_eq!(first.code, Some(0), "{}", first.stderr);
    let after_first = std::fs::read(machine.goose()).expect("read");

    let second = machine.init(&["--config", "second.toml", "--json"]);

    assert_failed_with(&second, "nothing_to_import");
    assert_eq!(std::fs::read(machine.goose()).expect("read"), after_first);
    assert_eq!(machine.backups(&machine.goose()).len(), 1);
    assert!(
        !machine.project.path().join("second.toml").exists(),
        "callgate's own entry was imported"
    );
}

/// goose takes its directory by the XDG rules on every system but Windows,
/// so `$XDG_CONFIG_HOME/goose/config.yaml` when the variable is set (the
/// harness sets it to `~/.config`; here it is another directory).
#[cfg(not(windows))]
#[test]
fn con_002_goose_follows_xdg_config_home() {
    let machine = Machine::new().with_goose("  stale:\n    type: stdio\n    name: stale\n    cmd: stale-mcp\n    args: []\n    enabled: true\n");
    let elsewhere = machine.home.path().join("xdg-elsewhere");
    write_text(
        &elsewhere.join("goose/config.yaml"),
        &goose_file(GOOSE_SERVERS),
    );
    let elsewhere = elsewhere.display().to_string();

    let result = machine.init_with_env(
        &[("XDG_CONFIG_HOME", &elsewhere)],
        &["--client", "goose", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(
        result.stdout.contains("github") && result.stdout.contains("remote-tools"),
        "{}",
        result.stdout
    );
    assert!(
        !result.stdout.contains("stale"),
        "~/.config/goose was read although XDG_CONFIG_HOME names another directory:\n{}",
        result.stdout
    );
}

/// With `XDG_CONFIG_HOME` unset, `~/.config/goose/config.yaml`, on macOS as
/// on Linux.
#[cfg(unix)]
#[test]
fn con_002_goose_without_xdg_config_home_is_under_dot_config() {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);

    let result = crate::support::callgate_with_env_removed(
        machine.project.path(),
        machine.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        &["XDG_CONFIG_HOME"],
        &["init", "--client", "goose", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains("github"), "{}", result.stdout);
}

/// On Windows, `%APPDATA%\Block\goose\config\config.yaml`. The harness
/// leaves `APPDATA` unset, which the other goose tests cover through the
/// roaming profile under the home directory; this one sets it.
#[cfg(windows)]
#[test]
fn con_002_goose_on_windows_follows_appdata() {
    let machine = Machine::new();
    let appdata = machine.home.path().join("roaming-elsewhere");
    write_text(
        &appdata.join("Block/goose/config/config.yaml"),
        &goose_file(GOOSE_SERVERS),
    );
    let appdata_text = appdata.display().to_string();

    let result = machine.init_with_env(
        &[("APPDATA", &appdata_text)],
        &["--client", "goose", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains("github"), "{}", result.stdout);
}

// --- goose: the four rulings of 8113532998 --------------------------------------------------

/// An HTTP entry's header or `uri` that names an `envs` entry takes its
/// value when `init` runs, and the result follows today's rules: a header
/// value is a secret, `Authorization: Bearer` is `auth`, a URL is a URL.
/// Every `envs` entry is used, so none is warned about (ruling 1).
#[test]
fn con_002_a_goose_http_header_or_uri_naming_an_envs_entry_takes_its_value() {
    let machine = Machine::new().with_goose(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp?region=${REGION}\"\n    headers: {Authorization: \"Bearer $API_TOKEN\", X-Team: \"team-${TEAM}\"}\n    envs: {API_TOKEN: rt-CANARY-goose-envs, REGION: eu, TEAM: blue}\n    enabled: true\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let remote = &servers(&machine.callgate_toml())["remote-tools"];
    assert_eq!(remote["url"], "https://example.com/mcp?region=eu");
    assert_eq!(remote["auth"], "secret:remote-tools-authorization");
    assert_eq!(remote["headers"]["X-Team"], "secret:remote-tools-x-team");
    assert!(remote.get("env").is_none(), "{remote}");
    let stored = mock_keychain(&machine);
    assert_eq!(
        stored.get("remote-tools-authorization").map(String::as_str),
        Some("rt-CANARY-goose-envs")
    );
    assert_eq!(
        stored.get("remote-tools-x-team").map(String::as_str),
        Some("team-blue")
    );
    let named: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| {
            ["API_TOKEN", "REGION", "TEAM"]
                .iter()
                .any(|k| w.contains(k))
        })
        .collect();
    assert!(named.is_empty(), "a used entry is warned about: {named:?}");
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(!toml.contains("CANARY"), "{toml}");
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
}

const GOOSE_ENV_KEYS_HEADER: &str = "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp\"\n    headers: {Authorization: \"Bearer ${TRACKER_TOKEN}\"}\n    env_keys: [TRACKER_TOKEN]\n    enabled: true\n";

/// A header that names an `env_keys` entry has no value in the file: it is
/// a secret `init` cannot fill, named by the server and the header, and
/// `init` stops with `secret_missing` under every store, as for a
/// whole-value `${input:id}`; goose's own secrets are never read (ruling 1).
#[rstest::rstest]
#[case::keychain(None, "callgate secrets set remote-tools-authorization")]
#[case::env(Some("env"), "CALLGATE_SECRET_REMOTE_TOOLS_AUTHORIZATION")]
#[case::file(Some("file"), "remote-tools-authorization")]
fn con_002_an_env_keys_name_in_a_goose_header_stops_init_under_every_store(
    #[case] store: Option<&str>,
    #[case] named: &str,
) {
    let machine = Machine::new().with_goose(GOOSE_ENV_KEYS_HEADER);
    write_text(
        &machine.goose_secrets(),
        "TRACKER_TOKEN: tt-CANARY-goose-secret\n",
    );
    let before = std::fs::read(machine.goose()).expect("read");
    let mut args = vec!["--json"];
    if let Some(store) = store {
        args.extend(["--secrets", store]);
    }

    let result = machine.init(&args);

    let document = assert_failed_with(&result, "secret_missing");
    assert!(document.to_string().contains(named), "{document}");
    assert!(
        !result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"),
        "goose's secrets were read"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Once the store holds it, the import goes on, the header a reference to
/// that secret.
#[test]
fn con_002_an_env_keys_name_in_a_goose_header_is_imported_once_it_is_set() {
    let machine = Machine::new().with_goose(GOOSE_ENV_KEYS_HEADER);
    let set = crate::support::callgate_with_stdin(
        machine.project.path(),
        machine.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        &["secrets", "set", "remote-tools-authorization"],
        "tt-set-by-the-user-0123\n",
    );
    assert_eq!(set.code, Some(0), "{}", set.stderr);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["remote-tools"]["auth"],
        "secret:remote-tools-authorization"
    );
    assert_eq!(
        mock_keychain(&machine)
            .get("remote-tools-authorization")
            .map(String::as_str),
        Some("tt-set-by-the-user-0123")
    );
}

/// An `env_keys` name in `uri` cannot become a secret (a URL is not one):
/// `invalid_server`, naming the server and `uri`, and nothing changes.
#[test]
fn con_002_an_env_keys_name_in_a_goose_uri_stops_the_import() {
    let machine = Machine::new().with_goose(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp?key=$TRACKER_TOKEN\"\n    env_keys: [TRACKER_TOKEN]\n    enabled: true\n",
    );
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("remote-tools") && message.contains("uri"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// An `envs` or `env_keys` entry of an HTTP entry that nothing names is not
/// imported, and is warned about once, by its key and never its value; an
/// unused `env_keys` entry asks for no secret (ruling 1).
#[test]
fn con_002_an_unused_goose_http_envs_or_env_keys_entry_is_warned_about_by_its_key() {
    let machine = Machine::new().with_goose(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp\"\n    headers: {}\n    envs: {UNUSED_TOKEN: un-CANARY-goose-0123}\n    env_keys: [OTHER_KEY]\n    enabled: true\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let remote = &servers(&machine.callgate_toml())["remote-tools"];
    assert_eq!(remote["url"], "https://example.com/mcp");
    assert!(
        remote.get("env").is_none() && remote.get("headers").is_none(),
        "{remote}"
    );
    let all = warnings(&document(&result));
    for key in ["UNUSED_TOKEN", "OTHER_KEY"] {
        let named: Vec<&String> = all.iter().filter(|w| w.contains(key)).collect();
        assert_eq!(named.len(), 1, "{key}: {all:?}");
        assert!(named[0].contains("remote-tools"), "{}", named[0]);
    }
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(!toml.contains("CANARY"), "{toml}");
    let stored = mock_keychain(&machine);
    assert!(
        stored.values().all(|value| !value.contains("CANARY")),
        "the unused value is stored: {:?}",
        stored.keys().collect::<Vec<_>>()
    );
}

/// A `$NAME` or `${NAME}` that names neither an `envs` nor an `env_keys`
/// entry is left as written, as goose leaves it, even when the environment
/// has it; and a `stdio` entry's `cmd` and `args` are never substituted, an
/// `envs` name included, since goose passes them as they are (ruling 1).
#[test]
fn con_002_goose_variables_it_leaves_alone_are_imported_as_written() {
    let machine = Machine::new().with_goose(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp?u=$UNKNOWN_USER\"\n    headers: {X-Trace: \"trace-${UNKNOWN_TRACE}\"}\n    enabled: true\n  local:\n    type: stdio\n    name: local\n    cmd: \"${TOOL_HOME}/bin/tool\"\n    args: [\"--path\", \"${UNKNOWN_DIR}/x\", \"--lang\", \"$LANGUAGE\"]\n    envs: {LANGUAGE: en}\n    enabled: true\n",
    );
    let env = [
        ("UNKNOWN_USER", "from-env-user"),
        ("UNKNOWN_TRACE", "from-env-trace"),
        ("UNKNOWN_DIR", "/from/env"),
        ("TOOL_HOME", "/from/env/home"),
    ];

    let result = machine.init_with_env(&env, &["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers["remote-tools"]["url"],
        "https://example.com/mcp?u=$UNKNOWN_USER"
    );
    assert_eq!(
        mock_keychain(&machine)
            .get("remote-tools-x-trace")
            .map(String::as_str),
        Some("trace-${UNKNOWN_TRACE}")
    );
    assert_eq!(servers["local"]["command"], "${TOOL_HOME}/bin/tool");
    assert_eq!(
        servers["local"]["args"],
        json!(["--path", "${UNKNOWN_DIR}/x", "--lang", "$LANGUAGE"])
    );
    assert_eq!(servers["local"]["env"]["LANGUAGE"], "en");
    assert!(
        !std::fs::read_to_string(machine.callgate_toml())
            .expect("callgate.toml")
            .contains("from-env"),
        "a value was read from the environment"
    );
}

/// `cwd` changes how a `stdio` server starts and callgate.toml cannot hold
/// it: `invalid_server`, naming the server and the field (answer 2 of
/// 8109468138).
#[test]
fn con_002_a_goose_cwd_stops_the_import() {
    let machine = Machine::new().with_goose(
        "  local:\n    type: stdio\n    name: local\n    cmd: local-mcp\n    args: []\n    cwd: /srv/tools\n    enabled: true\n",
    );
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("local") && message.contains("cwd"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
}

const GOOSE_PAUSED: &str = "  paused:\n    type: stdio\n    name: paused\n    cmd: paused-mcp\n    args: []\n    enabled: false\n";

/// A kept entry is outside the servers (ruling 2): goose's own entry or a
/// disabled one that changed after `init` does not refuse `--undo`, and
/// stays as it is now, the original entries put back where the `callgate`
/// entry stands.
#[rstest::rstest]
#[case::gooses_own(GOOSE_BUILTIN, "    timeout: 300\n", "    timeout: 600\n")]
#[case::a_disabled_one(GOOSE_PAUSED, "    cmd: paused-mcp\n", "    cmd: paused-mcp-2\n")]
fn con_002_undo_keeps_a_changed_kept_goose_entry_as_it_is_now(
    #[case] kept: &str,
    #[case] from: &str,
    #[case] to: &str,
) {
    let machine = Machine::new();
    write_text(
        &machine.goose(),
        &goose_file(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}{GOOSE_PAUSED}")),
    );
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let changed = kept.replacen(from, to, 1);
    assert_ne!(changed, kept);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    assert_eq!(rewired.matches(kept).count(), 1, "{rewired}");
    std::fs::write(machine.goose(), rewired.replacen(kept, &changed, 1))
        .expect("the kept entry changes");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    let expected = goose_file(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}{GOOSE_PAUSED}"))
        .replacen(kept, &changed, 1);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        expected
    );
}

/// `--undo` refuses with `servers_changed`, naming the backup, and changes
/// nothing (ruling 2).
fn assert_goose_undo_refused(machine: &Machine, edited: &str) {
    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let backups = machine.backups(&machine.goose());
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(document.to_string().contains(&name), "{document}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        edited
    );
}

/// The key of an imported entry present again is `servers_changed`.
#[test]
fn con_002_undo_refuses_when_an_imported_goose_key_is_back() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let edited = rewired.replacen(
        GOOSE_AFTER,
        &format!("  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n{GOOSE_AFTER}"),
        1,
    );
    std::fs::write(machine.goose(), &edited).expect("the user adds github again");

    assert_goose_undo_refused(&machine, &edited);
}

/// `--undo` writes only a file that parses with the original entries and
/// every other value as it is now. Here the `callgate` entry's lines are as
/// `init` wrote them and no imported key is back, but a top-level key
/// `other:` was put in above `callgate`: the file parses, and the original
/// entries put back in its place would land under `other`, not under
/// `extensions`. `servers_changed` (ruling 2; 8114147416). A file that no
/// longer parses is `invalid_client_file`, in
/// `con_002_undo_of_a_goose_file_that_no_longer_parses_is_invalid_client_file`.
#[test]
fn con_002_undo_refuses_when_the_callgate_entry_is_under_another_key() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    assert_eq!(rewired.matches("\n  callgate:").count(), 1, "{rewired}");
    let edited = rewired.replacen("\n  callgate:", "\nother:\n  callgate:", 1);
    let whole = yaml_json(&edited);
    assert!(whole["other"].get("callgate").is_some(), "{edited}");
    assert!(whole["extensions"].get("callgate").is_none(), "{edited}");
    std::fs::write(machine.goose(), &edited).expect("the entry moves");

    assert_goose_undo_refused(&machine, &edited);
}

/// `value` as goose writes its file (`serde_yaml` 0.9): mappings two spaces
/// deeper than their key, a list's `- ` at its key's indentation, `{}` and
/// `[]` when empty, no comments; a string plain where YAML reads it back as
/// the same text, else single-quoted.
fn as_goose_writes(value: &Value) -> String {
    fn scalar(value: &Value) -> String {
        match value {
            Value::Null => "null".to_owned(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::String(s) => {
                let plain = !s.is_empty()
                    && !s.starts_with('-')
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "/_.".contains(c))
                    && !["true", "false", "null", "yes", "no"].contains(&s.as_str())
                    && s.parse::<f64>().is_err();
                if plain {
                    s.clone()
                } else {
                    format!("'{}'", s.replace('\'', "''"))
                }
            }
            other => panic!("not a scalar: {other}"),
        }
    }
    fn write(out: &mut String, value: &Value, indent: usize) {
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    out.push_str(&" ".repeat(indent));
                    out.push_str(&scalar(&json!(key)));
                    out.push(':');
                    match item {
                        Value::Object(m) if m.is_empty() => out.push_str(" {}\n"),
                        Value::Array(a) if a.is_empty() => out.push_str(" []\n"),
                        Value::Object(_) => {
                            out.push('\n');
                            write(out, item, indent + 2);
                        }
                        Value::Array(_) => {
                            out.push('\n');
                            write(out, item, indent);
                        }
                        _ => {
                            out.push(' ');
                            out.push_str(&scalar(item));
                            out.push('\n');
                        }
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    out.push_str(&" ".repeat(indent));
                    out.push_str("- ");
                    out.push_str(&scalar(item));
                    out.push('\n');
                }
            }
            other => panic!("not a collection: {other}"),
        }
    }
    let mut out = String::new();
    write(&mut out, value, 0);
    out
}

/// After goose has written its file again (any save of a setting rewrites
/// it whole: comments gone, lists re-indented, the `callgate` entry with
/// goose's own fields), `--undo` answers `servers_changed`, names the
/// backup and changes nothing. Accepted for v0.1; the backup is the way
/// back (ruling 2).
#[test]
fn con_002_undo_refuses_after_goose_has_written_its_file_again() {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let mut whole = yaml_json(&std::fs::read_to_string(machine.goose()).expect("read"));
    let entry = whole["extensions"]["callgate"]
        .as_object_mut()
        .expect("the callgate entry");
    for (field, value) in [
        ("name", json!("callgate")),
        ("description", json!("")),
        ("envs", json!({})),
        ("env_keys", json!([])),
        ("timeout", Value::Null),
        ("cwd", Value::Null),
        ("bundled", Value::Null),
    ] {
        entry.entry(field).or_insert(value);
    }
    let edited = as_goose_writes(&whole);
    assert_eq!(yaml_json(&edited), whole, "{edited}");
    std::fs::write(machine.goose(), &edited).expect("goose writes its file");

    assert_goose_undo_refused(&machine, &edited);
}

/// `GOOSE_PATH_ROOT` set to an absolute path moves goose's file to
/// `$GOOSE_PATH_ROOT/config/config.yaml`, and `init` follows it as goose
/// does; the text and the `--json` document name the file used (ruling 3).
#[test]
fn con_002_goose_path_root_moves_gooses_file() {
    let machine = Machine::new().with_goose("  stale:\n    type: stdio\n    name: stale\n    cmd: stale-mcp\n    args: []\n    enabled: true\n");
    let root = machine.home.path().join("goose-root");
    let file = root.join("config/config.yaml");
    write_text(&file, &goose_file(GOOSE_SERVERS));
    let root = root.display().to_string();
    let env = [("GOOSE_PATH_ROOT", root.as_str())];

    let text = machine.init_with_env(&env, &["--client", "goose", "--dry-run"]);
    let json = machine.init_with_env(&env, &["--client", "goose", "--dry-run", "--json"]);

    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert!(
        text.stdout.contains("github") && !text.stdout.contains("stale"),
        "{}",
        text.stdout
    );
    assert!(
        slashes(&text.stdout).contains(&slashes(&file.display().to_string())),
        "the file used is not named:\n{}",
        text.stdout
    );
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    let plan = document(&json);
    let used = file.canonicalize().expect("exists");
    let from: Vec<PathBuf> = plan["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .map(|s| machine.reported(s["file"].as_str().expect("a file")))
        .collect();
    assert!(
        !from.is_empty() && from.iter().all(|f| *f == used),
        "{plan}"
    );
}

/// An empty or relative `GOOSE_PATH_ROOT` is one goose does not take: it
/// uses its usual file, and so does `init`, naming it (ruling 3).
#[rstest::rstest]
#[case::empty("")]
#[case::relative("goose-root")]
fn con_002_a_goose_path_root_goose_does_not_take_leaves_the_usual_file(#[case] root: &str) {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    write_text(
        &machine.project.path().join("goose-root/config/config.yaml"),
        &goose_file(
            "  stale:\n    type: stdio\n    name: stale\n    cmd: stale-mcp\n    args: []\n    enabled: true\n",
        ),
    );

    let result = machine.init_with_env(
        &[("GOOSE_PATH_ROOT", root)],
        &["--client", "goose", "--dry-run"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(
        result.stdout.contains("github") && !result.stdout.contains("stale"),
        "{}",
        result.stdout
    );
    assert!(
        slashes(&result.stdout).contains(&slashes(&machine.goose().display().to_string())),
        "the file used is not named:\n{}",
        result.stdout
    );
}

/// An extension file that goose layers under its user file.
fn goose_layer(entries: &[&str]) -> String {
    let mut text = "extensions:\n".to_owned();
    for id in entries {
        text.push_str(&format!(
            "  {id}:\n    type: stdio\n    name: {id}\n    cmd: {id}-mcp\n    args: []\n    enabled: true\n"
        ));
    }
    text
}

/// The warnings that name `file`'s name, from a `--json` run.
fn warnings_naming(run: &Run, file: &Path) -> Vec<String> {
    let name = file.file_name().expect("a name").to_string_lossy();
    warnings(&document(run))
        .into_iter()
        .filter(|w| w.contains(name.as_ref()))
        .collect()
}

/// The count in a warning, not a digit of a path in it.
fn holds_count(warning: &str, count: usize) -> bool {
    outside_paths(warning)
        .split(|c: char| !c.is_ascii_digit())
        .any(|n| n == count.to_string())
}

/// goose's other layers (`GOOSE_ADDITIONAL_CONFIG_FILES`, split as a path
/// list) are not imported and not changed: one warning for each such file
/// with its count, on every run that chooses goose and on none that does
/// not; one that cannot be read is one warning, not a failure (ruling 4).
#[test]
fn con_002_gooses_additional_files_are_warned_about_and_not_imported() {
    let machine = Machine::new().with_claude_code().with_goose(GOOSE_SERVERS);
    let extra = machine.home.path().join("goose-extra.yaml");
    write_text(&extra, &goose_layer(&["other-a", "other-b"]));
    let unreadable = machine.home.path().join("goose-unreadable.yaml");
    std::fs::create_dir_all(&unreadable).expect("a directory where the file is");
    let list = std::env::join_paths([&extra, &unreadable]).expect("a path list");
    let list = list.to_str().expect("UTF-8");
    let env = [("GOOSE_ADDITIONAL_CONFIG_FILES", list)];
    let before = std::fs::read(&extra).expect("read");

    let chosen = machine.init_with_env(&env, &["--client", "goose", "--dry-run", "--json"]);
    let not_chosen =
        machine.init_with_env(&env, &["--client", "claude-code", "--dry-run", "--json"]);
    let every = machine.init_with_env(&env, &["--json"]);

    for run in [&chosen, &every] {
        assert_eq!(run.code, Some(0), "{}", run.stderr);
        let named = warnings_naming(run, &extra);
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(holds_count(&named[0], 2), "the count: {}", named[0]);
        assert_eq!(warnings_naming(run, &unreadable).len(), 1, "{}", run.stdout);
    }
    assert_eq!(not_chosen.code, Some(0), "{}", not_chosen.stderr);
    assert!(warnings_naming(&not_chosen, &extra).is_empty());
    assert!(warnings_naming(&not_chosen, &unreadable).is_empty());
    let servers = servers(&machine.callgate_toml());
    assert!(!servers.contains_key("other-a") && !servers.contains_key("other-b"));
    assert_eq!(std::fs::read(&extra).expect("read"), before);
    assert!(machine.backups(&extra).is_empty());
}

/// With the user file's entry gone, goose merges an entry of the same id
/// from another layer field by field and may run it outside callgate
/// (`merge_nested_entries`): the warning names each such id, an imported
/// one or `callgate` (ruling 4).
/// Each is told by a run whose layer has the same entries but that one: the
/// id is named more often when the layer has it, so a sentence that says
/// `callgate` in any case does not pass (8114147416).
#[test]
fn con_002_a_goose_layer_entry_under_an_imported_id_or_callgate_is_named() {
    // The words outside paths of the warnings naming a layer of `ids`.
    let said = |ids: &[&str]| -> String {
        let machine = Machine::new().with_goose(GOOSE_SERVERS);
        let extra = machine.home.path().join("goose-extra.yaml");
        write_text(&extra, &goose_layer(ids));
        let extra_text = extra.display().to_string();
        let result = machine.init_with_env(
            &[("GOOSE_ADDITIONAL_CONFIG_FILES", &extra_text)],
            &["--json"],
        );
        assert_eq!(result.code, Some(0), "{}", result.stderr);
        let named = warnings_naming(&result, &extra);
        assert_eq!(named.len(), 1, "{named:?}");
        outside_paths(&named[0])
    };

    let both = said(&["github", "callgate", "unrelated"]);
    let github = said(&["github", "unrelated"]);
    let callgate = said(&["callgate", "unrelated"]);
    let neither = said(&["unrelated"]);

    let count = |text: &str, id: &str| text.matches(id).count();
    assert!(
        count(&both, "github") > count(&neither, "github"),
        "{both}\n{neither}"
    );
    assert!(
        count(&github, "github") > count(&neither, "github"),
        "{github}\n{neither}"
    );
    assert!(
        count(&both, "callgate") > count(&neither, "callgate"),
        "{both}\n{neither}"
    );
    assert!(
        count(&callgate, "callgate") > count(&neither, "callgate"),
        "{callgate}\n{neither}"
    );
    for text in [&both, &github, &callgate, &neither] {
        assert!(
            !text.contains("unrelated"),
            "an id nobody imported is named: {text}"
        );
    }
}

/// The layers have the user file's bounds: one over 64 MiB or with more
/// than 1,000 entries cannot be read, so it is one warning, not a failure,
/// and the import goes on.
#[rstest::rstest]
#[case::size("size")]
#[case::servers("servers")]
fn con_002_a_goose_layer_past_the_bounds_is_one_warning(#[case] bound: &str) {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let extra = machine.home.path().join("goose-extra.yaml");
    if bound == "servers" {
        let ids: Vec<String> = (0..1001).map(|i| format!("s{i}")).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        write_text(&extra, &goose_layer(&ids));
    } else {
        write_text(&extra, &goose_layer(&["other-a"]));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&extra)
            .expect("open")
            .set_len(64 * 1024 * 1024 + 1)
            .expect("grow the file");
    }
    let extra_text = extra.display().to_string();

    let result = machine.init_with_env(
        &[("GOOSE_ADDITIONAL_CONFIG_FILES", &extra_text)],
        &["--json"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named = warnings_naming(&result, &extra);
    assert_eq!(named.len(), 1, "{}", result.stdout);
    // A file that cannot be read has no count of its entries.
    let words = outside_paths(&named[0]);
    assert!(
        !words.contains("1001") && !words.contains("1,001"),
        "a count past the bound: {}",
        named[0]
    );
    assert!(servers(&machine.callgate_toml()).contains_key("github"));
}

/// goose's system file on Windows is `%PROGRAMDATA%\goose\config.yaml`
/// (`system_config_path`): warned about with its count (ruling 4), three
/// entries so that no other count passes (8114147416).
#[cfg(windows)]
#[test]
fn con_002_gooses_system_file_on_windows_is_warned_about() {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let programdata = machine.home.path().join("programdata");
    let system = programdata.join("goose/config.yaml");
    write_text(&system, &goose_layer(&["fleet-a", "fleet-b", "fleet-c"]));
    let programdata = programdata.display().to_string();

    // The harness names a system file of its own for every run; this test
    // takes it out, so that `PROGRAMDATA` decides.
    let result = crate::support::callgate_with_env_removed(
        machine.project.path(),
        machine.home.path(),
        &[
            ("CALLGATE_TEST_KEYCHAIN", "mock"),
            ("PROGRAMDATA", &programdata),
        ],
        &["CALLGATE_TEST_GOOSE_SYSTEM_CONFIG"],
        &["init", "--json"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| slashes(w).contains("goose/config.yaml") && w.contains("programdata"))
        .collect();
    assert_eq!(named.len(), 1, "{:?}", warnings(&document(&result)));
    assert!(holds_count(&named[0], 3), "the count: {}", named[0]);
    let servers = servers(&machine.callgate_toml());
    assert!(
        ["fleet-a", "fleet-b", "fleet-c"]
            .iter()
            .all(|id| !servers.contains_key(*id))
    );
}

/// goose's system file on a Unix-like system is `/etc/goose/config.yaml`,
/// which a test cannot write. As goose's own tests do
/// (`GOOSE_TEST_SYSTEM_CONFIG_PATH`), this one names it through a variable
/// read only by a build for tests, `CALLGATE_TEST_GOOSE_SYSTEM_CONFIG`
/// (on every system; the harness sets it for every run to a file that does
/// not exist): warned about with its count (ruling 4), three entries so
/// that no other count passes (8114147416).
#[cfg(unix)]
#[test]
fn con_002_gooses_system_file_is_warned_about() {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let system = machine.home.path().join("etc-goose/config.yaml");
    write_text(&system, &goose_layer(&["fleet-a", "fleet-b", "fleet-c"]));
    let system_text = system.display().to_string();

    let result = machine.init_with_env(
        &[("CALLGATE_TEST_GOOSE_SYSTEM_CONFIG", &system_text)],
        &["--json"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| w.contains("etc-goose"))
        .collect();
    assert_eq!(named.len(), 1, "{:?}", warnings(&document(&result)));
    assert!(holds_count(&named[0], 3), "the count: {}", named[0]);
    let servers = servers(&machine.callgate_toml());
    assert!(
        ["fleet-a", "fleet-b", "fleet-c"]
            .iter()
            .all(|id| !servers.contains_key(*id))
    );
}

// --- goose: the architect's read of b94795c1 (8114147416) -------------------------------

/// Whether `text` is one YAML document a reader takes.
fn parses_as_yaml(text: &str) -> bool {
    use saphyr::{LoadableYamlNode, YamlOwned};
    YamlOwned::load_from_str(text).is_ok_and(|documents| documents.len() == 1)
}

/// A goose file that no longer parses when `--undo` runs gets the code the
/// other clients get today for a file that no longer parses:
/// `invalid_client_file`, naming the file, and nothing is restored, the
/// backup kept (8114147416). The file is parsed before anything else is
/// checked (8114901937): a line broken after the entries, and goose's own
/// entry moved two spaces deeper with the `callgate` lines as `init` wrote
/// them.
#[rstest::rstest]
#[case::a_line_after_the_entries(false)]
#[case::gooses_own_entry_two_spaces_deeper(true)]
fn con_002_undo_of_a_goose_file_that_no_longer_parses_is_invalid_client_file(#[case] deeper: bool) {
    let machine = Machine::new().with_goose(&format!("{GOOSE_BUILTIN}{GOOSE_SERVERS}"));
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let edited = if deeper {
        let deeper: String = GOOSE_BUILTIN.lines().map(|l| format!("  {l}\n")).collect();
        assert_eq!(rewired.matches(GOOSE_BUILTIN).count(), 1, "{rewired}");
        rewired.replacen(GOOSE_BUILTIN, &deeper, 1)
    } else {
        format!("{rewired}GOOSE_EXTRA: [unclosed\n")
    };
    assert!(!parses_as_yaml(&edited), "it still parses:\n{edited}");
    std::fs::write(machine.goose(), &edited).expect("the file is broken");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        edited
    );
    assert_eq!(machine.backups(&machine.goose()).len(), 1);
}

/// `extensions` as the file's last key, its last entry the file's last
/// line, with and without a final newline: imported, the entry removed
/// whole, and `--undo` gives the original back byte for byte.
#[rstest::rstest]
#[case::with_a_final_newline(true)]
#[case::without_one(false)]
fn con_002_gooses_extensions_as_the_files_last_key_is_imported_and_undone(
    #[case] final_newline: bool,
) {
    let mut original =
        format!("GOOSE_MODEL: claude-sonnet\nextensions:\n{GOOSE_BUILTIN}{GOOSE_SERVERS}");
    if !final_newline {
        assert_eq!(original.pop(), Some('\n'));
    }
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["github", "remote-tools"]
    );
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(
        text.starts_with(&format!(
            "GOOSE_MODEL: claude-sonnet\nextensions:\n{GOOSE_BUILTIN}"
        )),
        "{text}"
    );
    let whole = yaml_json(&text);
    assert_eq!(whole["GOOSE_MODEL"], "claude-sonnet", "{text}");
    let extensions = whole["extensions"].as_object().expect("a mapping");
    let mut ids: Vec<&str> = extensions.keys().map(String::as_str).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["callgate", "developer"], "{text}");
    assert_eq!(extensions["callgate"]["type"], "stdio", "{text}");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// `text` with each line's leading spaces doubled.
fn twice_as_deep(text: &str) -> String {
    text.lines()
        .map(|line| {
            let rest = line.trim_start_matches(' ');
            let spaces = line.len() - rest.len();
            format!("{}{rest}\n", " ".repeat(2 * spaces))
        })
        .collect()
}

/// Entries indented by four spaces: imported, the `callgate` entry written
/// at the file's own indentation (else the file would not parse), goose's
/// own entry kept byte for byte, and `--undo` gives the original back.
#[test]
fn con_002_goose_entries_indented_by_four_spaces_are_imported_and_undone() {
    let builtin = twice_as_deep(GOOSE_BUILTIN);
    let machine = Machine::new().with_goose(&format!("{builtin}{}", twice_as_deep(GOOSE_SERVERS)));
    let original = std::fs::read_to_string(machine.goose()).expect("read");

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["github", "remote-tools"]
    );
    assert_eq!(
        servers["github"]["args"],
        json!(["-y", "@modelcontextprotocol/server-github"])
    );
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[&builtin], &machine.callgate_toml());

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// A repeated entry id, or a repeated `extensions` key, is
/// `invalid_client_file`, naming the file, and nothing changes: a YAML
/// reader may keep either one (8114147416).
#[rstest::rstest]
#[case::an_entry_id(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\n  github:\n    type: stdio\n    name: GitHub\n    cmd: github-mcp\n    args: []\n    enabled: true\n"
)]
#[case::the_extensions_key(
    "extensions:\n  github:\n    type: stdio\n    name: GitHub\n    cmd: npx\n    args: []\n    enabled: true\nGOOSE_MODE: auto\nextensions:\n  linear:\n    type: stdio\n    name: linear\n    cmd: linear-mcp\n    args: []\n    enabled: true\n"
)]
fn con_002_a_goose_file_with_a_repeated_key_is_invalid(#[case] text: &str) {
    let machine = Machine::new().with_claude_code();
    write_text(&machine.goose(), text);
    let before = machine.client_files();

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        text
    );
    assert_eq!(machine.client_files(), before);
    assert!(!machine.callgate_toml().exists());
}

/// A layer with no extensions (absent, null, `{}`) holds nothing goose
/// could run outside callgate: no warning names it.
#[rstest::rstest]
#[case::absent("GOOSE_MODE: auto\n")]
#[case::null("extensions:\nGOOSE_MODE: auto\n")]
#[case::an_empty_mapping("extensions: {}\n")]
fn con_002_a_goose_layer_with_no_extensions_gives_no_warning(#[case] text: &str) {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let extra = machine.home.path().join("goose-extra.yaml");
    write_text(&extra, text);
    let extra_text = extra.display().to_string();

    let result = machine.init_with_env(
        &[("GOOSE_ADDITIONAL_CONFIG_FILES", &extra_text)],
        &["--json"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        warnings_naming(&result, &extra),
        Vec::<String>::new(),
        "{}",
        result.stdout
    );
    assert!(servers(&machine.callgate_toml()).contains_key("github"));
}

/// A directory name with what YAML reads in a plain scalar: `: `, ` #`, and
/// quotes (on Windows, which allows neither `:` nor `"` in a name, ` #`
/// and `'`).
fn odd_directory() -> &'static str {
    if cfg!(windows) {
        "conf a #1 'q'"
    } else {
        "conf: a #1 'q' \"dq\""
    }
}

/// The entry `init` writes is text put together by hand: with a `--config`
/// path holding characters YAML reads, it still parses to exactly that
/// path (8114147416).
#[test]
fn con_002_a_config_path_yaml_would_read_is_written_to_goose_as_that_path() {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let dir = machine.project.path().join(odd_directory());
    std::fs::create_dir(&dir).expect("mkdir");
    let config = dir.join("gate.toml");
    let given = config.display().to_string();

    let result = machine.init(&["--config", &given]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(config.exists(), "no config at {given}");
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[], &config);
}

/// A goose key that is not a valid server name is imported under the name
/// today's rule makes of it (point 2 of 8111388586); its `name` is a display
/// name and is not imported.
#[test]
fn con_002_a_goose_key_that_is_not_a_server_name_is_made_one_by_todays_rule() {
    let machine = Machine::new().with_goose(
        "  my.tools__v2:\n    type: stdio\n    name: My Tools\n    cmd: my-tools-mcp\n    args: []\n    enabled: true\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(
        servers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["my-tools_v2"]
    );
    assert_eq!(servers["my-tools_v2"]["command"], "my-tools-mcp");
    let plan = document(&result);
    let listed = plan["servers"].as_array().expect("servers");
    assert_eq!(listed.len(), 1, "{plan}");
    assert_eq!(listed[0]["name"], "my-tools_v2", "{plan}");
    assert_eq!(listed[0]["original"], "my.tools__v2", "{plan}");
    let extensions = yaml_json(&std::fs::read_to_string(machine.goose()).expect("read"));
    assert_eq!(
        extensions["extensions"]
            .as_object()
            .expect("a mapping")
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["callgate"]
    );
}

/// A default `init` with Claude Code and goose both present imports a
/// server of each into one callgate.toml, and `--json` names each server's
/// client.
#[test]
fn con_002_a_default_init_imports_claude_code_and_goose_together() {
    let machine = Machine::new().with_claude_code().with_goose(
        "  notes:\n    type: stdio\n    name: notes\n    cmd: notes-mcp\n    args: []\n    enabled: true\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(servers["filesystem"]["command"], "npx");
    assert_eq!(servers["notes"]["command"], "notes-mcp");
    let plan = document(&result);
    let client_of = |name: &str| {
        plan["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not listed: {plan}"))["client"]
            .clone()
    };
    assert_eq!(client_of("notes"), "goose");
    assert_eq!(client_of("filesystem"), "claude-code");
}

// --- goose: the architect's read of the design note (8166093952) ----------------------

/// A goose file run through `callgate init` under an address-space cap of
/// 4 GiB (#349), set before the binary starts, and `limit`; `args` after
/// `init`.
#[cfg(target_os = "linux")]
fn init_capped(machine: &Machine, args: &str, limit: std::time::Duration) -> Run {
    let mut command = std::process::Command::new("/bin/sh");
    command.args([
        "-c",
        &format!(r#"ulimit -v 4194304 && exec "$0" init {args}"#),
        env!("CARGO_BIN_EXE_callgate"),
    ]);
    crate::support::run_with_env(
        &mut command,
        machine.project.path(),
        machine.home.path(),
        &[("CALLGATE_TEST_KEYCHAIN", "mock")],
        limit,
    )
}

/// A goose file with an alias is refused (addition 1 of 8166093952, as
/// 8166307938 rules it): goose reads its file with `serde_yaml`, which
/// follows aliases as it reads, so `init` does not edit a file that uses
/// them. `invalid_client_file`, naming the file, the line of the first alias
/// and aliases, and saying the servers can be moved by hand; the file stays
/// byte for byte, no backup is made and no callgate.toml is written.
fn assert_goose_alias_refused(machine: &Machine, result: &Run, original: &str, line: usize) {
    let document = assert_failed_with(result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(
        message.contains(&format!("line {line}")),
        "the first alias's line ({line}) is not named: {message}"
    );
    assert!(message.contains("alias"), "{message}");
    assert!(message.contains("by hand"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// The line (from 1) of `text` that first holds `needle`.
fn line_of(text: &str, needle: &str) -> usize {
    text.lines()
        .position(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("{needle} is not in:\n{text}"))
        + 1
}

/// Nested aliases under another top-level key: nine levels of anchors, each
/// a list of ten aliases to the level below, which would expand to 10^9
/// values. The file is a few hundred bytes. Under the cap and a 30 s
/// timeout it is refused, naming the line of the first alias.
#[cfg(target_os = "linux")]
#[test]
fn con_002_a_goose_file_with_nested_aliases_is_refused_without_expanding_them() {
    let mut laughs = String::from("laughs:\n  l0: &l0 \"lol\"\n");
    for level in 1..=9 {
        let below = vec![format!("*l{}", level - 1); 10].join(", ");
        laughs.push_str(&format!("  l{level}: &l{level} [{below}]\n"));
    }
    let original = format!("{GOOSE_BEFORE}{GOOSE_BUILTIN}{GOOSE_SERVERS}{laughs}{GOOSE_AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = init_capped(
        &machine,
        "--client goose --json",
        std::time::Duration::from_secs(30),
    );

    assert_goose_alias_refused(&machine, &result, &original, line_of(&original, "*l0"));
}

/// One alias, under another top-level key than `extensions`, refuses the
/// file the same way; its anchor alone, earlier, does not (an anchor with no
/// alias to it is inert outside `extensions`, 8166307938).
#[test]
fn con_002_a_single_goose_alias_outside_extensions_refuses_the_file() {
    let original = format!(
        "{GOOSE_BEFORE}{GOOSE_SERVERS}defaults: &defaults\n  mode: smart\nprofile:\n  base: *defaults\n{GOOSE_AFTER}"
    );
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--json"]);

    assert_goose_alias_refused(
        &machine,
        &result,
        &original,
        line_of(&original, "*defaults"),
    );
}

/// An anchor with no alias to it, outside `extensions`, is inert: the file
/// is read and rewired, and the anchored key keeps its bytes (8166307938).
#[test]
fn con_002_a_goose_anchor_without_an_alias_outside_extensions_is_left_alone() {
    const DEFAULTS: &str = "defaults: &defaults\n  mode: smart\n";
    let original = format!("{GOOSE_BEFORE}{GOOSE_SERVERS}{DEFAULTS}{GOOSE_AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(servers(&machine.callgate_toml()).contains_key("github"));
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(
        text.ends_with(&format!("{DEFAULTS}{GOOSE_AFTER}")),
        "the anchored key changed:\n{text}"
    );
}

/// Addition 2: depth at the size bound. goose's file is exactly the client
/// file bound (64 MiB), its other top-level key nested past what the reader
/// takes: flow lists (`[[[[…`, the parser's flow level is a `u8`), block
/// mappings one space deeper on each line (the parser's block depth is
/// bounded), and, in a small file, 100 closed flow lists, past the 80
/// levels callgate's own reader builds. Each is `invalid_client_file`
/// naming the file, within the timeout and under the cap, and nothing
/// changes.
#[cfg(target_os = "linux")]
#[rstest::rstest]
#[case::flow_lists_to_the_bound("flow")]
#[case::block_mappings_to_the_bound("block")]
#[case::closed_flow_lists_past_eighty("closed")]
fn con_002_a_goose_file_nested_past_the_readers_depth_is_invalid(#[case] shape: &str) {
    const BOUND: usize = 64 * 1024 * 1024;
    let head = format!("{GOOSE_BEFORE}{GOOSE_SERVERS}deep: ");
    let text = match shape {
        "flow" => {
            let mut text = head.clone();
            text.push_str(&"[".repeat(BOUND - head.len()));
            text
        }
        "block" => {
            let mut text = format!("{GOOSE_BEFORE}{GOOSE_SERVERS}deep:\n");
            let mut depth = 1;
            loop {
                let line = format!("{}a:\n", " ".repeat(depth));
                if text.len() + line.len() > BOUND {
                    break;
                }
                text.push_str(&line);
                depth += 1;
            }
            text.push_str(&" ".repeat(BOUND - text.len()));
            text
        }
        _ => format!(
            "{head}{}{}\n{GOOSE_AFTER}",
            "[".repeat(100),
            "]".repeat(100)
        ),
    };
    if shape != "closed" {
        assert_eq!(text.len(), BOUND);
    }
    let machine = Machine::new();
    write_text(&machine.goose(), &text);

    let result = init_capped(
        &machine,
        "--client goose --json",
        std::time::Duration::from_secs(60),
    );

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(
        std::fs::read(machine.goose()).expect("read") == text.as_bytes(),
        "goose's file changed"
    );
    assert!(!machine.callgate_toml().exists());
}

/// Addition 3: `enabled` as goose reads it. goose v1.64.0
/// (`360f14ee4502bc815f57a632632dd516c983e816`) reads an entry as
/// `ExtensionEntry { enabled: bool, … }` with `serde_yaml` 0.9.34, and
/// skips one that does not deserialize ("Skipping malformed extension
/// config entry", `parse_extensions_map` in
/// `crates/goose/src/config/extensions.rs`), so it never runs it.
/// serde_yaml reads a plain `true`, `True`, `TRUE`, `false`, `False` or
/// `FALSE` as a boolean (`parse_bool`, `src/de.rs`), and its `Value` gives
/// a `bool` field nothing else (`deserialize_bool`, `src/value/de.rs`): `no`
/// and `off` are strings, `0` a number, `"false"` a quoted string.
///
/// So goose has the entry off in every case here: as a disabled entry for
/// the booleans, `init` skips it and lists it; as a malformed one for the
/// rest, where `init` would read something goose does not, `init` stops,
/// naming the server and `enabled`, and changes nothing. It never imports a
/// server goose has off.
#[rstest::rstest]
#[case::false_lower("false", true)]
#[case::false_title("False", true)]
#[case::false_upper("FALSE", true)]
#[case::no("no", false)]
#[case::off("off", false)]
#[case::zero("0", false)]
#[case::quoted_false("\"false\"", false)]
fn con_002_gooses_enabled_off_is_read_as_goose_reads_it(
    #[case] written: &str,
    #[case] disabled: bool,
) {
    let paused = format!(
        "  paused:\n    type: stdio\n    name: paused\n    cmd: paused-mcp\n    args: []\n    enabled: {written}\n"
    );
    let original = format!("{GOOSE_BEFORE}{GOOSE_SERVERS}{paused}{GOOSE_AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--client", "goose", "--json"]);

    if disabled {
        assert_eq!(result.code, Some(0), "{written}: {}", result.stderr);
        let servers = servers(&machine.callgate_toml());
        assert!(!servers.contains_key("paused"), "{written}: {servers:?}");
        assert!(servers.contains_key("github"), "{written}: {servers:?}");
        let document = document(&result);
        let skipped = document["skipped"].as_array().expect("skipped");
        assert_eq!(skipped.len(), 1, "{written}: {document}");
        assert_eq!(skipped[0]["name"], "paused", "{written}");
        let text = std::fs::read_to_string(machine.goose()).expect("read");
        assert!(text.contains(&paused), "{written}: not kept:\n{text}");
    } else {
        let document = assert_failed_with(&result, "invalid_server");
        let message = document["error"]["message"].as_str().expect("a message");
        assert!(
            message.contains("paused") && message.contains("enabled"),
            "{written}: server or field not named: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(machine.goose()).expect("read"),
            original,
            "{written}"
        );
        assert!(!machine.callgate_toml().exists(), "{written}");
    }
}

/// Addition 3, the other side: goose has an entry on only for a plain
/// `true`, `True` or `TRUE`, and `init` imports it; `yes`, `on`, `1` and
/// `"true"` are malformed to goose, which never runs it, and `init` stops
/// naming the server and `enabled`. It never skips a server goose has on,
/// and never imports one goose has off.
#[rstest::rstest]
#[case::true_title("True", true)]
#[case::true_upper("TRUE", true)]
#[case::yes("yes", false)]
#[case::on("on", false)]
#[case::one("1", false)]
#[case::quoted_true("\"true\"", false)]
fn con_002_gooses_enabled_on_is_read_as_goose_reads_it(#[case] written: &str, #[case] on: bool) {
    let running = format!(
        "  running:\n    type: stdio\n    name: running\n    cmd: running-mcp\n    args: []\n    enabled: {written}\n"
    );
    let original = format!("{GOOSE_BEFORE}{running}{GOOSE_AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--client", "goose", "--json"]);

    if on {
        assert_eq!(result.code, Some(0), "{written}: {}", result.stderr);
        let servers = servers(&machine.callgate_toml());
        assert_eq!(servers["running"]["command"], "running-mcp", "{written}");
    } else {
        let document = assert_failed_with(&result, "invalid_server");
        let message = document["error"]["message"].as_str().expect("a message");
        assert!(
            message.contains("running") && message.contains("enabled"),
            "{written}: server or field not named: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(machine.goose()).expect("read"),
            original,
            "{written}"
        );
        assert!(!machine.callgate_toml().exists(), "{written}");
    }
}

/// Found by `init_yaml_spans` (#17): a carriage return alone is a line break
/// in YAML, so an entry's lines that hold one cannot be told from what
/// follows them, here goose's own setting. The file is refused, the message
/// says why, and nothing changes.
#[test]
fn con_002_a_goose_entry_with_a_lone_carriage_return_is_refused() {
    let machine = Machine::new().with_goose(
        "  plain:\n    type: stdio\n    cmd: plain-mcp\n    args: []\n    enabled: true\rGOOSE_TEMPERATURE: 0.5\n",
    );
    let original = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(message.contains("carriage return"), "{message}");
    assert_eq!(std::fs::read(machine.goose()).expect("read"), original);
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// Found by `init_yaml_spans` (#17): serde_yaml, which goose saves with,
/// writes a string of several lines as a block scalar (`|-`). An entry that
/// ends with one, right before the next entry, is imported like any other,
/// and `--undo` gives the file back byte for byte.
#[test]
fn con_002_a_goose_entry_that_ends_with_a_block_scalar_is_imported() {
    let machine = Machine::new().with_goose(
        "  first:\n    type: stdio\n    cmd: first-mcp\n    args: []\n    enabled: true\n    description: |-\n      The first server,\n      on two lines.\n  second:\n    type: stdio\n    cmd: second-mcp\n    args: []\n    enabled: true\n",
    );
    let original = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(servers["first"]["command"], "first-mcp");
    assert_eq!(servers["second"]["command"], "second-mcp");
    let written = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(
        !written.contains("first-mcp") && !written.contains("second-mcp"),
        "{written}"
    );
    let undo = machine.init(&["--undo", "--json"]);
    assert_eq!(undo.code, Some(0), "{}", undo.stderr);
    assert_eq!(std::fs::read(machine.goose()).expect("read"), original);
}

/// The reviewer's second read of #718 (finding 1): a header that holds an
/// `env_keys` name beside other text becomes one secret, the whole value
/// with that name filled in, as goose sends it. The line that says to add it
/// says so, naming the header and the name; only where the secret is that
/// name's value alone (a header that is only the name, or the token after
/// `Bearer `) does it ask for the value given to goose. No value is printed.
#[rstest::rstest]
#[case::token_prefix(
    "Authorization",
    "token ${GITHUB_TOKEN}",
    "GITHUB_TOKEN",
    "the whole value of the header `Authorization`"
)]
#[case::key_prefix(
    "X-Api-Key",
    "key-$SHOP_KEY",
    "SHOP_KEY",
    "the whole value of the header `X-Api-Key`"
)]
#[case::bearer_prefix(
    "Authorization",
    "Bearer app-${TOKEN}",
    "TOKEN",
    "the token after `Bearer ` in the header `Authorization`"
)]
#[case::bearer_alone(
    "Authorization",
    "Bearer ${TOKEN}",
    "TOKEN",
    "the value you gave goose for it"
)]
#[case::name_alone(
    "X-Api-Key",
    "${ SHOP_KEY }",
    "SHOP_KEY",
    "the value you gave goose for it"
)]
fn con_002_the_secret_of_a_goose_header_with_an_env_keys_name_is_described_as_it_is_sent(
    #[case] header: &str,
    #[case] value: &str,
    #[case] key: &str,
    #[case] described: &str,
) {
    let machine = Machine::new().with_goose(&format!(
        "  remote-tools:\n    type: streamable_http\n    uri: \"https://example.com/mcp\"\n    headers: {{\"{header}\": \"{value}\"}}\n    env_keys: [{key}]\n    enabled: true\n"
    ));

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "secret_missing");
    let message = document["error"]["message"].as_str().expect("a message");
    let lines: Vec<&str> = message
        .lines()
        .filter(|line| line.contains("callgate secrets set remote-tools-"))
        .collect();
    assert_eq!(lines.len(), 1, "{message}");
    assert!(lines[0].contains(described), "{}", lines[0]);
    assert!(lines[0].contains(&format!("`{key}`")), "{}", lines[0]);
    if described != "the value you gave goose for it" {
        assert!(
            !lines[0].contains("the value you gave goose for it"),
            "{}",
            lines[0]
        );
    }
}

// --- goose: the architect's read of #718 at 5b35c027 (8172812761, 8172932587) ----------

/// Item 1: a `uri` that names an `envs` entry whose value is a secret by
/// today's rule (four characters or more) stops that server's import with
/// `invalid_server`. The message names the server, `uri` and the entry, never
/// the value, and says to write the value into the `uri` in goose's file or
/// to send it in a header: callgate.toml is a project file, and a URL in it
/// is not a secret. A shorter value is filled in, as today.
#[rstest::rstest]
#[case::two_characters("eu", false)]
#[case::three_characters("eu1", false)]
#[case::four_characters("wxyz", true)]
#[case::a_key("sk-live-CANARY-0123456789", true)]
fn con_002_a_goose_uri_naming_an_envs_entry_that_is_a_secret_stops_the_import(
    #[case] value: &str,
    #[case] refused: bool,
) {
    let machine = Machine::new().with_goose(&format!(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp?key=${{API_KEY}}\"\n    envs: {{API_KEY: \"{value}\"}}\n    enabled: true\n"
    ));
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    if refused {
        let document = assert_failed_with(&result, "invalid_server");
        let message = document["error"]["message"].as_str().expect("a message");
        assert!(
            message.contains("remote-tools")
                && message.contains("`uri`")
                && message.contains("`API_KEY`")
                && message.contains("header"),
            "{message}"
        );
        assert!(
            !result.stdout.contains(value) && !result.stderr.contains(value),
            "the value was printed"
        );
        assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
        assert!(!machine.callgate_toml().exists());
    } else {
        assert_eq!(result.code, Some(0), "{}", result.stderr);
        assert_eq!(
            servers(&machine.callgate_toml())["remote-tools"]["url"],
            format!("https://example.com/mcp?key={value}")
        );
    }
}

/// Item 2: the text goose's references fill has the field's own bound, 64
/// KiB, checked while it is built. A `uri` or a header whose references
/// would fill it past that stops the import with the field's "longer than
/// 64 KiB", naming the server and the field, and nothing changes. Each file
/// here is far below every bound; only its filled text is past 64 KiB.
#[rstest::rstest]
#[case::uri("uri")]
#[case::header("headers.X-Big")]
fn con_002_a_goose_field_filled_past_its_bound_stops_the_import(#[case] field: &str) {
    let fields = if field == "uri" {
        // 32,000 references of two characters to a value of three.
        format!(
            "    uri: \"https://example.com/mcp?r={}\"\n    envs: {{R: abc}}\n",
            "$R".repeat(32_000)
        )
    } else {
        // 200 references to a value of 400 characters.
        format!(
            "    uri: \"https://example.com/mcp\"\n    headers: {{X-Big: \"{}\"}}\n    envs: {{K: {}}}\n",
            "$K".repeat(200),
            "k".repeat(400)
        )
    };
    let machine = Machine::new().with_goose(&format!(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n{fields}    enabled: true\n"
    ));
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("remote-tools")
            && message.contains(&format!("`{field}`"))
            && message.contains("64 KiB"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Item 3, and item 6 of 8172932587 for an entry under this id: an entry
/// `init` leaves as it is, under the id `callgate`, where `init` writes its
/// own. It is goose's own `builtin` or `platform` extension, an `sse` one,
/// or one whose `type` goose v1.64.0 does not have or that has none. `init`
/// stops before it writes anything, with `invalid_client_file` naming the
/// file, the server and what the entry is, as for a disabled one, and not
/// with the re-read's "plain layout". The dry run stops the same way.
#[rstest::rstest]
#[case::builtin(
    "    type: builtin\n    bundled: true\n    enabled: true\n",
    "`builtin`"
)]
#[case::platform(
    "    type: platform\n    bundled: true\n    enabled: true\n",
    "`platform`"
)]
#[case::sse(
    "    type: sse\n    uri: \"https://old.example/sse\"\n    enabled: true\n",
    "`sse`"
)]
#[case::unknown_type("    type: frontend\n    enabled: true\n", "`frontend`")]
#[case::no_type("    cmd: other-mcp\n    args: []\n    enabled: true\n", "no `type`")]
fn con_002_a_goose_entry_init_leaves_under_the_id_callgate_stops_init(
    #[case] body: &str,
    #[case] said: &str,
) {
    let original = format!(
        "{GOOSE_BEFORE}  callgate:\n    name: callgate\n{body}{GOOSE_SERVERS}{GOOSE_AFTER}"
    );
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let dry = machine.init(&["--dry-run", "--json"]);
    let result = machine.init(&["--json"]);

    for run in [&dry, &result] {
        let document = assert_failed_with(run, "invalid_client_file");
        let message = document["error"]["message"].as_str().expect("a message");
        assert!(
            message.contains("config.yaml")
                && message.contains("server `callgate`")
                && message.contains(said),
            "{message}"
        );
        assert!(!message.contains("plain layout"), "{message}");
    }
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// Item 4: `--undo` restores every file or none. When goose's servers
/// changed since `init`, the refusal names goose's file, says the other
/// clients' files were not restored either, and says that `--undo` restores
/// them once goose's servers are put back by hand; nothing changes. Once
/// goose's file holds its servers again, `--undo` restores the others.
#[test]
fn con_002_a_refused_undo_says_the_other_clients_files_were_not_restored_either() {
    let machine = Machine::new().with_claude_code().with_goose(GOOSE_SERVERS);
    let originals = machine.client_files();
    let goose_original = std::fs::read(machine.goose()).expect("read");
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = machine.client_files();
    let goose_rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let edited = goose_rewired.replacen("--stdio", "--stdout", 1);
    assert_ne!(edited, goose_rewired);
    std::fs::write(machine.goose(), &edited).expect("the user edits goose's servers");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(
        message.contains(".claude.json") && message.contains(".mcp.json"),
        "the other clients' files are not named: {message}"
    );
    assert!(message.contains("not restored either"), "{message}");
    assert!(
        message.contains("by hand") && message.contains("--undo"),
        "{message}"
    );
    assert_eq!(machine.client_files(), rewired);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        edited
    );

    // goose's servers put back by hand, as its backup has them.
    std::fs::write(machine.goose(), &goose_original).expect("put back");
    let again = machine.init(&["--undo"]);

    assert_eq!(again.code, Some(0), "{}", again.stderr);
    assert_eq!(machine.client_files(), originals);
}

/// Item 5: goose reads YAML 1.1, where U+0085, U+2028 and U+2029 end a
/// line, and callgate's reader YAML 1.2, where they do not. In a comment
/// inside an entry, one of them starts a line of goose's own (here its
/// setting `GOOSE_TEMPERATURE`) that `init` would take out with the entry. A
/// file that holds any of the three is refused with `invalid_client_file`,
/// naming the file and the line, and nothing changes.
#[rstest::rstest]
#[case::next_line('\u{85}')]
#[case::line_separator('\u{2028}')]
#[case::paragraph_separator('\u{2029}')]
fn con_002_a_goose_file_with_a_yaml_1_1_line_break_is_refused(#[case] mark: char) {
    let machine = Machine::new().with_goose(&format!(
        "  plain:\n    type: stdio\n    cmd: plain-mcp\n    args: []\n    enabled: true # note{mark}GOOSE_TEMPERATURE: 0.5\n"
    ));
    let original = std::fs::read_to_string(machine.goose()).expect("read");
    let line = line_of(&original, &mark.to_string());

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(message.contains(&format!("line {line}")), "{message}");
    assert!(message.contains("line break"), "{message}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// Item 6 (8172932587): an entry whose `type` goose v1.64.0 does not have,
/// that has none, or whose `type` is not text, stays in goose's file as it
/// is, whatever its `enabled` says. It is not imported and not listed as
/// skipped. One warning names it, with its type or what is wrong with it,
/// and says callgate did not import it and that if goose runs it, its calls
/// do not pass through callgate. The run goes on: the file's other servers
/// and Claude Code's are imported, and `--undo` gives goose's file back.
#[rstest::rstest]
#[case::unknown_enabled("    type: frontend\n    enabled: true\n", "`frontend`")]
#[case::unknown_disabled(
    "    type: inline_python\n    code: print(1)\n    enabled: false\n",
    "`inline_python`"
)]
#[case::no_type("    cmd: other-mcp\n    args: []\n    enabled: true\n", "no `type`")]
#[case::type_not_text(
    "    type: [stdio]\n    cmd: other-mcp\n    args: []\n    enabled: true\n",
    "not text"
)]
fn con_002_a_goose_entry_of_a_type_goose_does_not_have_stays_and_is_warned_about(
    #[case] body: &str,
    #[case] said: &str,
) {
    let other = format!("  other:\n    name: other\n{body}");
    let original = format!("{GOOSE_BEFORE}{other}{GOOSE_SERVERS}{GOOSE_AFTER}");
    let machine = Machine::new().with_claude_code();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert!(!servers.contains_key("other"), "{servers:?}");
    assert_eq!(servers["filesystem"]["command"], "npx");
    assert_eq!(servers["remote-tools"]["url"], "https://example.com/mcp");
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_goose_entry_alone(&text, &[other.as_str()], &machine.callgate_toml());
    let document = document(&result);
    assert!(
        document["skipped"]
            .as_array()
            .is_none_or(|skipped| skipped.is_empty()),
        "{document}"
    );
    let named: Vec<String> = warnings(&document)
        .into_iter()
        .filter(|w| w.contains("`other`"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].contains(said), "{}", named[0]);
    assert!(named[0].contains("not import"), "{}", named[0]);
    assert!(named[0].contains("through callgate"), "{}", named[0]);

    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

// --- goose: rows owed by the architect's read of #718 (8172812761) ---------------------

/// Owed row 1: non-ASCII text before and inside goose's entries. The
/// reader's marks count characters and the splice counts bytes. The
/// imported entry is taken out whole, every other byte stays, and `--undo`
/// gives the file back byte for byte.
#[test]
fn con_002_a_goose_file_with_non_ascii_text_is_imported_and_undone() {
    const BEFORE: &str = "# réglages de goose, édités à la main — 設定\nGOOSE_PROVIDER: anthropic   # le fournisseur\nextensions:\n";
    const KEPT: &str = "  carnet:\n    type: stdio\n    name: Carnet ✍\n    description: \"Notes en français, 日本語 🚀\"\n    cmd: carnet-mcp\n    args: []\n    enabled: false\n";
    const NOTES: &str = "  notes:\n    type: stdio\n    name: notes\n    description: \"Ünïcödé ü\"\n    cmd: notes-mcp\n    args: [\"--titre\", \"été\"]\n    enabled: true\n";
    const AFTER: &str = "GOOSE_MODE: auto   # gardé ✓\n";
    let original = format!("{BEFORE}{KEPT}{NOTES}{AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    assert_eq!(servers["notes"]["command"], "notes-mcp");
    assert_eq!(servers["notes"]["args"], json!(["--titre", "été"]));
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(text.starts_with(&format!("{BEFORE}{KEPT}")), "{text}");
    assert!(text.ends_with(AFTER), "{text}");
    assert!(!text.contains("notes-mcp"), "{text}");
    let whole = yaml_json(&text);
    let mut ids: Vec<&String> = whole["extensions"]
        .as_object()
        .expect("a mapping")
        .keys()
        .collect();
    ids.sort();
    assert_eq!(ids, ["callgate", "carnet"], "{text}");

    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// Owed row 1, a byte order mark: goose's file that starts with one is
/// refused with `invalid_client_file` naming the mark, as every other
/// client's file is, and nothing changes.
#[test]
fn con_002_a_goose_file_that_starts_with_a_byte_order_mark_is_refused_naming_the_mark() {
    let original = format!("\u{feff}{GOOSE_BEFORE}{GOOSE_SERVERS}{GOOSE_AFTER}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("config.yaml") && message.contains("byte order mark"),
        "{message}"
    );
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// Owed row 1, CR LF: goose's file with CR LF line ends is imported,
/// callgate's entry takes the file's line ends, and `--undo` gives the file
/// back byte for byte.
#[test]
fn con_002_a_goose_file_with_crlf_line_ends_is_imported_and_undone() {
    let crlf = |text: &str| text.replace('\n', "\r\n");
    let original = crlf(&format!(
        "{GOOSE_BEFORE}{GOOSE_BUILTIN}{GOOSE_SERVERS}{GOOSE_AFTER}"
    ));
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["github"]["command"],
        "npx"
    );
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_eq!(
        text.matches('\n').count(),
        text.matches("\r\n").count(),
        "a line ends without CR: {text:?}"
    );
    assert!(
        text.starts_with(&crlf(&format!("{GOOSE_BEFORE}{GOOSE_BUILTIN}"))),
        "{text:?}"
    );
    assert!(text.ends_with(&crlf(GOOSE_AFTER)), "{text:?}");
    let whole = yaml_json(&text);
    let mut ids: Vec<&String> = whole["extensions"]
        .as_object()
        .expect("a mapping")
        .keys()
        .collect();
    ids.sort();
    assert_eq!(ids, ["callgate", "developer"], "{text:?}");

    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// Owed row 2: the environment names goose never passes to a server
/// (`Envs::DISALLOWED_KEYS`, compared without case) are dropped from
/// `envs` and `env_keys` with one warning each, naming the key and never
/// its value. They are not imported, and no secret is asked for; the other
/// entries are imported.
#[test]
fn con_002_environment_names_goose_never_passes_are_dropped_with_a_warning() {
    let machine = Machine::new().with_goose(
        "  toolbox:\n    type: stdio\n    name: toolbox\n    cmd: toolbox-mcp\n    args: []\n    envs: {LD_PRELOAD: /tmp/CANARY-preload.so, path: /tmp/CANARY-bin, LANG: C}\n    env_keys: [NODE_OPTIONS]\n    enabled: true\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let servers = servers(&machine.callgate_toml());
    let env = servers["toolbox"]["env"].as_object().expect("an env table");
    let keys: Vec<&str> = env.keys().map(String::as_str).collect();
    assert_eq!(keys, ["LANG"], "{env:?}");
    let all = warnings(&document(&result));
    for key in ["LD_PRELOAD", "path", "NODE_OPTIONS"] {
        let named = all
            .iter()
            .filter(|w| w.contains(&format!("`{key}`")))
            .count();
        assert_eq!(named, 1, "{key}: {all:?}");
    }
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
    let toml = std::fs::read_to_string(machine.callgate_toml()).expect("callgate.toml");
    assert!(!toml.contains("CANARY"), "{toml}");
}

/// Owed row 3: a `streamable_http` entry with `socket` connects through a
/// Unix socket, which callgate cannot: `invalid_server`, naming the server
/// and the field, and nothing changes.
#[test]
fn con_002_a_goose_socket_stops_the_import() {
    let machine = Machine::new().with_goose(
        "  local-http:\n    type: streamable_http\n    name: local-http\n    uri: \"https://example.com/mcp\"\n    socket: /run/tools.sock\n    enabled: true\n",
    );
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("local-http") && message.contains("socket"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Owed row 3, its other half: an `envs` entry shadows the `env_keys` entry
/// of the same name, as in goose. The server's variable takes the value in
/// the file, stored as a secret, and no secret is asked for.
#[test]
fn con_002_a_goose_envs_value_shadows_the_env_keys_entry_of_its_name() {
    let machine = Machine::new().with_goose(
        "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: []\n    envs: {TRACKER_TOKEN: tt-CANARY-in-the-file}\n    env_keys: [TRACKER_TOKEN]\n    enabled: true\n",
    );

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["tracker"]["env"]["TRACKER_TOKEN"],
        "secret:tracker-tracker-token"
    );
    assert_eq!(
        mock_keychain(&machine)
            .get("tracker-tracker-token")
            .map(String::as_str),
        Some("tt-CANARY-in-the-file")
    );
}

// --- goose: the architect's delta read of #718 at 25c46180 (8174381135) ----------------

/// Point 1: goose's other layers are read by the names reader, which must
/// agree with goose on where lines end. A layer that holds U+0085, U+2028
/// or U+2029 gets the warning of a layer that cannot be read, with the
/// character and its line as the reason. Behind the character here is an
/// entry under an id `init` takes out of the user file, which goose would
/// still find.
#[rstest::rstest]
#[case::next_line('\u{85}')]
#[case::line_separator('\u{2028}')]
#[case::paragraph_separator('\u{2029}')]
fn con_002_a_goose_layer_with_a_yaml_1_1_line_break_cannot_be_read(#[case] mark: char) {
    let machine = Machine::new().with_goose(GOOSE_SERVERS);
    let extra = machine.home.path().join("goose-extra.yaml");
    let layer = format!(
        "extensions:\n  other:\n    type: stdio\n    name: other\n    cmd: other-mcp\n    args: [] # note{mark}  github:\n    enabled: true\n"
    );
    write_text(&extra, &layer);
    let line = line_of(&layer, &mark.to_string());
    let extra_text = extra.display().to_string();

    let result = machine.init_with_env(
        &[("GOOSE_ADDITIONAL_CONFIG_FILES", &extra_text)],
        &["--json"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named = warnings_naming(&result, &extra);
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].contains("could not read"), "{}", named[0]);
    assert!(
        named[0].contains(&format!("U+{:04X}", u32::from(mark))),
        "{}",
        named[0]
    );
    assert!(named[0].contains(&format!("line {line}")), "{}", named[0]);
    assert_eq!(std::fs::read_to_string(&extra).expect("read"), layer);
}

/// Point 2: the text `envs` references fill, summed over one goose file's
/// `uri` and header values, is at most 64 MiB, the bound of a client file.
/// Past it `init` stops with `invalid_client_file`, naming the file and the
/// bound, and nothing changes. The file here is about 300 KB: five servers,
/// each with one `envs` value of 60,000 characters and 240 headers that name
/// it, which fill 72,000,000 bytes in all. Each header also names an
/// `env_keys` entry, whose value goose keeps, so the row tests the bound
/// without stored secrets.
#[test]
fn con_002_text_filled_over_one_goose_file_has_the_bound_of_a_client_file() {
    let value = "v".repeat(60_000);
    let headers: Vec<String> = (0..240)
        .map(|h| format!("X-H{h:03}: \"${{K}}${{S}}\""))
        .collect();
    let mut entries = String::new();
    for server in 0..5 {
        entries.push_str(&format!(
            "  remote-{server}:\n    type: streamable_http\n    name: remote-{server}\n    uri: \"https://example.com/mcp\"\n    headers: {{{}}}\n    envs: {{K: {value}}}\n    env_keys: [S]\n    enabled: true\n",
            headers.join(", ")
        ));
    }
    let machine = Machine::new().with_goose(&entries);
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_client_file");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("config.yaml") && message.contains("64 MiB"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(machine.backups(&machine.goose()).is_empty());
    assert!(!machine.callgate_toml().exists());
}

/// Point 3: goose's servers pasted back while its `callgate` entry stays are
/// refused again, and the message says to take that entry out too. With it
/// taken out, `--undo` restores every file.
#[test]
fn con_002_undo_says_to_take_the_callgate_entry_out_when_the_servers_are_put_back() {
    let machine = Machine::new().with_claude_code().with_goose(GOOSE_SERVERS);
    let originals = machine.client_files();
    let goose_original = std::fs::read_to_string(machine.goose()).expect("read");
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = machine.client_files();
    let goose_rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let edited = goose_rewired.replacen("--stdio", "--stdout", 1);
    assert_ne!(edited, goose_rewired);
    // goose's servers put back by hand, with the `callgate` entry left in.
    let pasted = edited.replacen(GOOSE_BEFORE, &format!("{GOOSE_BEFORE}{GOOSE_SERVERS}"), 1);
    assert_ne!(pasted, edited);
    std::fs::write(machine.goose(), &pasted).expect("put back, callgate left in");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(message.contains("`callgate` entry"), "{message}");
    assert_eq!(machine.client_files(), rewired);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        pasted
    );

    // The `callgate` entry taken out as well: the file as it was.
    std::fs::write(machine.goose(), &goose_original).expect("callgate taken out");
    let again = machine.init(&["--undo"]);

    assert_eq!(again.code, Some(0), "{}", again.stderr);
    assert_eq!(machine.client_files(), originals);
}

/// Point 4: a `type` from goose's file is cut at 64 characters and escaped
/// in its warning. One of 85 characters that starts with an escape character
/// gives its first 64, then `…`, and no control character.
#[test]
fn con_002_a_long_goose_type_with_a_control_character_is_cut_and_escaped() {
    let machine = Machine::new().with_goose(&format!(
        "  odd:\n    name: odd\n    type: \"\\e[31m{}\"\n    enabled: true\n{GOOSE_SERVERS}",
        "x".repeat(80)
    ));

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let named: Vec<String> = warnings(&document(&result))
        .into_iter()
        .filter(|w| w.contains("`odd`"))
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    let warning = &named[0];
    assert!(
        warning.contains(&format!("[31m{}…", "x".repeat(59))),
        "{warning}"
    );
    assert!(!warning.contains(&"x".repeat(60)), "{warning}");
    assert!(!warning.chars().any(char::is_control), "{warning:?}");
}

/// Point 4: the text after a field's last reference counts toward its
/// bound. A `uri` of exactly 64 KiB whose one reference fills one character
/// more is past it, and the part after the reference takes it over.
#[test]
fn con_002_a_goose_uri_filled_past_its_bound_by_its_tail_stops_the_import() {
    let prefix = "https://example.com/mcp?r=$R&pad=";
    let uri = format!("{prefix}{}", "y".repeat(64 * 1024 - prefix.len()));
    assert_eq!(uri.len(), 64 * 1024);
    let machine = Machine::new().with_goose(&format!(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"{uri}\"\n    envs: {{R: abc}}\n    enabled: true\n"
    ));
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("remote-tools") && message.contains("`uri`") && message.contains("64 KiB"),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Point 4: a secret's length is counted in characters, as today's rule
/// counts it. An `envs` value of three characters and five bytes in a `uri`
/// is filled in.
#[test]
fn con_002_a_goose_uri_value_of_three_characters_in_more_bytes_is_filled_in() {
    let machine = Machine::new().with_goose(
        "  remote-tools:\n    type: streamable_http\n    name: remote-tools\n    uri: \"https://example.com/mcp?city=${CITY}\"\n    envs: {CITY: été}\n    enabled: true\n",
    );

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["remote-tools"]["url"],
        "https://example.com/mcp?city=été"
    );
}

/// Point 4: an entry `init` leaves under the id `callgate` stops `init` only
/// when `init` would write its own entry beside it. With nothing to import
/// from goose's file, the other client's servers are imported and goose's
/// file is untouched.
#[test]
fn con_002_a_left_callgate_entry_with_nothing_to_import_from_goose_does_not_stop_init() {
    let original = format!(
        "{GOOSE_BEFORE}  callgate:\n    name: callgate\n    type: builtin\n    bundled: true\n    enabled: true\n{GOOSE_AFTER}"
    );
    let machine = Machine::new().with_claude_code();
    write_text(&machine.goose(), &original);

    let result = machine.init(&["--json"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["filesystem"]["command"],
        "npx"
    );
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
    assert!(machine.backups(&machine.goose()).is_empty());
}

/// An enabled entry goose cannot read, for a field other than `enabled`,
/// stops the import, naming the server and the field (addition 3 of
/// 8166093952, point 2 of 8172932587): goose skips such an entry and never
/// runs it, so importing it would start what goose does not. The reviewer's
/// row read of #718 (8175229304), as written there.
#[rstest::rstest]
#[case::no_cmd("type: stdio\n    args: []", "cmd")]
#[case::no_args("type: stdio\n    cmd: broken-mcp", "args")]
#[case::no_uri("type: streamable_http", "uri")]
#[case::cmd_not_text("type: stdio\n    cmd: 5\n    args: []", "cmd")]
#[case::args_not_a_list("type: stdio\n    cmd: broken-mcp\n    args: --all", "args")]
#[case::an_arg_not_text("type: stdio\n    cmd: broken-mcp\n    args: [5]", "args")]
#[case::an_env_value_not_text(
    "type: stdio\n    cmd: broken-mcp\n    args: []\n    envs: {PORT: 80}",
    "envs.PORT"
)]
#[case::a_header_not_text(
    "type: streamable_http\n    uri: \"https://example.com/mcp\"\n    headers: {X-Team: 7}",
    "headers.X-Team"
)]
fn con_002_a_goose_entry_goose_cannot_read_stops_the_import(
    #[case] fields: &str,
    #[case] field: &str,
) {
    let machine = Machine::new().with_goose(&format!(
        "{GOOSE_SERVERS}  broken:\n    {fields}\n    enabled: true\n"
    ));
    let before = std::fs::read(machine.goose()).expect("read");

    let result = machine.init(&["--json"]);

    let document = assert_failed_with(&result, "invalid_server");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("broken") && message.contains(&format!("`{field}`")),
        "{message}"
    );
    assert_eq!(std::fs::read(machine.goose()).expect("read"), before);
    assert!(!machine.callgate_toml().exists());
}

/// Point 3 of 8174381135, its other half: goose's entries are compared as
/// written, in the backup's order. Put back in another order, with the
/// `callgate` entry taken out, they are refused, and the message says how
/// they are compared; in the backup's order, `--undo` restores every file.
#[test]
fn con_002_undo_compares_gooses_entries_in_the_backups_order() {
    let machine = Machine::new().with_claude_code().with_goose(GOOSE_SERVERS);
    let originals = machine.client_files();
    let goose_original = std::fs::read_to_string(machine.goose()).expect("read");
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = machine.client_files();
    let at = GOOSE_SERVERS.find("  remote-tools:").expect("two entries");
    let (github, remote) = GOOSE_SERVERS.split_at(at);
    let swapped = format!("{GOOSE_BEFORE}{remote}{github}{GOOSE_AFTER}");
    std::fs::write(machine.goose(), &swapped).expect("put back in another order");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "servers_changed");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(message.contains("config.yaml"), "{message}");
    assert!(
        message.contains("as written") && message.contains("order"),
        "{message}"
    );
    assert_eq!(machine.client_files(), rewired);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        swapped
    );

    std::fs::write(machine.goose(), &goose_original).expect("in the backup's order");
    let again = machine.init(&["--undo"]);

    assert_eq!(again.code, Some(0), "{}", again.stderr);
    assert_eq!(machine.client_files(), originals);
}

/// The fuzz run of `init_yaml_spans` at `ccb1d993` (8176984212; ruling
/// 8180033813 on #718): an imported entry whose last lines are empty list
/// items (`-` with no value) is taken out whole. Such an item has no text,
/// and the entry must still end after its line, or the splice leaves it
/// under callgate's entry and `init` refuses a file it read. The entry
/// goes with every one of its lines, every other byte stays, and `--undo`
/// gives the file back byte for byte.
#[rstest::rstest]
#[case::before_another_entry("    - checked\n    -\n", true)]
#[case::with_a_comment("    - checked\n    -   # to do\n", true)]
#[case::nested_at_the_end_of_the_file("    - checked\n    - -", false)]
fn con_002_a_goose_entry_ending_in_empty_list_items_is_taken_out_whole(
    #[case] items: &str,
    #[case] kept_after: bool,
) {
    const BEFORE: &str = "# goose's settings\nGOOSE_PROVIDER: anthropic\nextensions:\n";
    const KEPT: &str = "  carnet:\n    type: stdio\n    name: carnet\n    cmd: carnet-mcp\n    args: []\n    enabled: false\n";
    let tracker = format!(
        "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: [\"--all\"]\n    enabled: true\n    notes:\n{items}"
    );
    let original = if kept_after {
        format!("{BEFORE}{tracker}{KEPT}")
    } else {
        format!("{BEFORE}{KEPT}{tracker}")
    };
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["tracker"]["command"],
        "tracker-mcp"
    );
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    if kept_after {
        assert!(text.starts_with(BEFORE) && text.ends_with(KEPT), "{text}");
    } else {
        assert!(text.starts_with(&format!("{BEFORE}{KEPT}")), "{text}");
    }
    for gone in ["tracker-mcp", "notes:", "- checked", "to do", "- -"] {
        assert!(!text.contains(gone), "{gone:?} stayed: {text}");
    }
    let whole = yaml_json(&text);
    let mut ids: Vec<&String> = whole["extensions"]
        .as_object()
        .expect("a mapping")
        .keys()
        .collect();
    ids.sort();
    assert_eq!(ids, ["callgate", "carnet"], "{text}");

    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// The second fuzz input of #718 (8180613951; ruling 8180661409): `--undo`
/// of a goose file changed since `init`, whose servers were two runs with a
/// comment between them, the first ending in a block scalar (`|`). Undo
/// puts the runs back next to each other: the blank lines that followed the
/// comment in the backup do not land after the block scalar, where YAML
/// would take them into its value or refuse a tab. Every server comes back
/// with the value it had, and the change made since `init` stays.
#[rstest::rstest]
#[case::empty_then_a_tab_line("    description: |\n", "\t\t\n")]
#[case::keeping_its_last_lines("    description: |+\n      notes\n", "\n")]
#[case::spaces_deeper_than_its_text("    description: |\n      notes\n", "            \n")]
fn con_002_undo_keeps_a_block_scalar_that_ends_a_run_of_goose_servers(
    #[case] last: &str,
    #[case] blank: &str,
) {
    const BEFORE: &str = "GOOSE_MODEL: claude-sonnet\nextensions:\n";
    const SECOND: &str = "  notes:\n    type: stdio\n    name: notes\n    cmd: notes-mcp\n    args: []\n    enabled: true\n";
    let first = format!(
        "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: []\n    enabled: true\n{last}"
    );
    let original =
        format!("{BEFORE}{first}  # the second server\n{blank}{SECOND}GOOSE_MODE: auto\n");
    let servers_before = yaml_json(&original)["extensions"].clone();
    let machine = Machine::new();
    write_text(&machine.goose(), &original);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    // A change outside the servers since `init`, so undo puts the runs back
    // in place of callgate's entry, not the backup whole.
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let changed = rewired.replacen("GOOSE_MODEL: claude-sonnet", "GOOSE_MODEL: claude-opus", 1);
    assert_ne!(changed, rewired);
    std::fs::write(machine.goose(), &changed).expect("a change since init");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(text.starts_with("GOOSE_MODEL: claude-opus\n"), "{text}");
    assert_eq!(yaml_json(&text)["extensions"], servers_before, "{text:?}");
}

/// The mutants of the fix for the first fuzz input (run 52488037759): an
/// entry whose last field is a flow list closed on a line of its own ends
/// after that line. The `]` is no scalar, but the parser marks it with text
/// of its own, so it counts toward where its entry ends.
#[test]
fn con_002_a_goose_entry_ending_in_a_flow_list_on_its_own_lines_is_taken_out_whole() {
    const BEFORE: &str = "# goose's settings\nGOOSE_PROVIDER: anthropic\nextensions:\n";
    const TRACKER: &str = "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    enabled: true\n    args: [\n      \"--all\",\n      \"--quiet\"\n      ]\n";
    const KEPT: &str = "  carnet:\n    type: stdio\n    name: carnet\n    cmd: carnet-mcp\n    args: []\n    enabled: false\n";
    let original = format!("{BEFORE}{TRACKER}{KEPT}");
    let machine = Machine::new();
    write_text(&machine.goose(), &original);

    let result = machine.init(&[]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        servers(&machine.callgate_toml())["tracker"]["args"],
        json!(["--all", "--quiet"])
    );
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(text.starts_with(BEFORE) && text.ends_with(KEPT), "{text}");
    assert!(
        !text.contains("--quiet") && !text.contains("      ]\n"),
        "{text}"
    );
    let undone = machine.init(&["--undo"]);
    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original
    );
}

/// The reviewer's delta read 8182232818, finding 1: `--undo` of a goose
/// file changed since `init` elsewhere, whose servers were two runs with
/// text between them, the second ending in a block scalar. The text between
/// the runs is as `init` left it, so undo puts the runs and that text back
/// as they stood: the file is the original with the later change, byte for
/// byte. Put after the block scalar, YAML would take a deeper comment into
/// its value, or `|+` the blank line before a comment.
#[rstest::rstest]
#[case::a_comment_deeper_than_the_entries(
    "      # turn on later\n",
    "    description: |\n      notes\n"
)]
#[case::a_blank_line_before_a_comment("\n  # second\n", "    description: |+\n      notes\n")]
fn con_002_undo_puts_the_text_between_goose_runs_back_in_place(
    #[case] between: &str,
    #[case] last: &str,
) {
    const TRACKER: &str = "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: []\n    enabled: true\n";
    const NOTES: &str = "  notes:\n    type: stdio\n    name: notes\n    cmd: notes-mcp\n    args: []\n    enabled: true\n";
    let original = format!(
        "GOOSE_MODEL: claude-sonnet\nextensions:\n{TRACKER}{between}{NOTES}{last}GOOSE_MODE: auto\n"
    );
    let machine = Machine::new();
    write_text(&machine.goose(), &original);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(!rewired.contains("tracker-mcp"), "{rewired}");
    // A change outside the servers since `init`, so undo puts the runs back
    // in place of callgate's entry, not the backup whole.
    let changed = rewired.replacen("GOOSE_MODE: auto", "GOOSE_MODE: smart_approve", 1);
    assert_ne!(changed, rewired);
    std::fs::write(machine.goose(), &changed).expect("a change since init");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original.replacen("GOOSE_MODE: auto", "GOOSE_MODE: smart_approve", 1)
    );
}

/// The other side of the row above: text between goose's runs that changed
/// since `init` is not the backup's, so undo puts the runs back next to
/// each other at callgate's entry and leaves that text where it is now,
/// after them. The change made to it stays.
#[test]
fn con_002_undo_keeps_a_changed_comment_between_goose_runs() {
    const BEFORE: &str = "GOOSE_MODEL: claude-sonnet\nextensions:\n";
    const TRACKER: &str = "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: []\n    enabled: true\n";
    const NOTES: &str = "  notes:\n    type: stdio\n    name: notes\n    cmd: notes-mcp\n    args: []\n    enabled: true\n";
    let original = format!("{BEFORE}{TRACKER}  # the second server\n{NOTES}GOOSE_MODE: auto\n");
    let servers_before = yaml_json(&original)["extensions"].clone();
    let machine = Machine::new();
    write_text(&machine.goose(), &original);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let changed = rewired.replacen(
        "  # the second server\n",
        "  # the second server, checked\n",
        1,
    );
    assert_ne!(changed, rewired);
    std::fs::write(machine.goose(), &changed).expect("a change since init");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    let text = std::fs::read_to_string(machine.goose()).expect("read");
    assert_eq!(
        text,
        format!("{BEFORE}{TRACKER}{NOTES}  # the second server, checked\nGOOSE_MODE: auto\n")
    );
    assert_eq!(yaml_json(&text)["extensions"], servers_before, "{text:?}");
}

/// Ruling 8182336724, item 4: the first of the reviewer's files with the
/// comment between the runs changed after `init`. That text is not the
/// backup's, so undo puts the runs next to each other with the comment
/// after them, where YAML would read it into the block scalar that ends the
/// last run. `--undo` refuses with `invalid_client_file`, writes nothing,
/// and names the backup.
#[test]
fn con_002_undo_refuses_when_a_changed_comment_between_goose_runs_would_join_a_value() {
    const TRACKER: &str = "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: []\n    enabled: true\n";
    const NOTES: &str = "  notes:\n    type: stdio\n    name: notes\n    cmd: notes-mcp\n    args: []\n    enabled: true\n    description: |\n      notes\n";
    let original = format!(
        "GOOSE_MODEL: claude-sonnet\nextensions:\n{TRACKER}      # turn on later\n{NOTES}GOOSE_MODE: auto\n"
    );
    let machine = Machine::new();
    write_text(&machine.goose(), &original);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    let edited = rewired.replacen("# turn on later", "# turn on next week", 1);
    assert_ne!(edited, rewired);
    std::fs::write(machine.goose(), &edited).expect("the comment changed since init");

    let undone = machine.init(&["--undo", "--json"]);

    let document = assert_failed_with(&undone, "invalid_client_file");
    let backups = machine.backups(&machine.goose());
    assert_eq!(backups.len(), 1, "{backups:?}");
    let name = backups[0]
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(document.to_string().contains(&name), "{document}");
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        edited
    );
}

/// Ruling 8182336724, item 4: a kept extension (turned off) between two
/// imported ones, and a change elsewhere in the file after `init`. After
/// `--undo` the three stand in the backup's order, each with its lines as
/// they were.
#[test]
fn con_002_undo_puts_a_kept_goose_extension_back_between_the_imported_ones() {
    const TRACKER: &str = "  tracker:\n    type: stdio\n    name: tracker\n    cmd: tracker-mcp\n    args: []\n    enabled: true\n";
    const KEPT: &str = "  carnet:\n    type: stdio\n    name: carnet\n    cmd: carnet-mcp\n    args: []\n    enabled: false\n";
    const NOTES: &str = "  notes:\n    type: stdio\n    name: notes\n    cmd: notes-mcp\n    args: []\n    enabled: true\n";
    let original = format!(
        "GOOSE_MODEL: claude-sonnet\nextensions:\n{TRACKER}{KEPT}{NOTES}GOOSE_MODE: auto\n"
    );
    let machine = Machine::new();
    write_text(&machine.goose(), &original);
    let imported = machine.init(&[]);
    assert_eq!(imported.code, Some(0), "{}", imported.stderr);
    let rewired = std::fs::read_to_string(machine.goose()).expect("read");
    assert!(
        rewired.contains(KEPT) && !rewired.contains("notes-mcp"),
        "{rewired}"
    );
    let changed = rewired.replacen("GOOSE_MODE: auto", "GOOSE_MODE: chat", 1);
    assert_ne!(changed, rewired);
    std::fs::write(machine.goose(), &changed).expect("a change since init");

    let undone = machine.init(&["--undo"]);

    assert_eq!(undone.code, Some(0), "{}", undone.stderr);
    assert_eq!(
        std::fs::read_to_string(machine.goose()).expect("read"),
        original.replacen("GOOSE_MODE: auto", "GOOSE_MODE: chat", 1)
    );
}

// --- what init prints of a client file --------------------------------------------

/// A name as a client file may hold it: ESC with a CSI, an OSC 8 link ended
/// by BEL, a carriage return, a C1 CSI and U+202E.
const TERMINAL_NAME: &str =
    "a\u{1b}[31mRED\u{1b}]8;;http://x\u{7}link\u{1b}]8;;\u{7}\rb\u{9b}2J\u{202e}z";
/// An environment variable's name with the same.
const TERMINAL_KEY: &str = "K\u{1b}[2J\u{7}\r\u{9b}1m\u{202e}";

/// `text` as a TOML basic string or a YAML double-quoted one: every
/// character outside printable ASCII as `\uXXXX`.
fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\u{:04X}", u32::from(c))),
        }
    }
    out.push('"');
    out
}

/// What a client file in [`terminal_clients`] holds of [`TERMINAL_NAME`]
/// and [`TERMINAL_KEY`].
#[derive(Clone, Copy, Debug)]
enum Terminal {
    /// The server is named [`TERMINAL_NAME`], with a short value under `K`:
    /// `init` imports it, so a dry run lists it on stdout and a run warns
    /// on stderr that it did not list its tools.
    Name,
    /// The server's environment names [`TERMINAL_KEY`], which `init`
    /// refuses as a variable's name, naming the server and the variable.
    Key,
    /// The server's command is a number, which `init` refuses, naming the
    /// server.
    Broken,
}

/// Each client `init` reads: its `--client`, and a file of its own in
/// `machine` with one server named [`TERMINAL_NAME`], as `terminal` says.
fn terminal_clients(machine: &Machine, terminal: Terminal) -> Vec<&'static str> {
    let broken = matches!(terminal, Terminal::Broken);
    let key = match terminal {
        Terminal::Key => TERMINAL_KEY,
        Terminal::Name | Terminal::Broken => "K",
    };
    let command = if broken { json!(5) } else { json!("true") };
    let server = json!({"command": command, "args": [], "env": {key: "ab"}});
    write_json(
        &machine.claude_project(),
        &json!({"mcpServers": {TERMINAL_NAME: server}}),
    );
    write_json(
        &machine.cursor_project(),
        &json!({"mcpServers": {TERMINAL_NAME: server}}),
    );
    let desktop = machine.claude_desktop();
    std::fs::create_dir_all(desktop.parent().expect("a parent")).expect("mkdir");
    write_json(&desktop, &json!({"mcpServers": {TERMINAL_NAME: server}}));
    let mut vscode = server.clone();
    vscode["type"] = json!("stdio");
    write_json(
        &machine.vscode_workspace(),
        &json!({"servers": {TERMINAL_NAME: vscode}}),
    );
    let codex = machine.codex_project();
    std::fs::create_dir_all(codex.parent().expect("a parent")).expect("mkdir");
    // A field that limits the tools draws a warning naming the server as
    // the file names it: Codex's `enabled_tools`, below goose's
    // `available_tools`.
    let limit = if matches!(terminal, Terminal::Name) {
        "enabled_tools = [\"a\"]\n"
    } else {
        ""
    };
    let command = if broken {
        "5".to_owned()
    } else {
        quoted("true")
    };
    std::fs::write(
        &codex,
        format!(
            "[mcp_servers.{}]\ncommand = {command}\nargs = []\nenv = {{ {} = \"ab\" }}\n{limit}",
            quoted(TERMINAL_NAME),
            quoted(key)
        ),
    )
    .expect("write");
    let goose = machine.goose();
    std::fs::create_dir_all(goose.parent().expect("a parent")).expect("mkdir");
    let cmd = if broken { "5" } else { "\"true\"" };
    let limit = if matches!(terminal, Terminal::Name) {
        "    available_tools:\n    - a\n"
    } else {
        ""
    };
    std::fs::write(
        &goose,
        format!(
            "extensions:\n  {}:\n    name: x\n    type: stdio\n    enabled: true\n    cmd: {cmd}\n    args: []\n    envs:\n      {}: ab\n{limit}",
            quoted(TERMINAL_NAME),
            quoted(key)
        ),
    )
    .expect("write");
    vec![
        "claude-code",
        "cursor",
        "claude-desktop",
        "codex",
        "vscode",
        "goose",
    ]
}

/// The characters of `text` a terminal would get raw although the CLI's
/// rule (`escape::line`, `callgate_proto::text::raw_chars`) does not show
/// them raw: every one is a failure, whichever line it is on, so a line
/// the row cannot read is not passed over.
fn not_raw(text: &str) -> Vec<char> {
    callgate_proto::text::raw_chars(text)
        .filter(|(c, raw)| !raw && *c != '\n')
        .map(|(c, _)| c)
        .collect()
}

/// CON-002: whatever `init` prints of a client file, on stdout and on
/// stderr, for a run and a dry run, an import (its plan and its warnings)
/// and two refusals, for each client it reads, goes through the CLI's escape: no control character,
/// C1 character or bidirectional override of a server's or a variable's
/// name reaches the terminal. And the names are there, escaped, so the
/// row does not pass on output that leaves them out.
#[test]
fn con_002_init_prints_no_control_character_a_client_file_holds() {
    for terminal in [Terminal::Name, Terminal::Key, Terminal::Broken] {
        let probe = Machine::new();
        for client in terminal_clients(&probe, terminal) {
            for dry in [true, false] {
                let machine = Machine::new();
                terminal_clients(&machine, terminal);
                let mut args = vec!["--client", client, "--secrets", "env", "--color", "never"];
                if dry {
                    args.push("--dry-run");
                }
                let result = machine.init(&args);
                let case = format!("--client {client}, dry run {dry}, {terminal:?}");
                for (stream, text) in [("stdout", &result.stdout), ("stderr", &result.stderr)] {
                    let raw = not_raw(text);
                    assert!(raw.is_empty(), "{case}: {stream} holds {raw:?}:\n{text}");
                }
                let both = format!("{}{}", result.stdout, result.stderr);
                // The names as `escape::line` writes them.
                let name = callgate_proto::text::escape_untrusted(TERMINAL_NAME, false);
                let key = callgate_proto::text::escape_untrusted(TERMINAL_KEY, false);
                if matches!(terminal, Terminal::Name) && ["codex", "goose"].contains(&client) {
                    let warning = result
                        .stderr
                        .lines()
                        .find(|line| line.contains("which limits the tools the model gets"));
                    assert!(
                        warning.is_some_and(|line| line.contains(&name)),
                        "{case}: no warning's own line names the server, escaped:\n{}",
                        result.stderr
                    );
                }
                if matches!(terminal, Terminal::Key) {
                    assert!(
                        both.contains(&key),
                        "{case}: the variable's name is not printed, escaped:\n{both}"
                    );
                }
                assert!(
                    both.contains("RED") && both.contains("\\u{202e}"),
                    "{case}: the server's name is not printed:\n{both}"
                );
            }
        }
    }
}

/// CON-002: `init --json` prints its document as the other commands do
/// (`escape::json`): every character the CLI's rule does not show raw is a
/// `\uXXXX` escape, and the document still reads back with the names as
/// the file holds them.
#[test]
fn con_002_init_json_prints_no_control_character_a_client_file_holds() {
    for client in ["claude-code", "codex", "vscode", "goose"] {
        let machine = Machine::new();
        terminal_clients(&machine, Terminal::Name);
        let result = machine.init(&[
            "--client",
            client,
            "--secrets",
            "env",
            "--dry-run",
            "--json",
        ]);
        let raw = not_raw(&result.stdout);
        assert!(
            raw.is_empty(),
            "--client {client}: --json holds {raw:?}:\n{}",
            result.stdout
        );
        let document: Value = serde_json::from_str(result.stdout.trim()).expect("one document");
        fn strings(value: &Value, out: &mut Vec<String>) {
            match value {
                Value::String(text) => out.push(text.clone()),
                Value::Array(items) => items.iter().for_each(|v| strings(v, out)),
                Value::Object(map) => map.iter().for_each(|(k, v)| {
                    out.push(k.clone());
                    strings(v, out);
                }),
                _ => {}
            }
        }
        let mut found = Vec::new();
        strings(&document, &mut found);
        assert!(
            found.iter().any(|text| text.contains(TERMINAL_NAME)),
            "--client {client}: the document does not hold the server's name as the file does: {document}"
        );
    }
}

// --- the text variables expand to ------------------------------------------------

/// A value of `LONG`: long enough that a field of references to it passes
/// the field's bound, and never in a message.
fn long_value(length: usize) -> String {
    "L0ngValue".repeat(length / 9 + 1)[..length].to_owned()
}

/// CON-002: a field whose references expand past 64 KiB is refused, naming
/// the file and the field and not the value, for Claude Code's `${VAR}` and
/// VS Code's `${env:VAR}`.
#[test]
fn con_002_a_field_whose_variables_expand_past_its_bound_is_refused() {
    let value = long_value(1024);
    for (client, write) in [("claude-code", "claude"), ("vscode", "vscode")] {
        let machine = Machine::new();
        let (path, reference) = if write == "claude" {
            (machine.claude_project(), "${LONG}")
        } else {
            (machine.vscode_workspace(), "${env:LONG}")
        };
        let server = json!({"type": "stdio", "command": "true", "args": [reference.repeat(5000)]});
        let key = if write == "claude" {
            "mcpServers"
        } else {
            "servers"
        };
        write_json(&path, &json!({key: {"s": server}}));
        let result = machine.init_with_env(
            &[("LONG", &value)],
            &["--client", client, "--secrets", "env", "--dry-run"],
        );
        assert_eq!(result.code, Some(1), "--client {client}: {}", result.stderr);
        let file = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(
            result.stderr.contains("`args`")
                && result.stderr.contains("64 KiB")
                && result.stderr.contains(&file),
            "--client {client}: {}",
            result.stderr
        );
        assert!(
            !result.stderr.contains(&value[..64]),
            "--client {client}: the value is shown"
        );
    }
}

/// CON-002: the text one client file's variables expand to is bounded as a
/// whole, at a client file's own bound, 64 MiB: a file of many fields, each
/// within its own bound, is refused once their expanded text passes it,
/// naming the file and not the value.
#[test]
fn con_002_a_files_variables_expand_within_a_client_files_bound() {
    let value = long_value(7000);
    let machine = Machine::new();
    // Five servers of 220 arguments, each argument 9 references: 63,000
    // bytes each once expanded, within a field's bound; 69.3 MB in all.
    let args: Vec<Value> = (0..220).map(|_| json!("${LONG}".repeat(9))).collect();
    let servers: serde_json::Map<String, Value> = (0..5)
        .map(|n| (format!("s{n}"), json!({"command": "true", "args": args})))
        .collect();
    write_json(&machine.claude_project(), &json!({"mcpServers": servers}));
    let result = machine.init_with_env(
        &[("LONG", &value)],
        &["--client", "claude-code", "--secrets", "env", "--dry-run"],
    );
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains("64 MiB") && result.stderr.contains(".mcp.json"),
        "{}",
        result.stderr
    );
    assert!(!result.stderr.contains(&value[..64]), "the value is shown");
}

/// CON-002: what `init` holds as secrets (each literal value of 4
/// characters or more, and each header value) is bounded in all, at 1 MiB
/// for the whole run (`..._bounded_over_the_run`); here one client file
/// passes it alone, and `init` refuses it, naming it and no value.
#[test]
fn con_002_the_values_init_keeps_as_secrets_from_a_file_are_bounded() {
    let machine = Machine::new();
    // 20 servers, each with one value of 60,000 bytes of its own: 1.2 MB.
    let servers: serde_json::Map<String, Value> = (0..20)
        .map(|n| {
            let value = format!("{n:02}-{}", long_value(59_997));
            (
                format!("s{n}"),
                json!({"command": "true", "env": {"TOKEN": value}}),
            )
        })
        .collect();
    write_json(&machine.claude_project(), &json!({"mcpServers": servers}));
    let result = machine.init(&["--client", "claude-code", "--secrets", "env", "--dry-run"]);
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains("1 MiB") && result.stderr.contains(".mcp.json"),
        "{}",
        result.stderr
    );
    assert!(!result.stderr.contains(&long_value(64)), "a value is shown");
}

/// CON-002: the bound on what `init` holds as secrets is for the whole run,
/// not for each file or each section of one: two client files, and the
/// two sections of one `~/.claude.json`, each under 1 MiB of values and
/// together over it, are refused, naming the file being read and no value
/// (the architect's 6561248829, point 2, and 6561566842, finding 2).
#[test]
fn con_002_the_values_init_keeps_as_secrets_are_bounded_over_the_run() {
    // 10 servers, each with a value of 60,000 bytes of its own: 600 kB.
    let servers = |file: usize| -> serde_json::Map<String, Value> {
        (0..10)
            .map(|n| {
                let value = format!("{file}{n:02}-{}", long_value(59_996));
                (
                    format!("s{file}{n}"),
                    json!({"command": "true", "env": {"TOKEN": value}}),
                )
            })
            .collect()
    };
    let files = Machine::new();
    write_json(&files.claude_project(), &json!({"mcpServers": servers(1)}));
    write_json(&files.cursor_project(), &json!({"mcpServers": servers(2)}));
    let sections = Machine::new();
    let project = sections.project_path().display().to_string();
    write_json(
        &sections.claude_user(),
        &json!({"mcpServers": servers(1), "projects": {project: {"mcpServers": servers(2)}}}),
    );
    for (case, machine, args) in [
        ("two files", &files, vec!["--secrets", "env", "--dry-run"]),
        (
            "two sections of one file",
            &sections,
            vec!["--client", "claude-code", "--secrets", "env", "--dry-run"],
        ),
    ] {
        let result = machine.init(&args);
        assert_eq!(result.code, Some(1), "{case}: {}", result.stderr);
        assert!(
            result.stderr.contains("1 MiB") && result.stderr.contains(".json"),
            "{case}: {}",
            result.stderr
        );
        assert!(
            !result.stderr.contains(&long_value(64)),
            "{case}: a value is shown"
        );
        if case == "two files" {
            // The refusal names the second file read, where the count
            // passed, and not the first (the tester's note, 6563215007).
            assert!(
                result.stderr.contains("/.cursor/mcp.json")
                    && !result.stderr.contains("/.mcp.json"),
                "{case}: {}",
                result.stderr
            );
        }
    }
}

/// CON-002: a VS Code input whose id holds ESC, a CSI and U+202E, for
/// `--secrets env` and `--secrets file`. The failure lists the line to add
/// for the input's secret, and nothing it prints is raw; the `--json`
/// document holds the id, escaped, as the input of the server's secret (the
/// architect's 6561566842, finding 3). A listed line holds no text of the
/// file at this head (an input's note is fixed text), so the escape of each
/// listed line has its own row, `printed::tests`.
#[test]
fn con_002_init_prints_the_lines_a_failure_lists_escaped() {
    let id = "tok\u{1b}[2J\u{202e}x";
    let server =
        json!({"type": "stdio", "command": "true", "env": {"K": format!("${{input:{id}}}")}});
    for (store, line) in [("env", "CALLGATE_SECRET_S_K"), ("file", "\"s-k\"")] {
        let machine = Machine::new();
        write_json(
            &machine.vscode_workspace(),
            &json!({"servers": {"s": server}}),
        );
        let result = machine.init(&["--client", "vscode", "--secrets", store, "--dry-run"]);
        assert_eq!(result.code, Some(1), "--secrets {store}: {}", result.stderr);
        let raw = not_raw(&result.stderr);
        assert!(
            raw.is_empty(),
            "--secrets {store}: stderr holds {raw:?}:\n{}",
            result.stderr
        );
        assert!(
            result.stderr.contains(line),
            "--secrets {store}: no line for the input's secret:\n{}",
            result.stderr
        );
        let result = machine.init(&[
            "--client",
            "vscode",
            "--secrets",
            store,
            "--dry-run",
            "--json",
        ]);
        let raw = not_raw(&result.stdout);
        assert!(
            raw.is_empty(),
            "--secrets {store} --json: holds {raw:?}:\n{}",
            result.stdout
        );
        let document: Value = serde_json::from_str(result.stdout.trim()).expect("one document");
        assert_eq!(
            document["servers"][0]["secrets"][0]["input"],
            json!(id),
            "--secrets {store} --json: {document}"
        );
    }
}

/// CON-002: a client file's variables are bounded over the whole file,
/// every section of it, and each file has its own bound (the reviewer's
/// second read, 6561234771, finding 2). `~/.claude.json`'s user section
/// and this project's local one, 41.6 MB each once expanded, are refused
/// together at 64 MiB; a `.mcp.json` and a `.cursor/mcp.json` of 41.6 MB
/// each are not refused for it.
#[test]
fn con_002_a_files_variables_are_bounded_over_all_its_sections_and_each_file_alone() {
    let value = long_value(7000);
    // Three servers of 220 arguments of 63,000 bytes once expanded: 41.6 MB.
    let servers = || -> serde_json::Map<String, Value> {
        let args: Vec<Value> = (0..220).map(|_| json!("${LONG}".repeat(9))).collect();
        (0..3)
            .map(|n| (format!("s{n}"), json!({"command": "true", "args": args})))
            .collect()
    };
    let sections = Machine::new();
    let project = sections.project_path().display().to_string();
    write_json(
        &sections.claude_user(),
        &json!({"mcpServers": servers(), "projects": {project: {"mcpServers": servers()}}}),
    );
    let result = sections.init_with_env(
        &[("LONG", &value)],
        &["--client", "claude-code", "--secrets", "env", "--dry-run"],
    );
    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(
        result.stderr.contains("64 MiB") && result.stderr.contains(".claude.json"),
        "two sections of one file: {}",
        result.stderr
    );
    assert!(!result.stderr.contains(&value[..64]), "the value is shown");

    let files = Machine::new();
    write_json(&files.claude_project(), &json!({"mcpServers": servers()}));
    write_json(&files.cursor_project(), &json!({"mcpServers": servers()}));
    let result = files.init_with_env(&[("LONG", &value)], &["--secrets", "env", "--dry-run"]);
    assert!(
        !result.stderr.contains("64 MiB"),
        "two files, each within the bound, refused for it: {}",
        result.stderr
    );
}

/// CON-002: a value Codex's config reads from the environment
/// (`bearer_token_env_var`, `env_http_headers`) has the bound of any value,
/// 64 KiB: past it, `init` refuses the server, naming it and the variable,
/// never the value (the architect's 6561566842).
#[test]
fn con_002_a_value_codex_reads_from_the_environment_is_bounded() {
    let value = long_value(70_000);
    for field in [
        "bearer_token_env_var = \"BIG\"",
        "env_http_headers = { \"X-Key\" = \"BIG\" }",
    ] {
        let machine = Machine::new();
        let codex = machine.codex_project();
        std::fs::create_dir_all(codex.parent().expect("a parent")).expect("mkdir");
        std::fs::write(
            &codex,
            format!("[mcp_servers.remote]\nurl = \"https://mcp.example/mcp\"\n{field}\n"),
        )
        .expect("write");
        let result = machine.init_with_env(
            &[("BIG", &value)],
            &["--client", "codex", "--secrets", "env", "--dry-run"],
        );
        assert_eq!(result.code, Some(1), "{field}: {}", result.stderr);
        assert!(
            result.stderr.contains("`BIG`")
                && result.stderr.contains("64 KiB")
                && result.stderr.contains("remote"),
            "{field}: {}",
            result.stderr
        );
        assert!(
            !result.stderr.contains(&value[..64]),
            "{field}: the value is shown"
        );
    }
}
