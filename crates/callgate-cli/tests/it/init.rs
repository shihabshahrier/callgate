//! CON-002: `callgate init` imports servers from Claude Code and Cursor
//! (Phase 1), writes `callgate.toml`, rewires the client to a single
//! callgate entry with a timestamped backup, and `--undo` restores the
//! client config byte for byte. Sources, output, backups and idempotency as
//! proposed on #17. The fixtures hold no literal secrets: how `init` moves
//! secrets into the secret store waits on #17 and #32.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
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

    fn init(&self, args: &[&str]) -> Run {
        self.init_with_env(&[], args)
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

/// The entry `init` puts in a client config.
fn assert_callgate_entry(servers: &Value) {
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
    assert_eq!(entry["args"], json!(["serve", "--stdio"]), "{entry}");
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
    assert_callgate_entry(&user["mcpServers"]);
    assert_callgate_entry(&user["projects"][&project_key]["mcpServers"]);
    assert_callgate_entry(&read_json(&machine.claude_project())["mcpServers"]);
    assert_callgate_entry(&read_json(&machine.cursor_user())["mcpServers"]);
    assert_callgate_entry(&read_json(&machine.cursor_project())["mcpServers"]);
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
    let file = machine.home.path().join(".config/callgate/secrets.toml");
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

    // With the key in the file, `init` writes the config.
    text.push_str("\"callgate.journal-mac\" = \"aW5pdC1qb3VybmFsLW1hYy1rZXktY29uLTAwMi0xNzk=\"\n");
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
        let file = machine.home.path().join(".config/callgate/secrets.toml");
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

/// #179: a config without secrets needs no journal key, so the `env`
/// store writes it at once.
#[test]
fn con_002_without_secrets_the_env_store_needs_no_journal_key() {
    let machine = Machine::new().with_claude_code();

    let result = machine.init(&["--secrets", "env"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(machine.callgate_toml().exists());
}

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
        3,
        "two secrets and the journal key:\n{}",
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
    let file = machine.home.path().join(".config/callgate/secrets.toml");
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
