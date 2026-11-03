//! DX-001 (#108): every command with `--json` fails with one error document,
//! `{"error": {"code", "message"}}`, next to the command's own fields. The
//! codes are the CLI's own (docs/reference/cli.md), apart from the
//! model-facing catalog (docs/reference/errors.md), and never one of its
//! codes. The shared ones are `config_invalid` and `io_error`; `init` has
//! `nothing_to_import`, `config_exists`, `secret_missing`, `file_changed`,
//! `servers_changed` and `invalid_server` (decision on #108), plus
//! `invalid_client_file` and `nothing_to_undo` (confirmed on #130); `doctor`
//! has `checks_failed` (design review on #133).

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Value, json};

use crate::support::{Run, callgate_with_env, callgate_with_stdin};

const MOCK: (&str, &str) = ("CALLGATE_TEST_KEYCHAIN", "mock");

/// A project directory and a home directory of its own.
struct Dirs {
    project: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Dirs {
    fn new() -> Dirs {
        Dirs {
            project: tempfile::tempdir().expect("project"),
            home: tempfile::tempdir().expect("home"),
        }
    }

    /// With `callgate.toml` holding `config`.
    fn with_config(config: &str) -> Dirs {
        let dirs = Dirs::new();
        std::fs::write(dirs.project.path().join("callgate.toml"), config).expect("write");
        dirs
    }

    fn run(&self, args: &[&str]) -> Run {
        callgate_with_env(self.project.path(), self.home.path(), &[MOCK], args)
    }

    fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Run {
        callgate_with_stdin(self.project.path(), self.home.path(), &[MOCK], args, stdin)
    }

    /// Claude Code's project file, `.mcp.json`, with `servers`.
    fn with_claude_project(self, servers: Value) -> Dirs {
        write_json(
            &self.project.path().join(".mcp.json"),
            &json!({"mcpServers": servers}),
        );
        self
    }

    /// Cursor's user file, `~/.cursor/mcp.json`, with `servers`.
    fn with_cursor_user(self, servers: Value) -> Dirs {
        write_json(&self.cursor_user(), &json!({"mcpServers": servers}));
        self
    }

    fn cursor_user(&self) -> std::path::PathBuf {
        self.home.path().join(".cursor/mcp.json")
    }
}

fn write_json(path: &Path, value: &Value) {
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, serde_json::to_vec_pretty(value).expect("json")).expect("write");
}

/// One failure, and the exit status and code it must have.
struct Case {
    what: &'static str,
    exit: i32,
    code: &'static str,
    run: Run,
    /// Fields of the command's own the document keeps.
    keeps: &'static [&'static str],
    /// In the snapshot: every platform has it.
    portable: bool,
}

/// The codes of the model-facing catalog: its `### <code>` headings.
fn model_codes() -> BTreeSet<String> {
    let catalog = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("errors.md");
    catalog
        .lines()
        .filter_map(|line| line.strip_prefix("### "))
        .map(|code| code.trim().to_owned())
        .filter(|code| code.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .collect()
}

fn cases() -> Vec<Case> {
    let mut cases = Vec::new();
    let invalid = "version = 1\n\n[server.a]\ncommand = \"a\"\narg = 1\n";

    // check
    let dirs = Dirs::with_config(invalid);
    cases.push(Case {
        what: "check: a config that is not valid",
        exit: 1,
        code: "config_invalid",
        run: dirs.run(&["check", "--json"]),
        keeps: &["file", "valid", "errors", "warnings"],
        portable: true,
    });
    let dirs = Dirs::new();
    cases.push(Case {
        what: "check: a file that cannot be read",
        exit: 1,
        code: "io_error",
        run: dirs.run(&["check", "--json", "missing.toml"]),
        keeps: &["file", "valid", "errors"],
        portable: true,
    });

    // secrets
    let keychain = "version = 1\n\n[secrets]\nbackend = \"keychain\"\n";
    let dirs = Dirs::with_config(keychain);
    cases.push(Case {
        what: "secrets set: an invalid name",
        exit: 2,
        code: "invalid_name",
        run: dirs.run_with_stdin(&["secrets", "set", "--json", "Not_Valid"], "a-long-value\n"),
        keeps: &["backend"],
        portable: true,
    });
    cases.push(Case {
        what: "secrets set: a value too short",
        exit: 1,
        code: "value_too_short",
        run: dirs.run_with_stdin(&["secrets", "set", "--json", "github-readonly"], "zq9\n"),
        keeps: &["backend", "name"],
        portable: true,
    });
    cases.push(Case {
        what: "secrets rm: a secret that does not exist",
        exit: 1,
        code: "secret_missing",
        run: dirs.run(&["secrets", "rm", "--json", "ghost"]),
        keeps: &["backend", "name"],
        portable: true,
    });
    let dirs = Dirs::with_config("version = 1\n\n[secrets]\nbackend = \"env\"\n");
    cases.push(Case {
        what: "secrets set: a backend that cannot store",
        exit: 1,
        code: "read_only",
        run: dirs.run_with_stdin(
            &["secrets", "set", "--json", "github-readonly"],
            "a-long-value\n",
        ),
        keeps: &["backend", "name"],
        portable: true,
    });
    let dirs = Dirs::with_config(invalid);
    cases.push(Case {
        what: "secrets list: a config that is not valid",
        exit: 1,
        code: "config_invalid",
        run: dirs.run(&["secrets", "list", "--json"]),
        keeps: &["backend"],
        portable: true,
    });

    // init
    let dirs = Dirs::new();
    cases.push(Case {
        what: "init: nothing to import",
        exit: 1,
        code: "nothing_to_import",
        run: dirs.run(&["init", "--json"]),
        keeps: &["dry_run"],
        portable: true,
    });
    let notes = json!({"notes": {"command": "notes-mcp", "args": ["--stdio"]}});
    let dirs = Dirs::with_config(invalid).with_claude_project(notes.clone());
    cases.push(Case {
        what: "init: callgate.toml exists",
        exit: 1,
        code: "config_exists",
        run: dirs.run(&["init", "--json"]),
        keeps: &["dry_run"],
        portable: true,
    });
    let dirs = Dirs::new().with_claude_project(json!({"github": {
        "command": "github-mcp-server",
        "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_CANARYjson0123456789"}
    }}));
    cases.push(Case {
        what: "init: a secret missing from the env store",
        exit: 1,
        code: "secret_missing",
        run: dirs.run(&["init", "--json", "--secrets", "env"]),
        keeps: &["dry_run"],
        portable: true,
    });
    let dirs = Dirs::new().with_claude_project(json!({"broken": {"args": ["--stdio"]}}));
    cases.push(Case {
        what: "init: a server with neither command nor url",
        exit: 1,
        code: "invalid_server",
        run: dirs.run(&["init", "--json"]),
        keeps: &["dry_run"],
        portable: true,
    });
    // Confirmed on #130: a client file callgate cannot use as JSON, and an
    // undo with no `init` to undo.
    let dirs = Dirs::new();
    std::fs::write(dirs.project.path().join(".mcp.json"), "{ not json").expect("write");
    cases.push(Case {
        what: "init: a client file that is not JSON",
        exit: 1,
        code: "invalid_client_file",
        run: dirs.run(&["init", "--json"]),
        keeps: &["dry_run"],
        portable: true,
    });
    let dirs = Dirs::new();
    cases.push(Case {
        what: "init --undo: nothing to undo",
        exit: 1,
        code: "nothing_to_undo",
        run: dirs.run(&["init", "--undo", "--json"]),
        keeps: &[],
        portable: true,
    });
    // doctor (design review on #133): no config, so the config check fails.
    let dirs = Dirs::new();
    cases.push(Case {
        what: "doctor: a check fails",
        exit: 1,
        code: "checks_failed",
        run: dirs.run(&["doctor", "--json", "--timeout", "1s"]),
        keeps: &["checks"],
        portable: true,
    });
    let dirs = Dirs::new().with_cursor_user(notes.clone());
    let imported = dirs.run(&["init"]);
    assert_eq!(imported.code, Some(0), "init: {}", imported.stderr);
    let mut rewired: Value =
        serde_json::from_slice(&std::fs::read(dirs.cursor_user()).expect("read")).expect("json");
    rewired["mcpServers"]["added-later"] = json!({"command": "later-mcp"});
    write_json(&dirs.cursor_user(), &rewired);
    cases.push(Case {
        what: "init --undo: the servers changed since init",
        exit: 1,
        code: "servers_changed",
        run: dirs.run(&["init", "--undo", "--json"]),
        keeps: &[],
        portable: true,
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // File modes bind only a user other than root.
        let probe = Dirs::new().with_cursor_user(notes.clone());
        let file = probe.cursor_user();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let root = std::fs::read(&file).is_ok();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        if root {
            eprintln!("skipping the file-mode cases: this user ignores file modes (root)");
            return cases;
        }

        // A client file in a directory callgate cannot write: the backup
        // and the rewiring fail.
        let dirs = Dirs::new().with_cursor_user(notes.clone());
        let cursor = dirs.cursor_user();
        let folder = cursor.parent().expect("a parent").to_owned();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let run = dirs.run(&["init", "--json"]);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        cases.push(Case {
            what: "init: a client file that cannot be changed",
            exit: 1,
            code: "file_changed",
            run,
            keeps: &["dry_run"],
            portable: false,
        });

        // A client file callgate cannot read.
        let dirs = Dirs::new().with_cursor_user(notes);
        let cursor = dirs.cursor_user();
        std::fs::set_permissions(&cursor, std::fs::Permissions::from_mode(0o000)).expect("chmod");
        let run = dirs.run(&["init", "--json"]);
        std::fs::set_permissions(&cursor, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        cases.push(Case {
            what: "init: a client file that cannot be read",
            exit: 1,
            code: "io_error",
            run,
            keeps: &["dry_run"],
            portable: false,
        });
    }
    cases
}

#[test]
fn dx_001_every_json_failure_is_one_error_document() {
    let model = model_codes();
    let cli_doc = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
    )
    .expect("cli.md");
    assert!(
        model.contains("denied") && model.contains("internal_error"),
        "errors.md's codes were not found: {model:?}"
    );
    let mut wrong = Vec::new();
    let mut summary = String::new();
    for case in cases() {
        let Case {
            what,
            exit,
            code,
            run,
            keeps,
            portable,
        } = case;
        let documents: Vec<Value> = serde_json::Deserializer::from_str(&run.stdout)
            .into_iter::<Value>()
            .collect::<Result<_, _>>()
            .unwrap_or_default();
        let [document] = documents.as_slice() else {
            wrong.push(format!(
                "{what}: not exactly one JSON document on stdout:\n{}\nstderr:\n{}",
                run.stdout, run.stderr
            ));
            if portable {
                summary.push_str(&format!(
                    "{what}: exit {:?}, no single document\n",
                    run.code
                ));
            }
            continue;
        };
        let error = &document["error"];
        let keys: BTreeSet<&str> = error
            .as_object()
            .map(|e| e.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let got = error["code"].as_str().unwrap_or("");
        let mut problems = Vec::new();
        if run.code != Some(exit) {
            problems.push(format!("exit {:?}, not {exit}", run.code));
        }
        if keys != BTreeSet::from(["code", "message"]) {
            problems.push(format!(
                "`error` has {keys:?}, not exactly code and message"
            ));
        }
        if got != code {
            problems.push(format!("code {got:?}, not {code:?}"));
        }
        if !got.is_empty() && !got.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            problems.push(format!("code {got:?} is not snake_case"));
        }
        if model.contains(got) {
            problems.push(format!("code {got:?} is a model-facing code (errors.md)"));
        }
        if !got.is_empty() && !cli_doc.contains(&format!("`{got}`")) {
            problems.push(format!(
                "code {got:?} is not documented in docs/reference/cli.md"
            ));
        }
        if error["message"].as_str().is_none_or(str::is_empty) {
            problems.push("no message".to_owned());
        }
        for field in keeps {
            if document.get(*field).is_none() {
                problems.push(format!("the command's own `{field}` is gone"));
            }
        }
        if run.stdout.contains("CANARY") || run.stderr.contains("CANARY") {
            problems.push("a secret value was printed".to_owned());
        }
        if !problems.is_empty() {
            wrong.push(format!("{what}: {}\n{document}", problems.join("; ")));
        }
        if portable {
            let code = if got.is_empty() { "no code" } else { got };
            let keys: Vec<&str> = keys.into_iter().collect();
            summary.push_str(&format!(
                "{what}: exit {}, {code}, error {{{}}}\n",
                run.code.map_or("none".to_owned(), |c| c.to_string()),
                keys.join(", ")
            ));
        }
    }
    // What each portable failure gives, as one table to review; the
    // assertions below name what is wrong in any case.
    insta::assert_snapshot!(summary);
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
