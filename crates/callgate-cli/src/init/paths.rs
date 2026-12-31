//! Where each client keeps its MCP servers (CON-002, #17): the files `init`
//! reads for each `--client`, in its fixed order, with their formats, the
//! rules their entries are read by, and every program known to read each.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{Client, Place};

/// The platforms whose per-user config directory differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Os {
    /// Linux and the other Unix systems: the XDG layout.
    Linux,
    Mac,
    Windows,
}

impl Os {
    /// The platform this build runs on.
    pub(super) const fn this() -> Os {
        if cfg!(target_os = "macos") {
            Os::Mac
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Linux
        }
    }
}

/// The per-user config directory, where Claude Desktop and VS Code keep
/// their files: `~/Library/Application Support` on macOS, whatever
/// `XDG_CONFIG_HOME` says; `%APPDATA%` on Windows, else the roaming profile
/// under the home directory; `$XDG_CONFIG_HOME` on Linux when it is an
/// absolute path (the XDG rule), else `~/.config`. A function of `os`,
/// `home` and the variables `var` gives alone, so each branch has a test
/// on every platform (8111972963).
pub(super) fn config_dir(os: Os, home: &Path, var: &dyn Fn(&str) -> Option<OsString>) -> PathBuf {
    let set = |name: &str| {
        var(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    match os {
        Os::Mac => home.join("Library").join("Application Support"),
        Os::Windows => set("APPDATA").unwrap_or_else(|| home.join("AppData").join("Roaming")),
        Os::Linux => set("XDG_CONFIG_HOME")
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(|| home.join(".config")),
    }
}

/// goose's config directory (#17, ruling 3 of 8113532998): an absolute
/// `GOOSE_PATH_ROOT` gives `$GOOSE_PATH_ROOT/config`, as goose's
/// `validated_path_root` takes it (an empty or relative one is ignored);
/// otherwise etcetera's `choose_app_strategy`, which goose uses: on Windows
/// `%APPDATA%\Block\goose\config`, else under the roaming profile; on every
/// other system the XDG rules, `$XDG_CONFIG_HOME/goose` when it is an
/// absolute path, else `~/.config/goose`, macOS included. A function of
/// `os`, `home` and `var` alone, so each branch has a test on every
/// platform.
pub(super) fn goose_dir(os: Os, home: &Path, var: &dyn Fn(&str) -> Option<OsString>) -> PathBuf {
    let set = |name: &str| {
        var(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if let Some(root) = set("GOOSE_PATH_ROOT").filter(|root| is_absolute(os, root)) {
        return root.join("config");
    }
    match os {
        Os::Windows => set("APPDATA")
            .unwrap_or_else(|| home.join("AppData").join("Roaming"))
            .join("Block")
            .join("goose")
            .join("config"),
        Os::Linux | Os::Mac => set("XDG_CONFIG_HOME")
            .filter(|dir| is_absolute(os, dir))
            .unwrap_or_else(|| home.join(".config"))
            .join("goose"),
    }
}

/// Whether `path` is absolute on `os`: on Windows a drive or a UNC path,
/// as `Path::is_absolute` says there; elsewhere a leading `/`. So the
/// Windows branch has a test on every platform.
fn is_absolute(os: Os, path: &Path) -> bool {
    match os {
        Os::Windows => {
            let text = path.to_string_lossy();
            let bytes = text.as_bytes();
            text.starts_with(r"\\")
                || text.starts_with("//")
                || (bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && matches!(bytes[2], b'\\' | b'/'))
        }
        Os::Linux | Os::Mac => path.to_string_lossy().starts_with('/'),
    }
}

/// goose's system file, the first of its layers (ruling 4 of 8113532998):
/// `/etc/goose/config.yaml` on every Unix-like system,
/// `%PROGRAMDATA%\goose\config.yaml` on Windows (none when `PROGRAMDATA`
/// is unset), as goose's `system_config_path` gives it.
pub(super) fn goose_system_file(os: Os, var: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    match os {
        Os::Windows => var("PROGRAMDATA")
            .filter(|value| !value.is_empty())
            .map(|dir| PathBuf::from(dir).join("goose").join("config.yaml")),
        Os::Linux | Os::Mac => Some(PathBuf::from("/etc/goose/config.yaml")),
    }
}

/// The files of `GOOSE_ADDITIONAL_CONFIG_FILES`, split as a path list,
/// which goose lays between its system file and the user file.
pub(super) fn goose_additional_files(var: &dyn Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    var("GOOSE_ADDITIONAL_CONFIG_FILES")
        .map(|list| {
            std::env::split_paths(&list)
                .filter(|path| !path.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The directories the client files are found from.
pub(super) struct Dirs {
    pub(super) home: PathBuf,
    pub(super) project: PathBuf,
    /// The per-user config directory ([`config_dir`]).
    pub(super) config: PathBuf,
    /// `$CODEX_HOME`, else `~/.codex`.
    pub(super) codex: PathBuf,
    /// `$COPILOT_HOME`, else `~/.copilot`.
    pub(super) copilot: PathBuf,
    /// goose's config directory ([`goose_dir`]).
    pub(super) goose: PathBuf,
}

impl Dirs {
    /// The directories for `home` and `project`, from this process's
    /// environment.
    pub(super) fn new(home: &Path, project: &Path) -> Dirs {
        Dirs::with(Os::this(), home, project, &|name| std::env::var_os(name))
    }

    pub(super) fn with(
        os: Os,
        home: &Path,
        project: &Path,
        var: &dyn Fn(&str) -> Option<OsString>,
    ) -> Dirs {
        let set = |name: &str| {
            var(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Dirs {
            home: home.to_owned(),
            project: project.to_owned(),
            config: config_dir(os, home, var),
            codex: set("CODEX_HOME").unwrap_or_else(|| home.join(".codex")),
            copilot: set("COPILOT_HOME").unwrap_or_else(|| home.join(".copilot")),
            goose: goose_dir(os, home, var),
        }
    }
}

/// How a file is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Format {
    Json,
    /// JSON with `//` and `/* */` comments and trailing commas, as VS Code
    /// reads its own files.
    Jsonc,
    Toml,
    /// goose's YAML, read by `callgate::client_files::yaml`.
    Yaml,
}

/// The rules a file's entries are read by: their variables and fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dialect {
    /// Claude Code's, which Cursor and Claude Desktop share: `${VAR}` and
    /// `${VAR:-default}`.
    Claude,
    /// VS Code's `servers` files; `workspace` for `.vscode/mcp.json`, where
    /// `${workspaceFolder}` has a value.
    Vscode { workspace: bool },
    /// The Copilot harness's `mcp-config.json`: Claude Code's variables,
    /// bare `$COPILOT_MCP_…` names, `local` as a type and a `tools` list.
    Copilot,
    /// Codex's `[mcp_servers.<name>]` tables.
    Codex,
    /// goose's `extensions` entries.
    Goose,
}

/// A program that reads a client file: one of `init`'s clients, or GitHub
/// Copilot CLI, which reads the Copilot harness's file and has no
/// `--client` of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reader {
    Client(Client),
    CopilotCli,
}

impl Reader {
    pub(super) fn label(self) -> &'static str {
        match self {
            Reader::Client(client) => client.label(),
            Reader::CopilotCli => "GitHub Copilot CLI",
        }
    }

    /// The program as `--json` names it: a client as `--client` does.
    pub(super) fn flag(self) -> &'static str {
        match self {
            Reader::Client(client) => client.flag(),
            Reader::CopilotCli => "copilot-cli",
        }
    }
}

/// One file `init` reads.
pub(super) struct Source {
    pub(super) path: PathBuf,
    pub(super) format: Format,
    pub(super) dialect: Dialect,
    /// Its servers objects, with their scopes.
    pub(super) places: Vec<Place>,
    /// Every program known to read it, in the fixed client order.
    pub(super) readers: Vec<Reader>,
}

impl Source {
    fn new(
        path: PathBuf,
        format: Format,
        dialect: Dialect,
        places: Vec<Place>,
        readers: &[Reader],
    ) -> Source {
        Source {
            path,
            format,
            dialect,
            places,
            readers: readers.to_vec(),
        }
    }

    /// Whether the callgate entry carries `"type": "stdio"`: in VS Code's
    /// `servers` files, whose page requires it (8111972963).
    pub(super) fn typed_entry(&self) -> bool {
        matches!(self.dialect, Dialect::Vscode { .. })
    }

    /// The readers, as the output names them: "Claude Code and VS Code".
    pub(super) fn reader_labels(&self) -> String {
        let labels: Vec<&str> = self.readers.iter().map(|reader| reader.label()).collect();
        labels.join(" and ")
    }
}

/// The files `init` looks at, in order, for `client`.
pub(super) fn sources(client: Client, dirs: &Dirs) -> Vec<Source> {
    let servers =
        |key: &str, scope: &'static str| -> Vec<Place> { vec![(vec![key.to_owned()], scope)] };
    let alone = [Reader::Client(client)];
    // `.mcp.json` is Claude Code's and VS Code's (8111388586).
    let mcp_json = || {
        Source::new(
            dirs.project.join(".mcp.json"),
            Format::Json,
            Dialect::Claude,
            servers("mcpServers", "project scope"),
            &[
                Reader::Client(Client::ClaudeCode),
                Reader::Client(Client::Vscode),
            ],
        )
    };
    match client {
        Client::ClaudeCode => {
            let mut user = servers("mcpServers", "user scope");
            // Claude Code keys local-scope servers by the project directory.
            let mut keys = vec![dirs.project.display().to_string()];
            if let Ok(canonical) = dirs.project.canonicalize() {
                let canonical = canonical.display().to_string();
                if !keys.contains(&canonical) {
                    keys.push(canonical);
                }
            }
            for key in keys {
                user.push((
                    vec!["projects".to_owned(), key, "mcpServers".to_owned()],
                    "local scope",
                ));
            }
            vec![
                Source::new(
                    dirs.home.join(".claude.json"),
                    Format::Json,
                    Dialect::Claude,
                    user,
                    &alone,
                ),
                mcp_json(),
            ]
        }
        Client::Cursor => vec![
            Source::new(
                dirs.home.join(".cursor").join("mcp.json"),
                Format::Json,
                Dialect::Claude,
                servers("mcpServers", "global"),
                &alone,
            ),
            Source::new(
                dirs.project.join(".cursor").join("mcp.json"),
                Format::Json,
                Dialect::Claude,
                servers("mcpServers", "project"),
                &alone,
            ),
        ],
        Client::ClaudeDesktop => vec![Source::new(
            dirs.config
                .join("Claude")
                .join("claude_desktop_config.json"),
            Format::Json,
            Dialect::Claude,
            servers("mcpServers", "app"),
            &alone,
        )],
        Client::Codex => vec![
            Source::new(
                dirs.codex.join("config.toml"),
                Format::Toml,
                Dialect::Codex,
                servers(callgate::client_files::TOML_SERVERS, "user"),
                &alone,
            ),
            Source::new(
                dirs.project.join(".codex").join("config.toml"),
                Format::Toml,
                Dialect::Codex,
                servers(callgate::client_files::TOML_SERVERS, "project"),
                &alone,
            ),
        ],
        Client::Vscode => vec![
            Source::new(
                dirs.project.join(".vscode").join("mcp.json"),
                Format::Jsonc,
                Dialect::Vscode { workspace: true },
                servers("servers", "workspace"),
                &alone,
            ),
            Source::new(
                dirs.config.join("Code").join("User").join("mcp.json"),
                Format::Jsonc,
                Dialect::Vscode { workspace: false },
                servers("servers", "user profile"),
                &alone,
            ),
            Source::new(
                dirs.copilot.join("mcp-config.json"),
                Format::Json,
                Dialect::Copilot,
                servers("mcpServers", "user"),
                &[Reader::Client(Client::Vscode), Reader::CopilotCli],
            ),
            mcp_json(),
        ],
        Client::Goose => vec![Source::new(
            dirs.goose.join("config.yaml"),
            Format::Yaml,
            Dialect::Goose,
            servers(callgate::client_files::yaml::YAML_SERVERS, "user"),
            &alone,
        )],
    }
}

/// VS Code's user `settings.json`, whose `mcp.servers` the editor no
/// longer reads its servers from (answer 4 of 8109468138).
pub(super) fn vscode_settings(dirs: &Dirs) -> PathBuf {
    dirs.config.join("Code").join("User").join("settings.json")
}

/// `.github/mcp.json`, which only Copilot CLI's page names (note 1 of
/// 8112692341).
pub(super) fn github_mcp_json(dirs: &Dirs) -> PathBuf {
    dirs.project.join(".github").join("mcp.json")
}

/// Codex's profile files, `<name>.config.toml` beside `config.toml`, which
/// `codex --profile <name>` lays over it (note 2 of 8112692341), by name.
pub(super) fn codex_profiles(dirs: &Dirs) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(&dirs.codex) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".config.toml"))
                .is_some_and(|profile| !profile.is_empty())
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars<'a>(set: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            set.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    /// Each platform's branch, tested on every platform (8111972963): the
    /// function reads only what it is given.
    #[test]
    fn con_002_the_config_directory_of_each_platform() {
        let home = Path::new("/home/u");
        let all = [("XDG_CONFIG_HOME", "/xdg"), ("APPDATA", "/roaming")];
        assert_eq!(
            config_dir(Os::Mac, home, &vars(&all)),
            home.join("Library").join("Application Support"),
            "macOS ignores XDG_CONFIG_HOME"
        );
        assert_eq!(
            config_dir(Os::Windows, home, &vars(&all)),
            PathBuf::from("/roaming")
        );
        assert_eq!(
            config_dir(Os::Windows, home, &vars(&[("APPDATA", "")])),
            home.join("AppData").join("Roaming"),
            "an empty APPDATA is unset"
        );
        assert_eq!(
            config_dir(Os::Linux, home, &vars(&all)),
            PathBuf::from("/xdg")
        );
        assert_eq!(
            config_dir(Os::Linux, home, &vars(&[])),
            home.join(".config")
        );
        assert_eq!(
            config_dir(
                Os::Linux,
                home,
                &vars(&[("XDG_CONFIG_HOME", "relative/dir")])
            ),
            home.join(".config"),
            "a relative XDG_CONFIG_HOME is ignored, as the XDG rule says"
        );
    }

    /// goose's directory, each branch on every platform (8113532998, ruling
    /// 3): `GOOSE_PATH_ROOT` when absolute, then the XDG rules on every
    /// system but Windows, macOS included, and `%APPDATA%` on Windows.
    #[test]
    fn con_002_gooses_directory_on_each_platform() {
        let home = Path::new("/home/u");
        let xdg = [("XDG_CONFIG_HOME", "/xdg"), ("APPDATA", "C:\\Roaming")];
        for os in [Os::Linux, Os::Mac] {
            assert_eq!(
                goose_dir(os, home, &vars(&xdg)),
                PathBuf::from("/xdg/goose")
            );
            assert_eq!(
                goose_dir(os, home, &vars(&[])),
                home.join(".config").join("goose")
            );
            assert_eq!(
                goose_dir(os, home, &vars(&[("XDG_CONFIG_HOME", "rel")])),
                home.join(".config").join("goose"),
                "a relative XDG_CONFIG_HOME is ignored"
            );
            assert_eq!(
                goose_dir(os, home, &vars(&[("GOOSE_PATH_ROOT", "/root"), xdg[0]])),
                PathBuf::from("/root/config")
            );
            for root in ["", "goose-root"] {
                assert_eq!(
                    goose_dir(os, home, &vars(&[("GOOSE_PATH_ROOT", root)])),
                    home.join(".config").join("goose"),
                    "GOOSE_PATH_ROOT {root:?} is ignored"
                );
            }
            assert_eq!(
                goose_system_file(os, &vars(&[])),
                Some(PathBuf::from("/etc/goose/config.yaml"))
            );
        }
        assert_eq!(
            goose_dir(Os::Windows, home, &vars(&xdg)),
            PathBuf::from("C:\\Roaming")
                .join("Block")
                .join("goose")
                .join("config")
        );
        assert_eq!(
            goose_dir(Os::Windows, home, &vars(&[])),
            home.join("AppData")
                .join("Roaming")
                .join("Block")
                .join("goose")
                .join("config")
        );
        assert_eq!(
            goose_dir(Os::Windows, home, &vars(&[("GOOSE_PATH_ROOT", "D:\\g")])),
            PathBuf::from("D:\\g").join("config")
        );
        assert_eq!(
            goose_dir(Os::Windows, home, &vars(&[("GOOSE_PATH_ROOT", "/g")])),
            home.join("AppData")
                .join("Roaming")
                .join("Block")
                .join("goose")
                .join("config"),
            "a path without a drive is not absolute on Windows"
        );
        assert_eq!(goose_system_file(Os::Windows, &vars(&[])), None);
        assert_eq!(
            goose_system_file(Os::Windows, &vars(&[("PROGRAMDATA", "C:\\PD")])),
            Some(PathBuf::from("C:\\PD").join("goose").join("config.yaml"))
        );
        let dirs = Dirs::with(Os::Linux, home, Path::new("/p"), &vars(&xdg));
        let files: Vec<PathBuf> = sources(Client::Goose, &dirs)
            .into_iter()
            .map(|source| source.path)
            .collect();
        assert_eq!(files, [PathBuf::from("/xdg/goose/config.yaml")]);
    }

    #[test]
    fn con_002_codex_home_and_copilot_home_move_their_files() {
        let home = Path::new("/home/u");
        let project = Path::new("/p");
        let dirs = Dirs::with(Os::Linux, home, project, &vars(&[]));
        assert_eq!(dirs.codex, home.join(".codex"));
        assert_eq!(dirs.copilot, home.join(".copilot"));
        let moved = [("CODEX_HOME", "/c"), ("COPILOT_HOME", "/g")];
        let dirs = Dirs::with(Os::Linux, home, project, &vars(&moved));
        assert_eq!(dirs.codex, PathBuf::from("/c"));
        assert_eq!(dirs.copilot, PathBuf::from("/g"));
        let files: Vec<PathBuf> = sources(Client::Codex, &dirs)
            .into_iter()
            .map(|source| source.path)
            .collect();
        assert_eq!(
            files,
            [
                PathBuf::from("/c/config.toml"),
                project.join(".codex").join("config.toml")
            ]
        );
    }

    /// The workspace `.mcp.json` is one file with two readers, whichever
    /// client finds it.
    #[test]
    fn con_002_the_workspace_mcp_json_names_both_readers_for_either_client() {
        let dirs = Dirs::with(Os::Linux, Path::new("/h"), Path::new("/p"), &vars(&[]));
        for client in [Client::ClaudeCode, Client::Vscode] {
            let shared: Vec<Source> = sources(client, &dirs)
                .into_iter()
                .filter(|source| source.path.ends_with(".mcp.json"))
                .collect();
            assert_eq!(shared.len(), 1);
            assert_eq!(shared[0].reader_labels(), "Claude Code and VS Code");
        }
        let copilot = sources(Client::Vscode, &dirs)
            .into_iter()
            .find(|source| source.path.ends_with("mcp-config.json"))
            .expect("the Copilot file");
        assert_eq!(copilot.reader_labels(), "VS Code and GitHub Copilot CLI");
        assert!(!copilot.typed_entry());
    }
}
