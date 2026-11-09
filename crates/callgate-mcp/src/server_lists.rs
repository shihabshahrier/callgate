//! Server allow and deny lists (CON-006; config.md, "`[servers]`"; rulings
//! on #226). The main config's `[servers]` table has `allow` and `deny`,
//! each a list of entries of one kind:
//!
//! - `{name = "<glob>"}` matches the server's name, `*` any run of
//!   characters and `?` one;
//! - `{command = "<absolute path>"}` matches a stdio server whose command,
//!   found on the `PATH` the server gets, is that program: both are
//!   canonicalized, so a relative name, `./`, `..` or a symlink cannot dodge
//!   an entry. Arguments are not matched;
//! - `{url = "<url>"}` matches an HTTP server by origin (scheme, host and
//!   port, the default port filled in), and by the entry's path as a prefix
//!   on segment boundaries (`/mcp` matches `/mcp` and `/mcp/x`, not
//!   `/mcpx`). The query and fragment are ignored.
//!
//! A server that a deny entry matches is excluded, even when an allow entry
//! matches too. With an allow list, a server that no allow entry matches is
//! excluded; with none, every server not denied is allowed. An excluded
//! server is never started. When the lists have a command entry, an allowed
//! stdio server is started as the canonical program it was matched as, so a
//! later change to `PATH` or a symlink cannot swap it after the check. A
//! redirect is followed only to a URL that the lists admit for its server.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use reqwest::Url;

use crate::server::{ServerConfig, Transport};

/// One entry of an allow or deny list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// A glob over server names.
    Name(String),
    /// A program, by absolute path.
    Command(PathBuf),
    /// An origin, and a path prefix.
    Url(UrlEntry),
}

/// A `url` entry: what it matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlEntry {
    text: String,
    scheme: String,
    host: String,
    port: u16,
    segments: Vec<String>,
}

impl Entry {
    /// A `name` entry: a glob of letters, digits, `_`, `-`, `*` and `?`.
    pub fn name(glob: &str) -> Result<Entry, String> {
        if glob.is_empty() {
            return Err("a `name` entry is empty".to_owned());
        }
        if let Some(bad) = glob
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '*' | '?')))
        {
            return Err(format!(
                "a `name` entry holds {bad:?}: server names use letters, digits, `_` and `-`, \
                 and a glob adds `*` and `?`"
            ));
        }
        Ok(Entry::Name(glob.to_owned()))
    }

    /// A `command` entry: an absolute path.
    pub fn command(path: &str) -> Result<Entry, String> {
        let path = Path::new(path);
        if !path.is_absolute() {
            return Err(format!(
                "a `command` entry must be an absolute path, not `{}`: commands match by the \
                 program they resolve to",
                path.display()
            ));
        }
        Ok(Entry::Command(path.to_path_buf()))
    }

    /// A `url` entry: an `http://` or `https://` URL with a host.
    pub fn url(text: &str) -> Result<Entry, String> {
        let url = Url::parse(text).map_err(|error| format!("`{text}` is not a URL: {error}"))?;
        let parts = url_parts(&url).ok_or_else(|| {
            format!(
                "a `url` entry must be an `http://` or `https://` URL with a host, not `{text}`"
            )
        })?;
        Ok(Entry::Url(UrlEntry {
            text: text.to_owned(),
            scheme: parts.0,
            host: parts.1,
            port: parts.2,
            segments: parts.3,
        }))
    }
}

impl Entry {
    /// The entry's kind: `name`, `command` or `url`.
    pub fn kind(&self) -> &'static str {
        match self {
            Entry::Name(_) => "name",
            Entry::Command(_) => "command",
            Entry::Url(_) => "url",
        }
    }

    /// The entry's value, as the config gives it.
    pub fn value(&self) -> String {
        match self {
            Entry::Name(glob) => glob.clone(),
            Entry::Command(path) => path.display().to_string(),
            Entry::Url(url) => url.text.clone(),
        }
    }
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Entry::Name(glob) => write!(f, "{{ name = {glob:?} }}"),
            Entry::Command(path) => write!(f, "{{ command = {:?} }}", path.display().to_string()),
            Entry::Url(url) => write!(f, "{{ url = {:?} }}", url.text),
        }
    }
}

/// A URL's scheme, host, port (the default filled in) and non-empty path
/// segments; `None` for a URL that is not `http` or `https` with a host.
fn url_parts(url: &Url) -> Option<(String, String, u16, Vec<String>)> {
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    let segments = url
        .path_segments()
        .map(|segments| {
            segments
                .filter(|segment| !segment.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Some((scheme.to_owned(), host, port, segments))
}

/// Whether `glob` matches all of `text`: `*` any run, `?` one character.
fn glob_matches(glob: &str, text: &str) -> bool {
    let glob: Vec<char> = glob.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut g, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match glob.get(g) {
            Some('*') => {
                star = Some((g, t));
                g += 1;
            }
            Some(c) if *c == '?' || *c == text[t] => {
                g += 1;
                t += 1;
            }
            _ => match star {
                Some((at, from)) => {
                    g = at + 1;
                    t = from + 1;
                    star = Some((at, from + 1));
                }
                None => return false,
            },
        }
    }
    glob[g..].iter().all(|c| *c == '*')
}

/// What the lists decide for one server.
#[derive(Debug, Clone)]
pub enum Admission {
    /// The server may start: as configured, or, when the lists have a
    /// command entry, as the canonical program it was matched as.
    Allowed(ServerConfig),
    /// The server is never started; why, naming the entry or the lack of one.
    Excluded {
        /// The server.
        server: String,
        /// Why.
        reason: String,
    },
}

/// `[servers]`: the allow and deny lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerLists {
    allow: Option<Vec<Entry>>,
    deny: Vec<Entry>,
}

/// What a server is, for matching: its name, and its canonical program or
/// its URL.
struct Facts {
    name: String,
    program: Option<PathBuf>,
    url: Option<Url>,
}

impl ServerLists {
    /// The lists: `allow` when the table has one (`None`: every server not
    /// denied is allowed), and `deny`.
    pub fn new(allow: Option<Vec<Entry>>, deny: Vec<Entry>) -> Self {
        Self { allow, deny }
    }

    /// The allow list, when there is one.
    pub fn allow(&self) -> Option<&[Entry]> {
        self.allow.as_deref()
    }

    /// The deny list.
    pub fn deny(&self) -> &[Entry] {
        &self.deny
    }

    /// Whether there are no lists at all: every server is allowed as it is.
    pub fn is_empty(&self) -> bool {
        self.allow.is_none() && self.deny.is_empty()
    }

    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.allow.iter().flatten().chain(&self.deny)
    }

    /// Whether an entry matches by command, so stdio programs are resolved
    /// and started as matched.
    fn has_command_entry(&self) -> bool {
        self.entries()
            .any(|entry| matches!(entry, Entry::Command(_)))
    }

    /// The decision for `facts`: `Err` names why it is excluded.
    fn decide(&self, facts: &Facts) -> Result<(), String> {
        if let Some(entry) = self.deny.iter().find(|entry| matches(entry, facts)) {
            return Err(format!("the deny entry {entry} in [servers] matches it"));
        }
        match &self.allow {
            Some(allow) if !allow.iter().any(|entry| matches(entry, facts)) => {
                Err("no allow entry in [servers] matches it".to_owned())
            }
            _ => Ok(()),
        }
    }

    /// Whether `server` may start, and how (module docs). `path` is the
    /// `PATH` callgate passes on to its servers, which a server's own `env`
    /// can replace.
    pub fn admit(self: &Arc<Self>, server: ServerConfig, path: Option<&OsStr>) -> Admission {
        if self.is_empty() {
            return Admission::Allowed(server);
        }
        let excluded = |reason: String| Admission::Excluded {
            server: server.name.clone(),
            reason,
        };
        let mut facts = Facts {
            name: server.name.clone(),
            program: None,
            url: None,
        };
        match &server.transport {
            Transport::Stdio { command, env, .. } => {
                let path = server_path(env, path);
                facts.program = resolve(command, path.as_deref());
                if facts.program.is_none() && self.has_command_entry() {
                    return excluded(format!(
                        "its command `{}` is not found on its PATH, so [servers]' command \
                         entries cannot be checked",
                        command.display()
                    ));
                }
            }
            Transport::Http { url, .. } => facts.url = Url::parse(url).ok(),
        }
        if let Err(reason) = self.decide(&facts) {
            return excluded(reason);
        }
        let mut server = server;
        if self.has_command_entry()
            && let (Transport::Stdio { command, .. }, Some(program)) =
                (&mut server.transport, facts.program)
        {
            *command = program;
        }
        server.lists = Some(self.clone());
        Admission::Allowed(server)
    }

    /// Whether a redirect of `server` to `url` stays within the lists: the
    /// target must pass both, as the server's URL does.
    pub fn admits_url(&self, server: &str, url: &str) -> bool {
        let facts = Facts {
            name: server.to_owned(),
            program: None,
            url: Url::parse(url).ok(),
        };
        facts.url.is_some() && self.decide(&facts).is_ok()
    }
}

/// Whether `entry` matches the server `facts` describes.
fn matches(entry: &Entry, facts: &Facts) -> bool {
    match entry {
        Entry::Name(glob) => glob_matches(glob, &facts.name),
        Entry::Command(path) => facts.program.as_ref().is_some_and(|program| {
            let wanted = path.canonicalize().unwrap_or_else(|_| path.clone());
            *program == wanted
        }),
        Entry::Url(entry) => {
            facts
                .url
                .as_ref()
                .and_then(url_parts)
                .is_some_and(|(scheme, host, port, segments)| {
                    scheme == entry.scheme
                        && host == entry.host
                        && port == entry.port
                        && segments.starts_with(&entry.segments)
                })
        }
    }
}

/// The `PATH` a stdio server gets: its own `env`'s, when it sets one (not a
/// secret), else callgate's.
fn server_path(env: &[(String, String)], inherited: Option<&OsStr>) -> Option<OsString> {
    env.iter()
        .rev()
        .find(|(key, value)| key == "PATH" && !value.starts_with("secret:"))
        .map(|(_, value)| OsString::from(value))
        .or_else(|| inherited.map(OsStr::to_os_string))
}

/// The canonical program `command` names: a path with a separator as it is
/// (relative to callgate's directory), a bare name found on `path` as a
/// process start finds it.
fn resolve(command: &Path, path: Option<&OsStr>) -> Option<PathBuf> {
    if command.components().count() > 1 || command.is_absolute() {
        return command.canonicalize().ok().filter(|p| p.is_file());
    }
    std::env::split_paths(path?)
        .map(|dir| dir.join(command))
        .find(|candidate| executable(candidate))
        .and_then(|found| found.canonicalize().ok())
}

#[cfg(unix)]
fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(allow: Option<Vec<Entry>>, deny: Vec<Entry>) -> Arc<ServerLists> {
        Arc::new(ServerLists::new(allow, deny))
    }

    fn excluded(admission: &Admission) -> Option<&str> {
        match admission {
            Admission::Excluded { reason, .. } => Some(reason),
            Admission::Allowed(_) => None,
        }
    }

    #[test]
    fn con_006_globs_match_whole_names() {
        assert!(glob_matches("al*", "alpha"));
        assert!(glob_matches("*", ""));
        assert!(glob_matches("a?c", "abc"));
        assert!(glob_matches("*-prod", "db-prod"));
        assert!(glob_matches("a*b*c", "aXbYbZc"));
        assert!(!glob_matches("al*", "beta"));
        assert!(!glob_matches("a?c", "ac"));
        assert!(!glob_matches("abc", "abcd"));
        assert!(Entry::name("a.b").is_err());
        assert!(Entry::name("").is_err());
    }

    #[test]
    fn con_006_deny_wins_and_no_allow_list_allows() {
        let server = || ServerConfig::stdio("b", "/bin/true");
        let both = lists(
            Some(vec![Entry::name("*").unwrap()]),
            vec![Entry::name("b").unwrap()],
        );
        assert!(excluded(&both.admit(server(), None)).is_some_and(|r| r.contains("deny")));
        let only_deny = lists(None, vec![Entry::name("zzz").unwrap()]);
        assert!(excluded(&only_deny.admit(server(), None)).is_none());
        let allow_other = lists(Some(vec![Entry::name("a").unwrap()]), Vec::new());
        assert!(excluded(&allow_other.admit(server(), None)).is_some_and(|r| r.contains("allow")));
        assert!(excluded(&lists(None, Vec::new()).admit(server(), None)).is_none());
    }

    #[test]
    fn con_006_urls_match_by_origin_and_segments() {
        let entry = |text: &str| Entry::url(text).expect("a url");
        let admits =
            |entry: Entry, url: &str| lists(Some(vec![entry]), Vec::new()).admits_url("web", url);
        assert!(admits(
            entry("https://Example.test/mcp"),
            "https://example.test:443/mcp/x?q=1"
        ));
        assert!(admits(
            entry("https://example.test"),
            "https://example.test/anything"
        ));
        assert!(!admits(
            entry("https://example.test/mcp"),
            "https://example.test/mcpx"
        ));
        assert!(!admits(
            entry("https://example.test/mcp"),
            "http://example.test/mcp"
        ));
        assert!(!admits(
            entry("http://127.0.0.1:1/mcp"),
            "http://127.0.0.1:2/mcp"
        ));
        assert!(Entry::url("not a url").is_err());
        assert!(Entry::url("ftp://example.test/").is_err());
        assert!(Entry::command("bin/true").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn con_006_commands_match_by_canonical_program_and_start_as_matched() {
        let dir = tempfile::tempdir().expect("dir");
        let program = dir.path().join("prog");
        std::fs::write(&program, "#!/bin/sh\n").expect("write");
        std::fs::set_permissions(
            &program,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("chmod");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&program, &link).expect("symlink");
        let canonical = program.canonicalize().expect("canonical");
        let deny = lists(None, vec![Entry::Command(canonical.clone())]);
        let path = dir.path().as_os_str();
        for command in [link.clone(), PathBuf::from("prog"), PathBuf::from("link")] {
            let admission = deny.admit(ServerConfig::stdio("s", &command), Some(path));
            assert!(
                excluded(&admission).is_some(),
                "{} dodged it",
                command.display()
            );
        }
        // Allowed by its command, it starts as the program it matched.
        let allow = lists(Some(vec![Entry::Command(canonical.clone())]), Vec::new());
        match allow.admit(ServerConfig::stdio("s", "link"), Some(path)) {
            Admission::Allowed(server) => match server.transport {
                Transport::Stdio { command, .. } => assert_eq!(command, canonical),
                Transport::Http { .. } => panic!("stdio"),
            },
            Admission::Excluded { reason, .. } => panic!("excluded: {reason}"),
        }
        // A program not found matches no allow entry.
        let missing = allow.admit(ServerConfig::stdio("s", "nowhere"), Some(path));
        assert!(excluded(&missing).is_some_and(|r| r.contains("not found")));
        // A server's own `env` PATH is the one searched.
        let own = ServerConfig::stdio("s", "prog").env("PATH", dir.path().display().to_string());
        assert!(excluded(&deny.admit(own, Some(OsStr::new("/nowhere")))).is_some());
    }
}
