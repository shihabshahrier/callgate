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
//!   `/mcpx`). The query and fragment are ignored. Both sides are
//!   normalized first (#245 review, R1): one trailing dot is stripped from
//!   the host, an IPv4-mapped IPv6 address is its IPv4 address, and
//!   percent-encoded unreserved characters are decoded. A path segment is
//!   ambiguous when it holds a `;` (literal or `%3B`), an encoded `%`
//!   (`%25`), an encoded `/` or `\` or a literal `\`, or decodes to `.` or
//!   `..` (R1 and R1.1 of the #245 review): servers read such segments in
//!   ways the lists cannot foresee, so it matches every deny entry and no
//!   allow entry. A deny entry's path matches in any ASCII case, an allow
//!   entry's only as written; both fail safe. Another DNS name or address
//!   for the same host, or a server's own reading of its paths, is out of
//!   reach, so only an allow list confines a server.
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
    parts: Parts,
}

/// A URL as the lists compare it, normalized (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parts {
    scheme: String,
    host: String,
    port: u16,
    /// The non-empty path segments.
    segments: Vec<String>,
    /// A segment holds a `;`, an encoded `%`, `/` or `\`, a literal `\`,
    /// or decodes to `.` or `..`.
    ambiguous: bool,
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
        if parts.ambiguous {
            return Err(format!(
                "a `url` entry's path must not hold a `;`, an encoded `%`, `/` or `\\`, a `\\` \
                 or an encoded dot segment, as `{text}` does: write the path plainly"
            ));
        }
        Ok(Entry::Url(UrlEntry {
            text: text.to_owned(),
            parts,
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
/// segments, normalized (module docs); `None` for a URL that is not `http`
/// or `https` with a host.
fn url_parts(url: &Url) -> Option<Parts> {
    let scheme = url.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    // The parser gives an IPv6 host in brackets, an IPv4 one in dotted
    // decimal (whatever its spelling) and a domain in lower case.
    let shown = url.host_str()?;
    let host = match shown
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) => match inner.parse::<std::net::Ipv6Addr>().ok()?.to_ipv4_mapped() {
            Some(mapped) => mapped.to_string(),
            None => shown.to_owned(),
        },
        None => {
            let domain = shown.to_ascii_lowercase();
            match domain.strip_suffix('.') {
                Some(stripped) => stripped.to_owned(),
                None => domain,
            }
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default()?;
    let mut ambiguous = false;
    let segments = url
        .path_segments()
        .map(|segments| {
            segments
                .filter(|segment| !segment.is_empty())
                .map(|segment| {
                    let (segment, unclear) = normalized_segment(segment);
                    ambiguous |= unclear;
                    segment
                })
                .collect()
        })
        .unwrap_or_default();
    Some(Parts {
        scheme: scheme.to_owned(),
        host,
        port,
        segments,
        ambiguous,
    })
}

/// `segment` with its percent-encoded unreserved characters decoded and
/// every other escape in upper case, and whether it is ambiguous: it holds
/// a `;` (a path parameter some servers drop before they resolve dot
/// segments), an encoded `;`, `%` (decoded twice by some), `/` or `\`, a
/// literal `\`, or it decodes to `.` or `..`, a dot segment the URL parser
/// did not see (R1 and R1.1 of the #245 review).
fn normalized_segment(segment: &str) -> (String, bool) {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut ambiguous = false;
    let mut at = 0;
    while at < bytes.len() {
        let escape = bytes.get(at + 1..at + 3).and_then(|hex| {
            std::str::from_utf8(hex)
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        });
        match (bytes[at], escape) {
            (b'%', Some(byte)) if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) => {
                out.push(byte);
                at += 3;
            }
            (b'%', Some(byte)) => {
                ambiguous |= matches!(byte, b'/' | b'\\' | b';' | b'%');
                out.extend_from_slice(format!("%{byte:02X}").as_bytes());
                at += 3;
            }
            (byte, _) => {
                ambiguous |= matches!(byte, b'\\' | b';');
                out.push(byte);
                at += 1;
            }
        }
    }
    let segment = String::from_utf8_lossy(&out).into_owned();
    ambiguous |= segment == "." || segment == "..";
    (segment, ambiguous)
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
/// its URL's normalized parts.
struct Facts {
    name: String,
    program: Option<PathBuf>,
    url: Option<Parts>,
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

    /// The decision for `facts`: `Err` names why it is excluded. An
    /// ambiguous URL matches every deny entry and no allow entry.
    fn decide(&self, facts: &Facts) -> Result<(), String> {
        let ambiguous = facts.url.as_ref().is_some_and(|parts| parts.ambiguous);
        if ambiguous && (!self.deny.is_empty() || self.allow.is_some()) {
            return Err(
                "its URL's path has a segment with a `;`, an encoded `%`, `/` or `\\`, a `\\` \
                 or an encoded dot segment, which matches every deny entry in [servers] and no \
                 allow entry"
                    .to_owned(),
            );
        }
        if let Some(entry) = self
            .deny
            .iter()
            .find(|entry| matches(entry, facts, Side::Deny))
        {
            return Err(format!("the deny entry {entry} in [servers] matches it"));
        }
        match &self.allow {
            Some(allow) if !allow.iter().any(|entry| matches(entry, facts, Side::Allow)) => {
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
        // Where the command resolved to before it was canonicalized: what
        // the server runs as without the lists.
        let mut found = None;
        match &server.transport {
            Transport::Stdio { command, env, .. } => {
                let path = server_path(env, path);
                if let Some((resolved, program)) = resolve(command, path.as_deref()) {
                    found = Some(resolved);
                    facts.program = Some(program);
                }
                if facts.program.is_none() && self.has_command_entry() {
                    return excluded(format!(
                        "its command `{}` is not found on its PATH, so [servers]' command \
                         entries cannot be checked",
                        command.display()
                    ));
                }
            }
            Transport::Http { url, .. } => {
                facts.url = Url::parse(url).ok().as_ref().and_then(url_parts);
            }
        }
        if let Err(reason) = self.decide(&facts) {
            return excluded(reason);
        }
        let mut server = server;
        // The file that runs is the one matched (ruling 2), and its
        // `argv[0]` is the path the command resolved to, so a program that
        // finds itself through `argv[0]` still does (R2).
        if self.has_command_entry()
            && let (Transport::Stdio { command, arg0, .. }, Some(program)) =
                (&mut server.transport, facts.program)
        {
            *arg0 = found;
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
            url: Url::parse(url).ok().as_ref().and_then(url_parts),
        };
        facts.url.is_some() && self.decide(&facts).is_ok()
    }
}

/// Which list an entry is on: a deny entry's URL path matches in any ASCII
/// case, an allow entry's only as written, so both fail safe (R1.1 of the
/// #245 review).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Allow,
    Deny,
}

/// Whether `entry`, on `side`, matches the server `facts` describes.
fn matches(entry: &Entry, facts: &Facts, side: Side) -> bool {
    match entry {
        Entry::Name(glob) => glob_matches(glob, &facts.name),
        Entry::Command(path) => facts.program.as_ref().is_some_and(|program| {
            let wanted = path.canonicalize().unwrap_or_else(|_| path.clone());
            *program == wanted
        }),
        Entry::Url(entry) => facts.url.as_ref().is_some_and(|parts| {
            let wanted = &entry.parts;
            let same = |segment: &String, wanted: &String| match side {
                Side::Deny => segment.eq_ignore_ascii_case(wanted),
                Side::Allow => segment == wanted,
            };
            parts.scheme == wanted.scheme
                && parts.host == wanted.host
                && parts.port == wanted.port
                && parts.segments.len() >= wanted.segments.len()
                && parts
                    .segments
                    .iter()
                    .zip(&wanted.segments)
                    .all(|(segment, wanted)| same(segment, wanted))
        }),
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

/// What `command` names: the path it resolves to (a path with a separator
/// as it is, relative to callgate's directory; a bare name found on `path`
/// as a process start finds it), and that path's canonical program.
fn resolve(command: &Path, path: Option<&OsStr>) -> Option<(PathBuf, PathBuf)> {
    if command.components().count() > 1 || command.is_absolute() {
        let program = command.canonicalize().ok().filter(|p| p.is_file())?;
        return Some((command.to_path_buf(), program));
    }
    let found = std::env::split_paths(path?)
        .map(|dir| dir.join(command))
        .find(|candidate| executable(candidate))?;
    let program = found.canonicalize().ok()?;
    Some((found, program))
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

    /// #245 review, R1: another spelling of the same origin or path does
    /// not dodge an entry. Both sides are normalized; a segment still
    /// holding an encoded `/` or `\\`, or decoding to a dot segment, matches
    /// every deny entry and no allow entry.
    #[test]
    fn con_006_another_spelling_of_a_url_dodges_no_entry() {
        let entry = |text: &str| Entry::url(text).expect("a url");
        let denies = |deny: &str, url: &str| !lists(None, vec![entry(deny)]).admits_url("web", url);
        let admits = |allow: &str, url: &str| {
            lists(Some(vec![entry(allow)]), Vec::new()).admits_url("web", url)
        };
        // An IPv4-mapped IPv6 address is its IPv4 address.
        assert!(denies(
            "http://127.0.0.1:7/",
            "http://[::ffff:127.0.0.1]:7/mcp"
        ));
        assert!(denies(
            "http://[::ffff:127.0.0.1]:7/",
            "http://127.0.0.1:7/mcp"
        ));
        // One trailing dot of the host goes.
        assert!(denies("http://localhost:7/", "http://localhost.:7/mcp"));
        assert!(denies("http://h.test./", "http://h.test/mcp"));
        // Percent-encoded unreserved characters are decoded, in any case.
        assert!(denies("https://h.test/admin", "https://h.test/%61dmin/mcp"));
        // A deny entry's path matches in any ASCII case (R1.1): `%41` is
        // `A`. An allow entry's matches only as written.
        assert!(denies("https://h.test/admin", "https://h.test/%41dmin/mcp"));
        assert!(denies("https://h.test/admin", "https://h.test/ADMIN/mcp"));
        assert!(!admits("https://h.test/api", "https://h.test/API/x"));
        assert!(admits(
            "https://h.test/a-b_c.d~e",
            "https://h.test/%61%2Db%5Fc%2ed%7ee/x"
        ));
        // An encoded `/` or `\\`, or an encoded dot segment, is ambiguous:
        // every deny entry matches, and no allow entry.
        for url in [
            "https://h.test/api/..%2Fadmin",
            "https://h.test/api/..%2fadmin",
            "https://h.test/api/..%5Cadmin",
            "https://h.test/api/%2e%2e%2Fadmin",
            // R1.1: a `;`, encoded or not, and an encoded `%`.
            "https://h.test/api/..;/admin",
            "https://h.test/api/.;/x",
            "https://h.test/api/..;x/admin",
            "https://h.test/api/..%252Fadmin",
            "https://h.test/api/admin;x/mcp",
            "https://h.test/api/x%3By",
        ] {
            assert!(!admits("https://h.test/api", url), "{url} is admitted");
            assert!(denies("https://other.test/", url), "{url} is not denied");
        }
        // The tester's spellings against a deny of `/admin` (R1.1).
        for url in ["https://h.test/admin;x/mcp", "https://h.test/ADMIN/mcp"] {
            assert!(denies("https://h.test/admin", url), "{url} is not denied");
        }
        // An entry with such a path is refused.
        for text in [
            "https://h.test/a%2Fb",
            "https://h.test/a%5cb",
            "https://h.test/a;b",
            "https://h.test/a%25b",
        ] {
            assert!(Entry::url(text).is_err(), "{text}");
        }
        // Other escapes compare in either case.
        assert!(admits("https://h.test/a%c3%a9", "https://h.test/a%C3%A9/x"));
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
