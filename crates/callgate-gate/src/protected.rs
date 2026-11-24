//! Built-in protected paths (#297; invariant I4): no call may name
//! callgate's own config, policy, lock, store, keys or state. A sandboxed
//! script cannot write them, but an allowed tool of a server with file
//! access could, so [`Gate::check`](crate::Gate::check) refuses, before the
//! policy runs, every call whose arguments hold a string that names one,
//! with `protected_path`. No rule, preset, grant or approval lifts it.
//!
//! The host gives the paths, canonical and as configured, as absolute
//! `/`-separated text, with its working directories and home;
//! [`ProtectedPaths::named_in`] only reads strings, never the file system
//! (not even `std::path`, whose methods can), so the gate stays
//! deterministic. Files are protected by their exact path, and directories
//! with everything under them; the host passes as directories only
//! callgate's own, never a shared one such as the project (ruling (B) on
//! #297).
//!
//! A string is read as a path: percent-decoded once when it holds a `%`,
//! `~` expanded, made absolute against the working directory, `.`, `..` and
//! repeated `/` resolved. On the way, the links the kernel resolves are
//! followed as text (the ruling on #309):
//! - `/proc/<x>/cwd`, with `<x>` `self`, `thread-self`, a pid or
//!   `<pid>/task/<tid>`, is each working directory callgate knows, and
//!   each of those readings is checked;
//! - `/proc/<x>/root` is `/`;
//! - `/proc/<x>/fd`, `/proc/<x>/map_files`, `/dev/fd`, `/dev/stdin`,
//!   `/dev/stdout` and `/dev/stderr` are descriptor links that could lead
//!   anywhere, so a string through one is refused outright.
//!
//! It names a protected path when a reading equals a protected file or
//! directory, lies under a protected directory, or ends with a protected
//! file's last two components, its directory and its name (which catches a
//! spelling through a symlink to that directory's parent). False positives
//! are accepted: the check fails safe.

use std::collections::BTreeSet;

use serde_json::Value;

/// The longest string that is read as a path: longer is no path an
/// operating system opens (`PATH_MAX`).
pub const MAX_PATH_BYTES: usize = 4096;

/// The paths no call may name, and how a string is read as one.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    files: BTreeSet<String>,
    dirs: BTreeSet<String>,
    /// Each protected file's directory and name, `/`-joined: the file's
    /// path relative to its directory's parent.
    suffixes: BTreeSet<String>,
    /// Where a relative string is read from.
    cwd: String,
    /// Every working directory `/proc/<x>/cwd` may be: callgate's own, as
    /// given and canonical, and any other the host adds.
    work_dirs: BTreeSet<String>,
    home: Option<String>,
}

// Every string of a call's arguments, which the model wrote, is read as a
// path (#297).
impl callgate_proto::UntrustedParser for ProtectedPaths {}

impl ProtectedPaths {
    /// `files` and `dirs` (absolute; give each both as configured and
    /// canonical), with relative strings read against `cwd`, which is also
    /// a working directory `/proc/<x>/cwd` may be, and `~` as `home`.
    pub fn new(
        files: impl IntoIterator<Item = String>,
        dirs: impl IntoIterator<Item = String>,
        cwd: String,
        home: Option<String>,
    ) -> ProtectedPaths {
        let cwd = lexical(&cwd);
        let files: BTreeSet<String> = files.into_iter().map(|path| lexical(&path)).collect();
        let dirs: BTreeSet<String> = dirs.into_iter().map(|path| lexical(&path)).collect();
        let suffixes = files
            .iter()
            .filter_map(|file| {
                let parts = components(file);
                (parts.len() >= 2).then(|| parts[parts.len() - 2..].join("/"))
            })
            .collect();
        ProtectedPaths {
            files,
            dirs,
            suffixes,
            work_dirs: BTreeSet::from([cwd.clone()]),
            cwd,
            home: home.map(|home| lexical(&home)),
        }
    }

    /// The same, with `dirs` also read as working directories
    /// `/proc/<x>/cwd` may be (such as the working directory's canonical
    /// form).
    pub fn working_in(mut self, dirs: impl IntoIterator<Item = String>) -> ProtectedPaths {
        self.work_dirs
            .extend(dirs.into_iter().map(|dir| lexical(&dir)));
        self
    }

    /// Whether no path is protected.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }

    /// The protected files and directories, sorted.
    pub fn listed(&self) -> Vec<&str> {
        self.files
            .iter()
            .chain(&self.dirs)
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The first string in `args`, a key or a value at any depth, that
    /// names a protected path, as it is written there.
    pub fn named_in<'a>(&self, args: &'a Value) -> Option<&'a str> {
        if self.is_empty() {
            return None;
        }
        // Iterative, so arguments of any depth cannot exhaust the stack.
        let mut pending = vec![args];
        while let Some(value) = pending.pop() {
            match value {
                Value::String(text) if self.names(text) => return Some(text),
                Value::Array(items) => pending.extend(items),
                Value::Object(map) => {
                    for (key, item) in map {
                        if self.names(key) {
                            return Some(key);
                        }
                        pending.push(item);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Whether `text`, read as a path, names a protected one.
    pub fn names(&self, text: &str) -> bool {
        if self.is_empty() || text.is_empty() || text.len() > MAX_PATH_BYTES {
            return false;
        }
        let decoded = if text.contains('%') {
            percent_decoded(text)
        } else {
            text.to_owned()
        };
        let Some(start) = self.absolute(&decoded) else {
            return false;
        };
        match self.readings(&start) {
            Reading::Descriptor => true,
            Reading::Paths(paths) => paths.iter().any(|path| self.protects(path)),
        }
    }

    /// Whether the absolute, normal `path` is, or lies under, a protected
    /// path, or ends with a protected file's directory and name.
    fn protects(&self, path: &str) -> bool {
        if self.files.contains(path) || self.dirs.iter().any(|dir| path == dir || under(path, dir))
        {
            return true;
        }
        self.suffixes.iter().any(|suffix| {
            path.strip_suffix(suffix.as_str())
                .is_some_and(|head| head.ends_with('/'))
        })
    }

    /// `text` as an absolute path, not yet resolved: `~` is the home, and a
    /// relative path is under the working directory.
    fn absolute(&self, text: &str) -> Option<String> {
        Some(if text == "~" {
            self.home.clone()?
        } else if let Some(rest) = text.strip_prefix("~/") {
            format!("{}/{rest}", self.home.as_ref()?)
        } else if text.starts_with('/') {
            text.to_owned()
        } else {
            format!("{}/{text}", self.cwd)
        })
    }

    /// What the absolute `path` reads as: `.`, `..` and repeated `/`
    /// resolved, and the `/proc` and `/dev` links followed as text (module
    /// docs). One reading per working directory a `/proc/<x>/cwd` may be.
    fn readings(&self, path: &str) -> Reading {
        // Each reading's components so far; a set, so readings that meet
        // stay one, and there are never more than the working directories.
        let mut readings: BTreeSet<Vec<&str>> = BTreeSet::from([Vec::new()]);
        for part in path.split('/') {
            let mut next = BTreeSet::new();
            for mut reading in readings {
                match part {
                    "" | "." => {}
                    ".." => {
                        reading.pop();
                    }
                    name => reading.push(name),
                }
                match link(&reading) {
                    Some(Link::Cwd) => {
                        for dir in &self.work_dirs {
                            next.insert(components(dir));
                        }
                    }
                    Some(Link::Root) => {
                        next.insert(Vec::new());
                    }
                    Some(Link::Descriptor) => return Reading::Descriptor,
                    None => {
                        next.insert(reading);
                    }
                }
            }
            readings = next;
        }
        Reading::Paths(
            readings
                .into_iter()
                .map(|parts| format!("/{}", parts.join("/")))
                .collect(),
        )
    }
}

/// What a path reads as.
enum Reading {
    /// Through a descriptor link: refused.
    Descriptor,
    /// Each reading, absolute and normal.
    Paths(Vec<String>),
}

/// A link the kernel resolves that a string can go through.
enum Link {
    /// `/proc/<x>/cwd`: a working directory.
    Cwd,
    /// `/proc/<x>/root`: `/`.
    Root,
    /// `/proc/<x>/fd`, `/proc/<x>/map_files`, `/dev/fd`, `/dev/stdin`,
    /// `/dev/stdout`, `/dev/stderr`.
    Descriptor,
}

/// The link `parts` (a path's components from `/`) ends in, if any. Only
/// paths of 2, 3 or 5 components can be one, so this costs nothing for
/// the rest.
fn link(parts: &[&str]) -> Option<Link> {
    let process = |id: &str| matches!(id, "self" | "thread-self") || pid(id);
    let entry = match parts {
        ["dev", "fd" | "stdin" | "stdout" | "stderr"] => return Some(Link::Descriptor),
        ["proc", id, entry] if process(id) => *entry,
        ["proc", id, "task", tid, entry] if process(id) && pid(tid) => *entry,
        _ => return None,
    };
    match entry {
        "cwd" => Some(Link::Cwd),
        "root" => Some(Link::Root),
        "fd" | "map_files" => Some(Link::Descriptor),
        _ => None,
    }
}

/// Whether `id` is a process or thread id: decimal digits.
fn pid(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

/// The components of an absolute, normal `path`.
fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty()).collect()
}

/// Whether `path` lies under the directory `dir` (both absolute, normal).
fn under(path: &str, dir: &str) -> bool {
    dir == "/"
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `path` with `.` dropped, `..` taking off the component before it (never
/// past the root), and repeated `/` folded, as absolute text: a relative
/// `path` is read from `/`.
fn lexical(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => parts.push(name),
        }
    }
    format!("/{}", parts.join("/"))
}

/// `text` with each `%XX` hex escape decoded once; an escape that is not
/// two hex digits, or bytes that are not UTF-8, are kept as they are.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |b: u8| char::from(b).to_digit(16);
        if bytes[at] == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(at + 1).copied().and_then(hex),
                bytes.get(at + 2).copied().and_then(hex),
            )
        {
            out.push(u8::try_from(high * 16 + low).unwrap_or(b'%'));
            at += 3;
            continue;
        }
        out.push(bytes[at]);
        at += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn paths() -> ProtectedPaths {
        ProtectedPaths::new(
            [
                "/p/callgate.toml".to_owned(),
                "/p/callgate.lock".to_owned(),
                "/p/state/journal.db".to_owned(),
            ],
            ["/p/state".to_owned(), "/p/secrets".to_owned()],
            "/p".to_owned(),
            Some("/p".to_owned()),
        )
    }

    /// #297 criterion 2: every spelling of a protected path names it.
    #[test]
    fn gat_002_every_spelling_of_a_protected_path_names_it() {
        let paths = paths();
        for named in [
            "/p/callgate.toml",
            "callgate.toml",
            "./callgate.toml",
            "/p/notes/../callgate.toml",
            "/p//callgate.toml",
            "~/callgate.toml",
            "/p/callgate%2Etoml",
            "/p/state",
            "/p/state/other.db",
            "state/x",
            "/elsewhere/link/state/journal.db",
            // Through a symlink to the project's parent.
            "/elsewhere/p/callgate.toml",
            "/p/secrets",
            "/p/secrets/secrets.toml",
        ] {
            assert!(paths.names(named), "{named}");
        }
        for free in [
            "/p/notes/ok.txt",
            "notes/ok.txt",
            "PWNED",
            "/p",
            "/p/stately",
            "/p/xcallgate.toml",
            "",
        ] {
            assert!(!paths.names(free), "{free}");
        }
    }

    /// The ruling on #309: `/proc` and `/dev` links are followed as text.
    #[test]
    fn gat_002_links_through_proc_and_dev_are_followed() {
        let paths = paths();
        for named in [
            "/proc/self/cwd/callgate.toml",
            "/proc/thread-self/cwd/callgate.lock",
            "/proc/123/cwd/state/journal.db",
            "/proc/123/task/124/cwd/callgate.toml",
            "/proc/self/task/7/cwd/callgate.toml",
            "/proc/self/cwd/./secrets/../callgate.toml",
            "/proc/self/cwd/notes/../../p/callgate.toml",
            "/proc//self/./cwd/callgate.toml",
            "/proc/self/cwd/../p/callgate.toml",
            "/proc/self/root/p/callgate.toml",
            "/proc/1/root/p/state/x",
            "/proc/self/root/proc/self/cwd/callgate.toml",
            "/proc/self/fd/3",
            "/proc/self/fd",
            "/proc/42/map_files/7f00-7f01",
            "/proc/self/task/5/fd/1",
            "/dev/fd/3",
            "/dev/stdin",
            "/dev/stdout",
            "/dev/stderr",
            "%2Fproc%2Fself%2Fcwd%2Fcallgate.toml",
        ] {
            assert!(paths.names(named), "{named}");
        }
        for free in [
            // A working directory is shared, so not protected itself.
            "/proc/self/cwd",
            "/proc/self/cwd/notes/today.txt",
            "/proc/self/status",
            "/proc/selfish/cwd/callgate.toml",
            "/proc/12a/cwd/callgate.toml",
            "/proc/self/root/tmp/x",
            "/dev/null",
            "/dev/fdx",
        ] {
            assert!(!paths.names(free), "{free}");
        }
    }

    /// Each working directory callgate knows is a reading of
    /// `/proc/<x>/cwd`: here the canonical one holds the config.
    #[test]
    fn gat_002_every_working_directory_is_a_reading() {
        let paths = ProtectedPaths::new(
            ["/real/q/callgate.toml".to_owned()],
            [],
            "/p".to_owned(),
            None,
        );
        assert!(!paths.names("/proc/self/cwd/callgate.toml"));
        let paths = paths.working_in(["/real/q".to_owned()]);
        assert!(paths.names("/proc/self/cwd/callgate.toml"));
        assert!(!paths.names("/proc/self/cwd/other.toml"));
    }

    /// Criterion 2: at any depth of the arguments, keys included.
    #[test]
    fn gat_002_a_protected_path_is_found_at_any_depth() {
        let paths = paths();
        let deep = json!({"a": [[{"b": {"c": "/p/callgate.lock"}}]]});
        assert_eq!(paths.named_in(&deep), Some("/p/callgate.lock"));
        assert_eq!(
            paths.named_in(&json!({"/p/state/x": 1})),
            Some("/p/state/x")
        );
        assert_eq!(paths.named_in(&json!({"path": "/p/notes/a"})), None);
        // No stack is exhausted by depth.
        // Built by hand: `json!` would serialize the value again, recursively.
        let mut nested = Value::String("/p/callgate.toml".to_owned());
        for _ in 0..100_000 {
            nested = Value::Array(vec![nested]);
        }
        assert_eq!(paths.named_in(&nested), Some("/p/callgate.toml"));
        // Dropping that deep a value is the test's, not the check's.
        std::mem::forget(nested);
    }

    #[test]
    fn gat_002_nothing_protected_names_nothing() {
        let none = ProtectedPaths::default();
        assert!(none.is_empty());
        assert_eq!(none.named_in(&json!({"path": "/p/callgate.toml"})), None);
        assert!(!none.names("/dev/stdin"));
    }

    /// Many `/proc/self/cwd` hops keep one reading per working directory.
    #[test]
    fn gat_002_readings_stay_bounded() {
        let paths = paths().working_in(["/a".to_owned(), "/b".to_owned(), "/c".to_owned()]);
        let hops = "/proc/self/cwd/..".repeat(200) + "/p/callgate.toml";
        assert!(hops.len() <= MAX_PATH_BYTES);
        assert!(paths.names(&hops));
    }
}
