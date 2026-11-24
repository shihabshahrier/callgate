//! Built-in protected paths (#297; invariant I4): no call may name
//! callgate's own config, policy, lock, store, keys or state. A sandboxed
//! script cannot write them, but an allowed tool of a server with file
//! access could, so [`Gate::check`](crate::Gate::check) refuses, before the
//! policy runs, every call whose arguments hold a string that names one,
//! with `protected_path`. No rule, preset, grant or approval lifts it.
//!
//! The host gives the paths, canonical and as configured, with its working
//! directory and home; [`ProtectedPaths::named_in`] only reads strings, so
//! the gate stays deterministic. Files are protected by their exact path,
//! and directories with everything under them; the host passes as
//! directories only callgate's own, never a shared one such as the project
//! (ruling (B) on #297). A string names a protected path when its
//! normalized form (percent-decoded once when it holds a `%`, `~` expanded,
//! made absolute against the working directory, `.` and `..` resolved,
//! repeated `/` folded) equals a protected file or directory or lies under
//! a protected directory, or ends with a protected file's last two
//! components, its directory and its name (which catches a spelling
//! through a symlink to that directory's parent). False positives are
//! accepted: the check fails safe.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

/// The longest string that is read as a path: longer is no path an
/// operating system opens (`PATH_MAX`).
pub const MAX_PATH_BYTES: usize = 4096;

/// The paths no call may name, and how a string is read as one.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    files: BTreeSet<PathBuf>,
    dirs: BTreeSet<PathBuf>,
    /// Each protected file's directory and name, `/`-joined: the file's
    /// path relative to its directory's parent.
    suffixes: BTreeSet<String>,
    cwd: PathBuf,
    home: Option<PathBuf>,
}

// Every string of a call's arguments, which the model wrote, is read as a
// path (#297).
impl callgate_proto::UntrustedParser for ProtectedPaths {}

impl ProtectedPaths {
    /// `files` and `dirs` (absolute; give each both as configured and
    /// canonical), with relative strings read against `cwd` and `~` as
    /// `home`.
    pub fn new(
        files: impl IntoIterator<Item = PathBuf>,
        dirs: impl IntoIterator<Item = PathBuf>,
        cwd: PathBuf,
        home: Option<PathBuf>,
    ) -> ProtectedPaths {
        let cwd = lexical(&cwd);
        let files: BTreeSet<PathBuf> = files.into_iter().map(|path| lexical(&path)).collect();
        let dirs: BTreeSet<PathBuf> = dirs.into_iter().map(|path| lexical(&path)).collect();
        let suffixes = files
            .iter()
            .filter_map(|file| {
                let parent = file.parent()?.parent()?;
                slashed(file.strip_prefix(parent).ok()?)
            })
            .collect();
        ProtectedPaths {
            files,
            dirs,
            suffixes,
            cwd,
            home: home.map(|home| lexical(&home)),
        }
    }

    /// Whether no path is protected.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }

    /// The protected files and directories, sorted.
    pub fn listed(&self) -> Vec<&Path> {
        self.files
            .iter()
            .chain(&self.dirs)
            .map(PathBuf::as_path)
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
        if text.is_empty() || text.len() > MAX_PATH_BYTES {
            return false;
        }
        let decoded = if text.contains('%') {
            percent_decoded(text)
        } else {
            text.to_owned()
        };
        let Some(path) = self.absolute(&decoded) else {
            return false;
        };
        if self.files.contains(&path)
            || self
                .dirs
                .iter()
                .any(|dir| path == *dir || path.starts_with(dir))
        {
            return true;
        }
        let Some(text) = slashed(&path) else {
            return false;
        };
        self.suffixes
            .iter()
            .any(|suffix| text == *suffix || text.ends_with(&format!("/{suffix}")))
    }

    /// `text` as an absolute, lexically normal path: `~` is the home, and
    /// a relative path is under the working directory.
    fn absolute(&self, text: &str) -> Option<PathBuf> {
        let path = if text == "~" {
            self.home.clone()?
        } else if let Some(rest) = text.strip_prefix("~/") {
            self.home.as_ref()?.join(rest)
        } else {
            let path = Path::new(text);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                self.cwd.join(path)
            }
        };
        Some(lexical(&path))
    }
}

/// `path` with `.` dropped, `..` taking off the component before it (never
/// past the root), and repeated separators folded, without the file system.
pub fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// `path`'s components joined with `/`, when each is text.
fn slashed(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => parts.push(String::new()),
            Component::Normal(part) => parts.push(part.to_str()?.to_owned()),
            _ => return None,
        }
    }
    Some(parts.join("/"))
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
                PathBuf::from("/p/callgate.toml"),
                PathBuf::from("/p/callgate.lock"),
                PathBuf::from("/p/state/journal.db"),
            ],
            [PathBuf::from("/p/state"), PathBuf::from("/p/secrets")],
            PathBuf::from("/p"),
            Some(PathBuf::from("/p")),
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
            "",
        ] {
            assert!(!paths.names(free), "{free}");
        }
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
        let mut nested = json!("/p/callgate.toml");
        for _ in 0..100_000 {
            nested = json!([nested]);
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
    }
}
