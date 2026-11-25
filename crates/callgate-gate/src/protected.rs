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
//! **Fail-safe rules** (the ruling on #309): no server's reading of a
//! string can be known, so a string is refused when **any** reading of it
//! names something protected. False positives are accepted.
//! 1. **Every reading.** The string, and each percent-decoded form,
//!    decoded again until nothing changes (at most 3 rounds), at any
//!    length (the work is linear). Bytes that are not UTF-8 decode to
//!    U+FFFD, so a decoding failure never hides the escapes around it.
//! 2. **The basename rule.** A reading whose last component is a protected
//!    file's name (`callgate.toml`, the included files', `callgate.lock`,
//!    each store file and its `-wal`, `-shm` and `-journal`, the secrets
//!    file), whatever comes before it, `\` counted as a separator too.
//! 3. **Tokens.** Each reading split on whitespace, quotes, `#`, `?`, `=`,
//!    `,`, `;` and `|`, each token read by rules 1 and 2, decoded on its
//!    own; and every string inside a reading that parses as a JSON value
//!    (an object, an array or a string).
//! 4. **Case and Unicode.** Every comparison is NFKC-normalized and
//!    lower-cased, on every platform: NFKC folds all NFC does, and
//!    compatibility forms such as the fullwidth solidus. The plain
//!    lower-cased form is compared too, in case NFKC moves a character
//!    away from what lower-casing alone would match.
//! 5. **`/proc` and `/dev`.** While a reading is resolved (`~` expanded,
//!    made absolute against the working directory, `.`, `..` and repeated
//!    `/` resolved), `/proc/self/cwd` and `/proc/thread-self/cwd` are each
//!    working directory callgate knows, and `/proc/self/root` is `/`
//!    (`<pid>/task/<tid>` of `self` too). Refused outright: `cwd` or `root`
//!    of a numeric pid, any `..` after a `cwd` or `root` link, and
//!    `environ`, `mem`, `maps`, `cmdline`, `map_files` and `fd*` under any
//!    `/proc/<x>/`, and `/dev/fd`, `/dev/stdin`, `/dev/stdout`,
//!    `/dev/stderr`.
//! 6. **NUL.** A reading holding a NUL is read again up to it.
//!
//! A resolved reading names a protected path when it equals a protected
//! file or directory, or lies under a protected directory.

use std::collections::BTreeSet;

use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

/// Rounds of percent-decoding a string is read through (rule 1).
const DECODE_ROUNDS: usize = 3;

/// How deep JSON inside a string is read for more strings (rule 3): a
/// string inside JSON inside a string, at most.
const JSON_DEPTH: usize = 2;

/// The characters a string is split into tokens on, beside whitespace
/// (rule 3).
const TOKEN_SEPARATORS: &[char] = &['"', '\'', '`', '#', '?', '=', ',', ';', '|'];

/// The paths no call may name, and how a string is read as one.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    /// As the host gave them, for listing.
    given: BTreeSet<String>,
    /// Folded (rule 4) and resolved.
    files: BTreeSet<String>,
    dirs: BTreeSet<String>,
    /// Each protected file's last component, folded (rule 2).
    names: BTreeSet<String>,
    /// Where a relative string is read from, folded.
    cwd: String,
    /// Every working directory `/proc/self/cwd` may be, folded: callgate's
    /// own, as given and canonical, and any other the host adds.
    work_dirs: BTreeSet<String>,
    home: Option<String>,
}

// Every string of a call's arguments, which the model wrote, is read as a
// path (#297).
impl callgate_proto::UntrustedParser for ProtectedPaths {}

impl ProtectedPaths {
    /// `files` and `dirs` (absolute; give each both as configured and
    /// canonical), with relative strings read against `cwd`, which is also
    /// a working directory `/proc/self/cwd` may be, and `~` as `home`.
    pub fn new(
        files: impl IntoIterator<Item = String>,
        dirs: impl IntoIterator<Item = String>,
        cwd: String,
        home: Option<String>,
    ) -> ProtectedPaths {
        let files: Vec<String> = files.into_iter().collect();
        let dirs: Vec<String> = dirs.into_iter().collect();
        let given = files.iter().chain(&dirs).cloned().collect();
        let folded = |path: &String| lexical(&fold(path));
        let forms = |paths: &[String]| -> BTreeSet<String> {
            paths
                .iter()
                .flat_map(|path| [folded(path), lexical(&path.to_lowercase())])
                .collect()
        };
        let files_folded = forms(&files);
        let names = files_folded
            .iter()
            .filter_map(|file| last_component(file).map(str::to_owned))
            .collect();
        let cwd = folded(&cwd);
        ProtectedPaths {
            given,
            files: files_folded,
            dirs: forms(&dirs),
            names,
            work_dirs: BTreeSet::from([cwd.clone()]),
            cwd,
            home: home.as_ref().map(folded),
        }
    }

    /// The same, with `dirs` also read as working directories
    /// `/proc/self/cwd` may be (such as the working directory's canonical
    /// form).
    pub fn working_in(mut self, dirs: impl IntoIterator<Item = String>) -> ProtectedPaths {
        self.work_dirs
            .extend(dirs.into_iter().map(|dir| lexical(&fold(&dir))));
        self
    }

    /// Whether no path is protected.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }

    /// The protected files and directories as given, sorted.
    pub fn listed(&self) -> Vec<&str> {
        self.given.iter().map(String::as_str).collect()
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

    /// Whether `text`, by any reading of it (module docs), names a
    /// protected path.
    pub fn names(&self, text: &str) -> bool {
        !self.is_empty() && !text.is_empty() && self.names_at(text, 0)
    }

    fn names_at(&self, text: &str, depth: usize) -> bool {
        // Rule 1: the string and each decoded form.
        for reading in decoded_readings(text) {
            if self.names_one(&reading) {
                return true;
            }
            // Rule 3: each token, itself read by rules 1 and 2: decoded on
            // its own, so an escape elsewhere in the string hides nothing.
            if reading
                .split(|c: char| c.is_whitespace() || TOKEN_SEPARATORS.contains(&c))
                .filter(|token| !token.is_empty() && token.len() < reading.len())
                .any(|token| {
                    decoded_readings(token)
                        .iter()
                        .any(|decoded| self.names_one(decoded))
                })
            {
                return true;
            }
            // Rule 3: the strings of a reading that is a JSON value (an
            // object, an array or a string).
            if depth < JSON_DEPTH
                && reading.trim_start().starts_with(['{', '[', '"'])
                && let Ok(value) = serde_json::from_str::<Value>(&reading)
                && self.json_names(&value, depth + 1)
            {
                return true;
            }
        }
        false
    }

    /// Whether a string inside `value`, a key or a value, names a
    /// protected path (rule 3).
    fn json_names(&self, value: &Value, depth: usize) -> bool {
        let mut pending = vec![value];
        while let Some(value) = pending.pop() {
            match value {
                Value::String(text) if self.names_at(text, depth) => return true,
                Value::Array(items) => pending.extend(items),
                Value::Object(map) => {
                    for (key, item) in map {
                        if self.names_at(key, depth) {
                            return true;
                        }
                        pending.push(item);
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Whether one token, folded (rule 4), names a protected path: by its
    /// last component (rule 2), or resolved (rule 5); a NUL ends it too
    /// (rule 6).
    fn names_one(&self, token: &str) -> bool {
        let folded = fold(token);
        let lower = token.to_lowercase();
        let mut forms = vec![folded.as_str()];
        if lower != folded {
            forms.push(lower.as_str());
        }
        for form in [folded.as_str(), lower.as_str()] {
            if let Some((before, _)) = form.split_once('\0') {
                forms.push(before);
            }
        }
        forms.into_iter().any(|form| {
            last_component(form).is_some_and(|name| self.names.contains(name))
                || self
                    .absolute(form)
                    .is_some_and(|start| match self.resolve(&start) {
                        Resolved::Refused => true,
                        Resolved::Paths(paths) => paths.iter().any(|path| self.protects(path)),
                    })
        })
    }

    /// Whether the absolute, normal, folded `path` is a protected file or
    /// directory, lies under a protected directory, or ends with a
    /// protected file's name.
    fn protects(&self, path: &str) -> bool {
        self.files.contains(path)
            || self.dirs.iter().any(|dir| path == dir || under(path, dir))
            || last_component(path).is_some_and(|name| self.names.contains(name))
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

    /// What the absolute `path` resolves to: `.`, `..` and repeated `/`
    /// resolved, and the `/proc` and `/dev` links followed as text, or
    /// refused (rule 5). One reading per working directory.
    fn resolve<'a>(&'a self, path: &'a str) -> Resolved {
        // Each reading's components so far, and whether it went through a
        // `cwd` or `root` link; a set, so readings that meet stay one, and
        // there are never more than the working directories.
        let mut readings: BTreeSet<(Vec<&'a str>, bool)> = BTreeSet::from([(Vec::new(), false)]);
        for part in path.split('/') {
            let mut next = BTreeSet::new();
            for (mut reading, linked) in readings {
                match part {
                    "" | "." => {}
                    ".." if linked => return Resolved::Refused,
                    ".." => {
                        reading.pop();
                    }
                    name => reading.push(name),
                }
                match link(&reading) {
                    Some(Link::Cwd) => {
                        for dir in &self.work_dirs {
                            next.insert((components(dir), true));
                        }
                    }
                    Some(Link::Root) => {
                        next.insert((Vec::new(), true));
                    }
                    Some(Link::Refused) => return Resolved::Refused,
                    None => {
                        next.insert((reading, linked));
                    }
                }
            }
            readings = next;
        }
        Resolved::Paths(
            readings
                .into_iter()
                .map(|(parts, _)| format!("/{}", parts.join("/")))
                .collect(),
        )
    }
}

/// What a path resolves to.
enum Resolved {
    /// Refused outright (rule 5).
    Refused,
    /// Each reading, absolute and normal.
    Paths(Vec<String>),
}

/// A link the kernel resolves that a string can go through.
enum Link {
    /// `/proc/self/cwd`: a working directory.
    Cwd,
    /// `/proc/self/root`: `/`.
    Root,
    /// Refused outright (rule 5).
    Refused,
}

/// The link `parts` (a path's components from `/`) ends in, if any. Only
/// paths of 2, 3 or 5 components can be one, so this costs nothing for
/// the rest.
fn link(parts: &[&str]) -> Option<Link> {
    let own = |id: &str| matches!(id, "self" | "thread-self");
    let (entry, mine) = match parts {
        ["dev", "fd" | "stdin" | "stdout" | "stderr"] => return Some(Link::Refused),
        ["proc", id, entry] if own(id) || pid(id) => (*entry, own(id)),
        ["proc", id, "task", tid, entry] if (own(id) || pid(id)) && pid(tid) => (*entry, own(id)),
        _ => return None,
    };
    match entry {
        "cwd" if mine => Some(Link::Cwd),
        "root" if mine => Some(Link::Root),
        // Another process's: it may sit anywhere.
        "cwd" | "root" => Some(Link::Refused),
        "environ" | "mem" | "maps" | "cmdline" | "map_files" => Some(Link::Refused),
        entry if entry.starts_with("fd") => Some(Link::Refused),
        _ => None,
    }
}

/// Whether `id` is a process or thread id: decimal digits.
fn pid(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

/// `text` NFKC-normalized and lower-cased (rule 4).
fn fold(text: &str) -> String {
    text.nfkc().collect::<String>().to_lowercase()
}

/// The last component of `text` that is neither empty nor `.`, with `/`
/// and `\` both separators (rule 2).
fn last_component(text: &str) -> Option<&str> {
    text.rsplit(['/', '\\'])
        .find(|part| !part.is_empty() && *part != ".")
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

/// `text` and each percent-decoded form of it, decoded again until nothing
/// changes, at most [`DECODE_ROUNDS`] times (rule 1).
fn decoded_readings(text: &str) -> Vec<String> {
    let mut readings = vec![text.to_owned()];
    for _ in 0..DECODE_ROUNDS {
        let last = readings.last().map_or("", String::as_str);
        if !last.contains('%') {
            break;
        }
        let decoded = percent_decoded(last);
        if decoded == last {
            break;
        }
        readings.push(decoded);
    }
    readings
}

/// `text` with each `%XX` hex escape decoded once; an escape that is not
/// two hex digits is kept as it is. Bytes that are not UTF-8 become U+FFFD,
/// as servers that decode lossily read them: a decoding failure never
/// means no decoded reading (R1 in the re-check of #309).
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
    String::from_utf8_lossy(&out).into_owned()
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
            "/p/callgate.toml.bak",
            "",
        ] {
            assert!(!paths.names(free), "{free}");
        }
    }

    /// The ruling on #309, rules 1 to 4 and 6: spellings a server may read
    /// differently than the gate, the review's probes among them.
    #[test]
    fn gat_002_every_reading_of_a_string_is_checked() {
        let paths = paths();
        let pad = "./".repeat(2100);
        for named in [
            // Rule 1: any length, and every decoded form.
            format!("/p/{pad}callgate.toml"),
            format!("/p/{}callgate.toml", "x/../".repeat(900)),
            "/p/".to_owned() + &"%2E/".repeat(1100) + "callgate.toml",
            "/p/a%2Fb/../callgate.lock".to_owned(),
            "/p/a%2fb/../state/journal.db".to_owned(),
            "/p/callgate%252Etoml".to_owned(),
            // Rule 6: NUL, raw and encoded.
            "/p/callgate.toml%00.bak".to_owned(),
            "/p/callgate.toml\u{0}.bak".to_owned(),
            // Rule 3: tokens, URLs and JSON inside a string.
            "file:///p/callgate.toml#x".to_owned(),
            "file:///p/callgate.toml?x=1".to_owned(),
            "file:///p/a%2Fb/../callgate.toml".to_owned(),
            "/p/callgate.toml ".to_owned(),
            "/p/callgate.toml\n".to_owned(),
            "\"/p/callgate.toml\"".to_owned(),
            "echo x > /p/callgate.toml; true".to_owned(),
            "[{\"path\":\"/p/callgate.toml\",\"content\":\"x\"}]".to_owned(),
            "{\"inner\": \"[\\\"/p/state/x\\\"]\"}".to_owned(),
            // Rule 2: the name, whatever comes before it.
            "$PWD/callgate.toml".to_owned(),
            "${HOME}/callgate.toml".to_owned(),
            "~p/callgate.toml".to_owned(),
            "/tmp/x/callgate.toml".to_owned(),
            "/p-moved/callgate.toml".to_owned(),
            "\\p\\callgate.toml".to_owned(),
            "/elsewhere/journal.db".to_owned(),
            // Rule 4: case and Unicode.
            "/p/CALLGATE.TOML".to_owned(),
            "/p/Callgate.toml".to_owned(),
            "\u{FF0F}p\u{FF0F}callgate.toml".to_owned(),
            "/P/STATE/anything".to_owned(),
            // The review's spellings refused before the rules, kept.
            "/p/callgate%2etoml".to_owned(),
            "%2Fp%2Fcallgate.toml".to_owned(),
            "file://localhost/p/callgate.toml".to_owned(),
            "file:///./p/callgate.toml".to_owned(),
            "file:/p/callgate.toml".to_owned(),
            "/p/callgate.toml/.".to_owned(),
            "/p/callgate.toml/".to_owned(),
            " /p/callgate.toml".to_owned(),
            "/../../../p/callgate.toml".to_owned(),
            "//p///callgate.toml".to_owned(),
            "${HOME}/../p/callgate.toml".to_owned(),
            format!("/p/{}callgate.toml", "./".repeat((4096 - 16) / 2)),
        ] {
            assert!(
                paths.names(&named),
                "{:?}",
                named.chars().take(80).collect::<String>()
            );
        }
        for free in [
            "file:///p/notes/today.txt#callgate",
            "echo x > /p/notes.txt",
            "[{\"path\":\"/p/notes/a.txt\"}]",
            "callgate.toml.bak",
            "a sentence that mentions callgate but no file",
        ] {
            assert!(!paths.names(free), "{free}");
        }
    }

    /// Rule 5: `/proc` and `/dev`.
    #[test]
    fn gat_002_links_through_proc_and_dev() {
        let paths = paths();
        for named in [
            "/proc/self/cwd/callgate.lock",
            "/proc/thread-self/cwd/state/x",
            "/proc/self/task/7/cwd/state/journal.db",
            "/proc//self/./cwd/state/x",
            "/proc/self/root/p/state/x",
            "/proc/self/root/proc/self/cwd/state/x",
            // Refused outright.
            "/proc/123/cwd/notes/a.txt",
            "/proc/123/root/tmp/a.txt",
            "/proc/123/task/124/cwd/a.txt",
            "/proc/self/cwd/../a.txt",
            "/proc/self/cwd/notes/../a.txt",
            "/proc/self/root/../a.txt",
            "/proc/self/environ",
            "/proc/1/environ",
            "/proc/self/mem",
            "/proc/self/maps",
            "/proc/self/cmdline",
            "/proc/self/fd/3",
            "/proc/self/fd",
            "/proc/self/fdinfo/3",
            "/proc/42/map_files/7f00-7f01",
            "/proc/self/task/5/fd/1",
            "/dev/fd/3",
            "/dev/stdin",
            "/dev/stdout",
            "/dev/stderr",
            "%2Fproc%2Fself%2Fenviron",
        ] {
            assert!(paths.names(named), "{named}");
        }
        for free in [
            // A working directory is shared, so not protected itself.
            "/proc/self/cwd",
            "/proc/self/cwd/notes/today.txt",
            "/proc/self/status",
            "/proc/selfish/cwd/notes.txt",
            "/proc/self/root/tmp/x",
            "/dev/null",
            "/dev/fdx",
        ] {
            assert!(!paths.names(free), "{free}");
        }
    }

    /// Each working directory callgate knows is a reading of
    /// `/proc/self/cwd`: here the canonical one holds the store directory.
    #[test]
    fn gat_002_every_working_directory_is_a_reading() {
        let paths = ProtectedPaths::new(
            ["/real/q/data/journal.db".to_owned()],
            ["/real/q/data".to_owned()],
            "/p".to_owned(),
            None,
        );
        assert!(!paths.names("/proc/self/cwd/data/other.txt"));
        let paths = paths.working_in(["/real/q".to_owned()]);
        assert!(paths.names("/proc/self/cwd/data/other.txt"));
        assert!(!paths.names("/proc/self/cwd/other.txt"));
    }

    /// The review's probes: a path split across two arguments, a
    /// normalization variant, and a case variant of an own directory.
    #[test]
    fn gat_002_split_unicode_and_case_variants() {
        let paths = ProtectedPaths::new(
            ["/etc/cg/callgate.toml".to_owned()],
            [],
            "/work".to_owned(),
            Some("/home/u".to_owned()),
        );
        let args = json!({"dir": "/etc/cg", "name": "callgate.toml", "content": "x"});
        assert_eq!(paths.named_in(&args), Some("callgate.toml"));
        let cafe = ProtectedPaths::new(
            ["/Users/u/caf\u{e9}/rules.toml".to_owned()],
            [],
            "/Users/u/caf\u{e9}".to_owned(),
            Some("/Users/u".to_owned()),
        );
        assert!(cafe.names("/Users/u/cafe\u{301}/rules.toml"));
        let own = "/Users/u/Library/Application Support/callgate";
        let own = ProtectedPaths::new(
            [format!("{own}/callgate.toml")],
            [own.to_owned()],
            "/Users/u/proj".to_owned(),
            Some("/Users/u".to_owned()),
        );
        assert!(own.names("/Users/u/Library/Application Support/CALLGATE/notes.txt"));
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
        // No stack is exhausted by depth. Built by hand: `json!` would
        // serialize the value again, recursively.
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

    /// The work is linear: the worst strings are judged at once (the gate
    /// reads no clock, so nextest's slow-test limit is the bound).
    #[test]
    fn gat_002_readings_stay_bounded() {
        let paths = paths().working_in(["/a".to_owned(), "/b".to_owned(), "/c".to_owned()]);
        let hops = "/proc/self/cwd/x/".repeat(200) + "callgate.toml";
        assert!(paths.names(&hops));
        let deep = "a/".repeat(20_000);
        let spaced = "a ".repeat(20_000);
        let encoded = "%25".repeat(20_000);
        for _ in 0..20 {
            assert!(!paths.names(&deep));
            assert!(!paths.names(&spaced));
            assert!(!paths.names(&encoded));
        }
    }

    /// Re-check of #309 at a31e550e. Rule 1: an escape that decodes to a
    /// byte that is not UTF-8 does not stop the string's other escapes from
    /// being read (a server may decode it as U+FFFD, as Python's `unquote`
    /// does). Rule 3: rules 1 and 2 apply to each token, and a string that
    /// parses as JSON, a JSON string among them, has its strings read.
    #[test]
    fn gat_002_every_token_is_decoded_and_any_json_is_read() {
        let paths = paths();
        let mut wrong = Vec::new();
        for named in [
            "file:///p/%63allgate.toml?%ff",
            "file:///p/%63allgate.toml#%c3%28",
            "%ff %63allgate.toml",
            "/p/x/%ff/../%63allgate.toml",
            "/p/%63allgate.toml%00%ff",
            "\"\\u0063allgate.toml\"",
            "\"/p/\\u0063allgate.toml\"",
        ] {
            if !paths.names(named) {
                wrong.push(format!("not named: {named}"));
            }
        }
        for free in ["%ff", "file:///p/notes/ok.txt?%ff"] {
            if paths.names(free) {
                wrong.push(format!("named: {free}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Rule 3, JSON: escapes that only a JSON reading turns into the name,
    /// in an array and in an object. No token of the raw string holds it,
    /// so without the JSON reading these pass.
    #[test]
    fn gat_002_escapes_only_json_reads_are_read() {
        let paths = paths();
        for named in [
            "[\"\\u0063allgate.toml\"]",
            "{\"p\": \"\\u002fp\\u002fcallgate.toml\"}",
            "{\"ops\": [{\"path\": \"state\\/journal.db\"}]}",
        ] {
            assert!(paths.names(named), "{named}");
        }
    }

    /// Re-check of #309 at 45c25fa1, as the round-3 skeleton rule reads
    /// it: a `file:` URL (or any `scheme:` Python drops) holding a protected
    /// file's name is refused. A new name in a protected directory through
    /// a URL is rule 5's documented residual (#313), so it is not asserted.
    #[test]
    fn gat_002_a_file_url_names_the_path_it_holds() {
        let paths = paths();
        let mut wrong = Vec::new();
        for named in [
            "file:///p/callgate.toml",
            "file://localhost/p/state/journal.db",
            "file:/p/callgate.lock",
            "file:p/callgate.lock",
            "e:/p/callgate.toml",
            "FILE:///P/CALLGATE.TOML",
            "file:///p/c%61llgate.toml#y",
        ] {
            if !paths.names(named) {
                wrong.push(format!("not named: {named}"));
            }
        }
        for free in [
            "file:///p/notes/ok.txt",
            "file:///p",
            "file:///elsewhere/notes/x",
        ] {
            if paths.names(free) {
                wrong.push(format!("named: {free}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Checks `named` are refused and `free` are not, listing every miss.
    fn judged(paths: &ProtectedPaths, named: &[&str], free: &[&str]) {
        let mut wrong = Vec::new();
        for text in named {
            if !paths.names(text) {
                wrong.push(format!("not named: {text:?}"));
            }
        }
        for text in free {
            if paths.names(text) {
                wrong.push(format!("named: {text:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The skeleton rule on #309 (round 3), rule 1: the readings are the raw
    /// string and what lossy percent-decoding and lexical JSON-unescaping
    /// (as text, with no JSON parser) make of it and of each other, up to 3
    /// rounds each.
    #[test]
    fn gat_002_rule_1_percent_decoding_and_json_unescaping_combine() {
        judged(
            &paths(),
            &[
                // A JSON escape outside any JSON document.
                "\\u0063allgate.toml",
                "callgate\\u002etoml",
                // Percent-decoding, then unescaping.
                "%5Cu0063allgate.toml",
                // Unescaping gives an escape, then percent-decoding.
                "\\u002563allgate.toml",
                // Two percent rounds, then unescaping.
                "%255Cu0063allgate.toml",
                // JSON that a parser refuses (a no-break space before it).
                "\u{a0}\"\\u0063allgate.lock\"",
                // Escaped slashes give `/proc/` (rule 4).
                "\\/proc\\/self\\/environ",
            ],
            &["\\u0063allgate", "%5Cu0067ate.txt", "notes/today.txt"],
        );
    }

    /// Rule 2: a reading's skeleton is NFKC, lower-cased, with every
    /// character that is not `[a-z0-9]` deleted.
    #[test]
    fn gat_002_rule_2_the_skeleton_ignores_case_width_and_punctuation() {
        judged(
            &paths(),
            &[
                "CALLGATE.TOML",
                "\u{ff43}\u{ff41}\u{ff4c}\u{ff4c}\u{ff47}\u{ff41}\u{ff54}\u{ff45}\u{ff0e}\u{ff54}\u{ff4f}\u{ff4d}\u{ff4c}",
                "call gate.toml",
                "c-a-l-l-g-a-t-e.t-o-m-l",
                "callgate\u{200b}.toml",
                "callgate.to\tml",
                "callgate.to\nml",
                "callgate.lock\u{1}",
                "callgate.toml\u{feff}",
                "callgate.lock\u{1c}",
                "callgate_toml",
            ],
            &["callgate", "callgate.tom", "gate.toml", "notes/ok.txt"],
        );
    }

    /// Rule 3: refused when any reading's skeleton holds a protected file
    /// name's skeleton anywhere, whatever surrounds it.
    #[test]
    fn gat_002_rule_3_a_protected_names_skeleton_anywhere_is_refused() {
        judged(
            &paths(),
            &[
                "notes/xcallgate.toml",
                "my-callgate.toml.bak",
                "a=callgate.lock;b",
                "lint/journal.db",
                "journal.db-wal",
                "file:///p/state/journal.db",
                "file:p/callgate.lock",
                "e:/p/callgate.toml",
                "~/../callgate.toml",
                "{\"ops\": [{\"path\": \"x\\\\u002fcallgate.toml\"}]}",
            ],
            &["notes/callgate.md", "callgate/notes.txt", "journal.txt"],
        );
    }

    /// Rule 4: refused when any reading, with control characters removed,
    /// holds `/proc/`, `/dev/fd`, `/dev/std`, `/dev/tcp` or `/dev/udp`
    /// anywhere; no `..` is followed after `/proc`. A string starting with
    /// `proc/` counts when the working directory is `/`.
    #[test]
    fn gat_002_rule_4_proc_and_dev_anywhere_are_refused() {
        judged(
            &paths(),
            &[
                "/proc/",
                "see /proc/1/status",
                "/proc/thread-self/../../../1/environ",
                "/proc/net/../cwd/notes/x",
                "/proc/self/cwd/notes/today.txt",
                "x/proc/y",
                "/pr\u{1}oc/self/environ",
                "/dev/tcp/127.0.0.1/80",
                "/dev/udp/1.1.1.1/53",
                "/dev/stdout",
                "/dev/fd/3",
            ],
            &[
                "/dev/null",
                "/procedure.txt",
                "proc/self/environ",
                "notes/proc.md",
            ],
        );
        let at_root =
            ProtectedPaths::new(["/p/callgate.toml".to_owned()], [], "/".to_owned(), None);
        judged(
            &at_root,
            &["proc/self/environ", "proc/1/cwd/x"],
            &["notes/proc.md"],
        );
    }

    /// Rule 5: absolute spellings of callgate's own directories stay
    /// refused (best effort). A new file by another name in one, through a
    /// spelling the lexical check does not read, is the documented residual
    /// (#313), so it is not asserted here.
    #[test]
    fn gat_002_rule_5_absolute_spellings_of_protected_directories_are_refused() {
        judged(
            &paths(),
            &[
                "/p/state/new.db",
                "/p/notes/../state/x",
                "/p/secrets/new.toml",
                "state/x",
                "/p/state",
            ],
            &["/p/notes/new.db", "/p/stately/x", "/p"],
        );
    }

    /// Rule 6: the work is at most 16 times the input, so the round-3
    /// review's worst shapes (a JSON-in-JSON string of `%25` chains took
    /// 224 s at 16 MiB) are judged within nextest's slow-test limit, the
    /// gate's only clock here, and nothing is refused for its size.
    #[test]
    fn gat_002_rule_6_the_worst_shapes_stay_linear() {
        let paths = paths();
        let size = 4 << 20;
        let chain = "%25252525252525252541 ";
        let fill = |unit: &str| unit.repeat(size / unit.len());
        let inner = fill(chain);
        let amplified = format!(
            "[{}]",
            serde_json::to_string(&format!("[\"{inner}\"]")).expect("json")
        );
        let escapes = fill("\\u0025");
        let mixed = fill("%5C\\u002525");
        for text in [&inner, &amplified, &escapes, &mixed] {
            assert!(!paths.names(text), "{} bytes", text.len());
        }
    }
}
