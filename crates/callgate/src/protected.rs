//! The paths no call may name (#297; invariant I4), as `serve` protects
//! them, `check` reports them and `doctor` checks servers against them
//! (ruling (B) on #297):
//!
//! - **files**, always, by exact path: the config file and every file it
//!   includes (the policy files), `callgate.lock`, the journal's store with
//!   its SQLite side files (`-wal`, `-shm`, `-journal`), and the `file`
//!   secrets backend's file;
//! - **callgate's own directories**, with everything under them: the
//!   journal's directory, the `file` secrets backend's directory, and
//!   callgate's state directory (`callgate/` in the user data directory).
//!
//! A directory is **shared** when it is the config's directory or the
//! working directory, an ancestor of either, the home directory or `/`. A
//! shared directory protects only callgate's files in it: a call may write
//! a new file beside a store kept in the project, but not over the store.
//! callgate's own default directories (`callgate/` in the user config and
//! data directories) and what is under them are never shared, so the
//! default layout, with the `file` backend's secrets beside the config in
//! the user config directory, protects them whole.
//!
//! Each path is given as configured, made absolute against the working
//! directory, and canonical (symlinks resolved, as far as it exists), so a
//! call naming either form is refused. The gate's
//! [`ProtectedPaths`](callgate_gate::ProtectedPaths) reads the calls' strings.

use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use callgate_gate::{Offload, PathCheck, ProtectedPaths};
use tokio::sync::Semaphore;

use crate::config::{self, Loaded};

/// A store's SQLite side files, as suffixes of its name.
const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// callgate's other files in its state directory, protected by name as
/// well as by the directory (rule 3 of the ruling on #309): the `keychain`
/// backend's index (its `.lock` and `.new` hold the name, so they are
/// covered too) and `init`'s undo record. None has a generic name, so none
/// is renamed.
const STATE_FILES: [&str; 2] = ["keychain-names", "init-undo.json"];

/// Fewer letters and digits than this in a protected file's name, and
/// `check` warns (rule 7 of the ruling on #309): the gate refuses any text
/// whose letters and digits hold the name's, so a short name refuses more
/// calls than a distinctive one.
pub const SHORT_SKELETON: usize = 10;

/// What callgate keeps for itself, by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protected {
    /// Files, protected wherever they are: the config, its includes, the
    /// lock, the store and its side files, the secrets file. Absolute, as
    /// configured.
    pub files: Vec<PathBuf>,
    /// callgate's own directories that are not shared, protected with
    /// everything under them. Absolute, as configured.
    pub dirs: Vec<PathBuf>,
    /// callgate's directories that are shared, so protect only callgate's
    /// files in them.
    pub shared: Vec<Shared>,
}

/// One of callgate's directories that is shared with the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shared {
    /// What callgate keeps there: `config`, `journal`, `secrets file` or
    /// `state`.
    pub what: &'static str,
    /// The directory, absolute, as configured.
    pub dir: PathBuf,
}

/// What [`Protected::from_parts`] reads.
struct Parts<'a> {
    config: &'a Path,
    included: &'a [PathBuf],
    lock: &'a Path,
    journal: Option<&'a Path>,
    secrets: Option<&'a Path>,
    state: Option<PathBuf>,
    /// callgate's own default directories, never shared.
    defaults: Vec<PathBuf>,
    cwd: &'a Path,
    home: Option<&'a Path>,
}

impl Protected {
    /// The paths `loaded` makes callgate keep, made absolute against `cwd`,
    /// with `home` as the home directory.
    pub fn of(loaded: &Loaded, cwd: &Path, home: Option<&Path>) -> Protected {
        let state = config::default_journal_path()
            .as_deref()
            .and_then(Path::parent)
            .map(Path::to_path_buf);
        Self::from_parts(&Parts {
            config: &loaded.path,
            included: &loaded.included,
            lock: &loaded.lock_path,
            journal: loaded.journal.path.as_deref(),
            secrets: secrets_file(&loaded.secrets),
            defaults: state
                .iter()
                .cloned()
                .chain(config::own_config_dir())
                .collect(),
            state,
            cwd,
            home,
        })
    }

    fn from_parts(parts: &Parts<'_>) -> Protected {
        let absolute = |path: &Path| {
            lexical(&if path.is_absolute() {
                path.to_path_buf()
            } else {
                parts.cwd.join(path)
            })
        };
        let config = absolute(parts.config);
        let mut files = vec![config.clone()];
        files.extend(parts.included.iter().map(|path| absolute(path)));
        files.push(absolute(parts.lock));
        let mut own: Vec<(&'static str, PathBuf)> = Vec::new();
        if let Some(journal) = parts.journal {
            let journal = absolute(journal);
            if let Some(dir) = journal.parent() {
                own.push(("journal", dir.to_path_buf()));
            }
            files.extend(SIDE_FILES.iter().map(|side| beside(&journal, side)));
            files.push(journal);
        }
        if let Some(secrets) = parts.secrets {
            let secrets = absolute(secrets);
            if let Some(dir) = secrets.parent() {
                own.push(("secrets file", dir.to_path_buf()));
            }
            files.push(secrets);
        }
        if let Some(state) = &parts.state {
            let state = absolute(state);
            files.extend(STATE_FILES.iter().map(|name| state.join(name)));
            own.push(("state", state));
        }
        let sharing = Sharing::new(
            config.parent(),
            &absolute(parts.cwd),
            parts.home.map(absolute).as_deref(),
            &parts
                .defaults
                .iter()
                .map(|dir| absolute(dir))
                .collect::<Vec<_>>(),
        );
        let is_shared = |dir: &Path| sharing.is_shared(dir);
        let mut dirs = Vec::new();
        let mut shared = Vec::new();
        // The config's own directory is shared unless it is callgate's
        // default one (the ruling on #309): `doctor` says so.
        if let Some(dir) = config.parent()
            && is_shared(dir)
        {
            shared.push(Shared {
                what: "config",
                dir: dir.to_path_buf(),
            });
        }
        for (what, dir) in own {
            if is_shared(&dir) {
                shared.push(Shared { what, dir });
            } else {
                dirs.push(dir);
            }
        }
        files.sort();
        files.dedup();
        dirs.sort();
        dirs.dedup();
        Protected {
            files,
            dirs,
            shared,
        }
    }

    /// Every protected file and directory, sorted, each as configured and,
    /// where it differs, canonical: what `check` lists.
    pub fn listed(&self) -> Vec<PathBuf> {
        let mut all: BTreeSet<PathBuf> = both_forms(&self.files).into_iter().collect();
        all.extend(both_forms(&self.dirs));
        all.into_iter().collect()
    }

    /// The protected files, as configured and canonical, whose name's
    /// skeleton (only its letters and digits, lower-cased after NFKC) is
    /// shorter than [`SHORT_SKELETON`], each with that skeleton.
    pub fn short_names(&self) -> Vec<(PathBuf, String)> {
        both_forms(&self.files)
            .into_iter()
            .filter_map(|path| {
                let skeleton =
                    callgate_gate::protected::skeleton(&path.file_name()?.to_string_lossy());
                (skeleton.len() < SHORT_SKELETON).then_some((path, skeleton))
            })
            .collect()
    }

    /// The protected directories, each as configured and canonical.
    pub fn dirs_both(&self) -> Vec<PathBuf> {
        both_forms(&self.dirs)
    }

    /// What the gate checks calls against: every path in both forms, with
    /// relative strings read against `cwd` and `~` as `home`. `cwd`, as
    /// given and canonical, is the working directory a `/proc/<x>/cwd`
    /// names: `serve`'s own, which its stdio servers inherit.
    pub fn gate_paths(&self, cwd: &Path, home: Option<PathBuf>) -> ProtectedPaths {
        ProtectedPaths::new(
            both_forms(&self.files).iter().map(|path| text(path)),
            both_forms(&self.dirs).iter().map(|path| text(path)),
            text(cwd),
            home.as_deref().map(text),
        )
        .working_in([text(&canonical(cwd))])
    }
}

/// The most checks for protected paths off the async threads at once. Each
/// takes a core for as long as it runs.
const MOST_SLOTS: usize = 4;

/// How many checks for protected paths run off the async threads at once on
/// a machine with `cores` cores: half of them, so the other half serves
/// every other call, at least 1 and at most [`MOST_SLOTS`] (ruling
/// 8274643237 on #815).
pub(crate) fn check_slots(cores: usize) -> usize {
    (cores / 2).clamp(1, MOST_SLOTS)
}

/// Where the gate checks a call whose check stopped at its first count
/// (#815, rule 7 in `callgate_gate::protected`): in a fixed number of slots,
/// each one of tokio's blocking threads, so a large argument cannot stall
/// `serve` (#297). One `CheckSlots` serves every session of a `serve`.
///
/// - No check starts without a slot, and one that waits is not refused.
/// - A check runs up to its second count in any slot. One that stops there
///   gives its slot back and starts again when its turn comes, and then runs
///   to its end, or to the third count, where its call is refused (#846).
/// - For such a check one asker (`Calls::asker_of`: a session, or a named
///   conversation without one) has one turn at a time, and all of them
///   together leave one slot free. So a check under the second count waits
///   for others that end at it, never for one that runs on. With one slot
///   there is no such reserve, and it waits for that one too.
/// - When the call ends first, its check stops at the next step it counts,
///   and its slot is counted as taken until then. One that waits never
///   starts.
pub(crate) struct CheckSlots {
    /// How many there are.
    count: usize,
    /// A permit for each slot.
    slots: Arc<Semaphore>,
    /// A permit for each slot a check past its second count may take.
    long: Arc<Semaphore>,
    turns: Arc<Turns>,
}

impl CheckSlots {
    /// At most `slots` checks at once, which is at least 1.
    pub(crate) fn new(slots: usize) -> CheckSlots {
        CheckSlots {
            count: slots,
            slots: Arc::new(Semaphore::new(slots)),
            long: Arc::new(Semaphore::new(slots.saturating_sub(1).max(1))),
            turns: Arc::default(),
        }
    }

    /// As many as `cores` cores give ([`check_slots`]).
    fn of_cores(cores: usize) -> CheckSlots {
        CheckSlots::new(check_slots(cores))
    }

    /// As many as this machine's cores give, read once.
    pub(crate) fn of_this_machine() -> CheckSlots {
        CheckSlots::of_cores(std::thread::available_parallelism().map_or(1, usize::from))
    }

    /// How many askers hold or wait for a turn.
    #[cfg(test)]
    fn askers(&self) -> usize {
        self.turns.lock().len()
    }
}

/// The askers that hold or wait for a turn, each with its one permit and
/// how many checks use it. An asker with none is not kept.
#[derive(Default)]
struct Turns(Mutex<HashMap<String, (Arc<Semaphore>, usize)>>);

impl Turns {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, (Arc<Semaphore>, usize)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One check's place in its asker's line, given up when dropped.
struct Place {
    turns: Arc<Turns>,
    asker: String,
    turn: Arc<Semaphore>,
}

impl Place {
    fn of(turns: &Arc<Turns>, asker: &str) -> Place {
        let mut askers = turns.lock();
        let (turn, checks) = askers
            .entry(asker.to_owned())
            .or_insert_with(|| (Arc::new(Semaphore::new(1)), 0));
        *checks += 1;
        Place {
            turns: Arc::clone(turns),
            asker: asker.to_owned(),
            turn: Arc::clone(turn),
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut askers = self.turns.lock();
        if let Some((_, checks)) = askers.get_mut(&self.asker) {
            *checks -= 1;
            if *checks == 0 {
                askers.remove(&self.asker);
            }
        }
    }
}

/// Tells a check that its call is gone, when the call's wait for it is
/// dropped. After an answer it tells nobody.
struct Ended(Arc<AtomicBool>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl Offload for CheckSlots {
    async fn run(&self, asker: &str, check: Arc<dyn PathCheck>) -> Option<bool> {
        let ended = Ended(Arc::default());
        let slot = Arc::clone(&self.slots).acquire_owned().await.ok()?;
        // The test stage `path_checking`: a check in its slot, before it
        // runs (#823).
        crate::approvals::terminal::hold_if_asked("path_checking").await;
        // The slot goes with the work, so it is held until the work ends,
        // also when this wait for it is dropped.
        let (first, gone) = (Arc::clone(&check), Arc::clone(&ended.0));
        let answer = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            first.to_second_count(&gone)
        })
        .await
        .ok()?;
        if answer.is_some() {
            return answer;
        }
        // Its asker's turn, then one of the slots such checks may take, then
        // a slot: whoever holds one of these waits for none before it.
        let place = Place::of(&self.turns, asker);
        let turn = Arc::clone(&place.turn).acquire_owned().await.ok()?;
        let long = Arc::clone(&self.long).acquire_owned().await.ok()?;
        let slot = Arc::clone(&self.slots).acquire_owned().await.ok()?;
        let gone = Arc::clone(&ended.0);
        tokio::task::spawn_blocking(move || {
            let _held = (slot, long, turn, place);
            check.to_its_end(&gone)
        })
        .await
        .ok()
        .flatten()
    }

    async fn give_back(&self) {
        tokio::task::yield_now().await;
    }

    fn slots(&self) -> Option<usize> {
        Some(self.count)
    }
}

/// `path` as the gate reads paths: `/`-separated text.
fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// `path` with `.` dropped, `..` taking off the component before it (never
/// past the root), and repeated separators folded, without the file system.
fn lexical(path: &Path) -> PathBuf {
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

/// Each of `paths`, then its canonical form where that differs.
fn both_forms(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in paths {
        out.push(path.clone());
        let resolved = canonical(path);
        if resolved != *path {
            out.push(resolved);
        }
    }
    out
}

/// What a shared directory is measured against (ruling (B) on #297), each
/// path as configured and canonical.
struct Sharing {
    /// The config's directory and the working directory.
    work: Vec<PathBuf>,
    homes: Vec<PathBuf>,
    /// callgate's own default directories, never shared.
    defaults: Vec<PathBuf>,
}

impl Sharing {
    /// The rule for `config` (the config's directory, if any), `cwd`,
    /// `home` and `defaults`, all absolute.
    fn new(config: Option<&Path>, cwd: &Path, home: Option<&Path>, defaults: &[PathBuf]) -> Self {
        let both = |path: &Path| [canonical(path), path.to_path_buf()];
        Sharing {
            work: config.into_iter().chain([cwd]).flat_map(both).collect(),
            homes: home.map(|home| both(home).to_vec()).unwrap_or_default(),
            defaults: defaults.iter().flat_map(|dir| both(dir)).collect(),
        }
    }

    /// Whether `dir` is shared: the config's directory or the working
    /// directory, an ancestor of either, the home or `/`, unless it lies in
    /// one of callgate's own default directories.
    fn is_shared(&self, dir: &Path) -> bool {
        let forms = [canonical(dir), dir.to_path_buf()];
        let own = forms.iter().any(|form| {
            self.defaults
                .iter()
                .any(|default| form.starts_with(default))
        });
        !own && forms.iter().any(|form| {
            form.parent().is_none()
                || self.work.iter().any(|path| path.starts_with(form))
                || self.homes.contains(form)
        })
    }
}

/// Whether the store at `journal` may be opened (#299, as ruled): no store
/// file wider than 600, and, when the journal's directory is callgate's own
/// (not shared, ruling (B) on #297), no directory that group or world can
/// reach (any of mode 077). A shared directory, such as the project's, is
/// not checked: the store's files hold the data, and they are 600 there
/// too. `config` is the main config file when there is one; without one
/// (`runs --store`), only callgate's own default directories are checked.
/// Relative paths are read against `cwd`. Unix only. Every command that
/// opens the store asks this first.
pub fn journal_access(journal: &Path, config: Option<&Path>, cwd: &Path) -> Result<(), String> {
    if let Some(problem) = callgate_journal::store_privacy(journal) {
        return Err(problem);
    }
    let absolute = |path: &Path| {
        lexical(&if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        })
    };
    let journal = absolute(journal);
    let Some(dir) = journal.parent() else {
        return Ok(());
    };
    let defaults: Vec<PathBuf> = config::default_journal_path()
        .as_deref()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .into_iter()
        .chain(config::own_config_dir())
        .map(|dir| absolute(&dir))
        .collect();
    let config_dir = config.map(absolute);
    let home = config::home().map(|home| absolute(&home));
    let sharing = Sharing::new(
        config_dir.as_deref().and_then(Path::parent),
        &absolute(cwd),
        home.as_deref(),
        &defaults,
    );
    // Without a config (`runs --store`), the shared rule cannot be judged:
    // only callgate's own default directories are checked then, so a
    // project's journal `serve` accepts is not refused from elsewhere.
    let own_default = || {
        let forms = [canonical(dir), dir.to_path_buf()];
        forms
            .iter()
            .any(|form| defaults.iter().any(|default| form.starts_with(default)))
    };
    if sharing.is_shared(dir) || (config.is_none() && !own_default()) {
        return Ok(());
    }
    open_dir(dir).map_or(Ok(()), Err)
}

/// Why `dir` is refused when group or world can reach it (any of mode 077).
fn open_dir(dir: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir).ok()?.permissions().mode() & 0o777;
        (mode & 0o077 != 0).then(|| {
            format!(
                "the journal directory {} is open to other users (mode {mode:03o}); \
                 run `chmod 700 {}`",
                dir.display(),
                dir.display()
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// `path` with `side` added to its file name: `journal.db-wal`.
fn beside(path: &Path, side: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(side);
    path.with_file_name(name)
}

/// The `file` backend's file, when that is the backend.
fn secrets_file(settings: &config::SecretsSettings) -> Option<&Path> {
    (settings.backend == "file")
        .then_some(settings.file.as_deref())
        .flatten()
}

/// `path` with symlinks resolved: of its longest existing ancestor, with
/// the rest joined as it is (a file not created yet, such as the lock).
pub fn canonical(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(&existing) {
            let mut out = resolved;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (
            existing.file_name().map(ToOwned::to_owned),
            existing.parent(),
        ) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                existing = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Whether `path` lies in one of `dirs`, as it is written or canonical: a
/// symlink placed in a protected directory counts, wherever it points.
pub fn inside(path: &Path, dirs: &[PathBuf]) -> bool {
    let resolved = canonical(path);
    dirs.iter()
        .any(|dir| path.starts_with(dir) || resolved.starts_with(dir))
}

#[cfg(test)]
mod slots;

#[cfg(test)]
mod tests {
    use super::*;

    fn parts<'a>(journal: &'a Path, secrets: &'a Path, cwd: &'a Path, home: &'a Path) -> Parts<'a> {
        Parts {
            config: Path::new("callgate.toml"),
            included: &[],
            lock: Path::new("callgate.lock"),
            journal: Some(journal),
            secrets: Some(secrets),
            state: Some(PathBuf::from("/data/callgate")),
            defaults: vec![
                PathBuf::from("/data/callgate"),
                PathBuf::from("/home/u/.config/callgate"),
            ],
            cwd,
            home: Some(home),
        }
    }

    /// Ruling (B) on #297: callgate's own directories are protected whole;
    /// one kept in the project protects only callgate's files in it.
    #[test]
    fn gat_002_a_shared_directory_protects_only_callgates_files() {
        let own = Protected::from_parts(&parts(
            Path::new("state/journal.db"),
            Path::new("secrets/secrets.toml"),
            Path::new("/p"),
            Path::new("/home/u"),
        ));
        assert_eq!(
            own.dirs,
            [
                PathBuf::from("/data/callgate"),
                PathBuf::from("/p/secrets"),
                PathBuf::from("/p/state")
            ]
        );
        // The config beside the project is shared (the ruling on #309).
        assert_eq!(
            own.shared,
            [Shared {
                what: "config",
                dir: PathBuf::from("/p")
            }]
        );

        let beside = Protected::from_parts(&parts(
            Path::new("journal.db"),
            Path::new("./secrets.toml"),
            Path::new("/p"),
            Path::new("/home/u"),
        ));
        assert_eq!(beside.dirs, [PathBuf::from("/data/callgate")]);
        assert_eq!(
            beside.shared,
            [
                Shared {
                    what: "config",
                    dir: PathBuf::from("/p")
                },
                Shared {
                    what: "journal",
                    dir: PathBuf::from("/p")
                },
                Shared {
                    what: "secrets file",
                    dir: PathBuf::from("/p")
                }
            ]
        );
        for file in [
            "/p/callgate.toml",
            "/p/callgate.lock",
            "/p/journal.db",
            "/p/journal.db-wal",
            "/p/journal.db-shm",
            "/p/journal.db-journal",
            "/p/secrets.toml",
        ] {
            assert!(beside.files.contains(&PathBuf::from(file)), "{file}");
        }
    }

    /// Rule 3 of the ruling on #309: callgate's state files are protected
    /// by name, not only by their directory, so the gate refuses them in
    /// any spelling the directory check does not resolve.
    #[test]
    fn gat_002_callgates_state_files_are_protected_by_name() {
        let protected = Protected::from_parts(&parts(
            Path::new("journal.db"),
            Path::new("secrets.toml"),
            Path::new("/p"),
            Path::new("/home/u"),
        ));
        for file in [
            "/data/callgate/keychain-names",
            "/data/callgate/init-undo.json",
        ] {
            assert!(protected.files.contains(&PathBuf::from(file)), "{file}");
        }
        let gate = protected.gate_paths(Path::new("/p"), Some(PathBuf::from("/home/u")));
        for text in [
            "keychain-names.lock",
            "x/KEYCHAIN_NAMES.new",
            "../../init-undo.json",
            "file:///elsewhere/init%2Dundo.json",
        ] {
            assert!(gate.names(text), "{text}");
        }
    }

    /// Rule 7 of the ruling on #309: `check` warns about a protected file
    /// whose name has fewer than 10 letters and digits.
    #[test]
    fn gat_002_short_protected_names_are_found() {
        let protected = Protected::from_parts(&Parts {
            config: Path::new("/p/cg.toml"),
            ..parts(
                Path::new("/data/callgate/callgate-journal.db"),
                Path::new("/vault/secrets.toml"),
                Path::new("/p"),
                Path::new("/home/u"),
            )
        });
        assert_eq!(
            protected.short_names(),
            [(PathBuf::from("/p/cg.toml"), "cgtoml".to_owned())]
        );
        let protected = Protected::from_parts(&parts(
            Path::new("journal.db"),
            Path::new("/vault/secrets.toml"),
            Path::new("/p"),
            Path::new("/home/u"),
        ));
        assert_eq!(
            protected.short_names(),
            [(PathBuf::from("/p/journal.db"), "journaldb".to_owned())]
        );
    }

    /// The default layout: the config and the `file` backend's secrets in
    /// callgate's own config directory, which is never shared, even as the
    /// config's directory or the working directory.
    #[test]
    fn gat_002_callgates_own_config_directory_is_never_shared() {
        let protected = Protected::from_parts(&Parts {
            config: Path::new("/home/u/.config/callgate/callgate.toml"),
            ..parts(
                Path::new("/data/callgate/callgate-journal.db"),
                Path::new("/home/u/.config/callgate/secrets.toml"),
                Path::new("/home/u/.config/callgate"),
                Path::new("/home/u"),
            )
        });
        assert!(protected.shared.is_empty(), "{:?}", protected.shared);
        assert_eq!(
            protected.dirs,
            [
                PathBuf::from("/data/callgate"),
                PathBuf::from("/home/u/.config/callgate")
            ]
        );
    }

    /// Shared: an ancestor of the working directory, the home directory and
    /// `/`, as well as the config's and working directory themselves.
    #[test]
    fn gat_002_ancestors_the_home_and_the_root_are_shared() {
        for journal in [
            "/journal.db",
            "/work/journal.db",
            "/home/u/journal.db",
            "../journal.db",
        ] {
            let protected = Protected::from_parts(&parts(
                Path::new(journal),
                Path::new("/vault/secrets.toml"),
                Path::new("/work/p"),
                Path::new("/home/u"),
            ));
            assert_eq!(
                protected
                    .shared
                    .iter()
                    .map(|shared| shared.what)
                    .collect::<Vec<_>>(),
                ["config", "journal"],
                "{journal}"
            );
            assert!(protected.dirs.contains(&PathBuf::from("/vault")));
        }
    }
}
