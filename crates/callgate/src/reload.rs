//! `serve` reads its policy again when its files change (GAT-009; gate.md,
//! "Reload"; the design note and rulings on #697).
//!
//! A plain thread, not a task, so a busy runtime does not delay it, polls
//! the main config file and every file it includes every 100 ms: each
//! file's device, inode, size, modification and change times, following
//! links. A change is read once every stamp has stood still for 300 ms, so
//! a writer caught between two writes is not read; then the whole set is
//! read in one pass, each file's stamp taken on the open file before and
//! after its bytes and on its path after them, and a stamp that moved
//! throws the read away for the next poll. A file whose stamp at its read
//! is not the one the poll saw throws the read away too, and the next poll
//! starts the settle again (finding 2 of the read 8233240177). A pass takes
//! a file only from its own read of it, held against the poll's stamp: a
//! file an `include` names for the first time ends the pass, is protected
//! and watched, and is read by a later pass once it has stood still; a
//! watched file whose read failed fails the pass, and is not read twice
//! (8234966473). A file system whose times are coarse (FAT keeps 2 s, HFS+
//! 1 s) can hide a second write of the same size in the same tick: so for 2
//! s after a read that a change prompted, or that found new bytes, the
//! files are read at each poll and compared by content. Bytes that did not
//! change are not checked again.
//!
//! What reloads is `[policy]`, `[[rule]]`, `[[label]]`, `[label_kinds]` and
//! `include`'s list. A read that `check` refuses changes nothing and is
//! logged at `error`, once per change. A change to any other top-level
//! section is not applied: it is logged at `warn`, naming the sections,
//! once per change of what they say, and `serve` goes on with what it
//! started with; the budgets and the trusted servers stay as `serve`
//! started. A read that passes puts a new [`InForce`] in force for every
//! call decided from then on, logged at `info` with both hashes and its
//! generation. The protected paths grow with every file an `include` names,
//! from the first read that names it, refused or not, and with every file a
//! read was made from, as its links lead at that read (8208998803), before
//! a value read from it is put in force; they never shrink while `serve`
//! runs.
//!
//! A pass changes what the watch keeps (the files and their stamps, the
//! last bytes read, the time of comparing bytes) only when it ends with its
//! policy in force, refused by `check`, or on bytes that did not change
//! (ruling 8233327618). A pass that ends any other way, a file it cannot
//! open or read or a panic anywhere in it, leaves that as it was: its
//! change is still owed, and is tried again while the stamps stand, 1 s
//! later, then each wait twice the last, up to 60 s. Stamps that move are a
//! change like any other. It is logged at `error` once per change, and
//! again only when a later try says something else; the files watched
//! before it stay watched, with those it named. A panic outside a pass is
//! logged at `error`, and the next poll runs: a reload that stops without a
//! word would leave an operator's tightened policy unapplied (A2 of the
//! ruling on #697). The thread ends when `serve` stops, which waits for it
//! no longer than its other parts.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use callgate_gate::InForce;
use callgate_policy::budgets::Budget;
use toml::de::{DeTable, DeValue};

use crate::calls::Calls;
use crate::config::{self, Diagnostic, Loaded};
use crate::protected::Protected;

/// How often the files' stamps are read.
const POLL: Duration = Duration::from_millis(100);
/// How long every stamp must stand still before a change is read.
const SETTLE: Duration = Duration::from_millis(300);
/// How long after a read the files are compared by content at each poll:
/// the coarsest file-system time (FAT's) a second write can hide in.
const RACY: Duration = Duration::from_secs(2);
/// How long a failed pass waits before it is tried again while the stamps
/// stand; each later wait is twice the last (rule 2 of 8233327618).
const FIRST_WAIT: Duration = Duration::from_secs(1);
/// The longest wait between two tries of a failed pass.
const LAST_WAIT: Duration = Duration::from_secs(60);
/// The top-level keys a reload applies; every other key needs a restart.
const RELOADS: [&str; 5] = ["include", "label", "label_kinds", "policy", "rule"];

/// What a file's metadata says about its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: Option<SystemTime>,
    changed: (i64, i64),
}

impl Stamp {
    fn of(metadata: &std::fs::Metadata) -> Stamp {
        #[cfg(unix)]
        let (device, inode, changed) = {
            use std::os::unix::fs::MetadataExt as _;
            (
                metadata.dev(),
                metadata.ino(),
                (metadata.ctime(), metadata.ctime_nsec()),
            )
        };
        #[cfg(not(unix))]
        let (device, inode, changed) = (0, 0, (0, 0));
        Stamp {
            device,
            inode,
            size: metadata.len(),
            modified: metadata.modified().ok(),
            changed,
        }
    }
}

/// Where stamps come from: the file system, or a test's own.
trait Stamps: Send {
    /// The stamp of the file at `path`, following links: `None` when there
    /// is none, or its metadata cannot be read.
    fn of_path(&self, path: &Path) -> Option<Stamp>;
    /// The stamp of an open file.
    fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp>;
}

/// The file system's stamps.
struct FileSystem;

impl Stamps for FileSystem {
    fn of_path(&self, path: &Path) -> Option<Stamp> {
        std::fs::metadata(path)
            .ok()
            .map(|metadata| Stamp::of(&metadata))
    }

    fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
        file.metadata().map(|metadata| Stamp::of(&metadata))
    }
}

/// Where a reload puts the policy it reads: `serve`'s calls.
pub(crate) trait Target {
    /// The policy in force.
    fn policy(&self) -> Arc<InForce>;
    /// Puts `in_force` in force for every call decided from now on.
    fn put_in_force(&self, in_force: InForce);
}

impl Target for Calls {
    fn policy(&self) -> Arc<InForce> {
        Calls::policy(self)
    }

    fn put_in_force(&self, in_force: InForce) {
        Calls::put_in_force(self, in_force);
    }
}

/// Why a file could not be read whole.
enum Unread {
    /// Its stamp moved while it was read: the next poll tries again.
    Moved,
    /// It could not be read: `check`'s case, logged.
    Failed(io::Error),
}

/// A file read whole ([`read_checked`]).
struct Whole {
    bytes: Vec<u8>,
    stamp: Stamp,
    /// Where its path led at the read, every link on the way followed.
    canonical: PathBuf,
}

/// The bytes of the file at `path`, read as the config is (a regular file,
/// at most [`config::MAX_CONFIG_BYTES`] + 1 bytes), with its stamp: the
/// open file's before and after the read, and the path's after it, all the
/// same; and where the path led, the same before and after.
fn read_checked(stamps: &dyn Stamps, path: &Path) -> Result<Whole, Unread> {
    // Refused before it is opened, as `config::read_config` does: opening a
    // named pipe that nobody writes to blocks forever.
    if !std::fs::metadata(path).map_err(Unread::Failed)?.is_file() {
        return Err(Unread::Failed(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file (a directory, pipe or device)",
        )));
    }
    let led = std::fs::canonicalize(path).map_err(Unread::Failed)?;
    let mut file = std::fs::File::open(path).map_err(Unread::Failed)?;
    if !file.metadata().map_err(Unread::Failed)?.is_file() {
        return Err(Unread::Moved);
    }
    let before = stamps.of_file(&file).map_err(Unread::Failed)?;
    let limit = u64::try_from(config::MAX_CONFIG_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.by_ref()
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(Unread::Failed)?;
    let after = stamps.of_file(&file).map_err(Unread::Failed)?;
    if std::fs::canonicalize(path).ok().as_ref() != Some(&led) {
        return Err(Unread::Moved);
    }
    match stamps.of_path(path) {
        Some(named) if before == after && after == named => Ok(Whole {
            bytes,
            stamp: after,
            canonical: led,
        }),
        _ => Err(Unread::Moved),
    }
}

/// What `serve` started with that a reload keeps.
pub(crate) struct Start {
    main: PathBuf,
    sources: Vec<(PathBuf, Vec<u8>)>,
    budgets: Vec<Budget>,
    trusted: BTreeSet<String>,
    /// `[approvals] channels` named no channel: an ask is refused at once.
    no_channel: bool,
    protected: Protected,
    /// Where the files `serve` read its policy from led then (8208998803).
    read_from: BTreeSet<PathBuf>,
    cwd: PathBuf,
    home: Option<PathBuf>,
}

impl Start {
    /// What `loaded`, the config `serve` started with, keeps across reloads,
    /// with `protected`, the paths it protects from `cwd` and `home`.
    pub(crate) fn of(
        loaded: &Loaded,
        protected: Protected,
        cwd: PathBuf,
        home: Option<PathBuf>,
    ) -> Start {
        let read_from = loaded
            .sources
            .iter()
            .map(|(path, _)| crate::protected::canonical(&cwd.join(path)))
            .collect();
        Start {
            main: loaded.path.clone(),
            sources: loaded.sources.clone(),
            budgets: loaded.policy.budgets().to_vec(),
            trusted: loaded.trusted_servers.clone(),
            no_channel: loaded.approvals.channels.is_empty(),
            protected,
            read_from,
            cwd,
            home,
        }
    }
}

/// The poll's state between polls.
struct Watch {
    start: Start,
    stamps: Box<dyn Stamps>,
    /// The sections that need a restart, as `serve` started with them.
    started_sections: BTreeMap<String, Vec<String>>,
    /// The files watched now, with their stamps at the last read (`None`
    /// for a file that was not there, or not read).
    files: Vec<(PathBuf, Option<Stamp>)>,
    /// The bytes of the last pass that ended (rule 1 of 8233327618): the
    /// main file's, then each included file's that was read.
    last_read: Option<Vec<(PathBuf, Vec<u8>)>>,
    /// Stamps that differ from `files`, and since when they stand.
    pending: Option<(Vec<Option<Stamp>>, Instant)>,
    /// Until when the files are read at each poll and compared by content,
    /// for a second write their stamps cannot show.
    racy_until: Option<Instant>,
    /// Every file an `include` has named since `serve` started.
    named: BTreeSet<PathBuf>,
    /// Everywhere a file the policy was read from has led since `serve`
    /// started, every link followed (8208998803).
    read_from: BTreeSet<PathBuf>,
    generation: u64,
    /// The sections last named as needing a restart, with what each said
    /// then, so each change of what they say is logged once (finding 4 of
    /// 8233240177).
    restart_logged: BTreeMap<String, Option<Vec<String>>>,
    /// The last pass that failed, while its stamps stand.
    failed: Option<Failed>,
}

/// How a pass over the files ended ([`Watch::pass`]).
enum Pass {
    /// Its policy was put in force, `check` refused it, or its bytes did
    /// not change: what the watch keeps is what it read.
    Ended,
    /// A stamp moved while it read: the next poll tries again.
    Moved,
    /// What it read is not what the poll saw, or it named a file the poll
    /// does not watch yet: the next poll starts the settle.
    NotSeen,
    /// It failed: `said` is why, and `named` the files it named.
    Failed { said: String, named: Vec<PathBuf> },
}

/// A pass that failed ([`Watch::fail`]).
struct Failed {
    /// The stamps the poll saw of the files watched.
    stamps: Vec<Option<Stamp>>,
    /// When it may be tried again.
    next_try: Instant,
    /// The wait before that try.
    wait: Duration,
    /// What its last line said.
    said: String,
}

impl Watch {
    fn new(start: Start, stamps: Box<dyn Stamps>) -> Watch {
        let started_sections = restart_sections(&start.sources);
        let named = start
            .sources
            .iter()
            .skip(1)
            .map(|(path, _)| path.clone())
            .collect();
        // The stamps at `serve`'s own read are not known: the first poll
        // sees every file as changed, and reads them once they settle.
        let files = start
            .sources
            .iter()
            .map(|(path, _)| (path.clone(), None))
            .collect();
        Watch {
            last_read: Some(start.sources.clone()),
            started_sections,
            files,
            pending: None,
            racy_until: None,
            named,
            read_from: start.read_from.clone(),
            generation: 0,
            restart_logged: BTreeMap::new(),
            failed: None,
            start,
            stamps,
        }
    }

    /// One poll at `now`: the stamps, and a pass over the files when they
    /// have stood still for [`SETTLE`] after a change, while a second write
    /// may hide, or once a failed pass's wait is over.
    fn poll(&mut self, target: &dyn Target, now: Instant) {
        let stamps: Vec<Option<Stamp>> = self
            .files
            .iter()
            .map(|(path, _)| self.stamps.of_path(path))
            .collect();
        let read: Vec<Option<Stamp>> = self.files.iter().map(|(_, stamp)| *stamp).collect();
        // Rule 2 of 8233327618: while the stamps stand as they were at a
        // failed pass, its change is still owed, and is tried again once
        // the wait is over. Stamps that moved are a change like any other.
        if let Some(failed) = &self.failed {
            if failed.stamps == stamps {
                if now >= failed.next_try {
                    let prompted = stamps != read;
                    self.pass(target, now, stamps, prompted);
                }
                return;
            }
            self.failed = None;
        }
        if stamps == read {
            self.pending = None;
            if self.racy_until.is_some_and(|until| now < until) {
                self.pass(target, now, stamps, false);
            }
            return;
        }
        match &self.pending {
            Some((pending, since)) if *pending == stamps && now >= *since + SETTLE => {
                self.pass(target, now, stamps, true);
            }
            Some((pending, _)) if *pending == stamps => {}
            _ => self.pending = Some((stamps, now)),
        }
    }

    /// One pass over the files, which this poll saw as `seen` (rule 1 of
    /// 8233327618). What the watch keeps changes only when the pass ends
    /// with its policy in force, refused by `check`, or on bytes that did
    /// not change. A pass that fails, a panic anywhere in it included,
    /// leaves that as it was, and its change is tried again.
    fn pass(
        &mut self,
        target: &dyn Target,
        now: Instant,
        seen: Vec<Option<Stamp>>,
        prompted: bool,
    ) {
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.read(target, now, prompted, &seen)
        }))
        .unwrap_or_else(|panic| Pass::Failed {
            said: format!("a pass over them panicked: {}", panic_text(panic.as_ref())),
            named: Vec::new(),
        });
        match ended {
            Pass::Ended => self.failed = None,
            Pass::Moved => {}
            // Finding 2 of 8233240177: what was read had not stood still,
            // so the next poll starts the settle.
            Pass::NotSeen => self.pending = None,
            Pass::Failed { said, named } => self.fail(seen, now, said, named),
        }
    }

    /// A pass, at `now`, over the files this poll saw as `seen`, failed:
    /// `said` is why, and `named` the files it named (rules 2 to 4 of
    /// 8233327618). The files watched stay watched, with those it named.
    /// It is tried again while the stamps stand, 1 s later, then each wait
    /// twice the last, up to 60 s. It is logged when the stamps are new or
    /// it says something new.
    fn fail(
        &mut self,
        mut seen: Vec<Option<Stamp>>,
        now: Instant,
        said: String,
        named: Vec<PathBuf>,
    ) {
        for path in named {
            if !self.files.iter().any(|(watched, _)| *watched == path) {
                seen.push(self.stamps.of_path(&path));
                self.files.push((path, None));
            }
        }
        let again = self.failed.as_ref().filter(|failed| failed.stamps == seen);
        let wait = again.map_or(FIRST_WAIT, |failed| (failed.wait * 2).min(LAST_WAIT));
        let new = match again {
            Some(failed) => failed.said != said,
            None => true,
        };
        if new {
            tracing::error!(
                problem = %said,
                "the policy files cannot be read whole; the policy in force stays in force, \
                 and the change is tried again"
            );
        }
        self.failed = Some(Failed {
            stamps: seen,
            next_try: now + wait,
            wait,
            said,
        });
    }

    /// Reads the main file and every file it includes, as this poll saw
    /// them (`seen`), and puts what they say in force if `check` accepts it
    /// and it changed. `prompted`: the stamps changed since the last read.
    fn read(
        &mut self,
        target: &dyn Target,
        now: Instant,
        prompted: bool,
        seen: &[Option<Stamp>],
    ) -> Pass {
        let main = self.start.main.clone();
        let stamps = self.stamps.as_ref();
        let Whole {
            bytes,
            stamp: main_stamp,
            canonical: main_led,
        } = match read_checked(stamps, &main) {
            Ok(read) => read,
            Err(Unread::Moved) => return Pass::Moved,
            Err(Unread::Failed(error)) => {
                return Pass::Failed {
                    said: format!("{}: {error}", main.display()),
                    named: Vec::new(),
                };
            }
        };
        // What is read must be what this poll saw (finding 2 of
        // 8233240177); while bytes are compared, that is the last read's.
        if seen.first().copied().flatten() != Some(main_stamp) {
            return Pass::NotSeen;
        }
        // The files the main file included at the last read, read now with
        // it: one pass, so the set is read together. Each is read once and
        // taken only if its stamp is the one this poll saw (8234966473); one
        // that cannot be read is kept with its error, and not read again.
        let mut known: BTreeMap<PathBuf, Whole> = BTreeMap::new();
        let mut unread: BTreeMap<PathBuf, io::Error> = BTreeMap::new();
        for (at, (path, _)) in self.files.iter().enumerate().skip(1) {
            match read_checked(stamps, path) {
                Ok(read) => {
                    if seen.get(at).copied().flatten() != Some(read.stamp) {
                        return Pass::NotSeen;
                    }
                    known.insert(path.clone(), read);
                }
                Err(Unread::Moved) => return Pass::Moved,
                Err(Unread::Failed(error)) => {
                    unread.insert(path.clone(), error);
                }
            }
        }
        let unchanged = self.last_read.as_ref().is_some_and(|last| {
            last.len() == 1 + known.len()
                && last.first().is_some_and(|(_, before)| *before == bytes)
                && last
                    .iter()
                    .skip(1)
                    .all(|(path, before)| known.get(path).is_some_and(|now| now.bytes == *before))
        });
        if unchanged {
            // The same bytes, maybe from another file a link now leads to:
            // protected all the same.
            let led: Vec<PathBuf> = std::iter::once(main_led)
                .chain(known.values().map(|read| read.canonical.clone()))
                .collect();
            let files = self
                .files
                .iter()
                .enumerate()
                .map(|(at, (path, _))| {
                    let now = match at {
                        0 => Some(main_stamp),
                        _ => known.get(path).map(|read| read.stamp),
                    };
                    (path.clone(), now.or_else(|| stamps.of_path(path)))
                })
                .collect();
            self.protect(target, led, Vec::new());
            self.files = files;
            self.pending = None;
            if prompted {
                self.racy_until = Some(now + RACY);
            }
            return Pass::Ended;
        }
        let mut sources = vec![(main.clone(), bytes.clone())];
        let mut files = vec![(main.clone(), Some(main_stamp))];
        let mut led = vec![main_led];
        // The reader `load_with` is given reads nothing itself: it hands
        // over what the pass read above (8234966473).
        let mut unreadable = false;
        let mut first_named: Vec<PathBuf> = Vec::new();
        let loaded = config::load_with(&main, &bytes, &mut |path| {
            if let Some(read) = known.remove(path) {
                sources.push((path.to_path_buf(), read.bytes.clone()));
                files.push((path.to_path_buf(), Some(read.stamp)));
                led.push(read.canonical);
                return Ok(read.bytes);
            }
            if let Some(error) = unread.remove(path) {
                unreadable = true;
                files.push((path.to_path_buf(), None));
                return Err(error);
            }
            first_named.push(path.to_path_buf());
            Err(io::Error::other(
                "named for the first time: it is read once it has stood still",
            ))
        });
        // A file an `include` names is protected from the first read that
        // names it, whether or not the read is accepted; so is each file a
        // whole pass was read from, as its links led (8208998803), before
        // what it says is put in force.
        let mut named: Vec<PathBuf> = files.iter().skip(1).map(|(path, _)| path.clone()).collect();
        named.extend(first_named.iter().cloned());
        // An included file that cannot be read fails the pass (rule 2 of
        // 8233327618), named with the file and line `check` gives.
        if unreadable {
            self.protect(target, Vec::new(), named.clone());
            let said = match &loaded {
                Err(diagnostics) => diagnostics
                    .iter()
                    .map(|diagnostic| describe(&main, diagnostic))
                    .collect::<Vec<_>>()
                    .join("; "),
                Ok(_) => "an included file cannot be read".to_owned(),
            };
            return Pass::Failed { said, named };
        }
        // A file named for the first time ends the pass: the poll has no
        // stamp of it. It is protected and watched from now on, and read by
        // a later pass once it has stood still, like any change. Nothing
        // failed, so nothing is logged (8234966473).
        if !first_named.is_empty() {
            self.protect(target, Vec::new(), named);
            for path in first_named {
                if !self.files.iter().any(|(watched, _)| *watched == path) {
                    self.files.push((path, None));
                }
            }
            return Pass::NotSeen;
        }
        self.protect(target, led, named);
        match loaded {
            Err(diagnostics) => {
                for diagnostic in &diagnostics {
                    tracing::error!(
                        problem = %describe(&main, diagnostic),
                        "the policy files do not pass `callgate check`; the policy in force \
                         stays in force"
                    );
                }
            }
            Ok(loaded) => self.apply(target, loaded, &sources),
        }
        // Rule 1 of 8233327618: kept only now, the pass having ended with
        // its policy in force or refused by `check`.
        self.files = files;
        self.pending = None;
        self.racy_until = Some(now + RACY);
        self.last_read = Some(sources);
        Pass::Ended
    }

    /// Puts `loaded`'s policy in force, read from `sources`, unless it is
    /// the one in force; says which other sections changed.
    fn apply(&mut self, target: &dyn Target, loaded: Loaded, sources: &[(PathBuf, Vec<u8>)]) {
        // Each section that differs from what `serve` started with, with
        // what it says now: a change of that is named again.
        let changed: BTreeMap<String, Option<Vec<String>>> = {
            let now = restart_sections(sources);
            let keys: BTreeSet<&String> = now.keys().chain(self.started_sections.keys()).collect();
            keys.into_iter()
                .filter(|key| now.get(*key) != self.started_sections.get(*key))
                .map(|key| (key.clone(), now.get(key).cloned()))
                .collect()
        };
        if changed != self.restart_logged {
            if !changed.is_empty() {
                let sections: Vec<&str> = changed.keys().map(String::as_str).collect();
                tracing::warn!(
                    sections = %sections.join(", "),
                    "these sections changed and need a restart of `serve`; it goes on with \
                     what it started with"
                );
            }
            self.restart_logged = changed;
        }
        let policy = match loaded.policy.with_budgets(self.start.budgets.clone()) {
            Ok(policy) => policy,
            Err(error) => {
                tracing::error!(
                    error = %error.message,
                    "the reloaded policy cannot keep the budgets `serve` started with; the \
                     policy in force stays in force"
                );
                return;
            }
        };
        let in_force = InForce::new(policy, loaded.labels, self.start.trusted.clone())
            .protecting(self.protected());
        let before = target.policy();
        if in_force.hash() == before.hash() {
            return;
        }
        // Counted only once it is in force: a put that panics is tried
        // again under the same number.
        let generation = self.generation + 1;
        let in_force = in_force.numbered(generation);
        let new_hash = in_force.hash().to_owned();
        let asks = in_force.policy().can_ask();
        target.put_in_force(in_force);
        self.generation = generation;
        tracing::info!(
            generation,
            old_policy_hash = %before.hash(),
            policy_hash = %new_hash,
            "policy reloaded"
        );
        // Section 8 of the design note: `check`'s warning, for the policy
        // now in force and the channels `serve` started with.
        if asks && self.start.no_channel {
            tracing::warn!(
                policy_hash = %new_hash,
                "the policy in force asks for approval, and `serve` started with no channel \
                 in [approvals]: every ask is refused at once with `approval_unavailable`; \
                 list a channel and restart `serve`"
            );
        }
    }

    /// Protects from now on `led`, where the files a read was made from
    /// led, and `named`, the files its `include` named; puts the policy in
    /// force again with them when that grew the set.
    fn protect(&mut self, target: &dyn Target, led: Vec<PathBuf>, named: Vec<PathBuf>) {
        let mut grew = false;
        for path in led {
            grew |= self.read_from.insert(path);
        }
        for path in named {
            grew |= self.named.insert(path);
        }
        if grew {
            let current = target.policy();
            target.put_in_force(current.as_ref().clone().protecting(self.protected()));
        }
    }

    /// The paths `serve` started protecting, every file an `include` has
    /// named since, and everywhere a file the policy was read from has led.
    fn protected(&self) -> callgate_gate::ProtectedPaths {
        let mut protected = self.start.protected.clone();
        for path in self.named.iter().chain(&self.read_from) {
            if !protected.files.contains(path) {
                protected.files.push(path.clone());
            }
        }
        protected.gate_paths(&self.start.cwd, self.start.home.clone())
    }
}

/// `diagnostic`, a problem of the config at `main`, as `check` names it:
/// the file, the line and column, and the message.
fn describe(main: &Path, diagnostic: &Diagnostic) -> String {
    let file = diagnostic.file.as_deref().unwrap_or(main).display();
    match diagnostic.position {
        Some(at) => format!("{file}:{}:{}: {}", at.line, at.column, diagnostic.message),
        None => format!("{file}: {}", diagnostic.message),
    }
}

/// The top-level sections of `sources` that a reload does not apply, each
/// as canonical text per file that has it: comments, white space and the
/// order of keys do not count.
fn restart_sections(sources: &[(PathBuf, Vec<u8>)]) -> BTreeMap<String, Vec<String>> {
    let mut sections: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_, bytes) in sources {
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };
        let Ok(root) = DeTable::parse(text) else {
            continue;
        };
        for (key, value) in root.get_ref() {
            if RELOADS.contains(&key.get_ref().as_ref()) {
                continue;
            }
            sections
                .entry(key.get_ref().to_string())
                .or_default()
                .push(canonical(value.get_ref()));
        }
    }
    sections
}

/// `value` as text that two spellings of the same value share.
fn canonical(value: &DeValue<'_>) -> String {
    match value {
        DeValue::String(text) => format!("{text:?}"),
        DeValue::Integer(integer) => integer.to_string(),
        DeValue::Float(float) => float.to_string(),
        DeValue::Boolean(boolean) => boolean.to_string(),
        DeValue::Datetime(datetime) => datetime.to_string(),
        DeValue::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(|item| canonical(item.get_ref()))
                .collect::<Vec<_>>()
                .join(",")
        ),
        DeValue::Table(table) => {
            let entries: BTreeMap<String, String> = table
                .iter()
                .map(|(key, value)| (format!("{:?}", key.get_ref()), canonical(value.get_ref())))
                .collect();
            let entries: Vec<String> = entries
                .into_iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            format!("{{{}}}", entries.join(","))
        }
    }
}

/// How the poll's thread ended when `serve` stopped ([`end`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    /// It ended by itself.
    Cleanly,
    /// It ended with a panic.
    Panicked,
    /// It had not ended within the stop's limit: the stop goes on
    /// without it.
    NotInTime,
}

/// Waits for the poll's thread `thread` to end, once `serve`'s stop has
/// told it to, no longer than `limit` (finding 5 of the reviewer's read
/// 8233240177): a file system that hangs a read must not hold the stop.
pub(crate) async fn end(thread: std::thread::JoinHandle<()>, limit: Duration) -> Ended {
    let until = tokio::time::Instant::now() + limit;
    while !thread.is_finished() {
        if tokio::time::Instant::now() >= until {
            return Ended::NotInTime;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    match thread.join() {
        Ok(()) => Ended::Cleanly,
        Err(_) => Ended::Panicked,
    }
}

/// The text of a caught panic `panic`, when it has one.
fn panic_text(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_default()
}

/// Starts the poll for `target`, `serve`'s calls, from what `serve`
/// started with, until `stopping` is set or `target` is gone.
pub(crate) fn spawn<T: Target + Send + Sync + 'static>(
    target: Weak<T>,
    start: Start,
    stopping: Arc<AtomicBool>,
) -> io::Result<std::thread::JoinHandle<()>> {
    spawn_with(target, start, stopping, Box::new(FileSystem))
}

/// [`spawn`], with the stamps read from `stamps`.
fn spawn_with<T: Target + Send + Sync + 'static>(
    target: Weak<T>,
    start: Start,
    stopping: Arc<AtomicBool>,
    stamps: Box<dyn Stamps>,
) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("callgate-reload".to_owned())
        .spawn(move || {
            // Inside the catch as the polls are: a panic here ends the
            // thread with a word, and the policy `serve` started with stays
            // in force.
            let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Watch::new(start, stamps)
            }));
            let mut watch = match started {
                Ok(watch) => watch,
                Err(panic) => {
                    tracing::error!(
                        panic = %panic_text(panic.as_ref()),
                        "the poll of the policy files could not start; the policy `serve` \
                         started with stays in force until it restarts"
                    );
                    return;
                }
            };
            while !stopping.load(Ordering::SeqCst) {
                let began = Instant::now();
                let Some(target) = target.upgrade() else {
                    break;
                };
                let polled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    panic_if_asked();
                    watch.poll(target.as_ref(), began);
                }));
                drop(target);
                if let Err(panic) = polled {
                    tracing::error!(
                        panic = %panic_text(panic.as_ref()),
                        "a poll of the policy files failed; the next poll runs"
                    );
                }
                std::thread::sleep(POLL.saturating_sub(began.elapsed()));
            }
        })
}

/// The test stage `reload_panic` (test-hooks builds only), for the row of
/// a panic inside a poll (8208998803): with
/// `CALLGATE_TEST_STORE=hold:<stages>:<dir>` naming it, the first poll that
/// finds `<dir>/reload_panic-go` removes it, writes
/// `<dir>/reload_panic-held` and panics, as a fault inside a poll would.
#[cfg(feature = "test-hooks")]
fn panic_if_asked() {
    let Some(dir) = crate::approvals::terminal::asked_to_hold("reload_panic") else {
        return;
    };
    if std::fs::remove_file(dir.join("reload_panic-go")).is_ok() {
        let _ = std::fs::write(dir.join("reload_panic-held"), b"");
        panic!("the test stage reload_panic");
    }
}

#[cfg(not(feature = "test-hooks"))]
fn panic_if_asked() {}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, RwLock};

    use callgate_gate::PolicyHash;

    use super::*;

    /// A target that holds the policy in force, as `Calls` does, and every
    /// hash it was given.
    #[derive(Default)]
    struct Holder {
        in_force: RwLock<Option<Arc<InForce>>>,
        given: Mutex<Vec<PolicyHash>>,
    }

    impl Holder {
        fn of(in_force: InForce) -> Holder {
            let holder = Holder::default();
            holder.put_in_force(in_force);
            holder
        }

        /// Whether the policy with hash `hash` was ever in force.
        fn was_given(&self, hash: PolicyHash) -> bool {
            self.given.lock().expect("the lock").contains(&hash)
        }
    }

    impl Target for Holder {
        fn policy(&self) -> Arc<InForce> {
            let held = self.in_force.read().expect("the lock");
            Arc::clone(held.as_ref().expect("a policy"))
        }

        fn put_in_force(&self, in_force: InForce) {
            self.given.lock().expect("the lock").push(in_force.hash());
            *self.in_force.write().expect("the lock") = Some(Arc::new(in_force));
        }
    }

    /// A config whose one rule is `id`, with `verdict`.
    fn config(id: &str, verdict: &str) -> String {
        format!(
            "version = 1\n\n[server.svc]\ncommand = \"true\"\n\n\
             [[rule]]\nid = \"{id}\"\nverdict = \"{verdict}\"\n"
        )
    }

    /// The hash of the policy `text` puts in force at `main`, with its
    /// includes as they are on disk.
    fn hash_of(main: &Path, text: &str) -> PolicyHash {
        let loaded = config::load(main, text.as_bytes()).expect("a valid config");
        InForce::new(loaded.policy, loaded.labels, loaded.trusted_servers).hash()
    }

    /// The config at `main`, loaded as `serve` loads it: what a reload keeps
    /// of it, and a holder of its policy.
    fn loaded(main: &Path) -> (Start, Holder) {
        let text = std::fs::read(main).expect("the config");
        let loaded = config::load(main, &text).expect("a valid config");
        let dir = main.parent().expect("a directory").to_path_buf();
        let start = Start::of(&loaded, Protected::default(), dir, None);
        let in_force = InForce::new(loaded.policy, loaded.labels, loaded.trusted_servers);
        (start, Holder::of(in_force))
    }

    /// `text` saved at `main`, and [`loaded`].
    fn started(main: &Path, text: &str) -> (Start, Holder) {
        std::fs::write(main, text).expect("write the config");
        loaded(main)
    }

    /// `text` written beside `path` and renamed over it, as editors save.
    fn saved(path: &Path, text: &str) {
        let new = path.with_extension("new");
        std::fs::write(&new, text).expect("write");
        std::fs::rename(&new, path).expect("rename into place");
    }

    /// A watch of the files of `start` whose first read is done at `t0`:
    /// the first poll sees stamps it has not read, and reads the files once
    /// they have stood still.
    fn watching(start: Start, stamps: Box<dyn Stamps>, holder: &Holder, t0: Instant) -> Watch {
        let mut watch = Watch::new(start, stamps);
        watch.poll(holder, t0);
        watch.poll(holder, t0 + SETTLE);
        watch
    }

    /// Stamps that never move, dated in 2100: a file system whose times
    /// are coarser than the writes, with a clock ahead of this one.
    struct Frozen;

    impl Frozen {
        fn stamp() -> Stamp {
            Stamp {
                device: 1,
                inode: 2,
                size: 3,
                modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(4_102_444_800)),
                changed: (4_102_444_800, 0),
            }
        }
    }

    impl Stamps for Frozen {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            path.exists().then(Frozen::stamp)
        }

        fn of_file(&self, _file: &std::fs::File) -> io::Result<Stamp> {
            Ok(Frozen::stamp())
        }
    }

    /// A coarse timestamp (8208998803): a write that no stamp shows is
    /// seen by its bytes, since for 2 s after a read the files are compared
    /// by content at each poll, and each write seen starts that time again.
    #[test]
    fn gat_009_a_write_its_stamps_cannot_show_is_seen_by_its_bytes() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(Frozen), &holder, t0);
        for (n, id) in [(1, "b"), (2, "c")] {
            let text = config(id, "deny");
            std::fs::write(&main, &text).expect("write in place");
            watch.poll(&holder, t0 + SETTLE + Duration::from_millis(900 * n));
            assert_eq!(holder.policy().hash(), hash_of(&main, &text), "write {n}");
        }
    }

    /// The settle is 300 ms of time, not a count of polls (8209335700):
    /// polls that bunch after a hold-up do not read a change sooner.
    #[test]
    fn gat_009_the_settle_is_time_not_a_count_of_polls() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
        let before = holder.policy().hash();
        let text = config("b", "deny");
        saved(&main, &text);
        // Held up for a minute, then four polls at once: the first sees
        // the change.
        let late = t0 + Duration::from_secs(60);
        for n in 0..4 {
            watch.poll(&holder, late + Duration::from_millis(10 * n));
        }
        assert_eq!(holder.policy().hash(), before, "read before it settled");
        watch.poll(&holder, late + SETTLE);
        assert_eq!(holder.policy().hash(), hash_of(&main, &text));
    }

    /// The file system's stamps with the modification time `at`.
    struct Modified(SystemTime);

    impl Stamps for Modified {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            FileSystem.of_path(path).map(|stamp| Stamp {
                modified: Some(self.0),
                ..stamp
            })
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            FileSystem.of_file(file).map(|stamp| Stamp {
                modified: Some(self.0),
                ..stamp
            })
        }
    }

    /// A modification time later than the read (8208998803), here one in
    /// 2100 that every write keeps: a write long after the last read, of
    /// the same size, is seen by its change time.
    #[test]
    fn gat_009_a_modification_time_later_than_the_read_hides_no_write() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let ahead = Modified(SystemTime::UNIX_EPOCH + Duration::from_secs(4_102_444_800));
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(ahead), &holder, t0);
        for (n, id) in [(1, "b"), (2, "c")] {
            let text = config(id, "allow");
            std::fs::write(&main, &text).expect("write in place, the same size");
            let at = t0 + Duration::from_secs(60 * n);
            watch.poll(&holder, at);
            watch.poll(&holder, at + SETTLE);
            assert_eq!(holder.policy().hash(), hash_of(&main, &text), "write {n}");
        }
    }

    /// A stamp that moves during a read (8208998803): the read is thrown
    /// away and nothing is put in force; the next poll reads again.
    #[test]
    fn gat_009_a_stamp_that_moves_during_a_read_throws_the_read_away() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let moves = MovesDuringRead::default();
        let mut watch = watching(start, Box::new(moves.clone()), &holder, t0);
        let before = holder.policy().hash();
        let text = config("b", "deny");
        saved(&main, &text);
        let at = t0 + Duration::from_secs(60);
        watch.poll(&holder, at);
        moves.arm();
        watch.poll(&holder, at + SETTLE);
        assert!(moves.moved(), "no read was made");
        assert_eq!(holder.policy().hash(), before, "a read whose stamp moved");
        watch.poll(&holder, at + SETTLE + POLL);
        assert_eq!(holder.policy().hash(), hash_of(&main, &text));
    }

    /// The file system's stamps, but once armed, the next open file's stamp
    /// after its read says it grew by a byte.
    #[derive(Clone, Default)]
    struct MovesDuringRead(Arc<Mutex<(bool, usize, bool)>>);

    impl MovesDuringRead {
        fn arm(&self) {
            *self.0.lock().expect("the lock") = (true, 0, false);
        }

        fn moved(&self) -> bool {
            self.0.lock().expect("the lock").2
        }
    }

    impl Stamps for MovesDuringRead {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            FileSystem.of_path(path)
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            let mut stamp = FileSystem.of_file(file)?;
            let mut state = self.0.lock().expect("the lock");
            let (armed, taken, _) = *state;
            if armed {
                // The second is the stamp after the bytes.
                if taken == 1 {
                    stamp.size += 1;
                    *state = (false, 0, true);
                } else {
                    state.1 += 1;
                }
            }
            Ok(stamp)
        }
    }

    /// The file system's stamps with nothing but the device and the inode:
    /// a size, modification and change time that never move.
    struct InodeOnly;

    impl Stamps for InodeOnly {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            FileSystem.of_path(path).map(|stamp| Stamp {
                size: 0,
                modified: None,
                changed: (0, 0),
                ..stamp
            })
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            FileSystem.of_file(file).map(|stamp| Stamp {
                size: 0,
                modified: None,
                changed: (0, 0),
                ..stamp
            })
        }
    }

    /// A rename that changes nothing a stamp holds but the inode
    /// (8208998803), long after the last read, is seen.
    #[test]
    fn gat_009_a_rename_that_changes_only_the_inode_is_seen() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(InodeOnly), &holder, t0);
        let text = config("b", "deny");
        saved(&main, &text);
        let at = t0 + Duration::from_secs(60);
        watch.poll(&holder, at);
        watch.poll(&holder, at + SETTLE);
        assert_eq!(holder.policy().hash(), hash_of(&main, &text));
    }

    /// A main file that includes `rules.toml`, with rule `main`, and its
    /// include with rule `include`.
    fn pair(main: &str, include: &str) -> (String, String) {
        (
            format!(
                "include = [\"rules.toml\"]\nversion = 1\n\n[server.svc]\ncommand = \"true\"\n\n\
                 [[rule]]\nid = \"{main}\"\ntools = [\"svc.a\"]\nverdict = \"allow\"\n"
            ),
            format!("[[rule]]\nid = \"{include}\"\ntools = [\"svc.b\"]\nverdict = \"allow\"\n"),
        )
    }

    /// The file system's stamps; the third stamp taken of the main file's
    /// path, the one at the end of its read in the second poll, runs `write`
    /// once it is taken, so a writer changes the files while the pass is
    /// between them.
    struct WritesDuringRead {
        main: PathBuf,
        write: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        taken: std::sync::atomic::AtomicUsize,
    }

    impl Stamps for WritesDuringRead {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            let stamp = FileSystem.of_path(path);
            if path == self.main
                && self.taken.fetch_add(1, Ordering::SeqCst) == 2
                && let Some(write) = self.write.lock().expect("the lock").take()
            {
                write();
            }
            stamp
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            FileSystem.of_file(file)
        }
    }

    /// The main file and an include changed together (8208998803): a pair
    /// that was never on disk at once is never in force, whether a poll
    /// comes between the two writes or a read is held between the two
    /// files while both are written.
    #[test]
    fn gat_009_a_main_file_and_an_include_changed_together_are_never_in_force_apart() {
        for held in ["a poll between the writes", "a read between the files"] {
            let dir = tempfile::tempdir().expect("a directory");
            let main = dir.path().join("callgate.toml");
            let include = dir.path().join("rules.toml");
            let (old_main, old_include) = pair("main-1", "include-1");
            let (new_main, new_include) = pair("main-2", "include-2");
            std::fs::write(&include, &old_include).expect("write");
            let (start, holder) = started(&main, &old_main);
            // The two pairs that are never on disk at once.
            std::fs::write(&include, &new_include).expect("write");
            let apart = [hash_of(&main, &old_main), {
                std::fs::write(&include, &old_include).expect("write");
                hash_of(&main, &new_main)
            }];
            let t0 = Instant::now();
            let at = t0 + Duration::from_secs(60);
            let mut watch = if held == "a poll between the writes" {
                let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
                saved(&main, &new_main);
                watch.poll(&holder, at);
                watch.poll(&holder, at + SETTLE - POLL);
                saved(&include, &new_include);
                watch.poll(&holder, at + SETTLE);
                watch
            } else {
                let (main_at, include_at) = (main.clone(), include.clone());
                let (written_main, written_include) = (new_main.clone(), new_include.clone());
                let stamps = WritesDuringRead {
                    main: main.clone(),
                    write: Mutex::new(None),
                    taken: std::sync::atomic::AtomicUsize::new(0),
                };
                let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
                // A change to the include starts a read; the writer changes
                // both files while the read is between them.
                saved(&include, &old_include);
                *stamps.write.lock().expect("the lock") = Some(Box::new(move || {
                    saved(&main_at, &written_main);
                    saved(&include_at, &written_include);
                }));
                watch.stamps = Box::new(stamps);
                watch.poll(&holder, at);
                watch.poll(&holder, at + SETTLE);
                watch
            };
            for n in 1..=4 {
                watch.poll(&holder, at + SETTLE * (n + 1));
            }
            for hash in apart {
                assert!(
                    !holder.was_given(hash),
                    "{held}: a pair never on disk at once"
                );
            }
            assert_eq!(holder.policy().hash(), hash_of(&main, &new_main), "{held}");
        }
    }

    /// Where a link led stays protected (8208998803): after the main file's
    /// link is swapped from `one.toml` to `two.toml`, both are protected.
    #[cfg(unix)]
    #[test]
    fn gat_009_each_file_a_link_led_to_stays_protected() {
        let dir = tempfile::tempdir().expect("a directory");
        let dir_path = std::fs::canonicalize(dir.path()).expect("the directory");
        let (one, two) = (dir_path.join("one.toml"), dir_path.join("two.toml"));
        std::fs::write(&one, config("a", "allow")).expect("write");
        std::fs::write(&two, config("b", "deny")).expect("write");
        let main = dir_path.join("callgate.toml");
        std::os::unix::fs::symlink(&one, &main).expect("link");
        let (start, holder) = loaded(&main);
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
        let swap = dir_path.join("swap");
        std::os::unix::fs::symlink(&two, &swap).expect("link");
        std::fs::rename(&swap, &main).expect("swap the link");
        let at = t0 + Duration::from_secs(60);
        watch.poll(&holder, at);
        watch.poll(&holder, at + SETTLE);
        let in_force = holder.policy();
        assert_eq!(in_force.hash(), hash_of(&main, &config("b", "deny")));
        for file in [&one, &two] {
            let file = file.to_string_lossy();
            assert!(in_force.protected().names(&file), "{file} is not protected");
        }
    }

    /// Stamps whose first reading panics.
    struct PanicsOnce(Arc<AtomicBool>);

    impl Stamps for PanicsOnce {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            assert!(self.0.swap(true, Ordering::SeqCst), "a poll that fails");
            FileSystem.of_path(path)
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            FileSystem.of_file(file)
        }
    }

    /// A panic inside a poll (A2 of the ruling on the design note): it is
    /// logged, and the next poll runs, so a change made after it is applied;
    /// the thread ends when `serve` stops.
    #[test]
    fn gat_009_a_poll_that_panics_does_not_stop_the_next() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let holder = Arc::new(holder);
        let (panicked, stopping) = (Arc::new(AtomicBool::new(false)), Arc::default());
        let thread = spawn_with(
            Arc::downgrade(&holder),
            start,
            Arc::clone(&stopping),
            Box::new(PanicsOnce(Arc::clone(&panicked))),
        )
        .expect("the thread");
        let limit = Instant::now() + Duration::from_secs(30);
        while !panicked.load(Ordering::SeqCst) {
            assert!(Instant::now() < limit, "no poll ran");
            std::thread::sleep(Duration::from_millis(10));
        }
        let text = config("b", "deny");
        saved(&main, &text);
        let hash = hash_of(&main, &text);
        while holder.policy().hash() != hash {
            assert!(
                Instant::now() < limit,
                "no poll ran after the one that panicked"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        stopping.store(true, Ordering::SeqCst);
        thread.join().expect("the thread ends without a panic");
    }

    /// Finding 5 of the reviewer's read 8233240177 (ruling 8233327618): the
    /// stop says so when the poll's thread ended with a panic.
    #[tokio::test]
    async fn gat_009_the_stop_reports_a_poll_thread_that_ended_with_a_panic() {
        let thread = std::thread::spawn(|| panic!("a poll thread that fails"));
        assert_eq!(end(thread, Duration::from_secs(5)).await, Ended::Panicked);
    }

    /// The same finding: the stop waits for the poll's thread no longer
    /// than its limit (`STOP_SETTLE` in `serve`), then goes on without it.
    #[tokio::test]
    async fn gat_009_the_stop_waits_for_the_poll_thread_no_longer_than_its_limit() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = held.recv();
        });
        let began = Instant::now();
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            end(thread, Duration::from_millis(200)),
        )
        .await;
        let waited = began.elapsed();
        drop(release);
        let ended = ended.expect("the stop waited for the thread past its limit");
        assert_ne!(
            ended,
            Ended::Cleanly,
            "a thread still running ended cleanly"
        );
        assert!(waited < Duration::from_secs(5), "waited {waited:?}");
    }

    /// The file system's stamps, but while `fails` is not 0 it is counted
    /// down and the open file has none: a read that fails, as with too many
    /// open files, while the file's path and stamp are as they were.
    #[derive(Clone, Default)]
    struct FailsToRead {
        fails: Arc<Mutex<usize>>,
        /// The one file whose reads fail; any file's when `None`.
        only: Option<PathBuf>,
        /// How many reads failed.
        failed: Arc<Mutex<usize>>,
    }

    impl FailsToRead {
        /// The next `reads` reads fail.
        fn next(&self, reads: usize) {
            *self.fails.lock().expect("the lock") = reads;
        }

        fn failed(&self) -> usize {
            *self.failed.lock().expect("the lock")
        }
    }

    impl Stamps for FailsToRead {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            FileSystem.of_path(path)
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            if let Some(only) = &self.only
                && FileSystem.of_path(only) != Some(FileSystem.of_file(file)?)
            {
                return FileSystem.of_file(file);
            }
            let mut fails = self.fails.lock().expect("the lock");
            if *fails > 0 {
                *fails -= 1;
                *self.failed.lock().expect("the lock") += 1;
                return Err(io::Error::other("too many open files"));
            }
            FileSystem.of_file(file)
        }
    }

    /// Polls every 100 ms from `from`, for ten seconds.
    fn polled_on(watch: &mut Watch, target: &dyn Target, from: Instant) {
        for n in 0..100 {
            watch.poll(target, from + POLL * n);
        }
    }

    /// A change whose read fails once is still owed (the ruling 8233327618,
    /// rule 2): with the file as it was, a later try puts it in force. The
    /// mutant: the stamps kept as read when the read failed.
    #[test]
    fn gat_009_a_change_whose_read_failed_once_is_applied() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let stamps = FailsToRead::default();
        let mut watch = watching(start, Box::new(stamps.clone()), &holder, t0);
        let text = config("b", "deny");
        saved(&main, &text);
        let at = t0 + Duration::from_secs(60);
        watch.poll(&holder, at);
        stamps.next(1);
        watch.poll(&holder, at + SETTLE);
        assert_eq!(stamps.failed(), 1, "no read failed");
        polled_on(&mut watch, &holder, at + SETTLE + POLL);
        assert_eq!(
            holder.policy().hash(),
            hash_of(&main, &text),
            "the change was dropped"
        );
    }

    /// A failed read of the main file leaves its includes watched (rules 1
    /// and 4 of 8233327618): here nothing had changed, one read in the 2 s of
    /// comparing bytes fails, and an edit of the include after it is seen.
    /// The mutant: only the main file kept as watched when its read failed.
    #[test]
    fn gat_009_an_include_is_still_watched_after_a_read_that_failed() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let include = dir.path().join("rules.toml");
        let (main_text, include_text) = pair("main-1", "include-1");
        std::fs::write(&include, include_text).expect("write");
        let (start, holder) = started(&main, &main_text);
        let t0 = Instant::now();
        let stamps = FailsToRead::default();
        let mut watch = watching(start, Box::new(stamps.clone()), &holder, t0);
        stamps.next(1);
        watch.poll(&holder, t0 + SETTLE + POLL);
        assert_eq!(stamps.failed(), 1, "no read failed");
        saved(&include, &pair("main-1", "include-2").1);
        polled_on(&mut watch, &holder, t0 + Duration::from_secs(60));
        assert_eq!(
            holder.policy().hash(),
            hash_of(&main, &main_text),
            "the include's edit was not seen"
        );
    }

    /// What a writer does, given which stamp of a path it is (from 1) and
    /// whether that stamp is taken yet.
    type Writer = Box<dyn FnMut(usize, bool) + Send>;

    /// The file system's stamps, with a writer that acts just before and
    /// just after each stamp of a path.
    struct WritesAtStamps(Mutex<(usize, Writer)>);

    impl WritesAtStamps {
        fn boxed(writer: impl FnMut(usize, bool) + Send + 'static) -> Box<WritesAtStamps> {
            Box::new(WritesAtStamps(Mutex::new((0, Box::new(writer)))))
        }
    }

    impl Stamps for WritesAtStamps {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            let mut state = self.0.lock().expect("the lock");
            state.0 += 1;
            let nth = state.0;
            (state.1)(nth, false);
            let stamp = FileSystem.of_path(path);
            (state.1)(nth, true);
            stamp
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            FileSystem.of_file(file)
        }
    }

    /// A file deleted right after a poll's stamp of it, and written again
    /// once that poll's read has failed (rule 1 of 8233327618), in a read
    /// that compares bytes and in the one after a settle: the new file was
    /// never read, so it is a change like any other. The mutant: the path's
    /// stamp after the failed read kept as the stamp of what was read. In the
    /// 2 s of comparing bytes a later poll can still find the file by its
    /// bytes; after a settle none does (8236652039).
    #[test]
    fn gat_009_a_file_written_again_after_its_read_failed_is_read() {
        for held in ["comparing bytes", "after a settle"] {
            let dir = tempfile::tempdir().expect("a directory");
            let main = dir.path().join("callgate.toml");
            let (start, holder) = started(&main, &config("a", "allow"));
            let t0 = Instant::now();
            let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
            let at = if held == "comparing bytes" {
                t0 + SETTLE + POLL
            } else {
                let at = t0 + Duration::from_secs(60);
                saved(&main, &config("c", "deny"));
                watch.poll(&holder, at);
                at + SETTLE
            };
            let text = config("b", "deny");
            let (path, new) = (main.clone(), text.clone());
            watch.stamps = WritesAtStamps::boxed(move |nth, taken| match (nth, taken) {
                (1, true) => std::fs::remove_file(&path).expect("delete"),
                (2, false) => std::fs::write(&path, &new).expect("write again"),
                _ => {}
            });
            // This poll reads, and finds no file.
            watch.poll(&holder, at);
            polled_on(&mut watch, &holder, at + POLL);
            assert_eq!(
                holder.policy().hash(),
                hash_of(&main, &text),
                "{held}: the new file was taken as read"
            );
        }
    }

    /// A write that begins between a poll's stamps and its read (finding 2
    /// of 8233240177): what is read then has not stood still, so it is thrown
    /// away, in a read that compares bytes and in the one after a settle. Here
    /// the first half of the file is a policy of its own, less its last
    /// `deny`: it is never in force, and the whole file is once it settled.
    /// The mutant: the stamps of a read not held against the poll's.
    #[test]
    fn gat_009_a_write_after_the_polls_stamps_waits_for_the_settle() {
        for held in ["comparing bytes", "after a settle"] {
            let dir = tempfile::tempdir().expect("a directory");
            let main = dir.path().join("callgate.toml");
            let half = config("a", "allow");
            let whole = |id: &str| format!("{half}\n[[rule]]\nid = \"{id}\"\nverdict = \"deny\"\n");
            let (start, holder) = started(&main, &whole("no-1"));
            let t0 = Instant::now();
            let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
            let at = if held == "comparing bytes" {
                t0 + SETTLE + POLL
            } else {
                let at = t0 + Duration::from_secs(60);
                saved(&main, &whole("no-2"));
                watch.poll(&holder, at);
                at + SETTLE
            };
            let (path, cut) = (main.clone(), half.clone());
            watch.stamps = WritesAtStamps::boxed(move |nth, taken| {
                if (nth, taken) == (1, true) {
                    std::fs::write(&path, &cut).expect("write the first half");
                }
            });
            let cut = hash_of(&main, &half);
            watch.poll(&holder, at);
            watch.poll(&holder, at + POLL);
            assert!(!holder.was_given(cut), "{held}: half a file in force");
            // The writer goes on within the settle.
            let text = whole("no-3");
            std::fs::write(&main, &text).expect("write the whole file");
            polled_on(&mut watch, &holder, at + POLL * 2);
            assert!(!holder.was_given(cut), "{held}: half a file in force");
            assert_eq!(holder.policy().hash(), hash_of(&main, &text), "{held}");
        }
    }

    /// A target that panics the first time a policy is put in force.
    struct PanicsAtFirst<'a> {
        holder: &'a Holder,
        panicked: AtomicBool,
    }

    impl Target for PanicsAtFirst<'_> {
        fn policy(&self) -> Arc<InForce> {
            self.holder.policy()
        }

        fn put_in_force(&self, in_force: InForce) {
            assert!(self.panicked.swap(true, Ordering::SeqCst), "a fault");
            self.holder.put_in_force(in_force);
        }
    }

    /// A panic while a change is put in force leaves the change owed (rule 2
    /// of 8233327618): a later try applies it. The mutant: what was read kept
    /// as read before it is applied.
    #[test]
    fn gat_009_a_change_whose_apply_panicked_is_applied() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
        let text = config("b", "deny");
        saved(&main, &text);
        let target = PanicsAtFirst {
            holder: &holder,
            panicked: AtomicBool::new(false),
        };
        let at = t0 + Duration::from_secs(60);
        watch.poll(&target, at);
        // As the thread does, wherever the panic is caught.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            watch.poll(&target, at + SETTLE);
        }));
        assert!(target.panicked.load(Ordering::SeqCst), "nothing panicked");
        polled_on(&mut watch, &target, at + SETTLE + POLL);
        assert_eq!(
            holder.policy().hash(),
            hash_of(&main, &text),
            "the change was dropped"
        );
    }

    /// The lines logged on this thread, as text.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("the lock").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        /// Keeps what this thread logs until the guard drops.
        fn kept() -> (Lines, tracing::subscriber::DefaultGuard) {
            let lines = Lines::default();
            let writer = lines.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .finish();
            (lines, tracing::subscriber::set_default(subscriber))
        }

        /// The lines at `level` that hold `what`.
        fn at(&self, level: &str, what: &str) -> Vec<String> {
            let text = String::from_utf8(self.0.lock().expect("the lock").clone()).expect("UTF-8");
            text.lines()
                .filter(|line| line.contains(&format!(" {level} ")) && line.contains(what))
                .map(str::to_owned)
                .collect()
        }
    }

    /// Criterion 1, once per change (finding 4 of 8233240177): a section
    /// that needs a restart, edited twice to different values, is named
    /// twice; a change of a rule alone does not name it again, nor does any
    /// poll. The mutant: the names of the changed sections compared, and not
    /// what they say.
    #[test]
    fn gat_009_each_change_of_a_section_that_needs_a_restart_is_named() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let limited = |id: &str, calls: u32| {
            format!(
                "{}\n[limits]\ncalls_per_run = {calls}\n",
                config(id, "allow")
            )
        };
        let (start, holder) = started(&main, &limited("a", 10));
        let (lines, _kept) = Lines::kept();
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
        for (n, (id, calls, named)) in [("a", 20, 1), ("a", 30, 2), ("b", 30, 2)]
            .into_iter()
            .enumerate()
        {
            saved(&main, &limited(id, calls));
            let at = t0 + Duration::from_secs(60) * (u32::try_from(n).expect("a few") + 1);
            polled_on(&mut watch, &holder, at);
            let warned = lines.at("WARN", "limits");
            assert_eq!(warned.len(), named, "rule {id}, {calls} calls: {warned:#?}");
        }
        assert_eq!(holder.policy().hash(), hash_of(&main, &limited("b", 30)));
    }

    /// The failure rule's times (rules 2 and 3 of 8233327618), on the poll's
    /// own clock: a change whose read fails each time is tried again 1 s
    /// later, then 2 s, 4 s and so on up to 60 s, and is logged at `error`
    /// once. A new change is read once it settled, whatever is left of that
    /// wait. The mutants: a try at each poll; a wait that does not grow; one
    /// that grows past 60 s; a line for each try.
    #[test]
    fn gat_009_a_read_that_keeps_failing_is_tried_after_1_s_doubling_to_60_s() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let (lines, _kept) = Lines::kept();
        let t0 = Instant::now();
        let stamps = FailsToRead::default();
        let mut watch = watching(start, Box::new(stamps.clone()), &holder, t0);
        saved(&main, &config("b", "deny"));
        let at = t0 + Duration::from_secs(60);
        watch.poll(&holder, at);
        stamps.next(usize::MAX);
        let first = at + SETTLE;
        let mut tries = Vec::new();
        // 200 s of polls.
        for n in 0..2_000 {
            let before = stamps.failed();
            watch.poll(&holder, first + POLL * n);
            if stamps.failed() > before {
                tries.push((POLL * n).as_secs_f64());
            }
        }
        assert_eq!(tries, [0.0, 1.0, 3.0, 7.0, 15.0, 31.0, 63.0, 123.0, 183.0]);
        let errors = lines.at("ERROR", "");
        assert_eq!(errors.len(), 1, "one change, one line: {errors:#?}");

        // The next try is 43 s away; a new change does not wait for it.
        stamps.next(0);
        let text = config("c", "deny");
        saved(&main, &text);
        let at = first + POLL * 2_000;
        watch.poll(&holder, at);
        watch.poll(&holder, at + SETTLE);
        assert_eq!(holder.policy().hash(), hash_of(&main, &text));
    }

    /// An included file that cannot be read for a moment, while the main file
    /// can (rules 2 and 3 of 8233327618): the change is still owed, and a
    /// later try puts it in force; the first failure is logged, once, with
    /// the included file's name. The fault outlasts the 2 s of comparing
    /// bytes, in which every poll reads. The mutant: an included file that
    /// cannot be read kept as read.
    #[test]
    fn gat_009_a_change_whose_included_file_could_not_be_read_is_applied() {
        for named in ["before the change", "by the change"] {
            let dir = tempfile::tempdir().expect("a directory");
            let main = dir.path().join("callgate.toml");
            let include = dir.path().join("rules.toml");
            let (main_text, include_text) = pair("main-1", "include-1");
            std::fs::write(&include, include_text).expect("write");
            let first = if named == "before the change" {
                main_text.clone()
            } else {
                config("a", "allow")
            };
            let (start, holder) = started(&main, &first);
            let (lines, _kept) = Lines::kept();
            let t0 = Instant::now();
            let stamps = FailsToRead {
                only: Some(include.clone()),
                ..FailsToRead::default()
            };
            let mut watch = watching(start, Box::new(stamps.clone()), &holder, t0);
            let before = holder.policy().hash().to_owned();
            saved(&include, &pair("main-1", "include-2").1);
            if named == "by the change" {
                saved(&main, &main_text);
            }
            let at = t0 + Duration::from_secs(60);
            watch.poll(&holder, at);
            stamps.next(usize::MAX);
            // Tries at 0 and 1 s; the next is at 3 s.
            for n in 0..25 {
                watch.poll(&holder, at + SETTLE + POLL * n);
            }
            assert!(stamps.failed() > 0, "{named}: no read failed");
            assert_eq!(holder.policy().hash(), before, "{named}");
            stamps.next(0);
            polled_on(&mut watch, &holder, at + SETTLE + POLL * 25);
            assert_eq!(
                holder.policy().hash(),
                hash_of(&main, &main_text),
                "{named}: the change was dropped"
            );
            let errors = lines.at("ERROR", "");
            assert_eq!(
                errors.len(),
                1,
                "{named}: one change, one line: {errors:#?}"
            );
            assert!(errors[0].contains("rules.toml"), "{named}: {errors:#?}");
        }
    }

    /// A file that an `include` names for the first time settles too (finding
    /// 1 of 8234898129): the poll has no stamps of it, so what it says is read
    /// once it has stood still. Here its writer began just before the pass,
    /// and its first half is a policy of its own, less its last `deny`: it is
    /// never in force. The mutant: a file the poll did not see taken as read.
    #[test]
    fn gat_009_a_new_include_still_being_written_waits_for_the_settle() {
        let dir = tempfile::tempdir().expect("a directory");
        let main = dir.path().join("callgate.toml");
        let include = dir.path().join("rules.toml");
        let (start, holder) = started(&main, &config("a", "allow"));
        let t0 = Instant::now();
        let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
        let (main_text, half) = pair("main-1", "include-1");
        let whole =
            format!("{half}\n[[rule]]\nid = \"no\"\ntools = [\"svc.b\"]\nverdict = \"deny\"\n");
        saved(&main, &main_text);
        let at = t0 + Duration::from_secs(60);
        watch.poll(&holder, at);
        // The writer of the include began just before the pass.
        std::fs::write(&include, &half).expect("write the first half");
        let cut = hash_of(&main, &main_text);
        watch.poll(&holder, at + SETTLE);
        std::fs::write(&include, &whole).expect("write the rest");
        polled_on(&mut watch, &holder, at + SETTLE + POLL);
        assert_eq!(holder.policy().hash(), hash_of(&main, &main_text));
        assert!(!holder.was_given(cut), "half of a new include in force");
    }

    /// A writer at the stamps of the paths, and reads of an open file that
    /// fail.
    struct WritesAndFails(Box<WritesAtStamps>, FailsToRead);

    impl Stamps for WritesAndFails {
        fn of_path(&self, path: &Path) -> Option<Stamp> {
            self.0.of_path(path)
        }

        fn of_file(&self, file: &std::fs::File) -> io::Result<Stamp> {
            self.1.of_file(file)
        }
    }

    /// The second way to a read that is not held against the poll's stamps
    /// (8234966473): a watched include whose first read in the pass fails
    /// once is read again in the same pass, and a writer has begun after the
    /// poll's stamp of it. Half of the file is never in force, and the whole
    /// file is once it settled. The mutant: the second read not held against
    /// the poll's stamp.
    #[test]
    fn gat_009_an_include_read_again_in_a_pass_is_held_against_the_polls_stamp() {
        for held in ["comparing bytes", "after a settle"] {
            let dir = tempfile::tempdir().expect("a directory");
            let main = dir.path().join("callgate.toml");
            let include = dir.path().join("rules.toml");
            let (main_text, half) = pair("main-1", "include-1");
            let whole = |id: &str| {
                format!(
                    "{half}\n[[rule]]\nid = \"{id}\"\ntools = [\"svc.b\"]\nverdict = \"deny\"\n"
                )
            };
            // The policy of the first half, from a file that no watch reads.
            std::fs::write(&include, &half).expect("write");
            let cut = hash_of(&main, &main_text);
            std::fs::write(&include, whole("no-1")).expect("write");
            let (start, holder) = started(&main, &main_text);
            let t0 = Instant::now();
            let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
            let at = if held == "comparing bytes" {
                t0 + SETTLE + POLL
            } else {
                let at = t0 + Duration::from_secs(60);
                saved(&include, &whole("no-2"));
                watch.poll(&holder, at);
                at + SETTLE
            };
            let fails = FailsToRead {
                only: Some(include.clone()),
                ..FailsToRead::default()
            };
            fails.next(1);
            let (path, text) = (include.clone(), half.clone());
            // The poll stamps the main file, then the include.
            let writer = WritesAtStamps::boxed(move |nth, taken| {
                if (nth, taken) == (2, true) {
                    std::fs::write(&path, &text).expect("write the first half");
                }
            });
            watch.stamps = Box::new(WritesAndFails(writer, fails.clone()));
            watch.poll(&holder, at);
            assert_eq!(fails.failed(), 1, "{held}: no read failed");
            watch.poll(&holder, at + POLL);
            assert!(!holder.was_given(cut), "{held}: half a file in force");
            // The writer goes on within the settle.
            std::fs::write(&include, whole("no-3")).expect("write the whole file");
            polled_on(&mut watch, &holder, at + POLL * 2);
            assert!(!holder.was_given(cut), "{held}: half a file in force");
            let hash = hash_of(&main, &main_text);
            assert_eq!(holder.policy().hash(), hash, "{held}");
        }
    }

    /// A target that keeps every value put in force, with its hash and the
    /// files it protects.
    #[cfg(unix)]
    struct KeepsEach<'a> {
        holder: &'a Holder,
        values: Mutex<Vec<InForce>>,
    }

    #[cfg(unix)]
    impl Target for KeepsEach<'_> {
        fn policy(&self) -> Arc<InForce> {
            self.holder.policy()
        }

        fn put_in_force(&self, in_force: InForce) {
            self.values.lock().expect("the lock").push(in_force.clone());
            self.holder.put_in_force(in_force);
        }
    }

    /// A file is protected before what it says is in force, not just after
    /// (8208998803; point 1 of 8237029298): of an include that is a link, no
    /// value with the new policy's hash lacks the include's name or the file
    /// its bytes were read from. At the pass that first takes the include, and
    /// when a watched link is swapped to a file that says something else.
    ///
    /// In both, the link is swapped once more in that pass, after its file is
    /// read: the set resolves the include's name again when it is built, so
    /// while the link stands it holds the file in any order. The mutant: the
    /// protected set grown after the policy is put in force.
    #[cfg(unix)]
    #[test]
    fn gat_009_no_policy_is_in_force_before_its_files_are_protected() {
        for link in ["first taken", "swapped"] {
            let dir = tempfile::tempdir().expect("a directory");
            let dir = std::fs::canonicalize(dir.path()).expect("the directory");
            let main = dir.join("callgate.toml");
            let include = dir.join("rules.toml");
            let linked = |to: &str, from: &Path| {
                let swap = dir.join("swap");
                std::os::unix::fs::symlink(dir.join(to), &swap).expect("link");
                std::fs::rename(&swap, from).expect("put the link in place");
            };
            for file in ["one", "two", "three"] {
                let text = pair("main-1", &format!("include-{file}")).1;
                std::fs::write(dir.join(format!("{file}.toml")), text).expect("write");
            }
            // An include read after the link's.
            std::fs::write(dir.join("last.toml"), "").expect("write");
            let main_text = pair("main-1", "")
                .0
                .replace("[\"rules.toml\"]", "[\"rules.toml\", \"last.toml\"]");
            linked("two.toml", &include);
            let new = hash_of(&main, &main_text);

            let start_text = if link == "swapped" {
                linked("one.toml", &include);
                main_text.clone()
            } else {
                config("a", "allow")
            };
            let (start, holder) = started(&main, &start_text);
            let t0 = Instant::now();
            let mut watch = watching(start, Box::new(FileSystem), &holder, t0);
            let mut at = t0 + Duration::from_secs(60);
            if link == "swapped" {
                linked("two.toml", &include);
            } else {
                saved(&main, &main_text);
                // The pass that names the includes, which takes neither.
                watch.poll(&holder, at);
                watch.poll(&holder, at + SETTLE);
                at += SETTLE + POLL;
            }
            watch.poll(&holder, at);
            assert!(!holder.was_given(new), "{link}: taken before its settle");

            // The poll stamps the three files, then each is read, with one
            // stamp of its path: the sixth is the last file's.
            let (from, to, swap) = (include.clone(), dir.join("three.toml"), dir.join("again"));
            watch.stamps = WritesAtStamps::boxed(move |nth, taken| {
                if (nth, taken) == (6, false) {
                    std::os::unix::fs::symlink(&to, &swap).expect("link");
                    std::fs::rename(&swap, &from).expect("swap the link again");
                }
            });
            let target = KeepsEach {
                holder: &holder,
                values: Mutex::default(),
            };
            watch.poll(&target, at + SETTLE);
            assert_eq!(holder.policy().hash(), new, "{link}: not taken");
            let led = std::fs::canonicalize(&include).expect("the link");
            assert_eq!(led, dir.join("three.toml"), "{link}: not swapped again");
            for value in target.values.into_inner().expect("the lock") {
                for file in [&include, &dir.join("two.toml")] {
                    let file = file.to_string_lossy();
                    assert!(
                        value.hash() != new || value.protected().names(&file),
                        "{link}: the new policy is in force and {file} is not protected"
                    );
                }
            }
        }
    }
}
