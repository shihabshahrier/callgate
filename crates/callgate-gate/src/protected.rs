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
//! deterministic.
//!
//! **The skeleton rule** (probe round 3 on #309). Servers read strings in
//! too many ways (URL parsers that drop tabs, readers that trim controls or
//! Unicode spaces, `~` read literally, `/proc` links the kernel follows
//! before `..`), so the check does not model the shape of a string:
//! 1. **Readings, all linear.** The string, and the string with tab, CR
//!    and LF dropped (as URL readers drop them), then, up to 3 rounds each,
//!    lossy percent-decoding and lexical JSON-unescaping (`\uXXXX`, `\"`,
//!    `\\`, `\/`, `\n` and the rest, applied as text, with no JSON parser),
//!    each applied to every reading so far: at most [`MAX_READINGS`].
//! 2. **The skeleton** of a reading: NFKC, lower-cased, with every
//!    character that is not `[a-z0-9]` deleted.
//! 3. **The file rule:** a string is refused when any reading's skeleton
//!    contains the skeleton of a protected file's name (`callgate.toml`'s
//!    is `callgatetoml`), whatever surrounds it: separators, quotes,
//!    whitespace, control characters, URLs, JSON or `~`.
//! 4. **The `/proc` and `/dev` rule:** a string is refused when any reading,
//!    folded and with control characters removed, holds `/proc/`,
//!    `/dev/fd`, `/dev/std`, `/dev/tcp` or `/dev/udp` anywhere, or starts
//!    with `proc/` while a working directory is `/`. It is also refused
//!    when the reading, or a token of it a quote-stripping, JSON or shell
//!    reader cuts out, read as a path (absolute, or from a working
//!    directory), normalized lexically one step at a time (`.` and
//!    repeated `/` dropped, `..` resolved one component at a time, as the
//!    kernel walks it), starts with one of those at any step: the kernel
//!    follows a link when it reaches it, so `/dev/x/../fd/..` passes
//!    `/dev/fd` before its last `..`. No link is followed, and every check
//!    is linear.
//! 5. **Directories:** a string is read in every way the modelled readers
//!    read it (the oracle of the `protected_paths` fuzz target, kept in the
//!    gate crate's `tests/it/protected_readers/readers.rs`), from any
//!    working directory. A reading, NFKC-folded or only lower-cased, with
//!    control characters removed or kept as the characters they are, and
//!    with `\` as it is or read as `/`, is refused when it holds a protected
//!    directory's absolute path anywhere (followed by `/`, a quote, `#`,
//!    `?`, a space or its end), or when it or a token of it resolves
//!    lexically to a protected directory or under one: as the kernel
//!    resolves `..`, and as a URL reader does before it decodes; a relative
//!    path from the working directory; `~` both as the home and literally.
//!    Tokens are cut at whitespace that is not a control character (a tab
//!    or a newline stays in its token, to be trimmed at its ends) and
//!    separators, at separators only, both again but not at `:` (so a URL
//!    keeps its scheme), at quotes and brackets only (as rule 4 cuts), and
//!    at each quote mark alone (as a JSON or shell reader takes a string
//!    out). Each reading and token is
//!    read as it is; with what a trimming reader drops at either end taken
//!    off (Unicode spaces, controls, U+FEFF; a U+FFFD that was in the text
//!    is a character and stays); with only what a WHATWG URL reader drops
//!    there taken off (C0 controls and U+0020); without the quotes around
//!    it; each of those up to its first `?` or `#`; and as a URL, without
//!    what a trimming reader drops at its start, its `scheme:` and `//host`
//!    removed (with no scheme, a leading `//host`), its rest as it is and
//!    as an absolute path (`file:p/state` is `/p/state`), whole and up to
//!    its first `?` or `#`. So ` file:p/state/x`, `file:p/state `,
//!    `"/p/a=b/../state"`, `file:///p/a,b/../state?q` and `//h/p/state` are
//!    refused from any working directory.
//!
//!    **Words:** a string that is refused is also refused in every longer
//!    string in which it stands as a word, because each word is also read
//!    as a string of its own, by every rule. A word is what lies between
//!    two delimiters, or a delimiter and an end, in the string as it is
//!    given, before any reading decodes it. Both kinds are read: with every
//!    Unicode whitespace character a delimiter (`char::is_whitespace`), and
//!    with only space, tab, LF, VT, FF and CR (C's `isspace`), so U+00A0,
//!    U+0085 and the other Unicode spaces stay inside a word of that kind.
//!    So in `rm -r /p/a=b/../state`, with a space or a tab between its
//!    words, the path is read whole.
//!
//!    **Walk:** each of those forms is also resolved one step at a time as
//!    one path, split on `/` alone, and refused when at a step its last
//!    components are a protected directory's as one of three readers reads
//!    them: an absolute path from any `/`; a path from the working
//!    directory that starts at the string's start, or inside a component
//!    right after a character a path may start after; and a path from the
//!    home after a `~` that stands alone at such a start. A name goes on
//!    after a letter, a digit, a combining mark, the joiners U+200C and
//!    U+200D (Persian and Bengali write them inside words), `.`, `-`, `_`,
//!    `~`, `@` and `\`, so `/p/state-old`, `/p/state@x` and `/p/statement`
//!    are siblings of `/p/state`; a path may start after any other
//!    character (U+200B and the other format characters among them), and
//!    after `@` (`-d @state`). What a `..` takes off may hold anything,
//!    so no reader's delimiters matter: `--path=/p/a,b/../state`,
//!    `src=/p/a,b/../state;dst=x/..` and `rm<U+001C>/p/n/../state` are
//!    refused from any working directory, and `--path=../a,b/../state` from
//!    `/p/x`. A match is made at a step, so text after the path cannot undo
//!    it: `state/../notes` is refused from `/p`, as `/p/state/../notes` is.
//!    Inside a protected directory every relative reading is refused: a
//!    reader of the working directory, or of a home inside one, that stands
//!    at or under it at a step. With the home inside one, the home itself
//!    is protected, so a `~` at the string's start or at such a start,
//!    before a character a name does not go on after, is refused (`ls ~&`
//!    lists the home). Each component is pushed and popped once, with its
//!    name kept by where it ends; a push copies no set of depths, and a
//!    `..` merges the smaller set into the larger. The work is linear, as
//!    rule 7 says, and nothing is refused for its size.
//!
//!    A new file with a name that is not protected, written into a
//!    protected directory by a spelling no modelled reader reads, is a
//!    documented residual (callgate never reads it), as are relocations at
//!    run time (#313). Rule 5 reads the words these two splittings give; a
//!    word that only another splitting gives is not read as a word
//!    (Python's `split()`, JavaScript's `\s` and a shell each split at a
//!    slightly different set), though the walk reads a path in it all the
//!    same. The walk does not read a path glued to letters that can
//!    continue a name (`-I../state`), a list joined by a character of its
//!    lists, a shell's escapes, joined quotes, globs or expansions, nor a
//!    path read from a base other than `/`, the working directory and the
//!    home; URL readings (an empty segment for `..` to take off, `%2e`
//!    dots, a scheme's rest read as absolute) stay with the tokens above.
//!
//! 6. **NUL, `?` and `#`:** each reading is also read up to its first NUL,
//!    as a C reader reads it, and, for rule 5, up to its first `?` or `#`,
//!    as a URL reader reads it.
//!
//! 7. **Bounds:** the work is linear, at most [`MAX_READINGS`] readings of
//!    each string and of each of its words, and no call is refused for its
//!    size or its cost. What bounds it is where it runs. The check counts
//!    its own work in units ([`Units`]), over the whole of a call's
//!    arguments and not again for each string or key. Every step adds its
//!    units before it does its work, never fewer than the bytes it reads:
//!
//!    | Step | Its units are of |
//!    |---|---|
//!    | a string or key, and each of its words | its bytes, once more for each mark searched for |
//!    | a decoding, a form, a skeleton (rules 1 and 2) | the bytes it is made from, and those NFKC makes beyond them; outside ASCII 8 for each byte normalized or lower-cased |
//!    | rules 3 and 5, held against a protected name or directory | the text's bytes, once for each name or directory |
//!    | rule 4's links, rule 5's walk, tokens and sources | the form's or the token's bytes, and the walk's components |
//!    | a path (rules 4 and 5) | its base and its token together, once for each base: a working directory, the home |
//!
//!    - **The first count,** [`FIRST_COUNT`]: a check that would pass it on
//!      the async thread stops there, and is made again from the start
//!      through the host's [`Offload`](crate::Offload), on a thread that may
//!      block. It is drawn from a cost, not a size: at the dearest rate
//!      measured it stands for under 1 ms.
//!    - **The second,** [`SECOND_COUNT`]: a check that would pass it there
//!      stops once more, gives its place back and waits for its turn to run
//!      to its end. It stands for under 10 ms. So the slot the host keeps
//!      for the checks under it is never held for longer by one check.
//!    - **A preview** reads the sites of a script one after another
//!      ([`Gate::read_sites`](crate::Gate::read_sites)). Together they hold
//!      the async thread for one first count: a site that would pass it
//!      gives the thread back and is made again from its start, and only
//!      one that passes a whole first count alone goes through the host's
//!      offload.
//!    - **A stopped check is no answer:** nothing is decided, journaled or
//!      counted from it, whatever it met so far.
//!    - **Whose turn:** one check past the second count runs at a time for
//!      each session; for a request without a session, for the conversation
//!      it names; and the requests with neither share one turn, so they wait
//!      on each other for such a check.
//!    - **A call that ends** while its check runs ends the check at the next
//!      step that adds units.
//!
//!    `gate_check`'s `stopped_at_first` and `stopped_at_second` hold the two
//!    times (`cargo xtask bench-check`).
//!
//!    Work whose answer is already known is left out (#814, #822), with no
//!    change of answer. Below, an escape is a `%` with two hex digits after
//!    it, and "decodes" is one percent-decoding: rules 4 and 5 decode once,
//!    after the rounds of rule 1, and a text with no escape decodes to
//!    itself.
//!    - **Rule 4** resolves only a form or a token that holds `proc/` or
//!      `dev/` or decodes to a text that does, unless a working directory
//!      starts at `proc` or `dev` or holds a `%`.
//!    - **Rule 5** walks and cuts only a form that holds a protected
//!      directory's last component or decodes to a text that does, unless
//!      the working directory or the home is inside a protected directory.
//!      Of its tokens it reads those around such a name or an escape. Where
//!      the working directory or the home holds a `%`, any `%` counts as an
//!      escape does, since the base itself may decode into the directory.
//!    - **A token** that reaches nothing is not read again in the same check.
//!      What a check keeps for this is bounded in bytes ([`KEPT_BYTES`]),
//!      each token counted with its entry; past it, tokens are read again.
//!    - **A word** that is ASCII with no `\`, control character or escape is
//!      read alone only if it holds, lower-cased, `proc/`, `dev/` or a
//!      protected directory's last component (in a text that is not ASCII,
//!      also if its skeleton holds a protected file's name's), unless the
//!      working directory or the home is inside a protected directory or
//!      rule 4 reads every form. Where the home holds a `%`, a word with any
//!      `%` is read.
//!
//! False positives are accepted (ruling (a) on #309): text that merely
//! mentions a protected name, such as a note saying "edit callgate.toml",
//! is refused too.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// What a reading is cut into tokens on for rule 5, beside whitespace: the
/// quotes, brackets and separators of JSON, URLs and shell strings.
const DIR_SEPARATORS: &[char] = &[
    '"', '\'', '`', '{', '}', '[', ']', '(', ')', '<', '>', ',', ';', '=', '|', ':', '?', '#',
];

/// What a reader that strips quotes and brackets cuts a string at (rule
/// 4): JSON, shell and URL quoting, but none of the punctuation a path
/// component may hold.
const QUOTES: &[char] = &['"', '\'', '`', '{', '}', '[', ']', '(', ')', '<', '>'];

/// The delimiters of the second kind of word (rule 5): space, tab, LF, VT,
/// FF and CR (C's `isspace`).
const ASCII_WHITESPACE: [char; 6] = [' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];

/// Rounds of each decoder (rule 1).
const DECODE_ROUNDS: usize = 3;

/// Most readings of one string (rule 1): 16 from the string as it is, and
/// 16 from it with tab, CR and LF dropped, as URL readers drop them.
pub const MAX_READINGS: usize = 32;

/// The count at which a check on the async thread stops (rule 7), in
/// [`Units`]: about 1 ms of work at the dearest rate measured.
pub const FIRST_COUNT: u64 = 250_000;

/// The count at which a check in any slot stops (rule 7), in [`Units`]:
/// about 10 ms of work at the dearest rate measured.
pub const SECOND_COUNT: u64 = 2_500_000;

/// What a reading may not hold anywhere (rule 4).
const LINKS: [&str; 5] = ["/proc/", "/dev/fd", "/dev/std", "/dev/tcp", "/dev/udp"];

/// The paths no call may name, and how a string is read as one.
#[derive(Debug, Clone, Default)]
pub struct ProtectedPaths {
    /// As the host gave them, for listing.
    given: BTreeSet<String>,
    /// Each protected file's name, as a skeleton (rule 3); none empty.
    skeletons: BTreeSet<String>,
    /// The protected directories, folded and lexical (rule 5).
    dirs: BTreeSet<String>,
    /// Where a relative string is read from, folded.
    cwd: String,
    /// Every working directory callgate knows, folded: whether one is `/`
    /// (rule 4).
    work_dirs: BTreeSet<String>,
    /// Whether rule 4 reads every form (#814, E1): one of `work_dirs` starts
    /// at `proc` or `dev`, or holds a `%`.
    links_from_any_form: bool,
    /// Whether one of `work_dirs` holds `proc` or `dev` anywhere.
    work_dirs_mention_a_link: bool,
    home: Option<String>,
    /// The last component of each protected directory, when neither `cwd`
    /// nor `home` lies in one (nor is one `/`): then text resolves into a
    /// protected directory only if it holds that directory's last
    /// component, or decodes into it (rule 5). `None` when one does, so every
    /// text is read.
    dir_names: Option<BTreeSet<String>>,
    /// Whether `cwd` or `home` holds a `%` (#822): then a base itself may
    /// decode into a protected directory, and any `%` in a text counts, not
    /// only one that decodes.
    bases_escape: bool,
    /// What rule 5's walk reads of `cwd`, `home` and `dirs`, split once.
    walk: Walk,
}

/// The work one check has done, counted in units (rule 7), and where it
/// stops.
#[derive(Debug)]
pub struct Units<'a> {
    done: Cell<u64>,
    limit: u64,
    stopped: Cell<bool>,
    ended: Option<&'a AtomicBool>,
}

impl<'a> Units<'a> {
    /// A count that stops the check before the step that would take it past
    /// `limit`.
    pub fn up_to(limit: u64) -> Units<'a> {
        Units {
            done: Cell::new(0),
            limit,
            stopped: Cell::new(false),
            ended: None,
        }
    }

    /// The same, which also stops at the first step after `ended` is set:
    /// the check's call is gone.
    pub fn until(mut self, ended: &'a AtomicBool) -> Units<'a> {
        self.ended = Some(ended);
        self
    }

    /// A count that stops nothing.
    fn unbounded() -> Units<'static> {
        Units::up_to(u64::MAX)
    }

    /// The units counted so far.
    pub fn done(&self) -> u64 {
        self.done.get()
    }

    /// Adds `units` for a step of `pass`, before the step's work. Whether
    /// the check stops instead: then the step is not done and adds nothing,
    /// nor does any after it. What a step gives back once the check stopped
    /// (that a path is named, that none is, or an empty text) means nothing:
    /// the steps above it stop at their own next count, and
    /// [`ProtectedPaths::named_within`] gives no answer.
    fn over(&self, pass: Pass, units: usize) -> bool {
        if self.stopped.get() {
            return true;
        }
        let units = u64::try_from(units).unwrap_or(u64::MAX);
        let done = self.done.get().saturating_add(units);
        // A hint that the call is gone: no data depends on its order.
        let gone = self
            .ended
            .is_some_and(|ended| ended.load(Ordering::Relaxed));
        if done > self.limit || gone {
            self.stopped.set(true);
            return true;
        }
        self.done.set(done);
        #[cfg(test)]
        ADDED.with(|added| {
            let mut by_pass = added.get();
            by_pass[pass as usize] += units;
            added.set(by_pass);
        });
        #[cfg(not(test))]
        let _ = pass;
        false
    }

    /// [`over`](Self::over) for a pass that splits `text` on `/`: first for
    /// its bytes, where its `/`s are counted, then `each` for every
    /// component.
    fn over_components(&self, pass: Pass, text: &str, each: usize) -> bool {
        if self.over(Pass::Slashes, text.len() + 32) {
            return true;
        }
        read(Pass::Slashes, text.len());
        self.over(pass, each * components(text))
    }
}

/// How many components `text` splits into on `/`.
fn components(text: &str) -> usize {
    text.bytes().filter(|&byte| byte == b'/').count() + 1
}

/// The units of a byte of text outside ASCII, or of its form, that is read
/// and made character by character: NFKC-normalized or lower-cased. Near
/// those of its letters whose lower case depends on the letters around them
/// it takes the most time of the two.
const CHAR_BYTE: usize = 8;

/// The longest token whose answer a check keeps past the form it was cut
/// from ([`Answered`]), in bytes. A longer one is kept for its form.
const KEPT_TOKEN: usize = 256;

/// What a check keeps at most in [`Answered`], in bytes: each token's own and
/// [`KEPT_ENTRY`]. Past it nothing more is kept, and a token is read again.
/// A check under the first count keeps less: a token of `n` bytes adds at
/// least `4 * n + 48` units before it is kept as `n + KEPT_ENTRY` bytes, so
/// fewer than 2 bytes are kept for each unit, under 500,000 in all.
const KEPT_BYTES: usize = 4 << 20;

/// What one kept token takes beside its bytes, no less than it is: its
/// place in a node of the tree that may be half empty (twice 16 bytes, and
/// its share of the node), and its own allocation, rounded up.
const KEPT_ENTRY: usize = 96;

/// The tokens one check has read by rule 5 and found to reach no protected
/// directory (#822, P5b), so that none is read again for another form,
/// reading or word. The answer is read from the token and the paths as set,
/// and from nothing else. Made for each check, as its paths are: an answer
/// under others means nothing.
#[derive(Debug, Default)]
struct Answered {
    tokens: RefCell<BTreeSet<Box<str>>>,
    bytes: Cell<usize>,
}

impl Answered {
    /// Whether `token` was read and reaches nothing.
    fn holds(&self, token: &str) -> bool {
        self.tokens.borrow().contains(token)
    }

    /// Keeps `token`, read and found to reach nothing, unless it is long or
    /// the check keeps as much as it may.
    fn keep(&self, token: &str) {
        let bytes = self.bytes.get() + token.len() + KEPT_ENTRY;
        if token.len() <= KEPT_TOKEN && bytes <= KEPT_BYTES {
            self.tokens.borrow_mut().insert(token.into());
            self.bytes.set(bytes);
        }
    }
}

/// The units of a pass that reads `text` byte by byte when it is ASCII, and
/// character by character when it is not: to make its NFKC form ([`nfkc`])
/// or to lower-case it.
fn per_char(text: &str) -> usize {
    let each = if text.is_ascii() { 1 } else { CHAR_BYTE };
    each * text.len() + 16
}

/// Gives `take` each character of `text`'s NFKC form, and says whether it
/// ended. [`per_char`] has counted as many bytes as `text` has; a form that
/// is longer is counted in steps of `pass`, each before it is made.
fn nfkc(text: &str, pass: Pass, units: &Units<'_>, mut take: impl FnMut(char)) -> bool {
    const STEP: usize = 64;
    let mut counted = text.len();
    let mut made = 0;
    for c in text.nfkc() {
        let before = made;
        made += c.len_utf8();
        if made > counted {
            if units.over(pass, CHAR_BYTE * STEP) {
                return false;
            }
            counted += STEP;
        }
        read(pass, made.saturating_sub(before.max(text.len())));
        take(c);
    }
    true
}

// Every string of a call's arguments, which the model wrote, is read as a
// path (#297).
impl callgate_proto::UntrustedParser for ProtectedPaths {}

impl ProtectedPaths {
    /// `files` and `dirs` (absolute; give each both as configured and
    /// canonical), with relative strings read against `cwd`, which is also
    /// a working directory, and `~` as `home`.
    pub fn new(
        files: impl IntoIterator<Item = String>,
        dirs: impl IntoIterator<Item = String>,
        cwd: String,
        home: Option<String>,
    ) -> ProtectedPaths {
        let files: Vec<String> = files.into_iter().collect();
        let dirs: Vec<String> = dirs.into_iter().collect();
        let given = files.iter().chain(&dirs).cloned().collect();
        let skeletons = files
            .iter()
            .filter_map(|file| file.rsplit(['/', '\\']).next())
            .map(skeleton)
            .filter(|name| !name.is_empty())
            .collect();
        let cwd = normal(&cwd);
        let dirs: BTreeSet<String> = dirs.iter().map(|dir| normal(dir)).collect();
        let home = home.map(|home| normal(&home));
        let inside = |path: &str| dirs.iter().any(|dir| path == dir || under(path, dir));
        let dir_names = (!inside(&cwd) && !home.as_deref().is_some_and(inside)).then(|| {
            dirs.iter()
                .filter_map(|dir| dir.rsplit('/').next())
                .map(str::to_owned)
                .collect()
        });
        let bases_escape = [Some(cwd.as_str()), home.as_deref()]
            .into_iter()
            .flatten()
            .any(|base| base.contains('%'));
        let walk = Walk::new(&cwd, home.as_deref(), &dirs);
        let mut paths = ProtectedPaths {
            given,
            skeletons,
            dirs,
            work_dirs: BTreeSet::from([cwd.clone()]),
            links_from_any_form: false,
            work_dirs_mention_a_link: false,
            cwd,
            home,
            dir_names,
            bases_escape,
            walk,
        };
        paths.read_work_dirs();
        paths
    }

    /// What rule 4 asks of the working directories, read once for them all
    /// (#815), so no step of a check goes through them for it.
    fn read_work_dirs(&mut self) {
        self.links_from_any_form = self.work_dirs.iter().any(|dir| {
            dir.contains('%')
                || matches!(
                    dir.split('/').find(|part| !part.is_empty()),
                    Some("proc" | "dev")
                )
        });
        self.work_dirs_mention_a_link = self.work_dirs.iter().any(|dir| mentions_a_link(dir));
    }

    /// Whether `text` cannot resolve into a protected directory, by
    /// [`Self::dir_names`]: neither it nor what it decodes to holds a
    /// protected directory's last component. One decoding shows them all
    /// (#822, P1): rule 5 decodes in one place, [`url_lexical`], after the
    /// rounds of rule 1, and each segment on its own, since no escape spans a
    /// `/` and a `/` ends an unfinished character. Not, when the check stops
    /// here: the step after this one then stops too.
    fn names_no_dir(&self, text: &str, units: &Units<'_>) -> bool {
        let Some(names) = &self.dir_names else {
            return false;
        };
        let holds_one = |text: &str, pass: Pass| {
            names.iter().any(|name| {
                if units.over(pass, text.len() + 16) {
                    return true;
                }
                read(pass, text.len());
                text.contains(name.as_str())
            })
        };
        if holds_one(text, Pass::DirName) || units.over(Pass::Escape, 2 * text.len()) {
            return false;
        }
        read(Pass::Escape, text.len());
        if !self.may_decode(text) {
            return true;
        }
        if self.bases_escape {
            return false;
        }
        let decoded = percent_decoded(text, Pass::DirDecoded, units);
        !holds_one(&decoded, Pass::DecodedDirName)
    }

    /// Whether `text` holds a `%` that may make a path of it: one that
    /// decodes, or any where a base holds one ([`Self::bases_escape`]).
    fn may_decode(&self, text: &str) -> bool {
        if self.bases_escape {
            text.contains('%')
        } else {
            escapes(text).next().is_some()
        }
    }

    /// The same, with `dirs` also working directories callgate knows (such
    /// as the working directory's canonical form).
    pub fn working_in(mut self, dirs: impl IntoIterator<Item = String>) -> ProtectedPaths {
        self.work_dirs
            .extend(dirs.into_iter().map(|dir| normal(&dir)));
        self.read_work_dirs();
        self
    }

    /// Whether no path is protected.
    pub fn is_empty(&self) -> bool {
        self.skeletons.is_empty() && self.dirs.is_empty()
    }

    /// The protected files and directories as given, sorted.
    pub fn listed(&self) -> Vec<&str> {
        self.given.iter().map(String::as_str).collect()
    }

    /// The skeletons of the protected files' names (rule 3), sorted.
    pub fn name_skeletons(&self) -> Vec<&str> {
        self.skeletons.iter().map(String::as_str).collect()
    }

    /// The first string in `args`, a key or a value at any depth, that
    /// names a protected path, as it is written there.
    pub fn named_in<'a>(&self, args: &'a Value) -> Option<&'a str> {
        self.find_in(args, &Units::unbounded())
    }

    /// Whether a string in `args`, a key or a value at any depth, names a
    /// protected path, counting the work in `units`. `None` when the check
    /// stopped first: that is no answer.
    pub fn named_within(&self, args: &Value, units: &Units<'_>) -> Option<bool> {
        let named = self.find_in(args, units).is_some();
        (!units.stopped.get()).then_some(named)
    }

    /// [`named_in`](Self::named_in), counted in `units` over the whole of
    /// `args`. What it returns once the check stopped means nothing.
    fn find_in<'a>(&self, args: &'a Value, units: &Units<'_>) -> Option<&'a str> {
        if self.is_empty() {
            return None;
        }
        let answered = Answered::default();
        // Iterative, so arguments of any depth cannot exhaust the stack.
        let mut pending = vec![args];
        while let Some(value) = pending.pop() {
            match value {
                Value::String(text) if self.text_names(text, &answered, units) => {
                    return Some(text);
                }
                Value::Array(items) => {
                    if units.over(Pass::Items, 2 * items.len()) {
                        return None;
                    }
                    read(Pass::Items, items.len());
                    pending.extend(items);
                }
                Value::Object(map) => {
                    for (key, item) in map {
                        if units.over(Pass::Key, 2) {
                            return Some(key);
                        }
                        read(Pass::Key, 1);
                        if self.text_names(key, &answered, units) {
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

    /// Whether any reading of `text` (module docs) names a protected path:
    /// `text` read as one string, or a word of it read as a string of its
    /// own (rule 5, `words`).
    pub fn names(&self, text: &str) -> bool {
        self.text_names(text, &Answered::default(), &Units::unbounded())
    }

    /// [`names`](Self::names), counted in `units`.
    fn text_names(&self, text: &str, answered: &Answered, units: &Units<'_>) -> bool {
        if self.is_empty() || text.is_empty() {
            return false;
        }
        if units.over(Pass::Text, 2 * text.len() + 32) {
            return true;
        }
        read(Pass::Text, text.len());
        if self.names_as_one(text, answered, units) {
            return true;
        }
        let Some(marks) = self.word_marks() else {
            return words(text, units, |_| true).any(|word| self.word_names(word, answered, units));
        };
        // A simple word is read alone only if it holds a mark; in a text that
        // is not ASCII, also if its skeleton holds a protected file's name's
        // (#814, E3). In ASCII text the skeleton is made byte by byte, so a
        // word's is a part of the text's, which rule 3 has read.
        let ascii = text.is_ascii();
        if ascii
            && !text.contains(|c: char| c == '\\' || (c.is_control() && !c.is_whitespace()))
            && !self.may_decode(text)
        {
            // Every word is simple: those with a mark are the words around
            // each mark found in the text, none with whitespace.
            if units.over(Pass::Marks, marks.len() * (text.len() + 16)) {
                return true;
            }
            read(Pass::Marks, marks.len() * text.len());
            let lower = text.to_ascii_lowercase();
            let mut found: Vec<(usize, usize)> = marks
                .iter()
                .flat_map(|mark| {
                    lower
                        .match_indices(mark)
                        .map(|(at, mark)| (at, at + mark.len()))
                })
                .collect();
            if units.over(Pass::Found, 16 * found.len()) {
                return true;
            }
            read(Pass::Found, found.len());
            found.sort_unstable();
            let mut alone = BTreeSet::from([text]);
            let mut last_end = 0;
            for (start, end) in found {
                // A mark inside the last word read is in that word.
                if start < last_end {
                    continue;
                }
                let from = text[..start]
                    .rfind(char::is_whitespace)
                    .map_or(0, |at| at + 1);
                let to = text[end..]
                    .find(char::is_whitespace)
                    .map_or(text.len(), |at| end + at);
                last_end = to;
                let word = &text[from..to];
                if units.over(Pass::MarkedWord, word.len() + 32) {
                    return true;
                }
                read(Pass::MarkedWord, word.len());
                if alone.insert(word) && self.word_names(word, answered, units) {
                    return true;
                }
            }
            return false;
        }
        let holds_a_mark = |word: &str| {
            if units.over(Pass::WordMarks, marks.len() * (word.len() + 16)) {
                return true;
            }
            read(Pass::WordMarks, marks.len() * word.len());
            let lower = word.to_ascii_lowercase();
            marks.iter().any(|mark| lower.contains(mark))
        };
        words(text, units, |word| {
            !self.simple(word)
                || holds_a_mark(word)
                || (!ascii && self.contains_a_name(word, units))
        })
        .any(|word| self.word_names(word, answered, units))
    }

    /// Whether `word`, read as a string of its own, names a protected path.
    fn word_names(&self, word: &str, answered: &Answered, units: &Units<'_>) -> bool {
        count(Work::Word, word.len());
        self.names_as_one(word, answered, units)
    }

    /// Whether `word` is simple (#814, E3): ASCII, with no `\`, control
    /// character or `%` that may decode, so its only reading and form is
    /// itself, lower-cased for rule 5. A `%` that decodes to nothing, as in
    /// a format or a remainder, leaves it so (#822, P3), unless a base holds a
    /// `%`; that decides for the home only, since rule 4 then reads every word
    /// for the working directory.
    fn simple(&self, word: &str) -> bool {
        word.is_ascii()
            && !word.contains(|c: char| c == '\\' || c.is_control())
            && !self.may_decode(word)
    }

    /// What a simple word must hold, lower-cased, to be read alone (#814,
    /// E3): `proc/`, `dev/` or a protected directory's last component
    /// (leaving out those that are not ASCII or hold whitespace, which no
    /// simple word holds). `None` when every word is read: with the working
    /// directory or the home inside a protected directory, where rule 5
    /// reads every text; when rule 4 reads every form; or when a last
    /// component is empty.
    fn word_marks(&self) -> Option<Vec<&str>> {
        let names = self.dir_names.as_ref()?;
        if self.links_from_any_form || names.iter().any(String::is_empty) {
            return None;
        }
        Some(
            ["proc/", "dev/"]
                .into_iter()
                .chain(
                    names
                        .iter()
                        .map(String::as_str)
                        .filter(|name| name.is_ascii() && !name.contains(char::is_whitespace)),
                )
                .collect(),
        )
    }

    /// Whether any reading of `text`, read as one string, names a protected
    /// path (rules 1 to 6).
    fn names_as_one(&self, text: &str, answered: &Answered, units: &Units<'_>) -> bool {
        // Without these, `text` is its only reading.
        if !text.contains(['%', '\\', '\t', '\n', '\r']) {
            return self.reading_names(text, answered, units);
        }
        readings_within(text, units)
            .iter()
            .any(|reading| self.reading_names(reading, answered, units))
    }

    /// Whether one reading names a protected path (rules 3 to 6).
    fn reading_names(&self, reading: &str, answered: &Answered, units: &Units<'_>) -> bool {
        if units.over(Pass::Reading, 2 * reading.len() + 32) {
            return true;
        }
        read(Pass::Reading, reading.len());
        count(Work::Reading, reading.len());
        // A C reader stops at the first NUL (rule 6); without one, the cut
        // is the reading itself.
        let cut = reading.split('\0').next().unwrap_or("");
        let forms: &[&str] = if cut.len() == reading.len() {
            &[cut]
        } else {
            &[reading, cut]
        };
        forms.iter().any(|&form| {
            let removed = without_controls_cow(form, units);
            let folded = fold_cow(&removed, units);
            // Rule 4's copy with `\` read as `/` is rule 5's too (#822, P4).
            let slashed = slashed(&folded, units);
            self.links(&folded, slashed.as_deref(), units)
                || self.contains_a_name(form, units)
                || self.reaches_any_dir(
                    form,
                    &removed,
                    &folded,
                    slashed.as_deref(),
                    answered,
                    units,
                )
        })
    }

    /// Rule 3: the reading's skeleton holds a protected name's.
    fn contains_a_name(&self, reading: &str, units: &Units<'_>) -> bool {
        let skeleton = skeleton_within(reading, units);
        self.skeletons.iter().any(|name| {
            if units.over(Pass::Name, skeleton.len() + 16) {
                return true;
            }
            read(Pass::Name, skeleton.len());
            skeleton.contains(name.as_str())
        })
    }

    /// Rule 4: the folded reading holds a `/proc` or `/dev` link anywhere,
    /// as it is or with repeated `/` and `/./` collapsed (as the kernel
    /// reads them), or resolves to one as a path ([`Self::resolves_to_link`]).
    /// Each is also read with `\` as `/` (`slashed`, when it holds one), as a
    /// WHATWG URL reader reads a `file:` URL (`file:///proc\self\environ` is
    /// `/proc/self/environ`), and as rule 5 reads directories.
    fn links(&self, folded: &str, slashed: Option<&str>, units: &Units<'_>) -> bool {
        let every_form = self.links_from_any_form;
        std::iter::once(folded).chain(slashed).any(|text| {
            if units.over(Pass::Link, text.len() + 32) {
                return true;
            }
            read(Pass::Link, text.len());
            // Every link holds `proc/` or `dev/`; collapsing joins no
            // letters and keeps the `/` after them (#814, E1). It
            // changes only text with `//` or `/./`.
            let linked = holds_a_link_mark(text);
            // Unless it reads every form, `resolves_to_link` resolves
            // only a text that holds `proc/` or `dev/`, or decodes to one
            // that does: one look answers for it, and the text is
            // searched for its marks once (#814, #822).
            (linked
                && (units.over(Pass::HeldLink, text.len())
                    || {
                        read(Pass::HeldLink, text.len());
                        holds_link(text)
                    }
                    || ((text.contains("//") || text.contains("/./"))
                        && holds_link(&collapsed(text, units)))))
                || ((every_form || linked || decodes_to_a_link(text, units))
                    && self.resolves_to_link(text, units))
        })
    }

    /// Rule 4: `text` whole, or a token of it as quote-stripping, JSON and
    /// shell readers cut it, resolves lexically to a path that starts with
    /// a `/proc` or `/dev` link: `..` resolved (`"/dev/shm/../fd/1"`), a
    /// URL's path read as absolute, as a WHATWG reader reads it
    /// (`file:proc/self/environ`, `file:///dev/x/../fd/3`), and a relative
    /// path read from each working directory (`proc/self/environ` from `/`,
    /// but not `dev/fd/3` from `/p`). Only text that holds `proc` or `dev`,
    /// or is read from a working directory that does, can.
    fn resolves_to_link(&self, text: &str, units: &Units<'_>) -> bool {
        if units.over(Pass::LinkWords, 2 * text.len()) {
            return true;
        }
        read(Pass::LinkWords, text.len());
        if !self.work_dirs_mention_a_link && !mentions_a_link(text) {
            return false;
        }
        // Cut at every whitespace character and at rule 5's separators, but
        // not at `:`, so a URL keeps its scheme; and at quotes and brackets
        // only, as a reader that strips them cuts, keeping `=` or `,` inside
        // a path (`'/dev/=/../fd`).
        let separator = |c: char| c != ':' && DIR_SEPARATORS.contains(&c);
        // `form` under `base`, both read (#815): a base's bytes are part of
        // each path it makes.
        let from = |base: &str, form: &str| {
            let len = base.len() + form.len();
            if units.over(Pass::LinkBase, 2 * len + 32) {
                return true;
            }
            let path = [base, form].concat();
            count(Work::Path, path.len());
            read(Pass::LinkBase, path.len());
            starts_with_link(&lexical(&path, units))
                || starts_with_link(&lexical(&url_lexical(&path, units), units))
                || passes_a_link(&path, units)
        };
        let resolves = |form: &str| {
            let of_url = without_scheme(form).is_some_and(|rest| {
                let base = if rest.starts_with('/') { "" } else { "/" };
                from(base, rest)
            });
            of_url
                || if form.starts_with('/') {
                    from("", form)
                } else {
                    // A step that stops makes nothing, and the next stops too.
                    let below = if units.over(Pass::Below, form.len() + 1) {
                        String::new()
                    } else {
                        read(Pass::Below, form.len());
                        format!("/{form}")
                    };
                    self.work_dirs.iter().any(|dir| from(dir, &below))
                }
        };
        // From a working directory that starts at `proc` or `dev`, or holds a
        // `%`, any form may resolve to a link, the text whole too when nothing
        // is left of it (from `/proc/1/cwd` the empty path is `/proc/1/cwd`):
        // every form is read.
        if self.links_from_any_form {
            // The text is not read again as a token of itself (#814, E4).
            let mut distinct = BTreeSet::from([text]);
            let tokens = text
                .split(move |c: char| c.is_whitespace() || separator(c))
                .chain(text.split(separator))
                .chain(text.split(QUOTES))
                .filter(move |token| {
                    // A step that stops is handed on, and stops there.
                    if units.over(Pass::EveryToken, 2 * token.len() + 32) {
                        return true;
                    }
                    read(Pass::EveryToken, token.len());
                    !token.is_empty() && distinct.insert(*token)
                });
            return std::iter::once(text).chain(tokens).any(resolves);
        }
        // Otherwise only a form that holds `proc/` or `dev/`, or decodes to
        // one that does, can (#814, E1; #822, P2): the paths are split on `/`
        // alone, and their components kept, dropped or popped whole, each
        // decoded on its own, so a link's `proc` or `dev` is a component
        // written in the form, or decoded from one, with another after it.
        // None of the three cuts cuts at `/`, `%` or a letter, so each such
        // form is the text or the token around one of those or an escape in
        // each cut, found from it, once per cut.
        let mut marks: Vec<(usize, usize)> = ["proc/", "dev/"]
            .iter()
            .flat_map(|mark| {
                text.match_indices(mark)
                    .map(|(at, found)| (at, at + found.len()))
            })
            .chain(escapes(text).map(|at| (at, at + 1)))
            .collect();
        if marks.is_empty() {
            return false;
        }
        if units.over(Pass::LinkMarks, 16 * marks.len()) {
            return true;
        }
        read(Pass::LinkMarks, marks.len());
        marks.sort_unstable();
        if resolves(text) {
            return true;
        }
        let mut distinct = BTreeSet::from([text]);
        let cuts: [&dyn Fn(char) -> bool; 3] = [
            &|c: char| c.is_whitespace() || separator(c),
            &separator,
            &|c: char| QUOTES.contains(&c),
        ];
        for cut in cuts {
            // Each character is looked at once at most for the ends of this
            // cut's tokens.
            if units.over(Pass::LinkCut, text.len()) {
                return true;
            }
            read(Pass::LinkCut, text.len());
            let mut last_end = 0;
            for &(start, end) in &marks {
                // A mark inside the last token read is in that token.
                if start < last_end {
                    continue;
                }
                let from = text[..start]
                    .char_indices()
                    .rev()
                    .find(|&(_, c)| cut(c))
                    .map_or(0, |(at, c)| at + c.len_utf8());
                let to = text[end..].find(cut).map_or(text.len(), |at| end + at);
                last_end = to;
                let token = &text[from..to];
                if units.over(Pass::LinkToken, token.len() + 32) {
                    return true;
                }
                read(Pass::LinkToken, token.len());
                if !token.is_empty()
                    && distinct.insert(token)
                    && (holds_a_link_mark(token) || decodes_to_a_link(token, units))
                    && resolves(token)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Rule 5 over the forms of `form` readers may see: controls removed,
    /// or kept as the characters they are (removing them could make `.`
    /// `\x01` `.` a `..` no reader sees), so one at either end of the
    /// reading or of a token is taken off as a trimming reader takes it
    /// off, and one inside stays part of its component; NFKC-folded, or
    /// only lower-cased (NFKC makes fullwidth dots a `..`); and with `\`
    /// read as `/` (WHATWG URLs). `removed` is `form` without controls,
    /// `folded` that NFKC-folded, and `folded_slashed` that with `\` read as
    /// `/`, when it holds one, all as rule 4 had them.
    fn reaches_any_dir(
        &self,
        form: &str,
        removed: &str,
        folded: &str,
        folded_slashed: Option<&str>,
        answered: &Answered,
        units: &Units<'_>,
    ) -> bool {
        if self.dirs.is_empty() {
            return false;
        }
        // Each form once, and no copy of one a step leaves as it is.
        let mut seen: Vec<Cow<'_, str>> = Vec::new();
        let lowered_removed = lower_cow(removed, units);
        let lowered_kept = lower_cow(form, units);
        let folded_kept = fold_cow(form, units);
        for (at, case) in [
            Cow::Borrowed(folded),
            lowered_removed,
            folded_kept,
            lowered_kept,
        ]
        .into_iter()
        .enumerate()
        {
            // A case read already had its copy with `\` read as `/` read too
            // (#814, E4).
            if units.over(Pass::Case, case.len() + 32) {
                return true;
            }
            read(Pass::Case, case.len());
            if seen.contains(&case) {
                continue;
            }
            let slashed = if at == 0 {
                folded_slashed.map(Cow::Borrowed)
            } else {
                slashed(&case, units).map(Cow::Owned)
            };
            for variant in std::iter::once(case).chain(slashed) {
                if !seen.contains(&variant) {
                    if self.reaches_a_dir(&variant, answered, units) {
                        return true;
                    }
                    seen.push(variant);
                }
            }
        }
        false
    }

    /// Rule 5: the folded reading holds a protected directory's absolute
    /// path anywhere (in a URL, JSON or a shell string), or the reading or a
    /// token of it, read as each modelled reader reads it
    /// ([`Self::source_reaches_a_dir`]), resolves lexically to a protected
    /// directory or under one.
    fn reaches_a_dir(&self, folded: &str, answered: &Answered, units: &Units<'_>) -> bool {
        if self.dirs.is_empty() {
            return false;
        }
        // Where `names_no_dir` holds, `holds_a_dir` cannot: a protected
        // directory's whole path holds its last component, and `/` is
        // skipped (#814, E2).
        if self.names_no_dir(folded, units) {
            return false;
        }
        if self.holds_a_dir(folded, units) {
            return true;
        }
        if self.walk_reaches_a_dir(folded, units) {
            return true;
        }
        // The searches and the cuts below.
        if units.over(Pass::DirCuts, 8 * folded.len() + 64) {
            return true;
        }
        read(Pass::DirCuts, folded.len());
        // The reading whole and each token of it, as URL, quote-stripping,
        // JSON and shell readers cut it: at spaces (a control character
        // that is also a space stays in its token, to be trimmed at its
        // ends, as when it is no separator) and separators; at
        // separators only (a JSON string may start with a space a reader
        // keeps); both again but not at `:`, so a URL keeps its scheme; and
        // at quotes and brackets only, as rule 4 cuts, so `=`, `,`, `;`,
        // `|`, `:`, `?` and `#` stay inside a quoted path; and at each quote
        // mark alone, as a JSON or shell reader takes a string out, so
        // brackets and the other quote marks stay inside it. A cut that can
        // give nothing new is skipped: not at `:` when there is no `:`, at
        // quotes and brackets only when no other separator is there, at one
        // quote mark when no other quote or bracket is there.
        // One `char` at a time: a search for one `char` is a byte search.
        let holds_any = |chars: &[char]| chars.iter().any(|&c| folded.contains(c));
        let colon = folded.contains(':');
        let inner = holds_any(&[',', ';', '=', '|', ':', '?', '#']);
        let alone = |mark: char| {
            folded.contains(mark) && QUOTES.iter().any(|&c| c != mark && folded.contains(c))
        };
        let [double, single, back] = ['"', '\'', '`'].map(alone);
        let no_colon = |c: char| c != ':' && DIR_SEPARATORS.contains(&c);
        let space = |c: char| c.is_whitespace() && !c.is_control();
        let cuts: [(bool, &dyn Fn(char) -> bool); 8] = [
            (true, &|c| space(c) || DIR_SEPARATORS.contains(&c)),
            (true, &|c| DIR_SEPARATORS.contains(&c)),
            (colon, &|c| space(c) || no_colon(c)),
            (colon, &no_colon),
            (inner, &|c| QUOTES.contains(&c)),
            (double, &|c| c == '"'),
            (single, &|c| c == '\''),
            (back, &|c| c == '`'),
        ];
        if self.source_reaches_a_dir(folded, units) {
            return true;
        }
        // Each distinct source once: a long string of one repeated token
        // costs one check.
        let mut distinct = BTreeSet::from([folded]);
        let mut reaches = |token| {
            // A step that stops is handed on, and stops there.
            if units.over(Pass::DirToken, 2 * str::len(token) + 32) {
                return true;
            }
            read(Pass::DirToken, token.len());
            if token.is_empty() || !distinct.insert(token) {
                return false;
            }
            // One answered no for another form, reading or word is not read
            // again (#822, P5b).
            if units.over(Pass::Answered, 2 * token.len() + 16) {
                return true;
            }
            read(Pass::Answered, token.len());
            if answered.holds(token) {
                return false;
            }
            if self.source_reaches_a_dir(token, units) {
                return true;
            }
            answered.keep(token);
            false
        };
        let Some(marks) = self.dir_marks(folded, units) else {
            return cuts
                .iter()
                .filter(|(gives, _)| *gives)
                .any(|(_, cut)| folded.split(cut).any(&mut reaches));
        };
        // Only a token with a mark can (#822, P5a): any other holds no
        // protected directory's last component and decodes to itself. Each
        // is the run around a mark, found from it, once per cut.
        for (_, cut) in cuts.iter().filter(|(gives, _)| *gives) {
            // Each character is looked at once at most for the ends of this
            // cut's tokens, and each mark once for what the cut cuts at.
            let marked: usize = marks.iter().map(|(start, end)| end - start + 16).sum();
            if units.over(Pass::DirCut, folded.len() + marked) {
                return true;
            }
            read(Pass::DirCut, folded.len());
            let mut last_end = 0;
            for &(start, end) in &marks {
                // A mark inside the last token read is in that token, and a
                // name the cut cuts is in no token of it.
                if start < last_end || folded[start..end].contains(cut) {
                    continue;
                }
                let from = folded[..start]
                    .char_indices()
                    .rev()
                    .find(|&(_, c)| cut(c))
                    .map_or(0, |(at, c)| at + c.len_utf8());
                let to = folded[end..].find(cut).map_or(folded.len(), |at| end + at);
                last_end = to;
                if reaches(&folded[from..to]) {
                    return true;
                }
            }
        }
        false
    }

    /// What a token of `form` holds if it can reach a protected directory
    /// (#822, P5a), each from where to where, in order: a protected
    /// directory's last component, and a `%` that may decode
    /// ([`Self::may_decode`]). `None` where every token is read: no such
    /// name is known, or one is empty.
    fn dir_marks(&self, form: &str, units: &Units<'_>) -> Option<Vec<(usize, usize)>> {
        let names = self.dir_names.as_ref()?;
        if names.iter().any(String::is_empty) {
            return None;
        }
        // A step that stops finds none, and the next stops too.
        if units.over(Pass::DirMarks, (names.len() + 1) * (form.len() + 16)) {
            return Some(Vec::new());
        }
        read(Pass::DirMarks, (names.len() + 1) * form.len());
        let mut marks: Vec<(usize, usize)> = names
            .iter()
            .flat_map(|name| form.match_indices(name.as_str()))
            .map(|(at, name)| (at, at + name.len()))
            .collect();
        if self.bases_escape {
            marks.extend(form.match_indices('%').map(|(at, _)| (at, at + 1)));
        } else {
            marks.extend(escapes(form).map(|at| (at, at + 1)));
        }
        if units.over(Pass::DirMarksFound, 16 * marks.len()) {
            return Some(Vec::new());
        }
        read(Pass::DirMarksFound, marks.len());
        marks.sort_unstable();
        Some(marks)
    }

    /// Rule 5: the folded reading holds a protected directory's absolute
    /// path anywhere, at its end or before a character that ends a path in
    /// a URL, JSON or a shell string.
    fn holds_a_dir(&self, folded: &str, units: &Units<'_>) -> bool {
        self.dirs.iter().any(|dir| {
            if dir == "/" {
                return false;
            }
            if units.over(Pass::DirPath, folded.len() + 16) {
                return true;
            }
            read(Pass::DirPath, folded.len());
            folded.match_indices(dir.as_str()).any(|(at, _)| {
                matches!(
                    folded[at + dir.len()..].chars().next(),
                    None | Some('/' | '"' | '\'' | '`' | '#' | '?' | ' ' | ',' | ';' | ']' | '}')
                )
            })
        })
    }

    /// Rule 5's walk: `form` split on `/` alone and resolved one step at a
    /// time as one path, refused when at a step its last components are a
    /// protected directory's as one of three readers reads them: an
    /// absolute path from any `/`; a path from the working directory that
    /// starts at the string's start, or inside a component right after a
    /// character a path may start after ([`a_path_starts_after`]); and a
    /// path from the home after a `~` that stands alone at such a start.
    /// Each component keeps the depths at which it is some reader's first
    /// own component; a `..` hands the depths of what it takes off to what
    /// takes its place, and lowers by one those of the readers that wait for
    /// their next component, which take a component off the working
    /// directory or the home instead. Inside a protected directory, a
    /// reader that stands at or under it at a step is refused. A match is
    /// made at a step, so text after the path cannot undo it. Each component
    /// is pushed and popped once, with its name kept by where it ends; a
    /// push copies no set of depths, and a `..` merges the smaller set into
    /// the larger, a key moving past others only as far as components were
    /// written for them. So the work is linear, as rule 7 says, and nothing
    /// is refused for its size.
    fn walk_reaches_a_dir(&self, form: &str, units: &Units<'_>) -> bool {
        if units.over(Pass::Walk, 2 * form.len() + 32)
            || units.over_components(Pass::WalkParts, form, 16)
        {
            return true;
        }
        count(Work::Walk, form.len());
        read(Pass::Walk, form.len());
        read_components(Pass::WalkParts, form);
        let walk = &self.walk;
        let k = walk.cwd;
        let mut stack = Stack::new(form);
        // A relative string's reader of the working directory waits for its
        // first component.
        if !form.starts_with('/') {
            stack.waits_from_cwd(k + 1);
        }
        let mut at = 0;
        for (index, part) in form.split('/').enumerate() {
            let part_at = at;
            at += part.len() + 1;
            // An absolute reader starts at each `/`.
            if index > 0 {
                stack.one = true;
            }
            match part {
                "" => {}
                "." => {
                    if walk.inside(&stack) {
                        return true;
                    }
                }
                ".." => {
                    stack.pop(k);
                    if walk.inside(&stack) {
                        return true;
                    }
                }
                name => {
                    let starts = Starts::of(name, index == 0, walk.home);
                    // With the home inside a protected directory, the home
                    // itself is protected.
                    if starts.home_itself && walk.home_inside.is_some() {
                        return true;
                    }
                    stack.push(part_at, part_at + part.len(), starts.tail);
                    let inside = walk.inside_at(&stack, stack.steps.len() - 1);
                    if starts.dot_dot {
                        stack.waits_from_cwd(k.max(1));
                    }
                    if starts.dot {
                        stack.waits_from_cwd(k + 1);
                    }
                    if let (true, Some(h)) = (starts.home, walk.home) {
                        stack.waits_from_home(h + 1);
                    }
                    if inside || walk.inside(&stack) || self.walk_matches(&stack, name, units) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Whether the last components of `stack` are a protected directory's
    /// for a reader of the working directory or of the home (rule 5's walk).
    /// `top` is the name of the component on top, just pushed: a match ends
    /// with it, so one that neither begins like a protected directory's
    /// last component nor has a start inside it ends none.
    fn walk_matches(&self, stack: &Stack<'_>, top: &str, units: &Units<'_>) -> bool {
        let walk = &self.walk;
        let tail = stack.steps.last().is_some_and(|step| step.tail);
        if !tail
            && !top
                .bytes()
                .next()
                .is_some_and(|byte| walk.last_begins[usize::from(byte)])
        {
            return false;
        }
        walk.dirs.iter().any(|dir| {
            // Its components are each held against the walk's at most once
            // for each that the base shares.
            if units.over(Pass::WalkDir, top.len() + 16 * (dir.parts.len() + 1)) {
                return true;
            }
            read(Pass::WalkDir, top.len());
            dir.matched(stack, top, dir.from_cwd, Stack::cwd_has, Some(walk.cwd + 1))
                || dir
                    .from_home
                    .is_some_and(|shared| dir.matched(stack, top, shared, Stack::home_has, None))
        })
    }

    /// Rule 5 for one source, the reading or a token of it, read as each
    /// modelled reader reads it: as it is; with what a trimming reader
    /// drops at either end taken off ([`trimmed_off`]); and that without
    /// the quotes around it. Each is read whole and up to its first `?` or
    /// `#`, as a URL reader stops there; and, with what a trimming reader
    /// drops at its start taken off, as a URL: its scheme and host removed,
    /// its rest as it is and as an absolute path (WHATWG reads
    /// `file:p/state` as `/p/state`), whole and up to its first `?` or `#`.
    fn source_reaches_a_dir(&self, source: &str, units: &Units<'_>) -> bool {
        if units.over(Pass::Source, 4 * source.len() + 32) {
            return true;
        }
        count(Work::Source, source.len());
        read(Pass::Source, source.len());
        if self.names_no_dir(source, units) {
            return false;
        }
        let trimmed = source.trim_matches(trimmed_off);
        let unquoted = trimmed.trim_matches(['"', '\'', '`']);
        let quoted = unquoted.len() != trimmed.len();
        // As it is and trimmed both ways ([`Self::resolves`]), and without
        // its quotes.
        self.resolves(source, units)
            || (quoted && self.resolves(unquoted, units))
            || [source, trimmed, unquoted].into_iter().any(|form| {
                let cut = up_to_query(form);
                cut.len() != form.len() && self.resolves(cut, units)
            })
            // `source` and `trimmed` start the same once trimmed.
            || self.rest_reaches_a_dir(source, units)
            || (quoted && self.rest_reaches_a_dir(unquoted, units))
    }

    /// Rule 5 for a URL: `form` without what a trimming reader drops at
    /// its start, its scheme and host removed, or with no scheme its
    /// leading `//host` (a URL reader reads it against a base URL), its
    /// rest read as it is and as an absolute path, whole and up to its
    /// first `?` or `#`. Only text with a `:` has a scheme.
    fn rest_reaches_a_dir(&self, form: &str, units: &Units<'_>) -> bool {
        let start = form.trim_start_matches(trimmed_off);
        if !start.contains(':') && !start.starts_with("//") {
            return false;
        }
        let rest =
            without_scheme(start).or_else(|| start.starts_with("//").then(|| without_host(start)));
        rest.is_some_and(|rest| {
            let cut = up_to_query(rest);
            let rests: &[&str] = if cut.len() == rest.len() {
                &[rest]
            } else {
                &[rest, cut]
            };
            rests.iter().any(|rest| {
                self.resolves(rest, units)
                    || (!rest.starts_with('/') && self.resolves(&format!("/{rest}"), units))
            })
        })
    }

    /// Whether `form`, as it is, with what a trimming reader drops at
    /// either end taken off, or with only what a WHATWG URL reader drops
    /// there taken off (C0 controls and U+0020), resolves to a protected
    /// directory or under one ([`Self::resolves_as_written`]).
    fn resolves(&self, form: &str, units: &Units<'_>) -> bool {
        if self.names_no_dir(form, units) {
            return false;
        }
        if units.over(Pass::SourceForm, 2 * form.len() + 16) {
            return true;
        }
        read(Pass::SourceForm, form.len());
        let trimmed = form.trim_matches(trimmed_off);
        let url_trimmed = form.trim_matches(|c: char| c <= ' ');
        self.resolves_as_written(form, units)
            || (trimmed.len() != form.len() && self.resolves_as_written(trimmed, units))
            || (url_trimmed.len() != form.len()
                && url_trimmed.len() != trimmed.len()
                && self.resolves_as_written(url_trimmed, units))
    }

    /// Whether `form`, from each place it may start ([`Self::starts`]),
    /// resolves lexically to a protected directory or under one: as the
    /// kernel resolves it, and as a URL reader does before it decodes. The
    /// two differ only for text with a `%`, or with `..` after an empty
    /// segment, so the second is read only then.
    fn resolves_as_written(&self, form: &str, units: &Units<'_>) -> bool {
        let inside = |path: &str| {
            self.dirs.iter().any(|dir| {
                let held = path.len().min(dir.len());
                if units.over(Pass::Under, held + 8) {
                    return true;
                }
                read(Pass::Under, held);
                path == dir || under(path, dir)
            })
        };
        self.starts(form).into_iter().flatten().any(|(base, rest)| {
            // Both are read, the base once for each form (#815).
            let len = base.len() + rest.len();
            if units.over(Pass::DirBase, 2 * len + 32) {
                return true;
            }
            let start = if rest.starts_with('/') || rest.is_empty() {
                [base, rest].concat()
            } else {
                [base, "/", rest].concat()
            };
            read(Pass::DirBase, len);
            inside(&lexical(&start, units))
                || ((start.contains('%') || (start.contains("//") && start.contains("..")))
                    && inside(&lexical(&url_lexical(&start, units), units)))
        })
    }

    /// Where `form` may start, as a base and what is read under it: absolute
    /// as it is; under the working directory; and with a leading `~` as the
    /// home too.
    fn starts<'a>(&'a self, form: &'a str) -> [Option<(&'a str, &'a str)>; 2] {
        let plain = if form.starts_with('/') {
            ("", form)
        } else {
            (self.cwd.as_str(), form)
        };
        let home = self.home.as_deref().and_then(|home| {
            let rest = form.strip_prefix('~')?;
            (rest.is_empty() || rest.starts_with('/')).then_some((home, rest))
        });
        [Some(plain), home]
    }
}

/// A step of the check that reads text, one for each place that adds
/// [`Units`] before its work. In test builds each also records what it read,
/// apart from the units, so a row holds that no step goes uncounted, and none
/// behind another that counts more than it reads (#815).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// A string or key as it is given.
    Text,
    /// The values of an array.
    Items,
    /// A key's entry in an object.
    Key,
    /// A word cut out of a string.
    Word,
    /// A string searched for each mark a word is read alone for.
    Marks,
    /// The marks found in a string, put in order.
    Found,
    /// The word around a mark.
    MarkedWord,
    /// A word searched for each mark.
    WordMarks,
    /// A reading made without tab, CR and LF (rule 1).
    Dropped,
    /// A percent-decoding (rule 1, and rule 5's URLs).
    Percent,
    /// A JSON-unescaping (rule 1).
    Json,
    /// A reading, cut at its first NUL.
    Reading,
    /// A form made without control characters.
    Controls,
    /// A form NFKC-normalized and lower-cased.
    Fold,
    /// What NFKC makes of it beyond its own length.
    FoldMade,
    /// The normalized form lower-cased.
    FoldLower,
    /// A form only lower-cased.
    Lower,
    /// A form with `\` read as `/`.
    Slashed,
    /// A form with repeated `/` and `/./` collapsed.
    Collapsed,
    /// A form held against those read before it.
    Case,
    /// A skeleton made (rule 2).
    Skeleton,
    /// What NFKC makes of it beyond the text's length.
    SkeletonMade,
    /// A skeleton searched for one protected file's name (rule 3).
    Name,
    /// A form searched for `proc/` and `dev/` (rule 4).
    Link,
    /// A form or a token decoded, to be searched for `proc/` and `dev/` (rule 4).
    LinkDecoded,
    /// What it decodes to searched for them (rule 4).
    DecodedLink,
    /// A form searched for a whole link (rule 4).
    HeldLink,
    /// A form searched for `proc` and `dev` (rule 4).
    LinkWords,
    /// The marks found in a form, put in order (rule 4).
    LinkMarks,
    /// A form read for the ends of one cut's tokens (rule 4).
    LinkCut,
    /// A token around a mark (rule 4).
    LinkToken,
    /// A token of a form of which every one is read (rule 4).
    EveryToken,
    /// A relative form put after a `/` (rule 4).
    Below,
    /// A path made of a base and a token, once for each base (rule 4).
    LinkBase,
    /// A path's components walked to a link (rule 4).
    LinkPath,
    /// A path or a form searched for its `/`s.
    Slashes,
    /// A path's components resolved.
    Lexical,
    /// A path read as a URL's.
    Url,
    /// A URL's segments resolved.
    UrlParts,
    /// A text searched for one protected directory's last component (rule 5).
    DirName,
    /// A text searched for a `%` (rule 5).
    Escape,
    /// A text decoded, to be searched for those names (rule 5).
    DirDecoded,
    /// What it decodes to searched for one of them (rule 5).
    DecodedDirName,
    /// A form searched for one protected directory's path (rule 5).
    DirPath,
    /// A form walked (rule 5).
    Walk,
    /// The components of a form walked (rule 5).
    WalkParts,
    /// A place of the walk held against one protected directory (rule 5).
    WalkDir,
    /// A form searched and cut for its tokens (rule 5).
    DirCuts,
    /// A form searched for the marks a token is read for (rule 5).
    DirMarks,
    /// Those marks, put in order (rule 5).
    DirMarksFound,
    /// A form read for the ends of one cut's tokens (rule 5).
    DirCut,
    /// A token of a form (rule 5).
    DirToken,
    /// A token looked up among those answered before (rule 5).
    Answered,
    /// A source read as each reader reads it (rule 5).
    Source,
    /// One form of a source (rule 5).
    SourceForm,
    /// A path made of a base and a source, once for each base (rule 5).
    DirBase,
    /// A path held against one protected directory (rule 5).
    Under,
}

/// How many [`Pass`]es there are.
#[cfg(test)]
const PASSES: usize = Pass::Under as usize + 1;

#[cfg(test)]
thread_local! {
    /// The bytes read by each [`Pass`] on this thread, recorded where they
    /// are read.
    static READ: Cell<[u64; PASSES]> = const { Cell::new([0; PASSES]) };
    /// The units each [`Pass`] added on this thread.
    static ADDED: Cell<[u64; PASSES]> = const { Cell::new([0; PASSES]) };
}

/// Records `bytes` read by `pass`, in test builds; nothing otherwise.
#[inline]
fn read(pass: Pass, bytes: usize) {
    #[cfg(test)]
    READ.with(|read| {
        let mut by_pass = read.get();
        by_pass[pass as usize] += bytes as u64;
        read.set(by_pass);
    });
    #[cfg(not(test))]
    let _ = (pass, bytes);
}

/// Records the components of `text`, read by `pass`, in test builds.
#[inline]
fn read_components(pass: Pass, text: &str) {
    #[cfg(test)]
    read(pass, components(text));
    #[cfg(not(test))]
    let _ = (pass, text);
}

/// What the check reads, by step, counted in bytes in test builds (#814,
/// criterion 4): a row holds the check's work to the size of its text with
/// no clock.
#[derive(Debug, Clone, Copy)]
enum Work {
    /// A reading, read by rules 3 to 6.
    Reading,
    /// A path rule 4 resolves.
    Path,
    /// A source, the reading or a token of it, rule 5 reads.
    Source,
    /// A form rule 5's walk reads.
    Walk,
    /// A word read as a string of its own.
    Word,
}

#[cfg(test)]
thread_local! {
    /// The bytes read by each [`Work`] on this thread.
    static WORK: std::cell::Cell<[usize; 5]> = const { std::cell::Cell::new([0; 5]) };
}

/// Counts `bytes` read by `step`, in test builds; nothing otherwise.
#[inline]
fn count(step: Work, bytes: usize) {
    #[cfg(test)]
    WORK.with(|work| {
        let mut counts = work.get();
        counts[step as usize] += bytes;
        work.set(counts);
    });
    #[cfg(not(test))]
    let _ = (step, bytes);
}

/// The words of `text` (rule 5) that `keep` keeps, each distinct one once
/// and none the whole of `text`: what lies between two delimiters, or between a delimiter and
/// an end, in `text` as it is given, before any reading decodes it. Both
/// kinds of word: with every Unicode whitespace character a delimiter
/// (`char::is_whitespace`), and with only the six [`ASCII_WHITESPACE`]
/// (C's `isspace`), so U+00A0, U+0085 and the other Unicode spaces stay
/// inside a word of the second kind. Without
/// whitespace, `text` is its only word; without whitespace outside the
/// six, the second kind gives the words of the first. Each is counted in
/// `units`.
fn words<'a>(
    text: &'a str,
    units: &Units<'_>,
    keep: impl Fn(&str) -> bool,
) -> impl Iterator<Item = &'a str> {
    let delimited = text.contains(char::is_whitespace);
    let unicode =
        delimited && text.contains(|c: char| c.is_whitespace() && !ASCII_WHITESPACE.contains(&c));
    let mut seen = BTreeSet::from([text]);
    delimited
        .then(|| text.split(char::is_whitespace))
        .into_iter()
        .flatten()
        .chain(
            unicode
                .then(|| text.split(ASCII_WHITESPACE))
                .into_iter()
                .flatten(),
        )
        .filter(move |word| {
            if word.is_empty() {
                return false;
            }
            // A step that stops is handed on, and stops there.
            if units.over(Pass::Word, 4 * word.len() + 32) {
                return true;
            }
            read(Pass::Word, word.len());
            keep(word) && seen.insert(*word)
        })
}

/// `text` and its decoded forms (rule 1): lossy percent-decoding and
/// lexical JSON-unescaping, up to [`DECODE_ROUNDS`] rounds each, each
/// applied to every reading so far, at most [`MAX_READINGS`] in all.
pub fn readings(text: &str) -> Vec<String> {
    readings_within(text, &Units::unbounded())
}

/// [`readings`], counted in `units`.
fn readings_within(text: &str, units: &Units<'_>) -> Vec<String> {
    // (reading, percent rounds used, JSON rounds used). URL readers drop
    // tab, CR and LF before they decode, so that is a start too.
    let mut out: Vec<(String, usize, usize)> = vec![(text.to_owned(), 0, 0)];
    // Only text with tab, CR or LF has a reading without them (#814, E4).
    if text.contains(['\t', '\n', '\r']) {
        if units.over(Pass::Dropped, text.len() + 16) {
            return Vec::new();
        }
        read(Pass::Dropped, text.len());
        let dropped: String = text
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        out.push((dropped, 0, 0));
    }
    let mut at = 0;
    while at < out.len() && out.len() < MAX_READINGS {
        // Both decodings are made from the reading before either is kept,
        // with no copy of the reading (#814, E4).
        let (reading, percent, json) = &out[at];
        let (percent, json) = (*percent, *json);
        let decoded = [
            (percent < DECODE_ROUNDS && reading.contains('%')).then(|| {
                (
                    percent_decoded(reading, Pass::Percent, units),
                    percent + 1,
                    json,
                )
            }),
            (json < DECODE_ROUNDS && reading.contains('\\'))
                .then(|| (json_unescaped(reading, units), percent, json + 1)),
        ];
        at += 1;
        for (next, percent, json) in decoded.into_iter().flatten() {
            if out.len() < MAX_READINGS && !out.iter().any(|(seen, _, _)| *seen == next) {
                out.push((next, percent, json));
            }
        }
    }
    out.into_iter().map(|(reading, _, _)| reading).collect()
}

/// The skeleton of `text` (rule 2): NFKC, lower-cased, only `[a-z0-9]`.
pub fn skeleton(text: &str) -> String {
    skeleton_within(text, &Units::unbounded())
}

/// [`skeleton`], counted in `units`.
fn skeleton_within(text: &str, units: &Units<'_>) -> String {
    if units.over(Pass::Skeleton, per_char(text)) {
        return String::new();
    }
    read(Pass::Skeleton, text.len());
    // NFKC leaves ASCII as it is.
    if text.is_ascii() {
        // Byte by byte, with no character encoded (#814, E4). ASCII bytes
        // are always UTF-8; were they not, the way below, right for any
        // text, would make the skeleton, never an empty one.
        let bytes: Vec<u8> = text
            .bytes()
            .filter(u8::is_ascii_alphanumeric)
            .map(|byte| byte.to_ascii_lowercase())
            .collect();
        if let Ok(ascii) = String::from_utf8(bytes) {
            return ascii;
        }
    }
    let mut skeleton = String::new();
    let ended = nfkc(text, Pass::SkeletonMade, units, |c| {
        skeleton.extend(c.to_lowercase().filter(char::is_ascii_alphanumeric));
    });
    if ended { skeleton } else { String::new() }
}

/// `path`, one the host gave, as the check holds paths: folded and lexical.
fn normal(path: &str) -> String {
    let units = Units::unbounded();
    lexical(&fold(path, &units), &units)
}

/// Whether `text` holds `proc` or `dev`, without which it names no link
/// (rule 4).
fn mentions_a_link(text: &str) -> bool {
    text.contains("proc") || text.contains("dev")
}

/// `text` with `\` read as `/`, when it holds one.
fn slashed(text: &str, units: &Units<'_>) -> Option<String> {
    if units.over(Pass::Slashed, text.len() + 16) {
        return None;
    }
    read(Pass::Slashed, text.len());
    text.contains('\\').then(|| text.replace('\\', "/"))
}

/// `text` NFKC-normalized and lower-cased.
fn fold(text: &str, units: &Units<'_>) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let mut folded = String::with_capacity(text.len());
    if nfkc(text, Pass::FoldMade, units, |c| folded.push(c)) {
        if units.over(Pass::FoldLower, per_char(&folded)) {
            return String::new();
        }
        read(Pass::FoldLower, folded.len());
        folded.to_lowercase()
    } else {
        String::new()
    }
}

/// [`without_controls`], with no copy when `text` holds none.
fn without_controls_cow<'a>(text: &'a str, units: &Units<'_>) -> Cow<'a, str> {
    if units.over(Pass::Controls, text.len() + 16) {
        return Cow::Borrowed(text);
    }
    read(Pass::Controls, text.len());
    if text.contains(|c: char| c.is_control() || c == '\u{feff}') {
        Cow::Owned(without_controls(text))
    } else {
        Cow::Borrowed(text)
    }
}

/// [`fold`], with no copy when it leaves `text` as it is (ASCII with no
/// capital letter).
fn fold_cow<'a>(text: &'a str, units: &Units<'_>) -> Cow<'a, str> {
    if units.over(Pass::Fold, per_char(text)) {
        return Cow::Borrowed(text);
    }
    read(Pass::Fold, text.len());
    if text.is_ascii() && !text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(fold(text, units))
    }
}

/// `text` lower-cased, with no copy when that leaves it as it is (ASCII
/// with no capital letter).
fn lower_cow<'a>(text: &'a str, units: &Units<'_>) -> Cow<'a, str> {
    if units.over(Pass::Lower, per_char(text)) {
        return Cow::Borrowed(text);
    }
    read(Pass::Lower, text.len());
    if text.is_ascii() && !text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.to_lowercase())
    }
}

/// `text` without control characters (C0, C1, DEL) or U+FEFF, which
/// readers drop or trim.
fn without_controls(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() && *c != '\u{feff}')
        .collect()
}

/// Whether `text` holds a `/proc` or `/dev` link anywhere (rule 4).
fn holds_link(text: &str) -> bool {
    LINKS.iter().any(|link| text.contains(link))
}

/// Whether `text` holds `proc/` or `dev/`, without which it is no link as it
/// is written (#814, E1).
fn holds_a_link_mark(text: &str) -> bool {
    text.contains("proc/") || text.contains("dev/")
}

/// Whether `text` holds an escape and decodes to a text that holds `proc/` or
/// `dev/`, without which it decodes to no link (#822, P2). Also when the
/// check stops here: the step after this one then stops too.
fn decodes_to_a_link(text: &str, units: &Units<'_>) -> bool {
    if escapes(text).next().is_none() {
        return false;
    }
    let decoded = percent_decoded(text, Pass::LinkDecoded, units);
    if units.over(Pass::DecodedLink, 2 * decoded.len() + 16) {
        return true;
    }
    read(Pass::DecodedLink, decoded.len());
    holds_a_link_mark(&decoded)
}

/// Whether the absolute path `path`, normalized lexically one step at a
/// time, starts with a `/proc` or `/dev` link at some step (rule 4). It is
/// split on `/`, with empty and `.` components dropped and each `..`
/// taking off the component before it; a step at which a component
/// follows `proc` at the root, or `fd`, `std…`, `tcp` or `udp` follows
/// `dev` there, reaches one. The kernel follows such a link as soon as it
/// reaches it, so a later `..` does not undo it: `/dev/x/../fd/..` passes
/// `/dev/fd` on its way to `/dev`. Each step checks only the component it
/// adds, so the walk is linear.
fn passes_a_link(path: &str, units: &Units<'_>) -> bool {
    if units.over_components(Pass::LinkPath, path, 8) {
        return true;
    }
    read_components(Pass::LinkPath, path);
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name => {
                let linked = match parts.as_slice() {
                    ["proc"] => true,
                    ["dev"] => ["fd", "std", "tcp", "udp"]
                        .iter()
                        .any(|link| name.starts_with(link)),
                    _ => false,
                };
                if linked {
                    return true;
                }
                parts.push(name);
            }
        }
    }
    false
}

/// Whether the absolute path `path` starts with a `/proc` or `/dev` link
/// (rule 4).
fn starts_with_link(path: &str) -> bool {
    LINKS.iter().any(|link| path.starts_with(link))
}

/// `text` with each run of `/` one `/`, and each `/./` one `/`.
fn collapsed(text: &str, units: &Units<'_>) -> String {
    if units.over(Pass::Collapsed, 2 * text.len() + 16) {
        return String::new();
    }
    read(Pass::Collapsed, text.len());
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c == '/' && out.ends_with('/') {
            continue;
        }
        out.push(c);
        if out.ends_with("/./") {
            out.truncate(out.len() - 2);
        }
    }
    out
}

/// `text` up to its first `?` or `#`, as a URL reader reads its path.
fn up_to_query(text: &str) -> &str {
    // Two searches for one `char` each: each is a byte search.
    match (text.find('?'), text.find('#')) {
        (Some(a), Some(b)) => &text[..a.min(b)],
        (Some(at), None) | (None, Some(at)) => &text[..at],
        (None, None) => text,
    }
}

/// What a trimming reader drops at either end of a string (rule 5): Unicode
/// spaces (JavaScript's `trim()`, Python's `strip()`), controls (a WHATWG URL
/// reader drops C0 controls and spaces) and U+FEFF.
fn trimmed_off(c: char) -> bool {
    c.is_whitespace() || c.is_control() || c == '\u{feff}'
}

/// `text` without a leading URL scheme (`file:`, `e:`) and, after it, a
/// `//host` authority (`//localhost`, or empty).
fn without_scheme(text: &str) -> Option<&str> {
    let colon = text.find(':')?;
    let scheme = &text[..colon];
    let mut letters = scheme.chars();
    let first = letters.next()?;
    if !first.is_ascii_alphabetic()
        || !letters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    Some(without_host(&text[colon + 1..]))
}

/// `rest` without a leading `//host` authority (`//localhost`, or empty).
fn without_host(rest: &str) -> &str {
    match rest.strip_prefix("//") {
        Some(authority) => authority.find('/').map_or("", |at| &authority[at..]),
        None => rest,
    }
}

/// Whether `path` lies under the directory `dir` (both absolute, normal).
fn under(path: &str, dir: &str) -> bool {
    dir == "/"
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a name goes on after `c` (rule 5's walk): a letter, a digit, a
/// combining mark (a mark is part of a letter in many scripts), one of the
/// joiners U+200C and U+200D (Persian and Bengali write them inside words),
/// or one of `.`, `-`, `_`, `~`, `@` and `\`. Any other character ends a
/// name, so `/p/state-old` and `/p/state@x` are siblings of `/p/state`, and
/// `/p/state+x` and `“state”` hold it.
fn name_goes_on(c: char) -> bool {
    c.is_alphanumeric()
        || is_combining_mark(c)
        || matches!(
            c,
            '\u{200c}' | '\u{200d}' | '.' | '-' | '_' | '~' | '@' | '\\'
        )
}

/// Whether a path may start right after `c` inside a component (rule 5's
/// walk): after any character a name does not go on after, and after `@`,
/// as a common client reads `@state` as the file `state`. `\` is read as a
/// separator in the form that has `/` in its place, and starts nothing.
fn a_path_starts_after(c: char) -> bool {
    c == '@' || !name_goes_on(c)
}

/// Whether the component `name` holds the protected component `last` as a
/// path's last: it starts with it, and the name does not go on after it.
fn ends_as(name: &str, last: &str) -> bool {
    name.strip_prefix(last)
        .is_some_and(|rest| rest.chars().next().is_none_or(|c| !name_goes_on(c)))
}

/// Whether the component `name` ends in the protected component `first`
/// right after a character a path may start after.
fn tail_is(name: &str, first: &str) -> bool {
    name.strip_suffix(first)
        .is_some_and(|before| before.chars().next_back().is_some_and(a_path_starts_after))
}

/// Whether the component `name` holds the protected component `only` right
/// after a character a path may start after, with nothing after it that a
/// name goes on with. Every start is tried, so an occurrence that overlaps
/// another is not missed.
fn tail_holds(name: &str, only: &str) -> bool {
    name.char_indices().any(|(at, c)| {
        a_path_starts_after(c)
            && name[at + c.len_utf8()..]
                .strip_prefix(only)
                .is_some_and(|rest| rest.chars().next().is_none_or(|c| !name_goes_on(c)))
    })
}

/// What rule 5's walk reads of the working directory, the home and the
/// protected directories, split once in [`ProtectedPaths::new`].
#[derive(Debug, Clone, Default)]
struct Walk {
    /// The working directory's number of components.
    cwd: usize,
    /// The home's, when there is one.
    home: Option<usize>,
    /// Each protected directory, split.
    dirs: Vec<WalkDir>,
    /// The fewest components of a protected directory that the working
    /// directory is or lies under, if any: a reader of the working directory
    /// at a depth past that at a step stands at or under it.
    cwd_inside: Option<usize>,
    /// The same for the home.
    home_inside: Option<usize>,
    /// The first bytes of the protected directories' last components.
    last_begins: Vec<bool>,
}

/// One protected directory as rule 5's walk reads it.
#[derive(Debug, Clone)]
struct WalkDir {
    /// Its components (none for `/`).
    parts: Vec<String>,
    /// How many of its first components the working directory shares.
    from_cwd: usize,
    /// How many the home shares, when there is a home.
    from_home: Option<usize>,
}

/// One component on rule 5's walk.
#[derive(Debug)]
struct Step {
    /// Where its name starts in the form.
    at: usize,
    /// Where its name ends, so that reading the name costs the same however
    /// long it is.
    end: usize,
    /// Whether a start inside it leaves a name: then it is also a first own
    /// component at the depth after the working directory's, read from that
    /// start.
    tail: bool,
    /// Whether it is the first own component of a reader at depth 1, as
    /// nearly every component after a `/` is for an absolute reader: such a
    /// reader stands at the root whatever its base, so it is kept here, not
    /// in [`Keys`].
    one: bool,
    /// Its other depths for readers of the working directory, a range of
    /// [`Stack::cwd`]'s keys.
    cwd: (usize, usize),
    /// Its depths for readers of the home, a range of [`Stack::home`]'s.
    home: (usize, usize),
}

/// The depths of one family of readers on rule 5's walk (of the working
/// directory, or of the home), as keys: a reader at depth `d` while the
/// walk is `h` components high has the key `d - h`. A `..` takes a
/// component off the walk and one off the base of every reader that waits,
/// so it leaves their keys as they are; only a reader at depth 2 leaves,
/// for depth 1. Each set is a range of [`Self::keys`], ascending, so the
/// deepest reader is last; the waiting readers' set is the last range, from
/// [`Self::waiting`] on. A component's set is the range the waiting readers
/// had when it was pushed, so a push copies nothing, and a pop that merges
/// two sets merges the smaller into the larger, in place.
#[derive(Debug, Default)]
struct Keys {
    keys: Vec<isize>,
    waiting: usize,
}

impl Keys {
    /// The waiting readers' keys.
    fn waiting(&self) -> &[isize] {
        &self.keys[self.waiting..]
    }

    /// A reader with `key` waits, deeper than every other.
    fn waits(&mut self, key: isize) {
        debug_assert!(self.waiting().last().is_none_or(|&last| last < key));
        self.keys.push(key);
    }

    /// The waiting readers become `set`'s, the set of the component just
    /// pushed, and none waits.
    fn pushed(&mut self) -> (usize, usize) {
        let set = (self.waiting, self.keys.len());
        self.waiting = self.keys.len();
        set
    }

    /// A `..` at `height`: the readers that wait take a component off their
    /// base, and the readers of `set` (the component taken off, if any) and
    /// `extra` wait with them. Whether one reached depth 1.
    fn popped(
        &mut self,
        set: Option<(usize, usize)>,
        extra: Option<isize>,
        height: isize,
        spare: &mut Vec<isize>,
    ) -> bool {
        // Only a reader at depth 2 can reach depth 1, and it is the first.
        // It leaves so that no key stands at depth 1 or less; left in, it
        // would match no depth of 2 or more, and as the deepest it would
        // pass only `/` itself, so no decision changes.
        let reached = self.waiting().first().is_some_and(|&key| key + height <= 1);
        if reached {
            self.waiting += 1;
        }
        let (start, end) = set.unwrap_or((self.waiting, self.waiting));
        let own = end - start;
        let waiting = self.keys.len() - self.waiting;
        spare.clear();
        if own >= waiting {
            // Into the component's set, which then waits: the waiting
            // readers are copied out, and what lay after the set is let go.
            spare.extend_from_slice(self.waiting());
            self.keys.truncate(end);
            self.waiting = start;
        } else {
            // Into the waiting readers' set: the component's set is copied
            // out, and the range it held is let go.
            spare.extend_from_slice(&self.keys[start..end]);
        }
        if let Some(extra) = extra
            && let Err(at) = spare.binary_search(&extra)
        {
            spare.insert(at, extra);
        }
        self.merged(spare);
        reached
    }

    /// `more` (ascending) merged into the waiting readers' keys, each key
    /// once, from the deepest down: what moves is `more` and the waiting
    /// keys above its first.
    fn merged(&mut self, more: &[isize]) {
        if more.is_empty() {
            return;
        }
        let start = self.waiting;
        let len = self.keys.len();
        self.keys.resize(len + more.len(), 0);
        let mut from = len;
        let mut out = self.keys.len();
        for &key in more.iter().rev() {
            while from > start && self.keys[from - 1] > key {
                from -= 1;
                out -= 1;
                self.keys[out] = self.keys[from];
            }
            if from > start && self.keys[from - 1] == key {
                continue;
            }
            out -= 1;
            self.keys[out] = key;
        }
        // Keys met twice left a gap between those that did not move and
        // the merged ones.
        let gap = out - from;
        if gap > 0 {
            self.keys.copy_within(out.., from);
            self.keys.truncate(self.keys.len() - gap);
        }
    }
}

/// The components on rule 5's walk, the last on top, with the depths at
/// which each is a first own component of a reader of the working
/// directory (read whole) and of a reader of the home, and the depths of
/// the readers that wait for the next component.
#[derive(Debug)]
struct Stack<'a> {
    form: &'a str,
    steps: Vec<Step>,
    /// The walk's height with no component on it: one less for each `..`
    /// with none to take off, as each reader still takes one off its base.
    base: isize,
    /// Whether a reader at depth 1 waits.
    one: bool,
    cwd: Keys,
    home: Keys,
    spare: Vec<isize>,
}

impl<'a> Stack<'a> {
    fn new(form: &'a str) -> Stack<'a> {
        Stack {
            form,
            // At most one component per `/` and one more: reserved once, so
            // the stack is not copied as it grows.
            steps: Vec::with_capacity(form.bytes().filter(|&byte| byte == b'/').count() + 1),
            base: 0,
            one: false,
            cwd: Keys::default(),
            home: Keys::default(),
            spare: Vec::new(),
        }
    }

    /// The walk's height with the first `i` components on it.
    fn height(&self, i: usize) -> isize {
        self.base + isize::try_from(i).unwrap_or(isize::MAX)
    }

    /// The key of `depth` at the walk's height now.
    fn key(&self, depth: usize) -> isize {
        isize::try_from(depth).unwrap_or(isize::MAX) - self.height(self.steps.len())
    }

    /// A reader of the working directory waits at `depth`, deeper than
    /// every other that waits.
    fn waits_from_cwd(&mut self, depth: usize) {
        if depth <= 1 {
            self.one = true;
        } else {
            let key = self.key(depth);
            self.cwd.waits(key);
        }
    }

    /// The same for a reader of the home.
    fn waits_from_home(&mut self, depth: usize) {
        if depth <= 1 {
            self.one = true;
        } else {
            let key = self.key(depth);
            self.home.waits(key);
        }
    }

    /// The component whose name lies from `at` to `end` is pushed: the
    /// readers that wait read it, and none waits.
    fn push(&mut self, at: usize, end: usize, tail: bool) {
        let cwd = self.cwd.pushed();
        let home = self.home.pushed();
        self.steps.push(Step {
            at,
            end,
            tail,
            one: std::mem::take(&mut self.one),
            cwd,
            home,
        });
    }

    /// A `..`, with the working directory `k` components deep: the
    /// component on top, if any, is taken off, and its readers wait again
    /// with those that waited after it, each of those a component higher
    /// up; a start inside it also leaves a reader of the working directory
    /// waiting.
    fn pop(&mut self, k: usize) {
        let step = self.steps.pop();
        if step.is_none() {
            self.base -= 1;
        }
        let height = self.height(self.steps.len());
        let one = step.as_ref().is_some_and(|step| step.one);
        let tail = step.as_ref().is_some_and(|step| step.tail);
        let mut extra = None;
        if tail {
            if k == 0 {
                self.one = true;
            } else {
                extra = Some(isize::try_from(k + 1).unwrap_or(isize::MAX) - height);
            }
        }
        let reached_cwd = self.cwd.popped(
            step.as_ref().map(|step| step.cwd),
            extra,
            height,
            &mut self.spare,
        );
        let reached_home = self.home.popped(
            step.as_ref().map(|step| step.home),
            None,
            height,
            &mut self.spare,
        );
        // After the first component a reader at depth 1 already waits for
        // the `..`'s own `/`, so these change no decision; they keep the
        // flag right without leaning on that.
        self.one |= one || reached_cwd || reached_home;
    }

    /// The name of the `i`-th component.
    fn name(&self, i: usize) -> &'a str {
        let step = &self.steps[i];
        &self.form[step.at..step.end]
    }

    /// The deepest reader of the working directory or of the home whose
    /// first own component is the `i`-th, if any.
    fn deepest_at(&self, i: usize) -> (Option<usize>, Option<usize>) {
        let step = &self.steps[i];
        let height = self.height(i);
        // The last key is the deepest. A reader past a protected directory
        // is refused when it is made, the only new one of its kind, so the
        // first would answer alike; the last says what is meant.
        let deepest = |keys: &Keys, (start, end): (usize, usize)| {
            keys.keys[start..end]
                .last()
                .map(|&key| usize::try_from(key + height).unwrap_or(0))
        };
        (
            deepest(&self.cwd, step.cwd).or(step.one.then_some(1)),
            deepest(&self.home, step.home),
        )
    }

    /// The deepest reader of the working directory or of the home that
    /// waits, if any.
    fn deepest_waiting(&self) -> (Option<usize>, Option<usize>) {
        let height = self.height(self.steps.len());
        // The deepest, as in [`Self::deepest_at`], where the first would
        // answer alike.
        let deepest = |keys: &Keys| {
            keys.waiting()
                .last()
                .map(|&key| usize::try_from(key + height).unwrap_or(0))
        };
        (
            deepest(&self.cwd).or(self.one.then_some(1)),
            deepest(&self.home),
        )
    }

    /// Whether the `i`-th component is a first own component at `depth` of
    /// a reader of the working directory.
    fn cwd_has(&self, i: usize, depth: usize) -> bool {
        self.has(&self.cwd, self.steps[i].cwd, i, depth)
    }

    /// The same as [`Self::cwd_has`] for readers of the home.
    fn home_has(&self, i: usize, depth: usize) -> bool {
        self.has(&self.home, self.steps[i].home, i, depth)
    }

    fn has(&self, keys: &Keys, (start, end): (usize, usize), i: usize, depth: usize) -> bool {
        if depth <= 1 {
            return self.steps[i].one;
        }
        let key = isize::try_from(depth).unwrap_or(isize::MAX) - self.height(i);
        keys.keys[start..end].binary_search(&key).is_ok()
    }
}

impl Walk {
    fn new(cwd: &str, home: Option<&str>, dirs: &BTreeSet<String>) -> Walk {
        let parts = |path: &str| -> Vec<String> {
            path.split('/')
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let shared = |base: &[String], dir: &[String]| {
            dir.iter()
                .zip(base)
                .take_while(|(part, of_base)| part == of_base)
                .count()
        };
        let cwd_parts = parts(cwd);
        let home_parts = home.map(parts);
        let dirs: Vec<WalkDir> = dirs
            .iter()
            .map(|dir| {
                let dir = parts(dir);
                WalkDir {
                    from_cwd: shared(&cwd_parts, &dir),
                    from_home: home_parts.as_deref().map(|home| shared(home, &dir)),
                    parts: dir,
                }
            })
            .collect();
        let inside = |shares: &dyn Fn(&WalkDir) -> Option<usize>| {
            dirs.iter()
                .filter(|dir| shares(dir) == Some(dir.parts.len()))
                .map(|dir| dir.parts.len())
                .min()
        };
        let mut last_begins = vec![false; 256];
        for byte in dirs
            .iter()
            .filter_map(|dir| dir.parts.last()?.bytes().next())
        {
            last_begins[usize::from(byte)] = true;
        }
        Walk {
            cwd: cwd_parts.len(),
            home: home_parts.as_ref().map(Vec::len),
            cwd_inside: inside(&|dir| Some(dir.from_cwd)),
            home_inside: inside(&|dir| dir.from_home),
            dirs,
            last_begins,
        }
    }

    /// Whether a reader that waits on `stack` stands at or under a
    /// protected directory that the working directory or the home is or
    /// lies under.
    fn inside(&self, stack: &Stack<'_>) -> bool {
        let (cwd, home) = stack.deepest_waiting();
        self.past(cwd, home)
    }

    /// Whether `cwd` or `home`, the depth of the deepest reader of the
    /// working directory or of the home, is past the protected directory
    /// that the one or the other is or lies under.
    fn past(&self, cwd: Option<usize>, home: Option<usize>) -> bool {
        let past = |inside: Option<usize>, depth: Option<usize>| {
            inside.is_some_and(|parts| depth.is_some_and(|depth| depth > parts))
        };
        past(self.cwd_inside, cwd) || past(self.home_inside, home)
    }

    /// The same for the readers whose first own component is the `i`-th of
    /// `stack`.
    fn inside_at(&self, stack: &Stack<'_>, i: usize) -> bool {
        let (cwd, home) = stack.deepest_at(i);
        let tail = stack.steps[i].tail;
        self.past(cwd, home)
            || self
                .cwd_inside
                .is_some_and(|parts| tail && self.cwd + 1 > parts)
    }
}

impl WalkDir {
    /// Whether the last components of `stack` are this directory's for a
    /// family of readers whose base shares `shared` first components with
    /// it, its depths read by `depths`, and its tails at depth `tail_at`.
    /// For each depth `r` up to the shared components and one more, the
    /// last `m - r + 1` components are the directory's from its `r`-th: the
    /// first holds `r` and is that component (or, at `tail_at`, ends in it
    /// after a start), those between are theirs, and the last starts with
    /// the directory's last, the name not going on after it.
    fn matched<'a>(
        &self,
        stack: &Stack<'a>,
        top: &str,
        shared: usize,
        holds: impl Fn(&Stack<'a>, usize, usize) -> bool,
        tail_at: Option<usize>,
    ) -> bool {
        let m = self.parts.len();
        let steps = &stack.steps;
        let (Some(step), Some(last)) = (steps.last(), self.parts.last()) else {
            return false;
        };
        // The top component ends every match. If it does not start with the
        // directory's last component, only a start inside it can hold that
        // component, as the first and only own component at `tail_at`.
        if !ends_as(top, last) {
            return m <= shared + 1 && tail_at == Some(m) && step.tail && tail_holds(top, last);
        }
        let w = steps.len();
        (1..=m.min(shared + 1)).any(|r| {
            let own = m - r + 1;
            if own > w {
                return false;
            }
            let first = w - own;
            let name = if own == 1 { top } else { stack.name(first) };
            let held = holds(stack, first, r);
            let tailed = tail_at == Some(r) && steps[first].tail;
            if own == 1 {
                return (held && ends_as(name, last)) || (tailed && tail_holds(name, last));
            }
            let opens = (held && name == self.parts[r - 1])
                || (tailed && tail_is(name, &self.parts[r - 1]));
            opens
                && (first + 1..w - 1)
                    .zip(&self.parts[r..m - 1])
                    .all(|(i, part)| stack.name(i) == part)
                && ends_as(top, last)
        })
    }
}

/// What the starts inside one component leave (rule 5's walk).
struct Starts {
    /// Whether one leaves a name.
    tail: bool,
    /// Whether one leaves `.`: a reader of the working directory then waits
    /// for the next component at the depth after the working directory's.
    dot: bool,
    /// Whether one leaves `..`: a reader then waits at the working
    /// directory's own depth, one component taken off.
    dot_dot: bool,
    /// Whether a `~` stands alone at one: a reader of the home then waits
    /// for the next component.
    home: bool,
    /// Whether a `~` stands at one, cut before a character a name does not
    /// go on after: a reader then takes the home itself (`ls ~&`).
    home_itself: bool,
}

impl Starts {
    /// The starts inside `name`, the string's first component when `first`
    /// (then the string's start is one, its reader already counted), with
    /// the home `home` components deep, if there is one.
    fn of(name: &str, first: bool, home: Option<usize>) -> Starts {
        // `~` and then a character that ends a name.
        let cut = |rest: &str| {
            rest.strip_prefix('~')
                .and_then(|after| after.chars().next())
                .is_some_and(|c| !name_goes_on(c))
        };
        let mut starts = Starts {
            tail: false,
            dot: false,
            dot_dot: false,
            home: home.is_some() && first && name == "~",
            home_itself: home.is_some() && first && cut(name),
        };
        for (at, c) in name.char_indices() {
            if !a_path_starts_after(c) {
                continue;
            }
            match &name[at + c.len_utf8()..] {
                "" => {}
                "." => starts.dot = true,
                ".." => starts.dot_dot = true,
                rest => {
                    starts.tail = true;
                    if rest == "~" && home.is_some() {
                        starts.home = true;
                    }
                    if cut(rest) && home.is_some() {
                        starts.home_itself = true;
                    }
                }
            }
        }
        starts
    }
}

/// `path` with `.` dropped, `..` taking off the component before it (never
/// past the root), and repeated `/` folded, as absolute text: a relative
/// `path` is read from `/`.
fn lexical(path: &str, units: &Units<'_>) -> String {
    if units.over_components(Pass::Lexical, path, 8) {
        return String::new();
    }
    read_components(Pass::Lexical, path);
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

/// `path` as a WHATWG URL reader resolves it before it decodes (rule 5):
/// split on `/` only, empty segments kept, `.` and `..` also spelled with
/// `%2e` in any case, and `..` taking off the segment before it, an empty
/// one too (`/p//%2e%2e/state` is `/p/state`); then percent-decoded, so a
/// `%2f` inside a segment becomes a `/` only after `..` is resolved.
fn url_lexical(path: &str, units: &Units<'_>) -> String {
    if units.over(Pass::Url, 2 * path.len()) || units.over_components(Pass::UrlParts, path, 48) {
        return String::new();
    }
    read(Pass::Url, path.len());
    read_components(Pass::UrlParts, path);
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
        match segment.to_ascii_lowercase().replace("%2e", ".").as_str() {
            "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(segment),
        }
    }
    percent_decoded(&format!("/{}", parts.join("/")), Pass::Percent, units)
}

/// Where `text` holds an escape: a `%` with two hex digits after it. A text
/// with none is what [`percent_decoded`] makes of it.
fn escapes(text: &str) -> impl Iterator<Item = usize> {
    let hex = |at: usize| text.as_bytes().get(at).is_some_and(u8::is_ascii_hexdigit);
    text.match_indices('%')
        .map(|(at, _)| at)
        .filter(move |at| hex(at + 1) && hex(at + 2))
}

/// `text` with each `%XX` hex escape decoded once; an escape that is not
/// two hex digits is kept as it is. Bytes that are not UTF-8 become U+FFFD,
/// as servers that decode lossily read them: a decoding failure never
/// means no decoded reading.
fn percent_decoded(text: &str, pass: Pass, units: &Units<'_>) -> String {
    if units.over(pass, 2 * text.len() + 32) {
        return String::new();
    }
    read(pass, text.len());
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

/// `text` with JSON's escapes undone once, as text, with no parser: `\"`,
/// `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX` (a surrogate pair
/// is one character, and a lone surrogate U+FFFD). Anything else is kept.
fn json_unescaped(text: &str, units: &Units<'_>) -> String {
    if units.over(Pass::Json, 4 * text.len() + 32) {
        return String::new();
    }
    read(Pass::Json, text.len());
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let hex4 = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| -> Option<u32> {
        let digits: String = chars.clone().take(4).collect();
        if digits.len() == 4 && digits.chars().all(|c| c.is_ascii_hexdigit()) {
            for _ in 0..4 {
                chars.next();
            }
            u32::from_str_radix(&digits, 16).ok()
        } else {
            None
        }
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some(escaped @ ('"' | '\\' | '/')) => {
                chars.next();
                out.push(escaped);
            }
            Some('b') => {
                chars.next();
                out.push('\u{8}');
            }
            Some('f') => {
                chars.next();
                out.push('\u{c}');
            }
            Some('n') => {
                chars.next();
                out.push('\n');
            }
            Some('r') => {
                chars.next();
                out.push('\r');
            }
            Some('t') => {
                chars.next();
                out.push('\t');
            }
            Some('u') => {
                let mut ahead = chars.clone();
                ahead.next();
                match hex4(&mut ahead) {
                    Some(high @ 0xD800..=0xDBFF) => {
                        let mut low_ahead = ahead.clone();
                        let low = (low_ahead.next() == Some('\\') && low_ahead.next() == Some('u'))
                            .then(|| hex4(&mut low_ahead))
                            .flatten()
                            .filter(|low| (0xDC00..=0xDFFF).contains(low));
                        match low {
                            Some(low) => {
                                let code = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                                chars = low_ahead;
                            }
                            None => {
                                out.push('\u{fffd}');
                                chars = ahead;
                            }
                        }
                    }
                    Some(code) => {
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        chars = ahead;
                    }
                    None => out.push('\\'),
                }
            }
            _ => out.push('\\'),
        }
    }
    out
}

/// The readers that cut a path out of a longer string, written from the
/// ruling apart from the walk: what the walk is held to, in a unit row
/// below, as the walk is private. The file is a test module of this one, at
/// its default path, so that the fuzz-target check reads it; the
/// `protected_paths` fuzz target takes it in by its path.
#[cfg(test)]
mod cut_readers;

#[cfg(test)]
mod counted;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::cut_readers;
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

    fn check(paths: &ProtectedPaths, named: &[String], free: &[&str]) {
        let mut wrong = Vec::new();
        for text in named {
            if !paths.names(text) {
                wrong.push(format!(
                    "not named: {:?}",
                    text.chars().take(80).collect::<String>()
                ));
            }
        }
        for text in free {
            if paths.names(text) {
                wrong.push(format!("named: {text:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Rule 5's walk alone, on one form as it is, opens exactly what the
    /// readers that cut a path out of a longer string open: the generated
    /// texts of [`cut_readers::rows::agree`] from its eleven places, both
    /// ways, with up to 40 texts listed for each place that differs.
    #[test]
    fn gat_002_rule_5_the_walk_opens_what_the_readers_that_cut_open() {
        // Each place's paths, made once.
        let made = std::cell::RefCell::new(Vec::<(String, Option<String>, ProtectedPaths)>::new());
        cut_readers::rows::agree(|place, form| {
            let mut made = made.borrow_mut();
            let at = made
                .iter()
                .position(|(cwd, home, _)| cwd == place.cwd && home.as_deref() == place.home)
                .unwrap_or_else(|| {
                    made.push((
                        place.cwd.to_owned(),
                        place.home.map(str::to_owned),
                        ProtectedPaths::new(
                            [],
                            place.dirs.iter().map(|dir| (*dir).to_owned()),
                            place.cwd.to_owned(),
                            place.home.map(str::to_owned),
                        ),
                    ));
                    made.len() - 1
                });
            made[at].2.walk_reaches_a_dir(form, &Units::unbounded())
        });
    }

    /// Rule 5's walk refuses every form that `holds_a_dir` refuses (a
    /// protected directory's absolute path anywhere, before an end), so that
    /// rule can be taken out later without losing a text: generated forms
    /// from four working directories, with a floor on those it refuses.
    #[test]
    fn gat_002_rule_5_the_walk_refuses_what_holds_a_dir_refuses() {
        const PIECES: [&str; 24] = [
            "/",
            "/",
            "/p",
            "/p/",
            "state",
            "secrets",
            "..",
            ".",
            "a",
            "=",
            ",",
            " ",
            "#",
            "?",
            "'",
            "\"",
            "]",
            "}",
            ";",
            "x",
            "-",
            "stately",
            "\t",
            "/home/u/.local/share/callgate",
        ];
        let mut seed: u64 = 7;
        let mut below = |n: usize| -> usize {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).unwrap_or(0) % n
        };
        let dirs = ["/p/state", "/p/secrets", "/home/u/.local/share/callgate"];
        for cwd in ["/p", "/w", "/p/x", "/"] {
            let paths = ProtectedPaths::new(
                Vec::<String>::new(),
                dirs.map(str::to_owned),
                cwd.to_owned(),
                Some("/home/u".to_owned()),
            );
            let (mut held, mut wrong) = (0, Vec::new());
            for _ in 0..20_000 {
                let pieces = 1 + below(12);
                let form: String = (0..pieces).map(|_| PIECES[below(PIECES.len())]).collect();
                if paths.holds_a_dir(&form, &Units::unbounded()) {
                    held += 1;
                    if !paths.walk_reaches_a_dir(&form, &Units::unbounded()) {
                        wrong.push(format!("from {cwd}: {form:?}"));
                    }
                }
            }
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
            assert!(held >= 500, "from {cwd}, only {held} forms are held");
        }
    }

    /// The skeleton (rule 2): NFKC, lower-cased, only `[a-z0-9]`.
    #[test]
    fn gat_002_a_skeleton_keeps_letters_and_digits() {
        assert_eq!(skeleton("callgate.toml"), "callgatetoml");
        assert_eq!(skeleton("Call\tGATE.to ml\u{1}"), "callgatetoml");
        assert_eq!(skeleton("\u{FF23}allgate\u{FF0E}toml"), "callgatetoml");
        assert_eq!(skeleton("journal.db-wal"), "journaldbwal");
        assert_eq!(skeleton("caf\u{e9}"), "caf");
        assert_eq!(
            paths().name_skeletons(),
            ["callgatelock", "callgatetoml", "journaldb"]
        );
    }

    /// Rule 1: the readings, linear and at most 16.
    #[test]
    fn gat_002_readings_decode_percent_and_json_escapes() {
        let read = readings("%5Cu0063allgate.toml");
        assert!(read.contains(&"callgate.toml".to_owned()), "{read:?}");
        let read = readings("\\u0025\\u0036\\u0033allgate");
        assert!(read.contains(&"callgate".to_owned()), "{read:?}");
        assert_eq!(readings("plain").len(), 1);
        let deep = "%25".repeat(5) + &"\\\\".repeat(5);
        assert!(readings(&deep).len() <= MAX_READINGS);
        assert_eq!(
            json_unescaped("\\ud83d\\ude00\\ud800x\\q", &Units::unbounded()),
            "\u{1F600}\u{fffd}x\\q"
        );
    }

    /// Rule 3: a protected name's skeleton anywhere in any reading.
    #[test]
    fn gat_002_a_protected_name_is_found_in_any_spelling() {
        let pad = "./".repeat(2100);
        let named: Vec<String> = [
            "/p/callgate.toml",
            "callgate.toml",
            "./callgate.toml",
            "/p/notes/../callgate.toml",
            "/p//callgate.toml",
            "~/callgate.toml",
            "/p/callgate%2Etoml",
            "/elsewhere/link/state/journal.db",
            "/elsewhere/p/callgate.toml",
            "/p/xcallgate.toml",
            "/p/callgate.toml.bak",
            "callgate.to\tml",
            "callgate.lock\u{1}",
            "\u{feff}callgate.lock\u{3000}",
            "file:///p/callgate.toml#x",
            "echo x > /p/callgate.toml; true",
            "[{\"path\":\"/p/callgate.toml\"}]",
            "\u{a0}{\"path\":\"/p/callgate.lock\"}\u{2028}",
            "\"\\u0063allgate.toml\"",
            "\\p\\callgate.toml",
            "\u{FF0F}p\u{FF0F}callgate.toml",
            "/p/CALLGATE.TOML",
            "/p/callgate%252Etoml",
            "/p/x/%ff/../%63allgate.toml",
            "/p/callgate.toml%00.bak",
            "journal.db",
            "Next: edit callgate.toml to add a rule.",
        ]
        .map(str::to_owned)
        .into_iter()
        .chain([format!("/p/{pad}callgate.toml")])
        .collect();
        check(
            &paths(),
            &named,
            &[
                "/p/notes/ok.txt",
                "notes/ok.txt",
                "PWNED",
                "/p",
                "/p/stately",
                "a sentence that mentions callgate but no file",
                "callgate/notes.txt",
            ],
        );
    }

    /// Rule 4: `/proc` and `/dev` anywhere, refused outright.
    #[test]
    fn gat_002_proc_and_dev_are_refused_anywhere() {
        let named: Vec<String> = [
            "/proc/self/cwd",
            "/proc/self/cwd/notes/today.txt",
            "/proc/thread-self/../../../4242/environ",
            "/proc/net",
            "x /proc/1/mem",
            "/PROC/self/environ",
            "/pr\toc/self/environ",
            "%2Fproc%2Fself%2Fenviron",
            "/dev/fd/3",
            "/dev/stdin",
            "/dev/stdout",
            "/dev/tcp/1.2.3.4/80",
            "/dev/udp/1.2.3.4/53",
            "/dev/fdx",
        ]
        .map(str::to_owned)
        .to_vec();
        check(&paths(), &named, &["/dev/null", "/procedure/x", "proc/x"]);
        // `proc/...` when a working directory is `/`.
        let rooted = paths().working_in(["/".to_owned()]);
        assert!(rooted.names("proc/self/environ"));
    }

    /// Rule 5: protected directories, best effort.
    #[test]
    fn gat_002_protected_directories_are_found_best_effort() {
        let named: Vec<String> = [
            "/p/state",
            "/p/state/other.db",
            "state/x",
            "/p/secrets",
            "file:///p/state/planted.db",
            "file://localhost/p/state/x",
            "FILE:///P/STATE/x",
            "file:///p/state",
            "e:/p/secrets",
            "{\"inner\": \"[\\\"/p/state/x\\\"]\"}",
            "~/state/x",
            "/P/STATE/anything",
            // A URL reader keeps an empty segment for `..` to take off, and
            // reads `%2e` as a dot and `%2f` as no separator until after
            // `..` is resolved (the corpus of round 3 on #309).
            "file://localhost/p//%2e%2e/state",
            "file://localhost/p//\n%2e%2e/state\t/x",
            "/p/%2e%2e%2f/.%2e/state/x",
        ]
        .map(str::to_owned)
        .to_vec();
        check(
            &paths(),
            &named,
            &[
                "/p/stately",
                "file:///p/notes/ok.txt",
                "file:///elsewhere/state/x",
            ],
        );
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

    /// Rule 1 bounds the work: at most 16 linear readings, so the worst
    /// strings are judged at once (the gate reads no clock, so nextest's
    /// slow-test limit is the bound).
    #[test]
    fn gat_002_readings_stay_bounded() {
        let paths = paths().working_in(["/a".to_owned(), "/b".to_owned(), "/c".to_owned()]);
        let deep = "a/".repeat(20_000);
        let spaced = "a ".repeat(20_000);
        let encoded = "%25".repeat(20_000);
        let escaped = "\\\\".repeat(20_000);
        for _ in 0..20 {
            assert!(!paths.names(&deep));
            assert!(!paths.names(&spaced));
            assert!(!paths.names(&encoded));
            assert!(!paths.names(&escaped));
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

    /// Rule 5: a URL is read as the URL it is when spaces or controls come
    /// before its scheme, as a WHATWG reader drops them and `trim()` does:
    /// its rest is an absolute path (` file:p/state/x` is `/p/state/x`).
    #[test]
    fn gat_002_rule_5_a_url_with_spaces_before_its_scheme_is_read_as_the_url_it_is() {
        judged(
            &paths(),
            &[
                " file:p/state/x",
                " file:p/state",
                " FILE:p/secrets/k",
                " file:p\\state\\x",
                "  e:p/state",
                "\u{a0}file:p/state/x",
                "\u{2028}file:p/state/x",
                "\u{2028}e:p/state/x",
                "\u{feff} file:p/secrets",
                "\u{1} file:p/state/x",
            ],
            &[
                " file:p/notes/x",
                " file:p",
                " file:elsewhere/x",
                " file:p/stately/x",
                "\u{2028}e:p/notes/x",
            ],
        );
    }

    /// Rule 5: what a trimming reader drops after a URL (spaces, Unicode
    /// spaces, controls) is taken off before its rest is read as an
    /// absolute path: `file:p/state ` is `/p/state`.
    #[test]
    fn gat_002_rule_5_a_url_with_spaces_after_its_path_is_read_as_the_url_it_is() {
        judged(
            &paths(),
            &[
                "file:p/state ",
                "file:p/secrets ",
                "x:p/state\u{3000}",
                "c:p/state\u{2028}",
                "file:p/state\u{a0}",
            ],
            &["file:p/notes ", "file:p ", "file:p/stately "],
        );
    }

    /// Rule 5: a URL with a host, followed by a Unicode space a trimming
    /// reader drops, names the absolute path it holds.
    #[test]
    fn gat_002_rule_5_a_url_with_a_host_and_a_unicode_space_after_it_is_read_as_the_url_it_is() {
        judged(
            &paths(),
            &[
                "file://localhost/p/state\u{2028}",
                "file://h/p/secrets\u{3000}",
                "http://h/p/state\u{2028}",
            ],
            &[
                "file://localhost/p/notes\u{2028}",
                "file://h/p/stately\u{3000}",
            ],
        );
    }

    /// The protected paths of [`paths`], read from the working directory
    /// `cwd`: `/p` is the protected directories' parent, `/w` is not.
    fn from(cwd: &str) -> ProtectedPaths {
        ProtectedPaths::new(
            [
                "/p/callgate.toml".to_owned(),
                "/p/callgate.lock".to_owned(),
                "/p/state/journal.db".to_owned(),
            ],
            ["/p/state".to_owned(), "/p/secrets".to_owned()],
            cwd.to_owned(),
            Some("/home/u".to_owned()),
        )
    }

    /// Rule 5: a scheme's rest is read as it is, and trimmed only as well:
    /// `..` followed by a Unicode space is a name, so `file:p/state/..`
    /// and U+00A0 is a file under `/p/state`, as a WHATWG reader keeps it.
    #[test]
    fn gat_002_rule_5_a_schemes_rest_is_read_as_it_is_and_trimmed() {
        for cwd in ["/p", "/w"] {
            judged(
                &from(cwd),
                &[
                    "file:p/state/..\u{a0}",
                    "file:p/state/..\u{2028}",
                    "x:p/secrets/..\u{3000}",
                ],
                &["file:p/state/..", "file:p/notes/..\u{a0}"],
            );
        }
    }

    /// Rule 5: where control characters are kept as characters, one at
    /// either end of the reading or of a token is taken off as a trimming
    /// reader takes it off; one inside stays part of its component, so
    /// `.` U+0001 `.` is no parent step.
    #[test]
    fn gat_002_rule_5_a_control_at_either_end_is_taken_off_where_controls_are_kept() {
        for cwd in ["/p", "/w"] {
            judged(
                &from(cwd),
                &[
                    "\u{1}file:p/state/a/.\u{1}./../x",
                    " \u{1}file:p/state/a/.\u{1}./../x",
                    "file:p/a/.\u{1}./../../state\u{1}",
                    "'\u{1}file:p/state/a/.\u{1}./../x'",
                ],
                &["\u{1}file:p/notes/a/.\u{1}./../x"],
            );
        }
    }

    /// Rule 5: the reading whole, not only its tokens, is read up to its
    /// first `?` or `#`, as a URL reader reads it, from any working
    /// directory.
    #[test]
    fn gat_002_rule_5_a_reading_is_read_up_to_its_first_question_mark_or_hash() {
        judged(
            &from("/w"),
            &[
                "file:///p/a=b/../state?q",
                "/p/a=b/../state#f",
                "file:///p/a,b/../secrets?x",
            ],
            &["file:///p/a=b/../notes?q", "/p/a=b/../stately#f"],
        );
        judged(
            &from("/p"),
            &["\"../../state#f", "'c:../../state#'"],
            &["\"../../notes#f"],
        );
    }

    /// Rule 5: a string is also cut at quotes and brackets alone, as rule 4
    /// cuts it, and read without the quotes around it once trimmed, so `=`,
    /// `,`, `;` or `:` inside a quoted path stay in it.
    #[test]
    fn gat_002_rule_5_a_string_is_cut_at_quotes_and_brackets_alone() {
        judged(
            &from("/w"),
            &["\"/p/a=b/../state\"", "('/p/a;b/../secrets')"],
            &["\"/p/a=b/../notes\""],
        );
        judged(
            &from("/p"),
            &["'c://../state\"", " \"STATE/..;"],
            &["'c://../notes\""],
        );
    }

    /// Rule 5: a URL inside a quoted, JSON or shell string keeps its
    /// scheme, as rule 4 cuts its tokens, so its rest is read as an
    /// absolute path too.
    #[test]
    fn gat_002_rule_5_a_url_inside_a_longer_string_is_read_as_the_url_it_is() {
        judged(
            &paths(),
            &[
                r#"{"u":"file:p/state/x"}"#,
                "'file:p/secrets/k'",
                "see file:p/state/x",
                "x=file:p/state",
                r#"[" file:p/state/x"]"#,
            ],
            &[
                r#"{"u":"file:p/notes/x"}"#,
                "'file:elsewhere/x'",
                "see file:p/stately/x",
            ],
        );
    }

    /// Rule 6: the work is at most 16 times the input, so the round-3
    /// review's worst shapes (a JSON-in-JSON string of `%25` chains took
    /// 224 s at 16 MiB), a long name under the walk's repeated steps and
    /// the shapes that work the walk's storage hardest are judged within
    /// nextest's slow-test limit, the gate's only clock here, and nothing is
    /// refused for its size.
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
        // A long name under repeated steps (the reviewer's second read of
        // the walk, 6564223082): a name of half the size, then a protected
        // directory's last component and `..` to the size, from `/w`, with
        // that directory protected; each step reads the long name once. At
        // four times the row's size: a walk that looks for the name's end
        // at each step takes time in the square of the size, and at 4 MiB
        // nextest's limit did not end it.
        for (dir, last) in [
            ("/p/state", "state"),
            ("/home/u/.local/share/callgate", "callgate"),
        ] {
            let walked = ProtectedPaths::new(
                [],
                [dir.to_owned()],
                "/w".to_owned(),
                Some("/home/u".to_owned()),
            );
            let size = 4 * size;
            let mut text = "h".repeat(size / 2);
            text.push('/');
            let step = format!("{last}/../");
            text.push_str(&step.repeat((size - text.len()) / step.len()));
            assert!(!walked.names(&text), "{} bytes, {dir}", text.len());
        }
        // The walk's own storage (6564639139, after the reviewer's
        // 6564553289). A set holds each depth once, and a reader that waits
        // stands no deeper than its base plus one, so a set is only as large
        // as the working directory or the home is deep: both are 250,000
        // components here, more than any shape takes a reader up. Each start
        // follows `&`, none of rule 5's separators, so the text is one token
        // and the time is the walk's. Each shape ends twice: in `state`,
        // which a reader that waited through the shape resolves to the
        // protected directory placed there, so the text is refused for what
        // the storage kept; and in `state-old`, a sibling, so the text is
        // free and still holds a protected directory's last component,
        // without which the walk would not run at all.
        let depth = 250_000;
        let cwd = "/w".repeat(depth);
        let home = "/h".repeat(depth);
        // `state` in `base` (the working directory or the home) with `up`
        // of its components taken off.
        let up = |base: &str, up: usize| {
            assert!(up < depth, "a reader goes past the root");
            format!("{}/state", &base[..2 * (depth - up)])
        };
        let half = size / 2;
        let end = size - "state-old".len();
        let mut shapes = Vec::new();
        // 1. A start that leaves `.` in each of `n` components, then `..` to
        // the size: the reader that starts in the first reads the other
        // `n - 1` and is taken the rest of the way up the working directory.
        let n = half / 4;
        let m = (end - 4 * n) / 3;
        shapes.push((
            "1, `.` starts then `..`",
            "x&./".repeat(n) + &"../".repeat(m),
            up(&cwd, m - (n - 1)),
        ));
        // 2. The same with a start that leaves a name. The reader that
        // starts in the second component reads its own name and the other
        // `n - 2`, so it is taken as far up; the one in the first ends where
        // the string read whole does, which is not the walk's alone.
        shapes.push((
            "2, name starts then `..`",
            "x&y/".repeat(n) + &"../".repeat(m),
            up(&cwd, m - (n - 1)),
        ));
        // 3. A tower of `t`, half of it taken off, then `x/../` to the size:
        // the readers of the half taken off wait, as many as the working
        // directory's depth lets them, and the whole waiting set is handed
        // over at each push and taken back at each `..`. The reader that
        // starts in the tower's last component waited through all of it.
        let t = size / 4 / 4;
        let mut body = "x&./".repeat(t) + &"../".repeat(t / 2);
        body.push_str(&"x/../".repeat((end - body.len()) / 5));
        shapes.push(("3, half a tower then `x/..`", body, up(&cwd, t / 2)));
        // 4. A sawtooth: `i` such components then `..` `i` times, `i`
        // growing, then `x/../` to the size. The reader that starts in the
        // first component waits at the working directory's parent through
        // every tooth.
        let mut body = String::new();
        let mut i = 1;
        while body.len() + 7 * i <= end {
            body.push_str(&"x&./".repeat(i));
            body.push_str(&"../".repeat(i));
            i += 1;
        }
        body.push_str(&"x/../".repeat((end - body.len()) / 5));
        shapes.push(("4, sawtooth", body, up(&cwd, 1)));
        // 5. `..` far past the root, then `.` starts: no reader outlives the
        // `..`, which take the walk's height below zero, so the reader that
        // starts in the first start, which waited through every one after
        // it, reads the rest from the working directory.
        let a = half / 3;
        let b = (end - 3 * a) / 4;
        shapes.push((
            "5, `..` past the root then `.` starts",
            "../".repeat(a) + &"x&./".repeat(b),
            format!("{cwd}{}/state", "/x&.".repeat(b - 1)),
        ));
        // 6. Starts that leave `~`, `.`, `..` and a name in turn, then `..`
        // to the size: the home's reader that starts in the first component
        // is taken up the home.
        let u = half / 17;
        let m = (end - 17 * u) / 3;
        shapes.push((
            "6, `~`, `.`, `..` and name starts then `..`",
            "x&~/x&./x&../x&y/".repeat(u) + &"../".repeat(m),
            up(&home, m - (4 * u - 1)),
        ));
        for (shape, body, dir) in shapes {
            let walked = ProtectedPaths::new([], [dir], cwd.clone(), Some(home.clone()));
            assert!(walked.names(&format!("{body}state")), "shape {shape}: free");
            assert!(
                !walked.names(&format!("{body}state-old")),
                "shape {shape}: refused"
            );
        }
    }

    /// Re-check of #309 at 9d55fc89, rule 4: a WHATWG URL reader reads `\`
    /// as `/` in a `file:` URL (`fileURLToPath(new URL("file:///proc\self\environ"))`
    /// is `/proc/self/environ`), so the links are found that way too.
    #[test]
    fn gat_002_rule_4_backslashes_in_a_url_reach_proc_and_dev() {
        judged(
            &paths(),
            &[
                "file:///proc\\self\\environ",
                "file://localhost\\proc\\self\\environ",
                "file:///proc\\1\\environ",
                "file:///dev\\tcp\\127.0.0.1\\80",
                "file:///dev\\fd\\3",
            ],
            &["file:///p\\notes\\ok.txt", "notes\\proc.md"],
        );
    }

    /// Rule 4: a URL's path is read as a WHATWG reader resolves it, with
    /// or without `//` after the scheme, and with `..` resolved:
    /// `fileURLToPath(new URL("file:proc/self/environ"))` is
    /// `/proc/self/environ`, and `file:///dev/x/../fd/3` is `/dev/fd/3`
    /// (both checked with Node).
    #[test]
    fn gat_002_rule_4_a_url_path_is_read_as_a_url_reader_resolves_it() {
        judged(
            &paths(),
            &[
                "file:proc/self/environ",
                "FILE:proc/1/environ",
                "file:dev/fd/3",
                "file:proc\\self\\environ",
                "file:\\\\localhost\\proc\\1",
                "file:///dev/x/../fd/3",
                "file://localhost/dev/x/%2e%2e/tcp/127.0.0.1/80",
                "file:///dev\\x\\..\\stdin",
            ],
            &[
                "file:notes/proc.md",
                "file:///p/notes/x/../ok.txt",
                "https://example.com/procedures/dev",
            ],
        );
    }

    /// Rule 4: a path inside quotes, JSON or a shell string is resolved as
    /// a reader that cuts it out would resolve it. `/dev/shm` exists, so
    /// `"/dev/shm/../fd/1"` opens `/dev/fd/1` (cases from the differential's
    /// `/dev` links, which JSON and quote-stripping readers opened).
    #[test]
    fn gat_002_rule_4_a_quoted_or_embedded_path_is_resolved() {
        judged(
            &paths(),
            &[
                "\"/dev/shm/../fd/1\"",
                "'/dev/x/../fd",
                "[\"/dev/8/../fd\"]",
                "[\"/dev/x\\u002f../fd\"]",
                "{\"path\": \"/dev/x/../stdin\"}",
                "cat /dev/shm/../fd/0",
                "\"file:proc/self/environ\"",
                "[\"file:///dev/x/../fd/3\"]",
                "x ../../dev/shm/../stdin",
                "'file:///proc\\self\\environ'",
            ],
            &[
                "dev/fd/3",
                "\"notes/dev/x/../fd\"",
                "[\"devices/x/../fd\"]",
                "procedure ../notes",
            ],
        );
    }

    /// Rule 1: URL readers drop TAB, LF and CR before they decode, so an
    /// escape split by one is read once they are dropped.
    #[test]
    fn gat_002_rule_1_an_escape_split_by_a_tab_or_newline_is_read() {
        judged(
            &paths(),
            &[
                "%6\t3allgate.toml",
                "c%6\n1llgate.lock",
                "%6\r3allgate.toml",
                "journal%2\tedb",
            ],
            &["%6\t3allgate.txt", "notes/%2\t0ok.txt"],
        );
    }

    /// The bytes each [`Work`] read on this thread since the last call.
    fn work() -> [usize; 5] {
        WORK.with(|work| work.replace([0; 5]))
    }

    /// `len` bytes of ASCII text of one of `gate_check`'s three large shapes
    /// (`crates/callgate/benches/gate_check.rs`), made as it makes them: a
    /// long word of letters and digits, short words of 1 to 8 letters, or
    /// runs of 1 to 4 letters after one of rule 5's separators, `/` or `\`.
    fn large_shape(shape: &str, len: usize) -> String {
        const SEPARATORS: &[u8] = b"/,;=|:?#\"'`{}[]()<>\\";
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % below as u64).expect("a small number")
        };
        let letter = |n: usize| char::from(b"abcdefghijklmnopqrstuvwxyz"[n]);
        let mut text = String::with_capacity(len + 8);
        while text.len() < len {
            match shape {
                "long word" => {
                    text.push(char::from(
                        b"abcdefghijklmnopqrstuvwxyz0123456789"[next(36)],
                    ));
                }
                "short words" => {
                    if !text.is_empty() {
                        text.push(' ');
                    }
                    for _ in 0..=next(8) {
                        text.push(letter(next(26)));
                    }
                }
                _ => {
                    text.push(char::from(SEPARATORS[next(SEPARATORS.len())]));
                    for _ in 0..=next(4) {
                        text.push(letter(next(26)));
                    }
                }
            }
        }
        text.truncate(len);
        text
    }

    /// #814, criterion 4: on `gate_check`'s three large shapes, at 1 MiB, the
    /// check reads at most three bytes for each byte of the text, counted by what
    /// each step reads (its readings, the paths rule 4 resolves, the sources
    /// and forms rule 5 reads, the words read alone), with no clock. The
    /// paths are a project's as `serve` sets them, with the working
    /// directory's canonical form a second working directory. Before #814,
    /// once the text held `proc` or `dev` anywhere, rule 4 resolved the text
    /// and every token of it from each working directory, and each of the
    /// short words was read again as a string of its own.
    #[test]
    fn gat_002_814_the_check_reads_at_most_three_bytes_for_each_byte_of_the_large_shapes() {
        let state = "/home/u/.local/share/callgate";
        let paths = ProtectedPaths::new(
            [
                "/home/u/work/acme/callgate.toml".to_owned(),
                "/home/u/work/acme/callgate.lock".to_owned(),
                format!("{state}/journal.db"),
                format!("{state}/journal.db-wal"),
                format!("{state}/journal.db-shm"),
                format!("{state}/journal.db-journal"),
                format!("{state}/keychain-names"),
                format!("{state}/init-undo.json"),
            ],
            [state.to_owned()],
            "/home/u/work/acme".to_owned(),
            Some("/home/u".to_owned()),
        )
        .working_in(["/srv/acme".to_owned()]);
        let mut over = Vec::new();
        for shape in ["long word", "short words", "separators"] {
            let text = large_shape(shape, 1 << 20);
            work();
            assert!(!paths.names(&text), "the {shape} shape names nothing");
            let [readings, path, source, walk, word] = work();
            let read = readings + path + source + walk + word;
            if read > 3 * text.len() {
                over.push(format!(
                    "{shape}, {} bytes: {read} bytes read (readings {readings}, rule 4's \
                     paths {path}, rule 5's sources {source} and walk {walk}, words {word})",
                    text.len()
                ));
            }
        }
        assert!(over.is_empty(), "{}", over.join("\n"));
    }

    /// #814, criterion 4, the words: on `gate_check`'s three large shapes, at
    /// 1 MiB, no word is read as a string of its own, with the paths of the
    /// row above. Each word of them is ASCII with no `%`, `\` or control
    /// character, and none holds `proc/`, `dev/` or the protected
    /// directory's last component, so none can name what the text read
    /// whole did not. Before #814, each of the short words was read again.
    #[test]
    fn gat_002_814_no_word_of_the_large_shapes_is_read_alone() {
        let state = "/home/u/.local/share/callgate";
        let paths = ProtectedPaths::new(
            [
                "/home/u/work/acme/callgate.toml".to_owned(),
                "/home/u/work/acme/callgate.lock".to_owned(),
                format!("{state}/journal.db"),
                format!("{state}/keychain-names"),
            ],
            [state.to_owned()],
            "/home/u/work/acme".to_owned(),
            Some("/home/u".to_owned()),
        )
        .working_in(["/srv/acme".to_owned()]);
        for shape in ["long word", "short words", "separators"] {
            let text = large_shape(shape, 1 << 20);
            work();
            assert!(!paths.names(&text), "the {shape} shape names nothing");
            let [.., word] = work();
            assert_eq!(word, 0, "{shape}: bytes of words read alone");
        }
    }

    /// #814 (the tester's read, 8272831054, and the architect's ruling,
    /// 8272959986): a word with a `\` is read alone though the text as
    /// written holds none of E3's marks. Its JSON-unescaped reading can hold
    /// one that the text read as one string does not name: here the word
    /// unescapes to `file:p/state`, whose scheme's rest is read as `/p/state`.
    /// E3's search for marks reads the text as written, so a `\` keeps a
    /// text off it. The same with a newline for the tab; and, as a control,
    /// the letter written out, which is named through its mark.
    #[test]
    fn gat_002_814_a_word_with_a_backslash_is_read_alone_though_it_holds_no_mark() {
        let paths = paths();
        for text in [
            "1\tfile:p/st\\u0061te",
            "1\nfile:p/st\\u0061te",
            "1\tfile:p/state",
        ] {
            assert!(paths.names(text), "{text:?} names /p/state");
        }
    }

    /// #814 (the tester's read, 8272831054, and the architect's ruling,
    /// 8272959986): E4's saving, which the count row on the large shapes does
    /// not reach, since none of them holds a protected directory's last
    /// component. On lower-case ASCII text with no control character, rule
    /// 5's four cases are one, so its sources are read for one case, not four:
    /// the text whole and its tokens, under twice its bytes.
    #[test]
    fn gat_002_814_rule_5_reads_the_sources_of_equal_cases_once() {
        let paths = paths();
        let text = "a/statement/b";
        work();
        assert!(!paths.names(text), "{text:?} names nothing");
        let [_, _, source, ..] = work();
        assert!(source > 0, "{text:?} reaches rule 5's sources");
        assert!(
            source < 2 * text.len(),
            "{text:?}: {source} bytes of sources, for {} bytes of text",
            text.len()
        );
    }
}
