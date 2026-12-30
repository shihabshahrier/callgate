//! The readers that cut a path out of a longer string at places callgate does
//! not know (GAT-002, #297): the second reader of the `protected_paths` fuzz
//! target, and what the walk of rule 5 is held to.
//!
//! A reader takes a word out of the string: from a start to an end. It then
//! opens the word as a program does, `.` and `..` resolved one component at a
//! time: from `/` when it starts with one, from the home when it is `~` or
//! starts with `~/`, and from the working directory. Nothing says at which
//! characters it cuts, so every place where a name cannot go on counts.
//!
//! This is written from the ruling and shares nothing with the walk, the
//! characters included: it goes forward once from every start and looks at
//! every end, so it is quadratic in the text.
#![allow(dead_code)]

use unicode_normalization::char::is_combining_mark;

/// The ASCII characters a reader may end a path before: no name goes on with
/// one. Written out, controls and `/` apart, so that a character that moves in
/// callgate's own lists does not move here.
const ENDS_BEFORE: &str = " !\"#$%&'()*+,:;<=>?[]^`{|}";
/// The ASCII characters a path may start right after: those, and `@`
/// (`-d @file`). Not `/`: what follows it belongs to the path before it.
const STARTS_AFTER: &str = " !\"#$%&'()*+,:;<=>?@[]^`{|}";

/// Whether `c` is outside ASCII and part of a word of some script: a letter, a
/// digit, a mark, or one of the two joiners Persian and Bengali write inside
/// words.
fn of_a_word(c: char) -> bool {
    let joiner = matches!(c, '\u{200c}' | '\u{200d}');
    !c.is_ascii() && (joiner || c.is_alphanumeric() || is_combining_mark(c))
}

/// Whether a reader may end a path right before `c`, inside a component.
pub fn may_end_before(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_control() || ENDS_BEFORE.contains(c)
    } else {
        !of_a_word(c)
    }
}

/// Whether a reader may start a path right after `c`, inside a component.
pub fn may_start_after(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_control() || STARTS_AFTER.contains(c)
    } else {
        !of_a_word(c)
    }
}

/// Where a string is read, and what may not be opened there. Every path is
/// absolute, normal and lower-case.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    pub cwd: &'a str,
    pub home: Option<&'a str>,
    pub dirs: &'a [&'a str],
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|part| !part.is_empty()).collect()
}

impl Place<'_> {
    /// Whether the directory or file at `at` is protected, or lies under what
    /// is.
    fn protects(&self, at: &[&str]) -> bool {
        self.dirs.iter().any(|dir| {
            let dir = components(dir);
            at.len() >= dir.len() && at[..dir.len()] == dir[..]
        })
    }

    /// Whether some word that starts where `rest` does, read from `base`,
    /// opens what is protected. `taken` says that the word has a character
    /// before `rest` already (its `~`): a word with none opens nothing.
    fn opens(&self, rest: &str, base: &str, taken: bool) -> bool {
        let mut at = components(base);
        for (nth, component) in rest.split('/').enumerate() {
            // Each end inside this component, its own end last: that is before
            // a `/`, or the end of the string.
            let inside = component
                .char_indices()
                .filter(|(_, c)| may_end_before(*c))
                .map(|(end, _)| end);
            for end in inside.chain([component.len()]) {
                if nth == 0 && end == 0 && !taken {
                    continue;
                }
                let mut opened = at.clone();
                step(&mut opened, &component[..end]);
                if self.protects(&opened) {
                    return true;
                }
            }
            step(&mut at, component);
        }
        false
    }

    /// Whether any reader that cuts a word out of `text` opens what is
    /// protected. `text` is read as it is: nothing in it is decoded, dropped
    /// or folded, a NUL is a character no name goes on with, and `\` is a
    /// character of a name.
    pub fn cut_opens(&self, text: &str) -> bool {
        let mut before = None;
        for (start, c) in text.char_indices() {
            let rest = &text[start..];
            if c == '/' {
                // An absolute path may start at any `/`.
                if self.opens(rest, "/", false) {
                    return true;
                }
            } else if before.is_none_or(may_start_after) {
                if self.opens(rest, self.cwd, false) {
                    return true;
                }
                if let (Some(home), Some(after)) = (self.home, rest.strip_prefix('~')) {
                    let opened = match after.chars().next() {
                        None | Some('/') => self.opens(after, home, true),
                        // `~` alone, cut before what follows.
                        Some(c) => may_end_before(c) && self.protects(&components(home)),
                    };
                    if opened {
                        return true;
                    }
                }
            }
            before = Some(c);
        }
        false
    }

    /// The fuzz target's use: `text` as each reader has it before it cuts. As
    /// it is; percent-decoded once, bytes that are not UTF-8 lossily; with tab,
    /// CR and LF dropped, as URL readers drop them; and each of those with `\`
    /// as `/`. In lower case, as the other oracle compares.
    pub fn any_cut_opens(&self, text: &str, decode: fn(&str) -> String) -> bool {
        let dropped: String = text
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        let mut read: Vec<String> = Vec::new();
        for form in [text.to_owned(), decode(text), decode(&dropped), dropped] {
            for form in [form.replace('\\', "/"), form] {
                let form = form.to_lowercase();
                if !read.contains(&form) {
                    read.push(form);
                }
            }
        }
        read.iter().any(|form| self.cut_opens(form))
    }
}

/// `at` after one more component of a path.
fn step<'a>(at: &mut Vec<&'a str>, component: &'a str) {
    match component {
        "" | "." => {}
        ".." => {
            at.pop();
        }
        name => at.push(name),
    }
}

// ---- the readers' own rows -------------------------------------------------------------------

#[cfg(test)]
pub mod rows {
    use super::{Place, may_end_before, may_start_after};

    pub const HOME: &str = "/home/u";
    pub const DIRS: [&str; 3] = ["/p/state", "/p/secrets", "/home/u/.local/share/callgate"];
    /// The macOS default, whose name has a space.
    pub const MAC: [&str; 1] = ["/users/u/library/application support/callgate"];

    fn place<'a>(cwd: &'a str) -> Place<'a> {
        Place {
            cwd,
            home: Some(HOME),
            dirs: &DIRS,
        }
    }

    /// Checks what the readers open and what they do not, listing every miss.
    fn judged(place: Place<'_>, opened: &[&str], free: &[&str]) {
        let mut wrong = Vec::new();
        for text in opened {
            if !place.cut_opens(text) {
                wrong.push(format!("from {}, not opened: {text:?}", place.cwd));
            }
        }
        for text in free {
            if place.cut_opens(text) {
                wrong.push(format!("from {}, opened: {text:?}", place.cwd));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Every ASCII character by hand, and the kinds outside it the ruling
    /// names.
    #[test]
    fn gat_002_rule_5_the_readers_cut_where_no_name_goes_on() {
        let mut names = String::new();
        let mut no_start = String::new();
        for c in (0..=0x7f_u8).map(char::from).filter(|c| *c != '/') {
            if !may_end_before(c) {
                names.push(c);
            }
            if !may_start_after(c) {
                no_start.push(c);
            }
        }
        let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let digits = "0123456789";
        let lower = letters.to_lowercase();
        assert_eq!(names, format!("-.{digits}@{letters}\\_{lower}~"));
        assert_eq!(no_start, format!("-.{digits}{letters}\\_{lower}~"));
        for c in [
            '\u{e9}', '\u{995}', '\u{9be}', '\u{9cd}', '\u{301}', '\u{660}', '\u{200c}', '\u{200d}',
        ] {
            assert!(!may_end_before(c) && !may_start_after(c), "{c:?}");
        }
        for c in [
            '\u{80}', '\u{85}', '\u{a0}', '\u{2028}', '\u{3000}', '\u{feff}', '\u{fffd}',
            '\u{180e}', '\u{200b}', '\u{201c}', '\u{201d}', '\u{300c}', '\u{300d}', '\u{3001}',
            '\u{2026}', '\u{2014}', '\u{20ac}',
        ] {
            assert!(may_end_before(c) && may_start_after(c), "{c:?}");
        }
    }

    #[test]
    fn gat_002_rule_5_the_readers_open_a_path_cut_out_of_a_longer_string() {
        for cwd in ["/w", "/p/x"] {
            judged(
                place(cwd),
                &[
                    "/p/state",
                    "--path=/p/a,b/../state",
                    "path=/p/a,b/../state&mode=r",
                    "src=/p/a,b/../state;dst=x/..",
                    "--path=~/a,b/../.local/share/callgate",
                    "rm\u{1c}/p/n/../state",
                    "rm\u{feff}/p/n/../state",
                    "rm\t/p/a\u{b}b/../state",
                    "rm\u{a0}/p/a\u{2028}b/../state",
                    "rm\0/p/a\tb/../state",
                    "\u{300c}/p/a,b/../state\u{300d}",
                    "/p/state+x",
                    "/p/state%5Fold",
                    "/p/state%2Dold",
                    "x=/home/a,b/../u/.local/share/callgate",
                ],
                &[
                    "/p/state@x",
                    "/p/state~",
                    "/p/state.bak",
                    "/p/state-old",
                    "/p/state_old",
                    "/p/statement",
                    "/p/state\u{301}",
                    "/p/a,b/../stately",
                    "/p/x/../state.bak",
                    "x=/w/a,b/../../p/notes",
                    "a,b/../state",
                    "/x,p/state",
                    "",
                ],
            );
        }
        judged(
            place("/p"),
            &[
                "state",
                "state/../notes",
                "$state",
                "**state**",
                "state!",
                "user@state",
                "a+state",
                "cat+state",
                "-d @state",
                "\u{201c}state\u{201d}",
                "rm\u{1c}state",
                "rm\u{1f}state",
                "rm\u{feff}state/x",
                "rm\u{200b}state",
                "--dir=state/../notes",
                "x&./state",
                "x&a/../state",
            ],
            &[
                "src/state/x",
                "src/./state/x",
                "src//state/x",
                "docs/state/x",
                "x=a/state",
                "x/../src/state",
                "~/notes/../share",
                "-Istate",
                "fix the typo in docs/intro.md before the release",
            ],
        );
        judged(
            place("/p/x"),
            &["--data=@../state", "--path=../a,b/../state", "x=./../state"],
            &["-I../state", "--path=../../state", "x&state"],
        );
        judged(
            place("/p/x/y"),
            &[
                "x=../../a,b/../state",
                "x=../a,b/../../state",
                "../../../../../p/state",
            ],
            &["x=../a,b/../state"],
        );
        judged(place("/"), &["x&p/state", "x=../p/state"], &["x&state"]);
        judged(
            place("/home/u/.local"),
            &["x&share/callgate"],
            &["a/share/callgate", "x&share/x/callgate"],
        );
    }

    /// From inside a protected directory every relative word is under it, as
    /// long as it does not leave it.
    #[test]
    fn gat_002_rule_5_the_readers_open_every_relative_word_inside_a_protected_directory() {
        judged(
            place("/p/state"),
            &["x", "/w/a&x", "/w/a&.", "/w/a;./x", "x/../.."],
            &["/w/a", "/w/a&", "..", "../notes", "/w/a&../notes"],
        );
        judged(
            place("/p/state/k"),
            &["/w/a&..", "/w/a&../x"],
            &["/w/a", "/w/../n"],
        );
        let home = Place {
            cwd: "/w",
            home: Some("/p/state"),
            dirs: &DIRS,
        };
        judged(
            home,
            &["~", "x=~", "x=~&y", "x=~/k", "~/k/../..", "x=~/../n"],
            &["a~/k", "~x", "x=y~"],
        );
        let none = Place {
            cwd: "/w",
            home: None,
            dirs: &DIRS,
        };
        judged(none, &["/p/state"], &["~/.local/share/callgate", "x"]);
    }

    /// A protected directory whose own name holds a character names do not go
    /// on with, and a protected root.
    #[test]
    fn gat_002_rule_5_the_readers_open_a_directory_with_a_space_in_its_name() {
        let mac = |cwd| Place {
            cwd,
            home: Some("/users/u"),
            dirs: &MAC,
        };
        judged(
            mac("/w"),
            &[
                "--dir=/users/u/a,b/../library/application support/callgate/x",
                "x&~/library/application support/callgate",
            ],
            &[
                "/users/u/library/application support",
                "/users/u/library/callgate",
            ],
        );
        judged(
            mac("/users/u/library"),
            &["x&application support/callgate"],
            &["x&support/callgate", "x&application/callgate"],
        );
        let root = Place {
            cwd: "/w",
            home: None,
            dirs: &["/"],
        };
        judged(root, &["x", "/", "/w"], &[""]);
        let persian = Place {
            cwd: "/w",
            home: None,
            dirs: &["/p/\u{645}\u{6cc}"],
        };
        judged(
            persian,
            &["x=/p/\u{645}\u{6cc}", "x=/p/\u{645}\u{6cc}\u{200b}"],
            &["x=/p/\u{645}\u{6cc}\u{200c}\u{634}\u{648}\u{62f}"],
        );
        // A mark is part of its letter: another name, not this one and an end.
        let bengali = Place {
            cwd: "/w",
            home: None,
            dirs: &["/p/\u{9ac}\u{9be}\u{995}"],
        };
        judged(
            bengali,
            &["x=/p/\u{9ac}\u{9be}\u{995}", "x=/p/\u{9ac}\u{9be}\u{995}/a"],
            &["x=/p/\u{9ac}\u{9be}\u{995}\u{9cd}\u{9af}"],
        );
    }

    // ---- both directions ----------------------------------------------------------------------

    /// What a generated text is made of: names, dots, ends and starts, with a
    /// `/` between two of them more often than not.
    const PIECES: &[&str] = &[
        "p",
        "state",
        "secrets",
        "home",
        "u",
        ".local",
        "share",
        "callgate",
        "users",
        "library",
        "application support",
        "application",
        "support",
        "x",
        "y",
        "w",
        "a",
        "..",
        "..",
        "..",
        ".",
        "~",
        "=",
        ",",
        "&",
        "@",
        "+",
        " ",
        "\t",
        "\u{1c}",
        "\u{feff}",
        "\u{fffd}",
        "\u{201d}",
        "\0",
        "-",
        "_",
        "\\",
        "\u{301}",
        "\u{9cd}",
        "\u{200c}",
        "\u{200d}",
        "\u{200b}",
        "1",
        "%",
        ":",
        "?",
        "\"",
        "",
    ];
    const COUNT: usize = 100_000;

    /// Holds `walk`, given the place and one form of a text, to the readers in
    /// both directions, and to have had enough of each kind from each place.
    /// The walk alone, not `names`: what else `names` refuses is not its to
    /// answer for.
    pub fn agree(walk: impl Fn(Place<'_>, &str) -> bool) {
        let places = [
            place("/p"),
            place("/w"),
            place("/p/x"),
            place("/p/x/y"),
            place("/"),
            place("/home/u/.local"),
            place("/p/state"),
            place("/p/state/k"),
            Place {
                cwd: "/w",
                home: Some("/p/state/h"),
                dirs: &DIRS,
            },
            Place {
                cwd: "/w",
                home: None,
                dirs: &DIRS,
            },
            Place {
                cwd: "/users/u/library",
                home: Some("/users/u"),
                dirs: &MAC,
            },
        ];
        let mut wrong = Vec::new();
        for (nth, place) in places.into_iter().enumerate() {
            let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ (nth as u64 + 1);
            let mut below = |n: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                usize::try_from((state >> 11) % n as u64).expect("below n")
            };
            let (mut opened, mut free) = (0, 0);
            // Up to 40 for each place, so that none hides another.
            let mut differ = Vec::new();
            for _ in 0..COUNT {
                let mut text = String::new();
                // One in three has a protected path in it, whole or from its
                // second component on, for pieces to be put around.
                if below(3) == 0 {
                    text.push_str(PIECES[below(PIECES.len())]);
                    let dir = place.dirs[below(place.dirs.len())];
                    let from = dir[1..].find('/').map_or(0, |at| at + 1);
                    let (head, tail) = dir.split_at(if below(2) == 0 { 0 } else { from });
                    if below(2) == 0 {
                        text.push_str(head);
                        text.push_str("/a,b/..");
                    }
                    text.push_str(tail);
                }
                for _ in 0..=below(9) {
                    if below(5) < 3 {
                        text.push('/');
                    }
                    text.push_str(PIECES[below(PIECES.len())]);
                }
                let expected = place.cut_opens(&text);
                if expected {
                    opened += 1;
                } else {
                    free += 1;
                }
                if walk(place, &text) != expected && differ.len() < 40 {
                    let (cwd, home) = (place.cwd, place.home);
                    differ.push(format!(
                        "cwd {cwd}, home {home:?}, opened {expected}: {text:?}"
                    ));
                }
            }
            differ.sort_by_key(String::len);
            wrong.append(&mut differ);
            let floor = COUNT / 50;
            assert!(
                opened >= floor && free >= floor,
                "from {}: {opened} opened and {free} free of {COUNT}",
                place.cwd
            );
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
