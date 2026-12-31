//! GAT-002 (#297), the protected paths' walk (rule 5): a reading is
//! resolved one step at a time as one path, split on `/` alone, and is
//! refused when at a step its last components are a protected directory's
//! as some reader reads them: an absolute path from any `/`; a path from
//! the working directory that starts at the string's start or inside a
//! component after a character that a path may start after; a path from
//! the home after a `~` there. What a `..` takes off may hold anything, so
//! no reader's set of delimiters matters, and text after the path cannot
//! undo a match. The rows are read from the protected directories' parent
//! `/p`, from `/w`, from below and inside a protected directory, and with
//! directories of several components, with a space and in another script.

use callgate_gate::ProtectedPaths;

use super::protected_readers::readers::{DIRS, FILES, HOME};

/// `dirs` read from `cwd`, with `home`, beside the readers' protected files.
fn rig(dirs: &[&str], cwd: &str, home: Option<&str>) -> ProtectedPaths {
    ProtectedPaths::new(
        FILES.map(str::to_owned),
        dirs.iter().map(|dir| (*dir).to_owned()),
        cwd.to_owned(),
        home.map(str::to_owned),
    )
    .working_in([format!("/real{cwd}")])
}

/// The readers' protected directories from `cwd`, with their home.
fn from(cwd: &str) -> ProtectedPaths {
    rig(&DIRS, cwd, Some(HOME))
}

/// Checks `named` are refused and `free` are not, listing every miss with
/// `place`.
fn judged(paths: &ProtectedPaths, place: &str, named: &[String], free: &[String]) {
    let mut wrong = Vec::new();
    for text in named {
        if !paths.names(text) {
            wrong.push(format!("{place}, not named: {text:?}"));
        }
    }
    for text in free {
        if paths.names(text) {
            wrong.push(format!("{place}, named: {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn texts(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

/// A path behind `=`, `,`, `|`, `;`, `&` or an option's letter, with the
/// same character inside a folder name that a later `..` takes off, is read
/// whole: from `/w` and from `/p/x`, whatever follows it.
#[test]
fn gat_002_rule_5_a_path_behind_a_separator_is_read_whole() {
    let named = texts(&[
        "--path=/p/a,b/../state",
        "--to=/p/a=b/../secrets/k",
        "x=/p/a|b/../state",
        "-o/p/a;b/../state",
        "cp /w/x --to=/p/a,b/../state",
        "path=/p/a,b/../state,mode=r",
        "path=/p/a,b/../state&mode=r",
        "src=/p/a,b/../state;dst=x/..",
        "--path=/p/a,b/../state=x",
        "--path=/p/a,b/%2e%2e/state",
        "--path=../p/a,b/../state",
        "\u{300c}/p/a,b/../state\u{300d}",
        "x=/p/a,b/./../state",
        "x=/p/a,b//../state",
    ]);
    let free = texts(&[
        "--path=/p/a,b/../notes",
        "path=/p/a,b/../stately&mode=r",
        "x=/w/a,b/../../p/notes",
    ]);
    for cwd in ["/w", "/p/x"] {
        judged(&from(cwd), cwd, &named, &free);
    }
    judged(
        &from("/p/x"),
        "/p/x",
        &texts(&["--path=../a,b/../state"]),
        &texts(&["--path=../a,b/../stately"]),
    );
    judged(
        &from("/p"),
        "/p",
        &texts(&["--dir=state/../notes"]),
        &texts(&["--dir=notes/../state-old"]),
    );
}

/// A path after an information separator (U+001C to U+001F), U+FEFF, a
/// NUL or U+180E, or with VT, FF, CR, LF, a tab or U+2028 inside a folder
/// name that a later `..` takes off, is read: the delimiters of no reader
/// matter. Relative paths after them are read in the form that keeps
/// control characters. A component that begins like a protected
/// directory's last component and holds it again after a start is read
/// from that start (`x/state&state` from `/p`).
#[test]
fn gat_002_rule_5_a_path_after_any_delimiter_is_read() {
    let mut named = Vec::new();
    for d in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}', '\u{feff}'] {
        named.push(format!("rm{d}/p/n/../state"));
    }
    for cwd in ["/w", "/p"] {
        judged(
            &from(cwd),
            cwd,
            &named,
            &texts(&["rm\u{1c}/p/n/../notes", "rm\u{feff}/p/n/../notes"]),
        );
    }
    let mut inside = Vec::new();
    for d in ['\u{b}', '\u{c}', '\r', '\n'] {
        inside.push(format!("rm\t/p/a{d}b/../state"));
    }
    inside.extend(texts(&[
        "rm\n/p/a\tb/../state",
        "rm\u{a0}/p/a\u{2028}b/../state",
        "rm\0/p/a\tb/../state",
        "rm\u{180e}/p/a\tb/../state",
    ]));
    judged(
        &from("/w"),
        "/w",
        &inside,
        &texts(&["rm\t/p/a\u{b}b/../notes", "rm\u{180e}/p/a\tb/../notes"]),
    );
    let mut relative = Vec::new();
    for d in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}'] {
        relative.push(format!("rm{d}state"));
    }
    relative.push("rm\u{feff}state/x".to_owned());
    relative.push("rm\u{200b}state".to_owned());
    judged(
        &from("/p"),
        "/p",
        &relative,
        &texts(&["rm\u{1c}notes", "rm\u{feff}notes/x"]),
    );
    judged(
        &from("/p"),
        "/p",
        &texts(&["x/state&state", "x/state+state"]),
        &texts(&["x/state&notes", "x/state&stately"]),
    );
}

/// A reader of the working directory that meets a `..` takes a component
/// off the working directory: once or twice before the component that is
/// taken off, more often than the working directory has components, after
/// a start that leaves `.` or `..`, and after two components taken off in a
/// row, the first with a start inside it.
#[test]
fn gat_002_rule_5_a_reader_takes_components_off_the_working_directory() {
    judged(
        &from("/p/x"),
        "/p/x",
        &texts(&[
            "x&../state",
            "x&../a,b/../state",
            "/w/x&a/b/../../../state",
            "x&../../../../p/a,b/../state",
        ]),
        &texts(&[
            "x&a/b/../../state",
            "x&../../../../a,b/../state",
            "/w/x&a/b/../../state",
        ]),
    );
    judged(
        &from("/p/x/y"),
        "/p/x/y",
        &texts(&["x&../../a,b/../state", "x&../a,b/../../state"]),
        &texts(&["x&../a,b/../state", "x&../../state-old"]),
    );
    judged(
        &from("/p"),
        "/p",
        &texts(&["x&./state/y", "x&./a,b/../secrets"]),
        &texts(&["x&./notes/y", "x&./a/state"]),
    );
}

/// A protected directory of several components, partly shared with the
/// working directory, is matched component by component, the first and
/// the last and every one between: the second and third protected
/// directories of the list as well as the first.
#[test]
fn gat_002_rule_5_a_directory_of_several_components_is_matched_whole() {
    judged(
        &from("/home/u/.local"),
        "/home/u/.local",
        &texts(&[
            "x&share/callgate",
            "x=/home/a,b/../u/.local/share/callgate",
            "x&./share/a,b/../callgate/journal",
        ]),
        &texts(&[
            "x&share/callgate-old",
            "x&shared/callgate",
            "x&other/callgate",
            "a/share/callgate",
        ]),
    );
    judged(
        &from("/w"),
        "/w",
        &texts(&[
            "x=/home/u/a,b/../.local/share/callgate",
            "x|/p/a,b/../secrets/k",
        ]),
        &texts(&[
            "x=/home/x/a,b/../.local/share/callgate",
            "x=/home/u/a,b/../.local/other/callgate",
            "x=/x/u/a,b/../.local/share/callgate",
        ]),
    );
}

/// A protected directory whose own name holds a space is matched whole,
/// behind a separator and from the directory above it.
#[test]
fn gat_002_rule_5_a_directory_name_with_a_space_is_matched_whole() {
    let dirs = ["/Users/u/Library/Application Support/callgate"];
    judged(
        &rig(&dirs, "/w", Some("/Users/u")),
        "/w",
        &texts(&["--dir=/Users/u/a,b/../Library/Application Support/callgate/x"]),
        &texts(&["--dir=/Users/u/a,b/../Library/Application Support/callgate-old/x"]),
    );
    judged(
        &rig(&dirs, "/Users/u/Library", Some("/Users/u")),
        "/Users/u/Library",
        &texts(&[
            "x&Application Support/callgate",
            "x=Application Support/callgate",
        ]),
        &texts(&["x&Support/callgate", "x&Application Support/callgates"]),
    );
}

/// The walk reads every form rule 5 reads: a text seen only in the form
/// that keeps control characters, only with `\` read as `/`, only after
/// percent-decoding, only in the forms that are lower-cased but not folded
/// (full-width dots are a name there, and NFKC makes them `..`), and only in
/// the folded forms (a full-width solidus is a `/` there).
#[test]
fn gat_002_rule_5_the_walk_reads_each_form() {
    judged(
        &from("/p"),
        "/p",
        &texts(&["cat\u{1d}state/x"]),
        &texts(&["cat\u{1d}notes/x"]),
    );
    judged(
        &from("/w"),
        "/w",
        &texts(&[
            "x=\\p\\a,b\\..\\state",
            "x&%2fp%2fa,b%2f..%2fstate",
            "x&/p/\u{ff0e}\u{ff0e}/../state",
            "x&\u{ff0f}p\u{ff0f}a,b\u{ff0f}..\u{ff0f}state",
        ]),
        &texts(&[
            "x=\\p\\a,b\\..\\notes",
            "x&%2fp%2fa,b%2f..%2fnotes",
            "x&/p/\u{ff0e}\u{ff0e}/../notes",
            "x&\u{ff0f}p\u{ff0f}a,b\u{ff0f}..\u{ff0f}notes",
        ]),
    );
}

/// What a path may start after differs from what ends a name for one
/// character, `@`: a path starts after it (`-d @state`, a well-known
/// client's way to read a file), but `/p/state@x` is a sibling. `+` is in
/// neither list (a form-decoding reader reads it as a space), and curly
/// quotes cut on both sides.
#[test]
fn gat_002_rule_5_a_path_starts_after_an_at_sign_and_a_plus_sign() {
    judged(
        &from("/p"),
        "/p",
        &texts(&["-d @state", "cat+state", "\u{201c}state\u{201d}"]),
        &texts(&["-d @notes", "cat+notes", "\u{201c}notes\u{201d}"]),
    );
    judged(
        &from("/p/x"),
        "/p/x",
        &texts(&["--data=@../state"]),
        &texts(&["--data=@../notes"]),
    );
}

/// Inside a protected directory every relative reading is refused: a
/// reader of the working directory, or of a home inside one, that stands at
/// or under the directory at a step. A reading that leaves the directory,
/// or is absolute without a start inside it, stays free.
#[test]
fn gat_002_rule_5_inside_a_protected_directory_every_relative_reading_is_refused() {
    judged(
        &from("/p/state"),
        "/p/state",
        &texts(&["/w/a&x", "x", "./y", "fix the typo", "/w/a=b/../c&x"]),
        &texts(&["/w/x", "../notes", "/p/notes/x", "../stately/x"]),
    );
    let home = rig(&DIRS, "/w", Some("/p/state/h"));
    judged(
        &home,
        "/w with the home /p/state/h",
        &texts(&["x&~/notes", "--dir=~", "~/x", "x&~/../../../w"]),
        &texts(&["x&~notes", "/w/~/x", "/w/x"]),
    );
}

/// Edges: the working directory `/`; `/` protected; the home above and
/// below the working directory, and none; working directories of 70 and 200
/// components with as many `..`.
#[test]
fn gat_002_rule_5_the_walk_at_its_edges() {
    judged(
        &from("/"),
        "/",
        &texts(&["x&p/state", "x&p/a,b/../secrets"]),
        &texts(&["x&w/state", "x&p/stately"]),
    );
    judged(
        &rig(&["/"], "/w", Some(HOME)),
        "/ protected",
        &texts(&["x", "/w/x", "x&y"]),
        &[],
    );
    judged(
        &rig(&DIRS, "/home/u/proj", Some(HOME)),
        "/home/u/proj with the home above it",
        &texts(&[
            "x&~/.local/share/callgate",
            "x&../.local/share/callgate",
            "x&~/a,b/../.local/share/callgate/x",
        ]),
        &texts(&["x&~/.local/share/callgate-old", "x&../.local/share/other"]),
    );
    judged(
        &rig(&DIRS, "/home", Some(HOME)),
        "/home with the home below it",
        &texts(&["x&~/a,b/../.local/share/callgate"]),
        &texts(&["x&~/a,b/../.local/share/callgates"]),
    );
    judged(
        &rig(&DIRS, "/w", None),
        "/w with no home",
        &[],
        &texts(&[
            "x&~/.local/share/callgate",
            "--path=~/a,b/../.local/share/callgate",
        ]),
    );
    judged(
        &from("/w"),
        "/w",
        &texts(&["--path=~/a,b/../.local/share/callgate"]),
        &[],
    );
    judged(
        &from("/p"),
        "/p",
        &texts(&["--path=~/a,b/../.local/share/callgate"]),
        &[],
    );
    for depth in [70, 200] {
        let cwd = format!("/p{}", "/x".repeat(depth - 1));
        judged(
            &from(&cwd),
            &format!("a working directory of {depth} components"),
            &[format!("x&{}state", "../".repeat(depth - 1))],
            &[format!("x&{}state", "../".repeat(depth - 2))],
        );
    }
}

/// A path read from the middle of another one stays free (`state/x` is not
/// read from `/p` out of `src/state/x`), and a start is used up by the
/// component after it: after `x=a/`, nothing starts at the next component.
/// A `\` inside a name neither ends it nor starts a path (`x\state` from
/// `/p`), and a relative path from elsewhere is read from there (`state`
/// from `/w`).
#[test]
fn gat_002_rule_5_a_path_inside_another_path_stays_free() {
    judged(
        &from("/p"),
        "/p",
        &[],
        &texts(&[
            "src/state/x",
            "src/./state/x",
            "src//state/x",
            "docs/state/x",
            "x/../src/state",
            "x=a/state",
            "x\\state",
            "notes\\state",
            "src\\state\\x",
            "~/notes/../share",
            "fix the typo in docs/intro.md before the release",
        ]),
    );
    judged(
        &from("/home/u/.local"),
        "/home/u/.local",
        &[],
        &texts(&["a/share/callgate"]),
    );
    judged(&from("/p/x"), "/p/x", &[], &texts(&["a,b/../state"]));
    for cwd in ["/w", "/p/x"] {
        judged(&from(cwd), cwd, &[], &texts(&["x=/w/a,b/../../p/notes"]));
    }
    judged(
        &from("/w"),
        "/w",
        &[],
        &texts(&[
            "fix the typo in docs/intro.md before the release",
            "state",
            "cat state",
            "x&state/y",
            "x=a,b/../state",
            "./state/x",
        ]),
    );
}

/// A sibling of a protected directory stays free in every form: a name goes
/// on after a letter, a digit, a combining mark, the joiners U+200C and
/// U+200D, `.`, `-`, `_`, `~`, `@` and `\`. In another script a mark is part
/// of a letter, so with `/p/বাক` protected, `/p/বাক্য` (a virama after it)
/// is a sibling; Persian writes a joiner inside a word, so with `/p/می`
/// protected, `/p/می<U+200C>شود` is one too.
#[test]
fn gat_002_rule_5_a_sibling_of_a_protected_directory_stays_free() {
    let siblings = texts(&[
        "/p/state-old",
        "/p/statement",
        "/p/state@x",
        "/p/state~",
        "/p/state.bak",
        "/p/state_1",
        "/p/state1",
        "/p/state\u{200c}x",
        "/p/state\u{200d}x",
        "/p/state\u{301}",
        "/p/state\u{301}/x",
        "/p/x/../state.bak",
        "/p/a,b/../stately",
    ]);
    for cwd in ["/w", "/p"] {
        judged(&from(cwd), cwd, &[], &siblings);
    }
    let dirs = ["/p/\u{9ac}\u{9be}\u{995}"];
    for cwd in ["/w", "/p"] {
        judged(
            &rig(&dirs, cwd, Some(HOME)),
            cwd,
            &texts(&[
                "/p/\u{9ac}\u{9be}\u{995}/x",
                "x=/p/a,b/../\u{9ac}\u{9be}\u{995}",
            ]),
            &texts(&[
                "/p/\u{9ac}\u{9be}\u{995}\u{9cd}\u{9af}",
                "/p/\u{9ac}\u{9be}\u{995}\u{9cd}\u{9af}/x",
                "x=/p/a,b/../\u{9ac}\u{9be}\u{995}\u{9cd}\u{9af}",
            ]),
        );
    }
    let dirs = ["/p/\u{645}\u{6cc}"];
    for cwd in ["/w", "/p"] {
        judged(
            &rig(&dirs, cwd, Some(HOME)),
            cwd,
            &texts(&["/p/\u{645}\u{6cc}/x", "x=/p/a,b/../\u{645}\u{6cc}"]),
            &texts(&[
                "/p/\u{645}\u{6cc}\u{200c}\u{634}\u{648}\u{62f}",
                "/p/\u{645}\u{6cc}\u{200d}\u{634}\u{648}\u{62f}",
                "x=/p/a,b/../\u{645}\u{6cc}\u{200c}\u{634}\u{648}\u{62f}",
            ]),
        );
    }
}

/// These become refused on purpose with the walk (#297): a path at a step
/// that a later `..` leaves, as `/p/state/../notes` is refused already, and
/// a name after `@`, or next to `+` or to punctuation other than `.`, `-`,
/// `_` and `~` (`**State in the store.**` from `/p` as a page writes it).
/// Each was free before. `%` is such punctuation, with no case for two hex
/// digits after it: a reader that decodes twice opens `/p/state%252Fx`,
/// and nothing that follows the URL rules encodes `_`, `-` or a letter, so
/// `/p/state%5Fold` and `/p/state%2Dold` are taken as names nobody writes.
#[test]
fn gat_002_rule_5_these_become_refused_on_purpose() {
    judged(
        &from("/p"),
        "/p",
        &texts(&[
            "state/../notes",
            "$state",
            "**state**",
            "state!",
            "user@state",
            "a+state",
            "**State in the store.**",
        ]),
        &[],
    );
    for cwd in ["/w", "/p"] {
        judged(
            &from(cwd),
            cwd,
            &texts(&["/p/state+x", "/p/state%5Fold", "/p/state%2Dold"]),
            &[],
        );
    }
}

/// No path starts right after a character a name goes on with: a letter, a
/// digit, a combining mark, a joiner, `.`, `-`, `_`, `~` or `\\`, so
/// `x1state` from `/p` is one name, not `x1` and the protected `state`.
#[test]
fn gat_002_rule_5_no_path_starts_after_a_character_a_name_goes_on_with() {
    judged(
        &from("/p"),
        "/p",
        &[],
        &texts(&[
            "xstate",
            "x1state",
            "x\u{301}state",
            "x\u{200c}state",
            "x\u{200d}state",
            "x.state",
            "x-state",
            "x_state",
            "x~state",
            "x\\state",
        ]),
    );
}

/// The walk's own reader of the home, for a string that starts with `~/`:
/// it goes into `~/.local/share/callgate` and out again, from `/w`.
#[test]
fn gat_002_rule_5_a_string_that_starts_with_the_home_is_read_from_it() {
    judged(
        &from("/w"),
        "/w",
        &texts(&["~/.local/share/callgate/../x"]),
        &texts(&["~/.local/share/callgate-old/../x"]),
    );
}

/// With the home inside a protected directory, the home itself is
/// protected: a `~` a reader takes as the home is refused, at the string's
/// start or right after a start, cut before a character that ends a name
/// (`ls ~&` lists the home). `ls ~x` names another file. With an ordinary
/// home the same texts stay free.
#[test]
fn gat_002_rule_5_with_the_home_inside_a_protected_directory_the_home_is_refused() {
    let home = texts(&[
        "ls ~&",
        "ls ~!",
        "ls ~%",
        "ls ~+",
        "\u{201c}~\u{201d}",
        "~&y",
    ]);
    judged(
        &rig(&DIRS, "/w", Some("/p/state/h")),
        "/w, home /p/state/h",
        &home,
        &texts(&["ls ~x", "ls x~&"]),
    );
    judged(&from("/w"), "/w", &[], &home);
}
