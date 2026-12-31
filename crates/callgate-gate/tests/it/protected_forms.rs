//! GAT-002 (#297), rule 5 of the protected paths: one row for each way it
//! reads a string that the generated row holds only by chance or not at
//! all, read from the protected directories' parent `/p` and from `/w`.

use callgate_gate::ProtectedPaths;

/// The protected paths, read from `cwd`, with `~` as `/home/u`.
fn from(cwd: &str) -> ProtectedPaths {
    ProtectedPaths::new(
        [
            "/p/callgate.toml".to_owned(),
            "/p/state/journal.db".to_owned(),
        ],
        ["/p/state".to_owned(), "/p/secrets".to_owned()],
        cwd.to_owned(),
        Some("/home/u".to_owned()),
    )
}

/// Checks `named` are refused and `free` are not from `cwd`, listing every
/// miss.
fn judged(cwd: &str, named: &[&str], free: &[&str]) {
    let paths = from(cwd);
    let mut wrong = Vec::new();
    for text in named {
        if !paths.names(text) {
            wrong.push(format!("from {cwd}, not named: {text:?}"));
        }
    }
    for text in free {
        if paths.names(text) {
            wrong.push(format!("from {cwd}, named: {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Text with a `%` is read whatever names it holds: a URL reader decodes
/// once more after the decoded readings, so a directory's name spelled in
/// four rounds of encoding is still its name.
#[test]
fn gat_002_rule_5_text_with_a_percent_is_read_whatever_names_it_holds() {
    judged(
        "/w",
        &["/p/%25252573tate/x", "file:///p/%25252573ecrets"],
        &["/p/%25252573tately/x"],
    );
    judged("/p", &["%25252573tate/x"], &["%25252573tately/x"]);
}

/// With no scheme, a leading `//host` is taken off, as a URL reader reads
/// it against a base URL: `//h/p/x/../state` is `/p/state`.
#[test]
fn gat_002_rule_5_a_leading_host_is_taken_off_with_no_scheme() {
    for cwd in ["/p", "/w"] {
        judged(cwd, &["//h/p/x/../state"], &["//h/p/x/../notes"]);
    }
    judged(
        "/w",
        &["//localhost/p/./secrets/k"],
        &["//localhost/p/./notes/k"],
    );
}

/// A string is cut at quotes and brackets alone, as rule 4 cuts, so `,`,
/// `=`, `;` and `|` inside a bracketed path stay in it.
#[test]
fn gat_002_rule_5_a_bracketed_path_keeps_its_separators() {
    judged(
        "/w",
        &[
            "{/p/a,b/../secrets}",
            "[/p/a=b/../state\"",
            "(/p/a;b/../state)",
            "</p/a|b/../secrets>",
        ],
        &["{/p/a,b/../notes}", "(/p/a;b/../stately)"],
    );
}

/// A string is cut at each quote mark alone, as a JSON or shell reader
/// takes a string out, so brackets and the other quote marks stay inside
/// it.
#[test]
fn gat_002_rule_5_a_quoted_string_keeps_its_brackets_and_other_quote_marks() {
    judged(
        "/w",
        &["{\"u\":\" file:/p/a(b/../state?q\u{3000}\"}"],
        &["{\"u\":\" file:/p/a(b/../notes?q\u{3000}\"}"],
    );
    judged(
        "/p",
        &["[\"`file:a]/../state\"]", "[\"state/..}\"]"],
        &["[\"`file:a]/../notes\"]"],
    );
}

/// A string is also read with only what a WHATWG URL reader trims at
/// either end taken off (C0 controls and U+0020): `..` followed by a
/// Unicode space is then a name under the directory.
#[test]
fn gat_002_rule_5_a_string_is_read_trimmed_as_a_url_reader_trims_it() {
    judged(
        "/p",
        &["\" state/..\u{a0}\"", "\u{1} state/..\u{a0}\u{feff}"],
        &["\" notes/..\u{a0}\""],
    );
}
