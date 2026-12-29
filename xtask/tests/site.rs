//! DX-003 (#693): `cargo xtask site`, the documentation site's stage and its
//! checks. The design note 8167824940 and the ruling 8167891071 on #693.
//!
//! - `site stage --root <repo> --out <dir>` copies the pages `site/SUMMARY.md`
//!   lists, the files they include and the images they show, at the
//!   repository's own paths, with the theme and `book.toml`. A link to a
//!   repository file that is not a site page becomes a link to that file on
//!   `main`; a link to a path that does not exist fails the stage.
//! - `site check --root <repo> --book <dir> --default-theme <dir>` reads the
//!   built site:
//!   - every page has one Content-Security-Policy, the first element of its
//!     `head`, exactly the site's policy;
//!   - no inline script and no `on…` attribute;
//!   - every reference a page loads is relative, and `<base>`, frames,
//!     embeds and objects are refused; a link in the text to another site is
//!     not a reference and passes;
//!   - no `url(` and no `@import` in the CSS, in a file, an attribute or a
//!     `<style>`;
//!   - every file that is not a page is byte for byte a file of
//!     `site/theme/` (by its name, a hash in it or not), the logo, or an
//!     image of `docs/`, and any other kind of file fails;
//!   - no line of 40 or more characters in `site/theme/` is a line of the
//!     default theme the pinned mdBook writes;
//!   - every internal link and its anchor resolve, and a repository link
//!     names a path in the checkout and, for a Markdown file, one of its
//!     headings;
//!   - a page that does not parse fails.
//!
//! Each row builds its repository and its built site in a temporary
//! directory, so it needs no mdBook.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The policy every page carries (the ruling 8167891071, section 6).
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
                      img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; \
                      form-action 'none'";
const REPOSITORY: &str = "https://github.com/shihabshahrier/callgate/blob/main/";

/// What `xtask` printed, and how it exited.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn says(&self, text: &str) -> bool {
        self.stdout.contains(text) || self.stderr.contains(text)
    }
}

fn xtask(args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .output()
        .expect("run xtask");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn write(path: &Path, text: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().expect("a parent")).expect("create the directory");
    fs::write(path, text).expect("write the file");
}

fn text(path: &Path) -> String {
    fs::read_to_string(path).expect("read the file")
}

fn s(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// A repository with a site: the theme, the logo, a summary, two pages and
/// a document that is not a page.
struct Repo {
    _dir: tempfile::TempDir,
    root: PathBuf,
    book: PathBuf,
    default_theme: PathBuf,
}

const ICON: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"></svg>\n";
const CSS: &str = "body { color: #111; }\n";
const JS: &str = "// The site's own script.\n";

/// A page's `head`, its references written as mdBook writes them from a
/// page `to_root` below the site's root (`{{ resource }}`).
fn head(to_root: &str, extra: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{POLICY}\">\n\
         <meta charset=\"utf-8\">\n<title>t</title>\n\
         <link href=\"{to_root}css/general-0123abcd.css\" rel=\"stylesheet\">\n\
         <link href=\"{to_root}favicon-89abcdef.svg\" rel=\"icon\">\n\
         <script defer src=\"{to_root}book-456789ab.js\"></script>\n{extra}</head>\n"
    )
}

fn page(to_root: &str, head_extra: &str, body: &str) -> String {
    format!(
        "{}<body>\n{body}\n</body>\n</html>\n",
        head(to_root, head_extra)
    )
}

fn repo() -> Repo {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let root = dir.path().join("repo");
    write(
        &root.join("site/theme/index.hbs"),
        "<!-- the site's own template -->\n",
    );
    write(&root.join("site/theme/css/general.css"), CSS);
    write(&root.join("site/theme/book.js"), JS);
    write(&root.join("docs/assets/logo/callgate-icon.svg"), ICON);
    write(
        &root.join("docs/assets/logo/gen.py"),
        "print('not a page')\n",
    );
    write(&root.join("docs/assets/logo/callgate-logo.svg"), ICON);
    write(
        &root.join("site/SUMMARY.md"),
        "# Summary\n\n[callgate](README.md)\n- [CLI](docs/reference/cli.md)\n",
    );
    write(
        &root.join("site/book.toml"),
        "[book]\ntitle = \"callgate\"\n",
    );
    write(
        &root.join("README.md"),
        "# callgate\n\n<img src=\"docs/assets/logo/callgate-logo.svg\" alt=\"callgate\">\n\n\
         See the [CLI](docs/reference/cli.md#exit-status), the [roadmap](docs/roadmap.md#phases) \
         and [another site](https://example.com/).\n",
    );
    write(
        &root.join("docs/reference/cli.md"),
        "# CLI\n\n## Exit status\n\nBack [home](../../README.md).\n",
    );
    write(
        &root.join("docs/roadmap.md"),
        "# Roadmap\n\n## Phases\n\nNot a page.\n",
    );

    let book = dir.path().join("book");
    write(
        &book.join("index.html"),
        page(
            "",
            "",
            "<main><h1 id=\"callgate\">callgate</h1>\n\
             <img src=\"docs/assets/logo/callgate-logo.svg\" alt=\"callgate\">\n\
             <p><a href=\"docs/reference/cli.html#exit-status\">CLI</a>, \
             <a href=\"https://github.com/shihabshahrier/callgate/blob/main/docs/roadmap.md#phases\">roadmap</a> \
             and <a href=\"https://example.com/\">another site</a>.</p></main>",
        ),
    );
    write(
        &book.join("docs/reference/cli.html"),
        page(
            "../../",
            "",
            "<main><h1 id=\"cli\">CLI</h1><h2 id=\"exit-status\">Exit status</h2>\
             <p><a href=\"../../index.html\">home</a></p></main>",
        ),
    );
    write(&book.join("css/general-0123abcd.css"), CSS);
    write(&book.join("book-456789ab.js"), JS);
    write(&book.join("favicon-89abcdef.svg"), ICON);
    write(&book.join("docs/assets/logo/callgate-logo.svg"), ICON);
    write(&book.join(".nojekyll"), "");

    let default_theme = dir.path().join("default-theme");
    write(
        &default_theme.join("index.hbs"),
        "        <link rel=\"stylesheet\" href=\"{{ resource \"css/variables.css\" }}\">\n",
    );
    Repo {
        _dir: dir,
        root,
        book,
        default_theme,
    }
}

fn check(repo: &Repo) -> Run {
    xtask(&[
        "site",
        "check",
        "--root",
        s(&repo.root),
        "--book",
        s(&repo.book),
        "--default-theme",
        s(&repo.default_theme),
    ])
}

/// The check fails, and names `what` and the file.
fn refused(repo: &Repo, file: &str, what: &str) {
    let run = check(repo);
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.says(file) && run.says(what),
        "{file}, {what}:\n{}\n{}",
        run.stdout,
        run.stderr
    );
}

fn edit(path: &Path, from: &str, to: &str) {
    let old = text(path);
    assert!(old.contains(from), "{from:?} is not in {}", path.display());
    write(path, old.replacen(from, to, 1));
}

#[test]
fn dx_003_a_site_of_the_theme_and_the_docs_passes_the_check() {
    let repo = repo();
    let run = check(&repo);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

#[test]
fn dx_003_a_page_without_the_policy_first_in_its_head_fails() {
    let policy = format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{POLICY}\">\n");
    let cases: [(&str, String); 4] = [
        ("no policy", String::new()),
        ("not first", format!("<meta charset=\"utf-8\">\n{policy}")),
        (
            "another policy",
            policy.replace("connect-src 'none'", "connect-src https:"),
        ),
        ("two policies", format!("{policy}{policy}")),
    ];
    for (case, replacement) in cases {
        let repo = repo();
        let index = repo.book.join("index.html");
        edit(&index, &policy, &replacement);
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(
            run.says("index.html") && run.says("Content-Security-Policy"),
            "{case}"
        );
    }
}

#[test]
fn dx_003_an_inline_script_or_an_on_attribute_fails() {
    for (case, body) in [
        ("an inline script", "<script>window.print()</script>"),
        ("an empty script with no src", "<script></script>"),
        (
            "a script with a src and text",
            "<script src=\"book-456789ab.js\">go()</script>",
        ),
        ("an on attribute", "<button onclick=\"go()\">go</button>"),
    ] {
        let repo = repo();
        edit(
            &repo.book.join("index.html"),
            "</main>",
            &format!("{body}</main>"),
        );
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(run.says("index.html"), "{case}");
    }
}

#[test]
fn dx_003_a_reference_that_is_not_relative_fails() {
    for (case, element) in [
        (
            "an image on another host",
            "<img src=\"https://example.com/a.png\" alt=\"\">",
        ),
        (
            "a srcset candidate",
            "<img src=\"a.png\" srcset=\"a.png 1x, //example.com/b.png 2x\" alt=\"\">",
        ),
        (
            "a stylesheet",
            "<link href=\"https://example.com/a.css\" rel=\"stylesheet\">",
        ),
        (
            "a script from the root",
            "<script src=\"/book.js\"></script>",
        ),
        (
            "a poster",
            "<video poster=\"https://example.com/p.png\"></video>",
        ),
        (
            "a form's action",
            "<form action=\"https://example.com/\"></form>",
        ),
        (
            "a button's formaction",
            "<button formaction=\"https://example.com/\">x</button>",
        ),
        (
            "an SVG href",
            "<svg><use href=\"https://example.com/i.svg#a\"></use></svg>",
        ),
        (
            "an SVG xlink:href",
            "<svg><image xlink:href=\"https://example.com/i.png\"></image></svg>",
        ),
        (
            "a refresh",
            "<meta http-equiv=\"refresh\" content=\"0; url=https://example.com/\">",
        ),
        (
            "a ping",
            "<a href=\"https://example.com/\" ping=\"https://example.com/p\">x</a>",
        ),
    ] {
        let repo = repo();
        edit(
            &repo.book.join("index.html"),
            "</main>",
            &format!("{element}</main>"),
        );
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(run.says("index.html"), "{case}");
    }
}

#[test]
fn dx_003_a_base_a_frame_an_embed_or_an_object_fails() {
    // Each to a file the site has, so only the element itself is refused.
    for element in [
        "<base href=\"index.html\">",
        "<iframe src=\"index.html\"></iframe>",
        "<frame src=\"index.html\">",
        "<embed src=\"favicon-89abcdef.svg\">",
        "<object data=\"favicon-89abcdef.svg\"></object>",
    ] {
        let repo = repo();
        edit(
            &repo.book.join("index.html"),
            "</main>",
            &format!("{element}</main>"),
        );
        let run = check(&repo);
        assert_eq!(
            run.code,
            Some(1),
            "{element}:\n{}\n{}",
            run.stdout,
            run.stderr
        );
    }
}

#[test]
fn dx_003_a_url_or_an_import_in_css_fails() {
    for (case, file, from, to) in [
        (
            "a url in the theme's CSS",
            "site",
            "color: #111;",
            "background: url(a.png);",
        ),
        (
            "an import in the theme's CSS",
            "site",
            "body {",
            "@import \"a.css\";\nbody {",
        ),
        (
            "a url in a style attribute",
            "page",
            "<main>",
            "<main style=\"background: url(a.png)\">",
        ),
        (
            "a url in a style element",
            "head",
            "</head>",
            "<style>body { background: url(a.png); }</style>\n</head>",
        ),
    ] {
        let repo = repo();
        match file {
            "site" => {
                edit(&repo.root.join("site/theme/css/general.css"), from, to);
                edit(&repo.book.join("css/general-0123abcd.css"), from, to);
            }
            _ => edit(&repo.book.join("index.html"), from, to),
        }
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
    }
}

#[test]
fn dx_003_every_shipped_file_comes_from_the_theme_or_the_docs() {
    // A file no theme file and no image of the docs is: a font mdBook would
    // write, a script that is not the theme's, an image not in the docs.
    for (case, path, bytes) in [
        (
            "a font",
            "fonts/open-sans-v17-all-charsets-regular.woff2",
            b"wOF2".as_slice(),
        ),
        (
            "another script",
            "book-456789ab.js",
            b"// another\n".as_slice(),
        ),
        (
            "an image not in the docs",
            "docs/assets/logo/other.svg",
            ICON.as_bytes(),
        ),
        (
            "a file of another kind",
            "searchindex.json",
            b"{}".as_slice(),
        ),
        // A kind the site never ships, even when the theme has the file.
        (
            "a font the theme holds",
            "fonts/a.woff2",
            b"wOF2".as_slice(),
        ),
        (
            "the not-found page",
            "404.html",
            page("", "", "<main>not found</main>").as_bytes(),
        ),
    ] {
        let repo = repo();
        write(&repo.book.join(path), bytes);
        if case == "a font the theme holds" {
            write(&repo.root.join("site/theme").join(path), bytes);
        }
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(run.says(path.rsplit('/').next().expect("a name")), "{case}");
    }
}

#[test]
fn dx_003_a_theme_line_copied_from_the_default_theme_fails() {
    let repo = repo();
    write(
        &repo.root.join("site/theme/index.hbs"),
        "<!-- ours -->\n<link rel=\"stylesheet\" href=\"{{ resource \"css/variables.css\" }}\">\n",
    );
    refused(&repo, "index.hbs", "default theme");
}

#[test]
fn dx_003_a_page_that_does_not_parse_fails() {
    for (case, bytes) in [
        (
            "a duplicate attribute",
            page("", "", "<main><p class=\"a\" class=\"b\">x</p></main>").into_bytes(),
        ),
        (
            "not UTF-8",
            [page("", "", "<main>").as_bytes(), b"\xff\xfe", b"</main>"].concat(),
        ),
    ] {
        let repo = repo();
        write(&repo.book.join("index.html"), bytes);
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(run.says("index.html"), "{case}");
    }
}

#[test]
fn dx_003_a_link_to_a_missing_page_or_anchor_fails() {
    for (case, from, to) in [
        (
            "a missing page",
            "docs/reference/cli.html#exit-status",
            "docs/reference/none.html",
        ),
        (
            "a missing anchor",
            "docs/reference/cli.html#exit-status",
            "docs/reference/cli.html#none",
        ),
        (
            "a missing anchor on the same page",
            "docs/reference/cli.html#exit-status",
            "#none",
        ),
    ] {
        let repo = repo();
        edit(&repo.book.join("index.html"), from, to);
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(run.says("index.html"), "{case}");
    }
}

#[test]
fn dx_003_a_repository_link_to_a_missing_path_or_heading_fails() {
    let link = format!("{REPOSITORY}docs/roadmap.md#phases");
    for (case, to) in [
        ("a missing path", format!("{REPOSITORY}docs/none.md")),
        (
            "a missing heading",
            format!("{REPOSITORY}docs/roadmap.md#none"),
        ),
    ] {
        let repo = repo();
        edit(&repo.book.join("index.html"), &link, &to);
        let run = check(&repo);
        assert_eq!(run.code, Some(1), "{case}:\n{}\n{}", run.stdout, run.stderr);
        assert!(run.says("index.html"), "{case}");
    }
}

fn stage(repo: &Repo) -> (Run, PathBuf) {
    let out = repo.root.parent().expect("a parent").join("staged");
    let run = xtask(&["site", "stage", "--root", s(&repo.root), "--out", s(&out)]);
    (run, out)
}

#[test]
fn dx_003_the_stage_keeps_site_links_and_makes_other_repository_links_links_on_main() {
    let repo = repo();
    let (run, out) = stage(&repo);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    let readme = text(&out.join("src/README.md"));
    // A site page stays a relative link; a repository file that is not a
    // page becomes a link to it on main; another site's link is untouched.
    assert!(
        readme.contains("](docs/reference/cli.md#exit-status)"),
        "{readme}"
    );
    assert!(
        readme.contains(&format!("]({REPOSITORY}docs/roadmap.md#phases)")),
        "{readme}"
    );
    assert!(readme.contains("](https://example.com/)"), "{readme}");
    let cli = text(&out.join("src/docs/reference/cli.md"));
    assert!(cli.contains("](../../README.md)"), "{cli}");
    // The summary, the theme and the book's settings are staged; the logo
    // as the favicon too.
    assert!(out.join("src/SUMMARY.md").is_file() && out.join("book.toml").is_file());
    assert_eq!(text(&out.join("theme/css/general.css")), CSS);
    assert_eq!(text(&out.join("theme/favicon.svg")), ICON);
}

#[test]
fn dx_003_the_stage_holds_only_the_pages_and_the_images_they_show() {
    let repo = repo();
    let (run, out) = stage(&repo);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(out.join("src/docs/assets/logo/callgate-logo.svg").is_file());
    for left_out in [
        "src/docs/assets/logo/gen.py",
        "src/docs/roadmap.md",
        "src/docs/assets/logo/callgate-icon.svg",
    ] {
        assert!(!out.join(left_out).exists(), "{left_out} was staged");
    }
}

#[test]
fn dx_003_a_link_to_a_path_that_does_not_exist_fails_the_stage() {
    let repo = repo();
    edit(
        &repo.root.join("docs/reference/cli.md"),
        "../../README.md",
        "../none.md",
    );
    let (run, _) = stage(&repo);
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.says("cli.md") && run.says("none.md"),
        "{}\n{}",
        run.stdout,
        run.stderr
    );
}

#[test]
fn dx_003_a_link_in_the_text_from_the_hosts_root_fails() {
    // The reviewer's finding 3 of 8172816509 on #726: a browser takes it to
    // the host's root, and the site may be served from a path below it.
    let repo = repo();
    edit(
        &repo.book.join("index.html"),
        "</main>",
        "<a href=\"/index.html\">home</a></main>",
    );
    let run = check(&repo);
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.says("index.html") && run.says("/index.html"),
        "{}\n{}",
        run.stdout,
        run.stderr
    );
}
