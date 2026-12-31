//! `cargo xtask site` (DX-003, #693): the documentation site, built from the
//! repository's `docs/` and the README by mdBook, and its checks. The design
//! note 8167824940 and the ruling 8167891071 on #693.
//!
//! - `site stage --root <repo> --out <dir>` copies, at the repository's own
//!   paths, the pages `site/SUMMARY.md` lists, the files they include and the
//!   images they show, then the theme (`site/theme/`, with the logo's icon as
//!   `favicon.svg`) and `site/book.toml`. So a relative link means the same
//!   file in the site as in the repository. A link to a repository file that
//!   is not a site page becomes a link to that file on `main`; a link to a
//!   path that does not exist fails the stage. A page is looked for at the
//!   repository's root first, then in `site/` (the site's own pages, such
//!   as the notices).
//! - `site build [--root <repo>]` stages into `target/site`, checks that
//!   `mdbook --version` is the pinned one, writes the pinned mdBook's
//!   default theme (`mdbook init --theme`, for the check below), builds the
//!   site into `target/site/book`, and leaves out the not-found page: its
//!   links resolve only at the site's root, and a `<base>` is refused.
//! - `site check [--root <repo>] [--book <dir>] [--default-theme <dir>]`
//!   reads the built site (`site_check`'s docstring says what it refuses).
//!   Its HTML is read by html5ever's tokenizer; its scripts and stylesheets
//!   need no parser, since each must be byte for byte a file of the theme.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use html5ever::TokenizerResult;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};

/// The mdBook the site is built with, exactly (criterion 1).
pub const MDBOOK_VERSION: &str = "0.5.4";
/// The one Content-Security-Policy every page carries, as the first element
/// of its `head` (the ruling 8167891071, section 6).
pub const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
                          img-src 'self' data:; font-src 'self'; connect-src 'none'; \
                          base-uri 'none'; form-action 'none'";
/// A repository file that is not a site page is linked here.
const REPOSITORY_FILE: &str = "https://github.com/shihabshahrier/callgate/blob/main/";
const REPOSITORY_DIRECTORY: &str = "https://github.com/shihabshahrier/callgate/tree/main/";
/// The logo's icon, the site's favicon.
const ICON: &str = "docs/assets/logo/callgate-icon.svg";
/// A theme line this long or longer must not be a line of the default theme.
const COPIED_LINE: usize = 40;
/// Files `mdbook init --theme` writes, which the default theme the check
/// compares with must hold.
const DEFAULT_THEME_FILES: [&str; 5] = [
    "index.hbs",
    "book.js",
    "css/general.css",
    "css/chrome.css",
    "highlight.js",
];

pub fn run(root: &Path, args: &[&str]) -> ExitCode {
    let Some((command, rest)) = args.split_first() else {
        return usage();
    };
    let Some(flags) = flags(rest) else {
        return usage();
    };
    let root = flags
        .get("--root")
        .map_or_else(|| root.to_path_buf(), |r| PathBuf::from(*r));
    let site = root.join("target/site");
    let outcome = match *command {
        "stage" => match flags.get("--out") {
            Some(out) if flags.len() <= 2 => stage(&root, Path::new(out)),
            _ => return usage(),
        },
        "build" if flags.keys().all(|key| *key == "--root") => build(&root, &site),
        "check"
            if flags
                .keys()
                .all(|key| ["--root", "--book", "--default-theme"].contains(key)) =>
        {
            let book = flags
                .get("--book")
                .map_or_else(|| site.join("book"), |b| PathBuf::from(*b));
            let default_theme = flags
                .get("--default-theme")
                // `mdbook init <dir> --theme` writes the theme into <dir>/theme.
                .map_or_else(|| site.join("default-theme/theme"), |d| PathBuf::from(*d));
            site_check(&root, &book, &default_theme)
        }
        _ => return usage(),
    };
    match outcome {
        Ok(said) => {
            println!("site: {said}");
            ExitCode::SUCCESS
        }
        Err(problems) => {
            for problem in &problems {
                eprintln!("site: {problem}");
            }
            eprintln!("site: {} problem(s)", problems.len());
            ExitCode::from(1)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: cargo xtask site stage --root <repo> --out <dir>\n       \
         cargo xtask site build [--root <repo>]\n       \
         cargo xtask site check [--root <repo>] [--book <dir>] [--default-theme <dir>]"
    );
    ExitCode::from(2)
}

/// `--flag value` pairs, each flag once; `None` for anything else.
fn flags<'a>(args: &[&'a str]) -> Option<BTreeMap<&'a str, &'a str>> {
    let mut flags = BTreeMap::new();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let value = args.next()?;
        if !flag.starts_with("--") || flags.insert(*flag, *value).is_some() {
            return None;
        }
    }
    Some(flags)
}

type Outcome = Result<String, Vec<String>>;

// ---- the stage ----------------------------------------------------------------------------

/// A path inside the repository, with `/` between its parts and no `.` or
/// `..`: `docs/reference/cli.md`.
fn repo_path(base: &str, link: &str) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    parts.pop();
    for part in link.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// Whether `link` names a place on another site, or a scheme: it is left
/// as it is.
fn has_scheme(link: &str) -> bool {
    let end = link.find([':', '/', '?', '#']);
    matches!(end, Some(at) if at > 0 && link.as_bytes()[at] == b':'
        && link[..at].chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)))
}

/// Where a page's source is: the repository's own `<page>` when there is
/// one, else `site/<page>`.
fn source_of(root: &Path, page: &str) -> PathBuf {
    let own = root.join(page);
    if own.is_file() {
        own
    } else {
        root.join("site").join(page)
    }
}

/// The pages `site/SUMMARY.md` lists, as repository paths.
fn summary_pages(text: &str) -> Vec<String> {
    let mut pages = Vec::new();
    for event in Parser::new(text) {
        if let Event::Start(Tag::Link { dest_url, .. }) = event {
            let dest = dest_url.split('#').next().unwrap_or_default();
            if !dest.is_empty() && !has_scheme(dest) {
                pages.push(dest.trim_start_matches("./").to_string());
            }
        }
    }
    pages
}

/// The files a page includes with mdBook's `{{#include file:anchor}}`, as
/// written.
fn includes(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("{{#include ") {
        rest = &rest[at + "{{#include ".len()..];
        let Some(end) = rest.find("}}") else { break };
        let target = rest[..end].trim();
        let file = target.split(':').next().unwrap_or_default().trim();
        if !file.is_empty() {
            found.push(file.to_string());
        }
        rest = &rest[end..];
    }
    found
}

/// The values of `src` and `srcset` in a piece of raw HTML in Markdown.
fn html_sources(html: &str) -> Vec<String> {
    let mut found = Vec::new();
    for attribute in ["src=\"", "srcset=\""] {
        let mut rest = html;
        while let Some(at) = rest.find(attribute) {
            let preceded = at == 0 || !rest.as_bytes()[at - 1].is_ascii_alphanumeric();
            rest = &rest[at + attribute.len()..];
            let Some(end) = rest.find('"') else { break };
            if preceded {
                for candidate in rest[..end].split(',') {
                    if let Some(url) = candidate.split_whitespace().next() {
                        found.push(url.to_string());
                    }
                }
            }
            rest = &rest[end..];
        }
    }
    found
}

struct Staging<'a> {
    root: &'a Path,
    pages: BTreeSet<String>,
    images: BTreeSet<String>,
    problems: Vec<String>,
}

impl Staging<'_> {
    /// `text` (the page `page`) with each relative link that is not a site
    /// page made a link to the repository on `main`; the images it shows
    /// are noted, to be staged.
    fn rewrite(&mut self, page: &str, text: &str) -> String {
        let mut changes: Vec<(std::ops::Range<usize>, String)> = Vec::new();
        let parser = Parser::new_ext(text, Options::all());
        for (event, range) in parser.into_offset_iter() {
            match event {
                Event::Start(Tag::Link { dest_url, .. }) => {
                    if let Some(new) = self.link(page, &dest_url) {
                        match locate(text, &range, &dest_url) {
                            Some(at) => changes.push((at, new)),
                            None => self.problems.push(format!(
                                "{page}: the link {dest_url} is not written as `[text](link)`, so it \
                                 cannot be made a link to the repository"
                            )),
                        }
                    }
                }
                Event::Start(Tag::Image { dest_url, .. }) => self.image(page, &dest_url),
                Event::Html(html) | Event::InlineHtml(html) => {
                    for source in html_sources(&html) {
                        self.image(page, &source);
                    }
                }
                _ => {}
            }
        }
        let mut out = text.to_string();
        changes.sort_by_key(|(at, _)| std::cmp::Reverse(at.start));
        for (at, new) in changes {
            out.replace_range(at, &new);
        }
        out
    }

    /// The new text of a link that leaves the site, or `None` to keep it.
    fn link(&mut self, page: &str, dest: &str) -> Option<String> {
        if dest.is_empty() || dest.starts_with('#') || has_scheme(dest) || dest.starts_with('/') {
            return None;
        }
        let (path, fragment) = match dest.split_once('#') {
            Some((path, fragment)) => (path, Some(fragment)),
            None => (dest, None),
        };
        let Some(target) = repo_path(page, path) else {
            self.problems
                .push(format!("{page}: the link {dest} leaves the repository"));
            return None;
        };
        if self.pages.contains(&target) {
            // mdBook renders a page named README.md as index.html, and writes
            // a link to it as README.html, which it never makes.
            let readme = path == "README.md" || path.ends_with("/README.md");
            return readme.then(|| {
                let index = format!("{}index.md", &path[..path.len() - "README.md".len()]);
                match fragment {
                    Some(fragment) => format!("{index}#{fragment}"),
                    None => index,
                }
            });
        }
        let on_disk = self.root.join(&target);
        let base = if on_disk.is_dir() {
            REPOSITORY_DIRECTORY
        } else if on_disk.is_file() {
            REPOSITORY_FILE
        } else {
            self.problems.push(format!(
                "{page}: the link {dest} names {target}, which does not exist"
            ));
            return None;
        };
        Some(match fragment {
            Some(fragment) => format!("{base}{target}#{fragment}"),
            None => format!("{base}{target}"),
        })
    }

    fn image(&mut self, page: &str, source: &str) {
        if source.is_empty() || has_scheme(source) || source.starts_with('/') {
            return;
        }
        match repo_path(page, source) {
            Some(target) if self.root.join(&target).is_file() => {
                self.images.insert(target);
            }
            _ => self
                .problems
                .push(format!("{page}: the image {source} does not exist")),
        }
    }
}

/// Where, in `text`, the destination `dest` of the inline link at `range` is
/// written.
fn locate(
    text: &str,
    range: &std::ops::Range<usize>,
    dest: &str,
) -> Option<std::ops::Range<usize>> {
    let link = &text[range.clone()];
    let open = link.rfind("](")? + 2;
    let after = &link[open..];
    let skip = usize::from(after.starts_with('<'));
    after[skip..].starts_with(dest).then(|| {
        let start = range.start + open + skip;
        start..start + dest.len()
    })
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::copy(from, to)
        .map(drop)
        .map_err(|e| format!("{}: {e}", from.display()))
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", from.display()))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if kind.is_dir() {
            copy_tree(&path, &to.join(entry.file_name()))?;
        } else if kind.is_file() {
            copy(&path, &to.join(entry.file_name()))?;
        } else {
            return Err(format!("{}: not a file or a directory", path.display()));
        }
    }
    Ok(())
}

fn stage(root: &Path, out: &Path) -> Outcome {
    let summary_path = root.join("site/SUMMARY.md");
    let summary = fs::read_to_string(&summary_path)
        .map_err(|e| vec![format!("{}: {e}", summary_path.display())])?;
    let mut staging = Staging {
        root,
        pages: summary_pages(&summary).into_iter().collect(),
        images: BTreeSet::new(),
        problems: Vec::new(),
    };
    // The pages, and the files they include, which are staged as pages are.
    let mut queue: Vec<String> = staging.pages.iter().cloned().collect();
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    while let Some(page) = queue.pop() {
        if texts.contains_key(&page) {
            continue;
        }
        let source = source_of(root, &page);
        let text = match fs::read_to_string(&source) {
            Ok(text) => text,
            Err(e) => {
                staging.problems.push(format!("{page}: {e}"));
                continue;
            }
        };
        for included in includes(&text) {
            match repo_path(&page, &included) {
                Some(target) => {
                    staging.pages.insert(target.clone());
                    queue.push(target);
                }
                None => staging
                    .problems
                    .push(format!("{page}: {included} leaves the repository")),
            }
        }
        texts.insert(page, text);
    }
    if out.exists() {
        fs::remove_dir_all(out).map_err(|e| vec![format!("{}: {e}", out.display())])?;
    }
    let src = out.join("src");
    let mut copied: Vec<Result<(), String>> = Vec::new();
    for (page, text) in &texts {
        let staged = staging.rewrite(page, text);
        let to = src.join(page);
        copied.push(
            fs::create_dir_all(to.parent().unwrap_or(&src))
                .and_then(|()| fs::write(&to, staged))
                .map_err(|e| format!("{}: {e}", to.display())),
        );
    }
    copied.push(copy(&summary_path, &src.join("SUMMARY.md")));
    for image in &staging.images {
        copied.push(copy(&root.join(image), &src.join(image)));
    }
    copied.push(copy_tree(&root.join("site/theme"), &out.join("theme")));
    copied.push(copy(&root.join(ICON), &out.join("theme/favicon.svg")));
    copied.push(copy(&root.join("site/book.toml"), &out.join("book.toml")));
    let mut problems = staging.problems;
    problems.extend(copied.into_iter().filter_map(Result::err));
    if problems.is_empty() {
        Ok(format!(
            "staged {} page(s) and {} image(s) in {}",
            texts.len(),
            staging.images.len(),
            out.display()
        ))
    } else {
        Err(problems)
    }
}

// ---- the build ----------------------------------------------------------------------------

fn mdbook(args: &[&str]) -> Result<String, String> {
    let output = Command::new("mdbook").args(args).output().map_err(|e| {
        format!(
            "mdbook {}: {e} (install it: cargo install mdbook --version {MDBOOK_VERSION} --locked)",
            args.join(" ")
        )
    })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(format!(
            "mdbook {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn build(root: &Path, site: &Path) -> Outcome {
    let version = mdbook(&["--version"]).map_err(|e| vec![e])?;
    if version.trim() != format!("mdbook v{MDBOOK_VERSION}") {
        return Err(vec![format!(
            "mdbook says {:?}; the site is built with mdBook {MDBOOK_VERSION} only \
             (cargo install mdbook --version {MDBOOK_VERSION} --locked)",
            version.trim()
        )]);
    }
    stage(root, site)?;
    let utf8 = |path: &Path| {
        path.to_str()
            .map(str::to_string)
            .ok_or_else(|| vec![format!("{} is not UTF-8", path.display())])
    };
    let book = site.join("book");
    let default_theme = site.join("default-theme");
    mdbook(&["build", &utf8(site)?, "--dest-dir", &utf8(&book)?]).map_err(|e| vec![e])?;
    // The not-found page's links resolve only at the site's root, and
    // `.nojekyll` is mdBook's own text, for one host (#693).
    for left_out in ["404.html", ".nojekyll"] {
        let path = book.join(left_out);
        if path.exists() {
            fs::remove_file(&path).map_err(|e| vec![format!("{}: {e}", path.display())])?;
        }
    }
    relink_pages(&book).map_err(|e| vec![e])?;
    mdbook(&[
        "init",
        &utf8(&default_theme)?,
        "--theme",
        "--title",
        "default",
        "--ignore",
        "none",
    ])
    .map_err(|e| vec![e])?;
    Ok(format!("built {}", book.display()))
}

/// mdBook's `{{#toc}}` writes each page's link relative to the site's root,
/// for a `<base>` the site refuses (its default theme sets one). So in each
/// page below the root, the links of that list (from its `<ol
/// class="chapter">` to the end of its `<nav>`) are made relative to the
/// page, as the template's own links are (`path_to_root`).
fn relink_pages(book: &Path) -> Result<(), String> {
    for file in files(book)? {
        let depth = file.matches('/').count();
        if depth == 0 || !file.ends_with(".html") {
            continue;
        }
        let path = book.join(&file);
        let text = fs::read_to_string(&path).map_err(|e| format!("{file}: {e}"))?;
        let relinked = relink(&text, &"../".repeat(depth));
        if relinked != text {
            fs::write(&path, relinked).map_err(|e| format!("{file}: {e}"))?;
        }
    }
    Ok(())
}

/// `html` with each relative link of its list of pages prefixed with
/// `to_root`.
fn relink(html: &str, to_root: &str) -> String {
    let Some(start) = html.find("<ol class=\"chapter\"") else {
        return html.to_string();
    };
    let end = html[start..]
        .find("</nav>")
        .map_or(html.len(), |at| start + at);
    let mut out = String::with_capacity(html.len() + 256);
    out.push_str(&html[..start]);
    let mut rest = &html[start..end];
    while let Some(at) = rest.find("href=\"") {
        let value_at = at + "href=\"".len();
        out.push_str(&rest[..value_at]);
        rest = &rest[value_at..];
        let value_end = rest.find('"').unwrap_or(rest.len());
        let value = &rest[..value_end];
        if !value.is_empty() && !value.starts_with('#') && is_relative(value) {
            out.push_str(to_root);
        }
        out.push_str(value);
        rest = &rest[value_end..];
    }
    out.push_str(rest);
    out.push_str(&html[end..]);
    out
}

// ---- the check ----------------------------------------------------------------------------

/// Every file under `dir`, as paths relative to it with `/`, sorted.
fn files(dir: &Path) -> Result<Vec<String>, String> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let kind = entry.file_type().map_err(|e| format!("{relative}: {e}"))?;
            if kind.is_dir() {
                walk(&entry.path(), &relative, out)?;
            } else {
                out.push(relative);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, "", &mut out)?;
    Ok(out)
}

/// `name` without the hash mdBook puts in a file's name: `book-1a2b3c4d.js`
/// is `book.js`, `clipboard-1a2b3c4d.min.js` is `clipboard.min.js`.
fn unhashed(path: &str) -> Option<String> {
    let (dir, name) = path.rsplit_once('/').map_or(("", path), |(d, n)| (d, n));
    let dash = name.char_indices().rev().map(|(at, _)| at).find(|&at| {
        name.as_bytes()[at] == b'-'
            && name
                .get(at + 1..at + 9)
                .is_some_and(|hash| hash.bytes().all(|b| b.is_ascii_hexdigit()))
            && name
                .get(at + 9..)
                .is_some_and(|after| after.starts_with('.'))
    })?;
    let plain = format!("{}{}", &name[..dash], &name[dash + 9..]);
    Some(if dir.is_empty() {
        plain
    } else {
        format!("{dir}/{plain}")
    })
}

/// Whether `relative` is a reference the page loads from its own site: no
/// scheme, not from the root, not from another host.
fn is_relative(reference: &str) -> bool {
    let reference = reference.trim();
    !(has_scheme(reference) || reference.starts_with('/') || reference.starts_with('\\'))
}

/// What a page holds that the check reads.
#[derive(Default)]
struct PageScan {
    problems: Vec<String>,
    /// The `id`s, and the `name`s of anchors.
    ids: BTreeSet<String>,
    /// Each link and reference, as written.
    links: Vec<String>,
}

#[derive(Default)]
struct Scanner {
    scan: std::cell::RefCell<PageScan>,
    state: std::cell::RefCell<ScanState>,
}

#[derive(Default)]
struct ScanState {
    /// After `<head>`: whether its first element has been seen.
    in_head: bool,
    first_in_head_done: bool,
    policies: usize,
    /// The element whose text is being read: `script` or `style`.
    raw: Option<String>,
}

/// Elements a page may not hold.
const REFUSED: [&str; 6] = ["base", "iframe", "frame", "embed", "object", "applet"];
/// Attributes whose value is a reference the page loads.
const LOADS: [&str; 7] = [
    "src",
    "poster",
    "data",
    "action",
    "formaction",
    "background",
    "xlink:href",
];

impl Scanner {
    fn problem(&self, what: String) {
        self.scan.borrow_mut().problems.push(what);
    }

    fn reference(&self, element: &str, attribute: &str, value: &str) {
        if is_relative(value) {
            self.scan.borrow_mut().links.push(value.to_string());
        } else {
            self.problem(format!(
                "<{element} {attribute}=\"{value}\"> loads from outside the site"
            ));
        }
    }

    fn style(&self, place: &str, text: &str) {
        let lower = text.to_ascii_lowercase();
        if lower.contains("url(") || lower.contains("@import") {
            self.problem(format!("{place} holds url( or @import"));
        }
    }

    fn tag(&self, tag: &html5ever::tokenizer::Tag) -> TokenSinkResult<()> {
        let name: &str = &tag.name;
        if tag.kind == TagKind::EndTag {
            let mut state = self.state.borrow_mut();
            if state.raw.as_deref() == Some(name) {
                state.raw = None;
            }
            if name == "head" {
                state.in_head = false;
            }
            return TokenSinkResult::Continue;
        }
        let attribute = |wanted: &str| {
            tag.attrs
                .iter()
                .find(|a| {
                    let local: &str = &a.name.local;
                    local.eq_ignore_ascii_case(wanted)
                })
                .map(|a| a.value.to_string())
        };
        let is_policy = name == "meta"
            && attribute("http-equiv")
                .is_some_and(|v| v.eq_ignore_ascii_case("content-security-policy"));
        {
            let mut state = self.state.borrow_mut();
            if name == "head" {
                state.in_head = true;
            } else if state.in_head && !state.first_in_head_done {
                state.first_in_head_done = true;
                if !is_policy {
                    drop(state);
                    self.problem(format!(
                        "the first element of <head> is <{name}>, not the Content-Security-Policy"
                    ));
                }
            }
        }
        if is_policy {
            self.state.borrow_mut().policies += 1;
            if attribute("content").as_deref() != Some(POLICY) {
                self.problem("its Content-Security-Policy is not the site's".to_string());
            }
        }
        if REFUSED.contains(&name) {
            self.problem(format!("<{name}> is refused"));
        }
        for attr in &tag.attrs {
            // The name as text: an atom's own `to_ascii_lowercase` gives an atom.
            let local: &str = &attr.name.local;
            let key = local.to_ascii_lowercase();
            let value: &str = &attr.value;
            if key.starts_with("on") {
                self.problem(format!("<{name} {key}=…>: an event handler in a page"));
            } else if key == "ping" {
                self.problem(format!("<{name} ping=…> is refused"));
            } else if key == "style" {
                self.style(&format!("<{name} style=…>"), value);
            } else if key == "id" || (key == "name" && name == "a") {
                self.scan.borrow_mut().ids.insert(value.to_string());
            } else if key == "srcset" {
                for candidate in value.split(',') {
                    if let Some(url) = candidate.split_whitespace().next() {
                        self.reference(name, "srcset", url);
                    }
                }
            } else if key == "href" {
                if name == "a" || name == "area" {
                    self.scan.borrow_mut().links.push(value.to_string());
                } else {
                    self.reference(name, "href", value);
                }
            } else if LOADS.contains(&key.as_str()) {
                self.reference(name, &key, value);
            }
        }
        // The only http-equiv a page may hold is the site's policy: any
        // other, a refresh among them, is refused (8174762907, point 3).
        if name == "meta" && attribute("http-equiv").is_some() && !is_policy {
            self.problem(format!(
                "<meta http-equiv={:?}>: a <meta http-equiv> other than the site's policy",
                attribute("http-equiv").unwrap_or_default()
            ));
        }
        match name {
            "script" => {
                if attribute("src").is_none() {
                    self.problem("an inline <script>".to_string());
                }
                self.state.borrow_mut().raw = Some("script".into());
                TokenSinkResult::RawData(RawKind::ScriptData)
            }
            "style" => {
                self.state.borrow_mut().raw = Some("style".into());
                TokenSinkResult::RawData(RawKind::Rawtext)
            }
            "title" | "textarea" => TokenSinkResult::RawData(RawKind::Rcdata),
            _ => TokenSinkResult::Continue,
        }
    }
}

impl TokenSink for Scanner {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        match token {
            Token::TagToken(tag) => self.tag(&tag),
            Token::CharacterTokens(text) => {
                let raw = self.state.borrow().raw.clone();
                match raw.as_deref() {
                    Some("script") if !text.trim().is_empty() => {
                        self.problem("an inline <script>".to_string());
                    }
                    Some("style") => self.style("<style>", &text),
                    _ => {}
                }
                TokenSinkResult::Continue
            }
            Token::ParseError(error) => {
                self.problem(format!("does not parse: {error}"));
                TokenSinkResult::Continue
            }
            _ => TokenSinkResult::Continue,
        }
    }
}

fn scan_html(text: &str) -> PageScan {
    let scanner = Scanner::default();
    let tokenizer = Tokenizer::new(scanner, TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from_slice(text));
    while let TokenizerResult::Script(()) = tokenizer.feed(&input) {}
    tokenizer.end();
    let scanner = tokenizer.sink;
    let policies = scanner.state.borrow().policies;
    let mut scan = scanner.scan.into_inner();
    if policies != 1 {
        scan.problems.push(format!(
            "{policies} Content-Security-Policy elements, not 1"
        ));
    }
    scan
}

/// A heading's anchor as GitHub makes it: lowercase, each space a `-`, and
/// anything but a letter, a digit, `-` or `_` left out; a repeated one gets
/// `-1`, `-2`, ….
fn github_anchors(markdown: &str) -> BTreeSet<String> {
    let mut anchors = BTreeSet::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut heading: Option<String> = None;
    for event in Parser::new_ext(markdown, Options::all()) {
        match event {
            Event::Start(Tag::Heading { .. }) => heading = Some(String::new()),
            Event::Text(text) | Event::Code(text) => {
                if let Some(heading) = heading.as_mut() {
                    heading.push_str(&text);
                }
            }
            Event::End(TagEnd::Heading(_)) => {
                if let Some(text) = heading.take() {
                    let slug: String = text
                        .to_lowercase()
                        .chars()
                        .filter_map(|c| match c {
                            ' ' => Some('-'),
                            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
                            _ => None,
                        })
                        .collect();
                    let count = seen.entry(slug.clone()).or_insert(0);
                    let anchor = if *count == 0 {
                        slug.clone()
                    } else {
                        format!("{slug}-{count}")
                    };
                    *count += 1;
                    anchors.insert(anchor);
                }
            }
            _ => {}
        }
    }
    anchors
}

/// The lines of `dir`'s text files, trimmed, of at least `COPIED_LINE`
/// characters, with where each is.
fn long_lines(dir: &Path) -> Result<Vec<(String, usize, String)>, String> {
    let mut lines = Vec::new();
    for file in files(dir)? {
        let bytes = fs::read(dir.join(&file))
            .map_err(|e| format!("{}: cannot be read: {e}", dir.join(&file).display()))?;
        // A font or an image is not text, and has no lines to compare.
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.chars().count() >= COPIED_LINE {
                lines.push((file.clone(), number + 1, line.to_string()));
            }
        }
    }
    Ok(lines)
}

/// The site at `book`, built from `root`, against the rules of #693:
///
/// - each page has exactly one Content-Security-Policy, `POLICY`, as the
///   first element of its `head`;
/// - no inline script, no `on…` attribute, no `ping`, and no `<base>`,
///   frame, embed or object;
/// - every reference a page loads (`src`, each `srcset` candidate, `href`
///   but an anchor's, `poster`, `data`, `action`, `formaction`,
///   `background`, `xlink:href`) is relative: no scheme,
///   not from the root; an anchor's link to another site is not loaded and
///   passes, but a link from the host's root (`/…`) fails, as the site may
///   be served below it;
/// - no `<meta http-equiv>` but the policy, so no refresh;
/// - a link in the text is to `https` or `mailto` and no other scheme;
/// - no `url(` and no `@import` in a stylesheet, a `<style>` or a `style`;
/// - every file but a page is byte for byte a file of `site/theme/` (a hash
///   in its name or not), the logo's icon as the favicon, or an image
///   (`svg`, `png`) of `docs/`; any other kind of file, and the not-found
///   page, fail;
/// - no theme line of `COPIED_LINE` characters or more is a line of the
///   default theme (`default_theme`);
/// - every relative link and its anchor resolve in the site; a repository
///   link names a path of the checkout and, in a Markdown file, one of its
///   headings; a link to another site is not fetched (#465);
/// - a page that does not parse, or is not UTF-8, fails;
/// - a check that could not look fails: a book with no `index.html`, a
///   default theme without `DEFAULT_THEME_FILES`, a file it cannot read.
fn site_check(root: &Path, book: &Path, default_theme: &Path) -> Outcome {
    let mut problems = Vec::new();
    let all = files(book).map_err(|e| vec![e])?;
    // A check that could not look has not passed (8174762907, point 1).
    if !all.iter().any(|file| file == "index.html") {
        problems.push(format!(
            "no index.html in {}: the book has no home page, so nothing was checked",
            book.display()
        ));
    }
    for file in DEFAULT_THEME_FILES {
        if !default_theme.join(file).is_file() {
            problems.push(format!(
                "the default theme has no {file} in {}: the theme was compared with nothing",
                default_theme.display()
            ));
        }
    }
    let theme = root.join("site/theme");
    let mut pages: BTreeMap<String, PageScan> = BTreeMap::new();
    for file in &all {
        let path = book.join(file);
        let name = file.rsplit('/').next().unwrap_or(file);
        if name == "404.html" {
            problems.push(format!(
                "{file}: the not-found page is left out of the site"
            ));
            continue;
        }
        if name == ".nojekyll" {
            if fs::metadata(&path).map(|m| m.len()).unwrap_or(1) != 0 {
                problems.push(format!("{file}: not empty"));
            }
            continue;
        }
        let extension = name.rsplit_once('.').map(|(_, e)| e).unwrap_or_default();
        if extension == "html" {
            match fs::read(&path).map(String::from_utf8) {
                Ok(Ok(text)) => {
                    let scan = scan_html(&text);
                    problems.extend(scan.problems.iter().map(|p| format!("{file}: {p}")));
                    pages.insert(file.clone(), scan);
                }
                Ok(Err(_)) => problems.push(format!("{file}: does not parse: not UTF-8")),
                Err(e) => problems.push(format!("{file}: {e}")),
            }
            continue;
        }
        if !["css", "js", "svg", "png"].contains(&extension) {
            problems.push(format!("{file}: a kind of file the site does not ship"));
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            problems.push(format!("{file}: cannot be read"));
            continue;
        };
        if extension == "css" {
            let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
            if lower.contains("url(") || lower.contains("@import") {
                problems.push(format!("{file}: holds url( or @import"));
            }
        }
        let plain = unhashed(file).unwrap_or_else(|| file.clone());
        // A file mdBook renders from a theme template (`toc.js` from
        // `toc.js.hbs`) is compared with the template.
        let mut candidates = vec![
            theme.join(&plain),
            theme.join(file),
            theme.join(format!("{plain}.hbs")),
        ];
        if plain == "favicon.svg" {
            candidates.push(root.join(ICON));
        }
        // docs/ ships its images only (8174762907, point 5).
        if file.starts_with("docs/") && ["svg", "png"].contains(&extension) {
            candidates.push(root.join(file));
        }
        if !candidates
            .iter()
            .any(|c| fs::read(c).is_ok_and(|theirs| theirs == bytes))
        {
            problems.push(format!(
                "{file}: not byte for byte a file of site/theme, the favicon or an image of docs/"
            ));
        }
    }
    // The theme against the default theme.
    match (long_lines(&theme), long_lines(default_theme)) {
        (Ok(ours), Ok(theirs)) => {
            let theirs: BTreeSet<&str> = theirs.iter().map(|(_, _, line)| line.as_str()).collect();
            for (file, number, line) in &ours {
                if theirs.contains(line.as_str()) {
                    problems.push(format!(
                        "site/theme/{file}:{number}: a line of the default theme: {line}"
                    ));
                }
            }
        }
        (Err(e), _) => problems.push(format!("site/theme: {e}")),
        (_, Err(e)) => problems.push(format!("the default theme: {e}")),
    }
    // The links.
    let present: BTreeSet<&str> = all.iter().map(String::as_str).collect();
    for (file, scan) in &pages {
        for link in &scan.links {
            if let Some(problem) = link_problem(root, &present, &pages, file, scan, link) {
                problems.push(format!("{file}: {problem}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "{} page(s) and {} file(s) checked",
            pages.len(),
            all.len()
        ))
    } else {
        problems.sort();
        Err(problems)
    }
}

fn link_problem(
    root: &Path,
    present: &BTreeSet<&str>,
    pages: &BTreeMap<String, PageScan>,
    file: &str,
    scan: &PageScan,
    link: &str,
) -> Option<String> {
    let link = link.trim();
    for (base, directory) in [(REPOSITORY_FILE, false), (REPOSITORY_DIRECTORY, true)] {
        if let Some(rest) = link.strip_prefix(base) {
            let (path, fragment) = rest
                .split_once('#')
                .map_or((rest, None), |(p, f)| (p, Some(f)));
            let on_disk = root.join(path);
            let exists = if directory {
                on_disk.is_dir()
            } else {
                on_disk.is_file()
            };
            if path.split('/').any(|part| part == "..") || !exists {
                return Some(format!("{link}: no {path} in the repository"));
            }
            if let Some(fragment) = fragment
                && path.ends_with(".md")
            {
                let markdown = fs::read_to_string(&on_disk).unwrap_or_default();
                if !github_anchors(&markdown).contains(fragment) {
                    return Some(format!("{link}: no heading #{fragment} in {path}"));
                }
            }
            return None;
        }
    }
    if has_scheme(link) || link.starts_with("//") {
        // Another site, by https, or a mail address: not fetched (#465).
        // Any other scheme, and a link from another host that leaves the
        // scheme to the page's, is refused (8174762907, point 4).
        let scheme = link
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !link.starts_with("//") && ["https", "mailto"].contains(&scheme.as_str()) {
            return None;
        }
        return Some(format!(
            "{link}: a link of a scheme other than https or mailto"
        ));
    }
    if link.starts_with('/') || link.starts_with('\\') {
        // The host's root, which need not be the site's (#726).
        return Some(format!(
            "{link}: a link from the host's root, not from the page"
        ));
    }
    let (path, fragment) = link
        .split_once('#')
        .map_or((link, None), |(p, f)| (p, Some(f)));
    let target = if path.is_empty() {
        file.to_string()
    } else {
        match repo_path(file, path.split('?').next().unwrap_or_default()) {
            Some(target) => target,
            None => return Some(format!("{link}: leaves the site")),
        }
    };
    if !present.contains(target.as_str()) {
        return Some(format!("{link}: no {target} in the site"));
    }
    let fragment = fragment.filter(|f| !f.is_empty())?;
    let ids = if target == file {
        Some(&scan.ids)
    } else {
        pages.get(&target).map(|p| &p.ids)
    };
    match ids {
        Some(ids) if ids.contains(fragment) => None,
        Some(_) => Some(format!("{link}: no #{fragment} in {target}")),
        None => Some(format!(
            "{link}: #{fragment} in {target}, which is not a page"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dx_003_a_hashed_name_is_its_theme_files_name() {
        assert_eq!(unhashed("book-1a2b3c4d.js").as_deref(), Some("book.js"));
        assert_eq!(
            unhashed("clipboard-1a2b3c4d.min.js").as_deref(),
            Some("clipboard.min.js")
        );
        assert_eq!(
            unhashed("css/chrome-0123abcd.css").as_deref(),
            Some("css/chrome.css")
        );
        assert_eq!(
            unhashed("tomorrow-night-0123abcd.css").as_deref(),
            Some("tomorrow-night.css")
        );
        assert_eq!(
            unhashed("ayu-highlight-a6d15659.css").as_deref(),
            Some("ayu-highlight.css")
        );
        assert_eq!(unhashed("index.html"), None);
        assert_eq!(unhashed("open-sans-v17.woff2"), None);
    }

    #[test]
    fn dx_003_the_list_of_pages_is_made_relative_to_its_page() {
        let html = "<nav class=\"pages\"><p><a href=\"../../index.html\">callgate</a></p>\
                    <ol class=\"chapter\"><li><a href=\"index.html\">Home</a></li>\
                    <li><a href=\"docs/reference/cli.html\">CLI</a></li>\
                    <li><a href=\"https://example.com/\">x</a></li></ol></nav>\
                    <main><a href=\"config.html\">config</a></main>";
        let relinked = relink(html, "../../");
        assert!(
            relinked.contains("<a href=\"../../index.html\">Home"),
            "{relinked}"
        );
        assert!(
            relinked.contains("<a href=\"../../docs/reference/cli.html\">CLI"),
            "{relinked}"
        );
        assert!(
            relinked.contains("<a href=\"https://example.com/\">x"),
            "{relinked}"
        );
        // The template's own link, before the list, and the page's text,
        // after the list, are left as they are.
        assert!(
            relinked.contains("<p><a href=\"../../index.html\">callgate"),
            "{relinked}"
        );
        assert!(
            relinked.contains("<main><a href=\"config.html\">"),
            "{relinked}"
        );
        assert_eq!(relink("<p>no list</p>", "../"), "<p>no list</p>");
    }

    #[test]
    fn dx_003_github_anchors_follow_githubs_rule() {
        let anchors = github_anchors("# A `[x.y]` key\n\n## Exit status\n\n## Exit status\n");
        assert!(anchors.contains("a-xy-key"), "{anchors:?}");
        assert!(
            anchors.contains("exit-status") && anchors.contains("exit-status-1"),
            "{anchors:?}"
        );
    }

    #[test]
    fn dx_003_a_path_is_resolved_against_its_page() {
        assert_eq!(
            repo_path("docs/reference/cli.md", "../../README.md").as_deref(),
            Some("README.md")
        );
        assert_eq!(
            repo_path("README.md", "docs/a.md").as_deref(),
            Some("docs/a.md")
        );
        assert_eq!(repo_path("README.md", "../a.md"), None);
    }
}
