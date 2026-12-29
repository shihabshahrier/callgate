//! DX-003 (#693, criterion 4): `cargo xtask quickstart` runs the built
//! quickstart page's shell blocks in order, plays the client at the page's
//! `client` mark, and fails at the first failing block, at its limit, on a
//! first call not answered `ok`, and when the last block does not show the
//! run. Each row writes its own page; a block that "imports" points the
//! client at a stand-in for callgate (a short Python server), so no row
//! needs callgate, mdBook or the network.
//!
//! One more row holds the site's quickstart page to the README's: it is the
//! include and nothing else, and the README marks its section once.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// A stand-in for `callgate serve --stdio`: it answers `initialize`, and
/// answers each `tools/call` with the text `ANSWER`.
const SERVER: &str = r#"
import json, sys
answer = sys.argv[1]
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    if message["method"] == "initialize":
        result = {"protocolVersion": message["params"]["protocolVersion"],
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "stand-in", "version": "0"}}
    elif message["method"] == "tools/call":
        result = {"content": [{"type": "text", "text": answer}], "isError": False}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
"#;

fn escape(code: &str) -> String {
    code.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A built quickstart page with `blocks`, each with the mark before it.
fn page(blocks: &[(Option<&str>, &str)]) -> String {
    let mut html = String::from("<main><h1 id=\"quickstart\">Quickstart</h1>\n");
    for (mark, code) in blocks {
        if let Some(mark) = mark {
            html.push_str(&format!("<!-- quickstart: {mark} -->\n"));
        }
        html.push_str(&format!(
            "<pre><code class=\"language-sh\">{}</code></pre>\n",
            escape(code)
        ));
    }
    html.push_str("</main>\n");
    html
}

/// The block that stands for `init`: it points the client at the stand-in.
fn import(dir: &Path, answer: &str) -> String {
    format!(
        "printf '%s' '{{\"mcpServers\": {{\"callgate\": {{\"command\": \"python3\", \
         \"args\": [\"{}\", \"{answer}\"]}}}}}}' > \"$HOME/.claude.json\"\n",
        dir.join("server.py").display()
    )
}

const SHOWS_THE_RUN: &str = "echo 'run_01ABC  2026-12-29 05:00:00  mcp  direct  ok  1  2 ms'\n";

fn quickstart(dir: &Path, html: &str, extra: &[&str]) -> Run {
    fs::write(dir.join("server.py"), SERVER).expect("the stand-in");
    let page = dir.join("quickstart.html");
    fs::write(&page, html).expect("the page");
    // These rows install nothing, so they run "from the index": without
    // `--wheels` or `--from-index` the runner refuses to start.
    let mut args = vec![
        "quickstart".to_string(),
        "--page".into(),
        page.display().to_string(),
        "--mock".into(),
        "/bin/true".into(),
        "--from-index".into(),
    ];
    args.extend(extra.iter().map(|a| a.to_string()));
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(&args)
        .output()
        .expect("run xtask");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn fails(run: &Run, what: &str) {
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.says(what),
        "wanted {what:?}:\n{}\n{}",
        run.stdout,
        run.stderr
    );
}

#[test]
fn dx_003_the_quickstart_runs_the_pages_blocks_and_its_first_call_is_answered() {
    let dir = tempfile::tempdir().expect("a directory");
    let import = import(dir.path(), "ok");
    let html = page(&[
        (None, "echo installed\n"),
        (None, "dir=\"$HOME/config\"\nmkdir -p \"$dir\"\n"),
        (Some("secrets=keychain"), "exit 9\n"),
        (Some("secrets=file"), "echo file > \"$dir/store\"\n"),
        (None, &import),
        // The blocks after the call: the run shows; the store was the file's.
        (
            Some("client"),
            &format!("test -f \"$HOME/config/store\"\n{SHOWS_THE_RUN}"),
        ),
    ]);
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(run.says("the install block took"), "{}", run.stdout);
    assert!(
        run.says("from the first command to the client's answer"),
        "{}",
        run.stdout
    );
}

#[test]
fn dx_003_the_quickstart_stops_at_the_first_failing_block() {
    let dir = tempfile::tempdir().expect("a directory");
    let import = import(dir.path(), "ok");
    let html = page(&[
        (None, "echo installed\n"),
        (None, "false\n"),
        (None, "echo block-three-ran\n"),
        (None, &import),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart(dir.path(), &html, &[]);
    fails(&run, "block 2 failed");
    assert!(!run.says("block-three-ran"), "{}", run.stdout);
}

#[test]
fn dx_003_the_quickstart_fails_past_its_limit() {
    let dir = tempfile::tempdir().expect("a directory");
    let import = import(dir.path(), "ok");
    let html = page(&[
        (None, "sleep 2\n"),
        (None, &import),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart(dir.path(), &html, &["--limit-s", "1"]);
    fails(&run, "over its limit");
}

#[test]
fn dx_003_the_quickstart_fails_when_the_first_call_is_not_answered_ok() {
    let dir = tempfile::tempdir().expect("a directory");
    let import = import(dir.path(), "denied");
    let html = page(&[
        (None, "echo installed\n"),
        (None, &import),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart(dir.path(), &html, &[]);
    fails(&run, "not the mock's ok");
}

#[test]
fn dx_003_the_quickstart_fails_when_the_last_block_does_not_show_the_run() {
    let dir = tempfile::tempdir().expect("a directory");
    let import = import(dir.path(), "ok");
    let html = page(&[
        (None, "echo installed\n"),
        (None, &import),
        (Some("client"), "echo no runs\n"),
    ]);
    let run = quickstart(dir.path(), &html, &[]);
    fails(&run, "does not show the client's run");
}

/// [`quickstart`], run from `dir` with `dir/bin` first on `PATH`, as the
/// workflow runs it from the repository with relative paths (the
/// reviewer's second read of 97cca799, 8180337729).
#[cfg(unix)]
fn quickstart_from(dir: &Path, html: &str, extra: &[&str]) -> Run {
    fs::write(dir.join("server.py"), SERVER).expect("the stand-in");
    let page = dir.join("quickstart.html");
    fs::write(&page, html).expect("the page");
    let mut args = vec![
        "quickstart".to_string(),
        "--page".into(),
        page.display().to_string(),
        "--mock".into(),
        "/bin/true".into(),
    ];
    args.extend(extra.iter().map(|a| a.to_string()));
    let path = format!(
        "{}:{}",
        dir.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(&args)
        .current_dir(dir)
        .env("PATH", path)
        .output()
        .expect("run xtask");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// A `python3` first on `PATH` that answers `-m pip download` itself, so
/// no row reaches an index, and passes everything else to the real one.
#[cfg(unix)]
fn python_without_downloads(dir: &Path) {
    let real = Command::new("sh")
        .args(["-c", "command -v python3"])
        .output()
        .expect("sh");
    let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
    assert!(!real.is_empty(), "no python3 on PATH");
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).expect("bin");
    let python = bin.join("python3");
    fs::write(
        &python,
        format!(
            "#!/bin/sh\nif [ \"$1 $2 $3\" = \"-m pip download\" ]; then exit 0; fi\nexec {real} \"$@\"\n"
        ),
    )
    .expect("python3");
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(&python, fs::Permissions::from_mode(0o755)).expect("mode");
}

#[cfg(unix)]
#[test]
fn dx_003_the_quickstart_gives_the_blocks_wheels_as_an_absolute_path() {
    // The workflow passes `--wheels wheels`, relative to the repository;
    // the blocks run in the temporary HOME, where pip must still find it.
    let dir = tempfile::tempdir().expect("a directory");
    python_without_downloads(dir.path());
    fs::create_dir_all(dir.path().join("wheels")).expect("wheels");
    let import = import(dir.path(), "ok");
    let html = page(&[
        (None, "test -d \"$PIP_FIND_LINKS\"\n"),
        (None, &import),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart_from(dir.path(), &html, &["--wheels", "wheels"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

#[cfg(unix)]
#[test]
fn dx_003_the_quickstart_gives_the_client_the_mock_as_an_absolute_path() {
    // The workflow passes `--mock target/release/mock-mcp-server`; `init`,
    // `doctor` and `serve` start it from the temporary HOME.
    let dir = tempfile::tempdir().expect("a directory");
    python_without_downloads(dir.path());
    fs::write(dir.path().join("mock"), "").expect("the mock");
    let import = import(dir.path(), "ok");
    let command_is_the_mock = "python3 -c 'import json, os, sys; c = json.load(open(os.path.expanduser(\"~/.claude.json\")))[\"mcpServers\"][\"github\"][\"command\"]; sys.exit(0 if os.path.isabs(c) and os.path.isfile(c) else 7)'\n";
    let html = page(&[
        (None, command_is_the_mock),
        (None, &import),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart_from(dir.path(), &html, &["--mock", "mock"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root")
        .to_path_buf()
}

#[test]
fn dx_003_the_sites_quickstart_is_the_readmes() {
    // One text, included and not copied (criterion 4).
    let root = workspace_root();
    let page = fs::read_to_string(root.join("site/quickstart.md")).expect("the page");
    assert_eq!(page, "{{#include README.md:quickstart}}\n");
    let readme = fs::read_to_string(root.join("README.md")).expect("the README");
    for anchor in [
        "<!-- ANCHOR: quickstart -->",
        "<!-- ANCHOR_END: quickstart -->",
    ] {
        assert_eq!(readme.matches(anchor).count(), 1, "{anchor}");
    }
    let start = readme
        .find("<!-- ANCHOR: quickstart -->")
        .expect("the start");
    let end = readme
        .find("<!-- ANCHOR_END: quickstart -->")
        .expect("the end");
    let section = &readme[start..end];
    // The marks the runner reads: one client call, and both secret stores.
    for (mark, count) in [
        ("<!-- quickstart: client -->", 1),
        ("<!-- quickstart: secrets=keychain -->", 1),
        ("<!-- quickstart: secrets=file -->", 1),
    ] {
        assert_eq!(section.matches(mark).count(), count, "{mark}");
    }
    assert!(
        section.contains("pipx install callgate-mcp"),
        "the measured channel"
    );
}
