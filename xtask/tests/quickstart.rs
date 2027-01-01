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
    let run = quickstart_from(dir.path(), &html, &["--mock", "mock", "--from-index"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

/// A stand-in for `callgate serve` that misbehaves as `MODE` says (the
/// architect's source read of e7f53fea, 8181428499, point 3):
/// `refuse-initialize` answers `initialize` with an error, `old-revision`
/// with `2024-11-05`, `needs-2025-11-25` answers the call `ok` only when the
/// client offered `2025-11-25`, and `record-env` writes its `TMPDIR` to
/// `env.txt` beside it. In the two refusing modes it never answers the
/// call, and sleeps on after its input ends, as a server that does not
/// exit would: the runner must end it.
const ODD_SERVER: &str = r#"
import json, os, sys, time
mode = sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
offered = None
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    if message["method"] == "initialize":
        offered = message["params"]["protocolVersion"]
        if mode == "record-env":
            with open(os.path.join(here, "env.txt"), "w") as f:
                f.write(os.environ.get("TMPDIR", ""))
        if mode == "refuse-initialize":
            print(json.dumps({"jsonrpc": "2.0", "id": message["id"],
                              "error": {"code": -32602, "message": "no"}}), flush=True)
            continue
        version = "2024-11-05" if mode == "old-revision" else offered
        result = {"protocolVersion": version, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "odd", "version": "0"}}
    elif message["method"] == "tools/call":
        if mode in ("refuse-initialize", "old-revision"):
            continue
        ok = mode != "needs-2025-11-25" or offered == "2025-11-25"
        result = {"content": [{"type": "text", "text": "ok" if ok else "wrong revision"}],
                  "isError": False}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
while mode in ("refuse-initialize", "old-revision"):
    time.sleep(1)
"#;

/// The block that points the client at [`ODD_SERVER`] in `mode`.
fn import_odd(dir: &Path, mode: &str) -> String {
    fs::write(dir.join("odd.py"), ODD_SERVER).expect("the odd stand-in");
    format!(
        "printf '%s' '{{\"mcpServers\": {{\"callgate\": {{\"command\": \"python3\", \
         \"args\": [\"{}\", \"{mode}\"]}}}}}}' > \"$HOME/.claude.json\"\n",
        dir.join("odd.py").display()
    )
}

/// Whether a process started from `dir`'s odd stand-in is still running;
/// any such process is then ended, so a failing row leaves none behind.
fn odd_left(dir: &Path) -> bool {
    let pattern = dir.join("odd.py").display().to_string();
    let left = Command::new("pgrep")
        .args(["-f", &pattern])
        .output()
        .is_ok_and(|out| out.status.success());
    if left {
        let _ = Command::new("pkill").args(["-f", &pattern]).status();
    }
    left
}

#[test]
fn dx_003_the_quickstart_refuses_to_start_without_wheels_or_from_index() {
    // Point 1: without `--wheels`, block 1 would install from the real
    // index. The runner refuses unless `--from-index` says so.
    let dir = tempfile::tempdir().expect("a directory");
    fs::write(dir.path().join("server.py"), SERVER).expect("the stand-in");
    let page = dir.path().join("quickstart.html");
    fs::write(&page, page_of_three(dir.path())).expect("the page");
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["quickstart", "--page"])
        .arg(&page)
        .args(["--mock", "/bin/true"])
        .output()
        .expect("run xtask");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--wheels") && stderr.contains("--from-index"),
        "{stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("install block"),
        "a block ran"
    );
}

/// A page of three blocks: an install, the import, and the client's call.
fn page_of_three(dir: &Path) -> String {
    page(&[
        (None, "echo installed\n"),
        (None, &import(dir, "ok")),
        (Some("client"), SHOWS_THE_RUN),
    ])
}

/// [`quickstart`] with the runner given `limit` to end: a runner that waits
/// on a `serve` that never exits is killed there, and the row fails saying
/// so, rather than hanging.
#[cfg(unix)]
fn quickstart_within(dir: &Path, html: &str, limit: std::time::Duration) -> Run {
    fs::write(dir.join("server.py"), SERVER).expect("the stand-in");
    let page = dir.join("quickstart.html");
    fs::write(&page, html).expect("the page");
    let mut child = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["quickstart", "--page"])
        .arg(&page)
        .args(["--mock", "/bin/true", "--from-index"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run xtask");
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let ended = matches!(child.try_wait(), Ok(Some(_)));
    if !ended {
        let _ = child.kill();
        // The stand-in it left: ended too, so the row leaves nothing.
        let _ = odd_left(dir);
    }
    let output = child.wait_with_output().expect("xtask's output");
    assert!(
        ended,
        "the runner did not end within {limit:?}: it waits on a serve it did not end"
    );
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// What the runner is given to end in the refusing rows: serve's 10 s to
/// exit, and room.
#[cfg(unix)]
const ENDS_WITHIN: std::time::Duration = std::time::Duration::from_secs(45);

#[cfg(unix)]
#[test]
fn dx_003_the_quickstart_fails_on_a_refused_initialize_and_ends_serve() {
    // Point 3 (a) and (c): an `initialize` answered with an error fails the
    // run, naming it, and the `serve` it started is not left running.
    let dir = tempfile::tempdir().expect("a directory");
    let html = page(&[
        (None, "echo installed\n"),
        (None, &import_odd(dir.path(), "refuse-initialize")),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart_within(dir.path(), &html, ENDS_WITHIN);
    let left = odd_left(dir.path());
    fails(&run, "refused the client's initialize");
    assert!(!left, "the stand-in for serve is still running");
}

#[cfg(unix)]
#[test]
fn dx_003_the_quickstart_fails_on_a_server_of_another_revision() {
    // Point 3 (c): `initialize` answered with a revision the client did not
    // offer fails the run, naming it.
    let dir = tempfile::tempdir().expect("a directory");
    let html = page(&[
        (None, "echo installed\n"),
        (None, &import_odd(dir.path(), "old-revision")),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart_within(dir.path(), &html, ENDS_WITHIN);
    let left = odd_left(dir.path());
    fails(&run, "2024-11-05");
    assert!(!left, "the stand-in for serve is still running");
}

#[cfg(unix)]
#[test]
fn dx_003_the_quickstart_client_offers_2025_11_25() {
    // Point 3 (c): the client offers 2025-11-25, a revision interface.md
    // lists for the client side.
    let dir = tempfile::tempdir().expect("a directory");
    let html = page(&[
        (None, "echo installed\n"),
        (None, &import_odd(dir.path(), "needs-2025-11-25")),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart(dir.path(), &html, &[]);
    let left = odd_left(dir.path());
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(!left, "the stand-in for serve is still running");
}

#[cfg(unix)]
#[test]
fn dx_003_the_quickstart_gives_serve_a_tmpdir_in_the_temporary_home() {
    // Point 3 (b): `serve` gets a TMPDIR inside the temporary home, as the
    // blocks do, so its workers' scratch stays there.
    let dir = tempfile::tempdir().expect("a directory");
    let html = page(&[
        (None, "echo installed\n"),
        (None, &import_odd(dir.path(), "record-env")),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart(dir.path(), &html, &[]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    let tmpdir = fs::read_to_string(dir.path().join("env.txt")).unwrap_or_default();
    assert!(
        tmpdir.contains("callgate-quickstart-") && tmpdir.ends_with("/tmp"),
        "serve's TMPDIR: {tmpdir:?}"
    );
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

/// The system the row runs on, as the page's `doctor` mark names it, and
/// the other one.
fn systems() -> (&'static str, &'static str) {
    if cfg!(target_os = "macos") {
        ("macos", "linux")
    } else {
        ("linux", "macos")
    }
}

/// A block that prints six lines as `callgate doctor` does, `sandbox`'s
/// with `sandbox`, after a line as `callgate check` prints one.
fn doctor_prints(sandbox: &str) -> String {
    let mut out = String::from("echo 'ok (1 server, 0 rules)'\n");
    for (status, check) in [
        ("ok", "config"),
        (sandbox, "sandbox"),
        ("ok", "servers"),
        ("ok", "secrets"),
        ("ok", "policy"),
        ("ok", "client_wiring"),
    ] {
        out.push_str(&format!("echo '{status:<5} {check:<14} what it found'\n"));
    }
    out
}

/// A page whose check block has the `doctor` mark `mark` and prints
/// `printed`.
fn doctor_page(dir: &Path, mark: &str, printed: &str) -> String {
    let import = import(dir, "ok");
    page(&[
        (None, "echo installed\n"),
        (None, &import),
        (Some(mark), printed),
        (Some("client"), SHOWS_THE_RUN),
    ])
}

/// #733 (8213041330, points 2 and 3): the runner holds `doctor`'s lines to
/// what the page's `doctor` mark says for the system it runs on.
#[test]
fn dx_003_the_quickstart_holds_doctor_to_what_the_page_says_on_this_system() {
    let dir = tempfile::tempdir().expect("a directory");
    let (this, _) = systems();
    let html = doctor_page(
        dir.path(),
        &format!("doctor {this}=warn:sandbox"),
        &doctor_prints("warn"),
    );
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.says(&format!(
            "quickstart: doctor printed what the page says on {this}"
        )),
        "{}",
        run.stdout
    );
}

#[test]
fn dx_003_the_quickstart_fails_when_doctor_warns_where_the_page_says_ok() {
    let dir = tempfile::tempdir().expect("a directory");
    let (_, other) = systems();
    let html = doctor_page(
        dir.path(),
        &format!("doctor {other}=warn:sandbox"),
        &doctor_prints("warn"),
    );
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "doctor printed `warn` for `sandbox`");
}

#[test]
fn dx_003_the_quickstart_fails_when_doctor_is_ok_where_the_page_says_warn() {
    let dir = tempfile::tempdir().expect("a directory");
    let (this, _) = systems();
    let html = doctor_page(
        dir.path(),
        &format!("doctor {this}=warn:sandbox"),
        &doctor_prints("ok"),
    );
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "and the page says `warn`");
}

#[test]
fn dx_003_the_quickstart_fails_when_the_doctor_block_prints_no_doctor_line() {
    let dir = tempfile::tempdir().expect("a directory");
    let html = doctor_page(dir.path(), "doctor", "echo 'ok (1 server, 0 rules)'\n");
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "prints no line of doctor's");
}

#[test]
fn dx_003_the_quickstart_fails_when_a_check_the_page_says_warns_prints_no_line() {
    let dir = tempfile::tempdir().expect("a directory");
    let (this, _) = systems();
    let printed: String = doctor_prints("ok")
        .lines()
        .filter(|line| !line.contains("sandbox"))
        .map(|line| format!("{line}\n"))
        .collect();
    let html = doctor_page(dir.path(), &format!("doctor {this}=warn:sandbox"), &printed);
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "doctor printed no line for `sandbox`");
}

/// A block that prints `lines` as `callgate doctor` prints its own, after a
/// line as `callgate check` prints one.
fn doctor_lines(lines: &[(&str, &str)]) -> String {
    let mut out = String::from("echo 'ok (1 server, 0 rules)'\n");
    for (status, check) in lines {
        out.push_str(&format!("echo '{status:<5} {check:<14} what it found'\n"));
    }
    out
}

/// `doctor`'s six checks, each `ok`.
const SIX_OK: [(&str, &str); 6] = [
    ("ok", "config"),
    ("ok", "sandbox"),
    ("ok", "servers"),
    ("ok", "secrets"),
    ("ok", "policy"),
    ("ok", "client_wiring"),
];

/// #733 (8213893075, point 1): the runner holds `doctor` to its six
/// checks; a line left out fails it.
#[test]
fn dx_003_the_quickstart_fails_when_doctor_leaves_out_an_ok_line() {
    let dir = tempfile::tempdir().expect("a directory");
    let five: Vec<(&str, &str)> = SIX_OK.into_iter().filter(|(_, c)| *c != "policy").collect();
    let html = doctor_page(dir.path(), "doctor", &doctor_lines(&five));
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "doctor printed no line for `policy`");
}

#[test]
fn dx_003_the_quickstart_fails_on_a_doctor_status_it_does_not_know() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut lines = SIX_OK;
    lines[1] = ("bad", "sandbox");
    let html = doctor_page(dir.path(), "doctor", &doctor_lines(&lines));
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "doctor printed `bad` for `sandbox`");
}

#[test]
fn dx_003_the_quickstart_fails_when_doctor_prints_a_check_twice() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut lines = SIX_OK.to_vec();
    lines.insert(1, ("ok", "config"));
    let html = doctor_page(dir.path(), "doctor", &doctor_lines(&lines));
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "doctor printed `config` twice");
}

#[test]
fn dx_003_the_quickstart_fails_when_doctor_prints_its_checks_out_of_order() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut lines = SIX_OK;
    lines.swap(1, 2);
    let html = doctor_page(dir.path(), "doctor", &doctor_lines(&lines));
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "not in doctor's order");
}

#[test]
fn dx_003_the_quickstart_fails_on_a_check_doctor_does_not_have() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut lines = SIX_OK.to_vec();
    lines.push(("ok", "extra"));
    let html = doctor_page(dir.path(), "doctor", &doctor_lines(&lines));
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "`extra` is not one of doctor's six checks");
}

/// #733 (8213893075, point 3): a page that runs `callgate doctor` in a
/// block without the mark is refused before any block runs.
#[test]
fn dx_003_the_quickstart_refuses_a_page_that_runs_doctor_without_the_mark() {
    let dir = tempfile::tempdir().expect("a directory");
    let import = import(dir.path(), "ok");
    let html = page(&[
        (None, "echo 'the install block ran'\n"),
        (None, &import),
        (
            None,
            "callgate check \"$HOME/callgate.toml\"\ncallgate doctor\n",
        ),
        (Some("client"), SHOWS_THE_RUN),
    ]);
    let run = quickstart(dir.path(), &html, &["--secrets", "file"]);
    fails(&run, "without the doctor mark");
    assert!(!run.says("the install block ran"), "{}", run.stdout);
}
