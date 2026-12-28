//! #673 (DX-001, CON-003): an exit of `serve` that runs no stop leaves no
//! process of a stdio server that starts children all the time.
//!
//! On macOS one SIGKILL to a process group misses a child forked while the
//! kernel sends it: of the groups below, about every second one kept a
//! process on a hosted runner. A panic on `main` ends `serve` at once, so
//! nothing else ends such a child. `serve_panics` has the same exit with a
//! quiet server, on Linux only (it reads `/proc`); this one runs on macOS
//! too, where it can fail.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::json;

/// How many servers there are. With half of the groups losing a process to a
/// single SIGKILL, that one leaves something in about 15 of 16 runs.
const SERVERS: usize = 4;

/// `serve`, and the groups its servers lead, whose numbers they write to
/// `pid.<n>` in `dir`. What still runs is killed when this is dropped, so a
/// failing test leaves nothing behind.
struct Started {
    serve: Child,
    dir: PathBuf,
}

impl Started {
    fn groups(&self) -> Vec<u32> {
        (0..SERVERS)
            .filter_map(|n| std::fs::read_to_string(self.dir.join(format!("pid.{n}"))).ok())
            .filter_map(|pid| pid.trim().parse().ok())
            .collect()
    }

    /// The processes in the servers' groups that are not zombies, as `ps`
    /// prints them.
    fn left(&self) -> Vec<String> {
        let groups = self.groups();
        let listed = Command::new("ps")
            .args(["-A", "-o", "pid=,ppid=,pgid=,stat=,args="])
            .output()
            .expect("ps");
        assert!(listed.status.success(), "ps: {listed:?}");
        String::from_utf8_lossy(&listed.stdout)
            .lines()
            .filter(|line| {
                let mut fields = line.split_whitespace().skip(2);
                let group = fields.next().and_then(|group| group.parse().ok());
                let zombie = fields.next().is_some_and(|stat| stat.starts_with('Z'));
                group.is_some_and(|group: u32| groups.contains(&group)) && !zombie
            })
            .map(str::to_owned)
            .collect()
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.serve.kill();
        let _ = self.serve.wait();
        // More than once, for the reason this test exists.
        for _ in 0..50 {
            if self.left().is_empty() {
                return;
            }
            for group in self.groups() {
                let _ = Command::new("kill")
                    .args(["-s", "KILL", "--", &format!("-{group}")])
                    .stderr(Stdio::null())
                    .status();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Server `n`'s program, in `dir`: it writes its pid, the last of them to
/// start writes `all`, and then each starts children that would live 300 s
/// and ends each at once. It never answers: a server is in its group, and
/// the group registered, before it is asked anything.
fn forking(dir: &Path, n: usize) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let others: String = (0..SERVERS)
        .map(|other| format!("[ -s '{}/pid.{other}' ] && ", dir.display()))
        .collect();
    let program = dir.join(format!("forking-{n}.sh"));
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\ntrap '' TERM\necho $$ > '{dir}/pid.{n}'\n{others}: > '{dir}/all'\n\
             while :; do sleep 300 < /dev/null > /dev/null & kill -9 $!; wait $!; done \
             2> /dev/null\n",
            dir = dir.display()
        ),
    )
    .expect("write the server");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    program
}

#[test]
fn dx_001_servers_that_fork_all_the_time_end_with_a_panic_on_main() {
    let temp = tempfile::tempdir().expect("dir");
    let dir = temp.path();
    let ping = json!({"name": "ping", "description": "Answers.",
                      "inputSchema": {"type": "object", "properties": {}}});
    // Its scenario, in each server's `args`, is what the lock pins.
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc", "tools": [ping], "responses": {"ping": "echo"}}).to_string(),
        )
        .expect("a valid scenario"),
    );
    let mut config = format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n",
        format!("sqlite:{}", dir.join("journal.db").display())
    );
    for n in 0..SERVERS {
        config += &format!(
            "\n[server.svc{n}]\ncommand = {:?}\nargs = {:?}\n\
             \n[[rule]]\nid = \"ping{n}\"\ntools = [\"svc{n}.ping\"]\nverdict = \"allow\"\n",
            forking(dir, n).display().to_string(),
            mock.args()
        );
    }
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);

    let stderr = dir.join("stderr");
    let serve = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .env("CALLGATE_TEST_PANIC", "serving")
        .env("CALLGATE_TEST_PANIC_AFTER", dir.join("all"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(File::create(&stderr).expect("stderr"))
        .spawn()
        .expect("start serve");
    let mut started = Started {
        serve,
        dir: dir.to_owned(),
    };
    // The client's end stays open, so `serve` ends of its panic alone.
    let mut client = started.serve.stdin.take().expect("stdin");
    let mut messages = vec![
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
               "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                          "clientInfo": {"name": "forking-servers", "version": "1"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ];
    messages.extend((0..SERVERS).map(|n| {
        json!({"jsonrpc": "2.0", "id": n + 1, "method": "tools/call",
               "params": {"name": format!("svc{n}__ping"), "arguments": {}}})
    }));
    for message in messages {
        writeln!(client, "{message}").expect("write a message");
    }

    let said = || std::fs::read_to_string(&stderr).unwrap_or_default();
    let began = Instant::now();
    let status = loop {
        if let Some(status) = started.serve.try_wait().expect("wait") {
            break status;
        }
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "serve did not end: {}",
            said()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    std::thread::sleep(Duration::from_secs(2));
    let left = started.left();
    assert_eq!(status.code(), Some(101), "{}", said());
    assert_eq!(
        started.groups().len(),
        SERVERS,
        "not every server started before the panic: {}",
        said()
    );
    assert!(
        left.is_empty(),
        "still running 2 s after serve ended: {left:#?}\n{}",
        said()
    );
}
