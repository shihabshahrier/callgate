//! TRU-004 (#538): the files of the GitHub release, by sections 2 and 3 of the
//! ruling 8214110399: the archives, and the installer that takes one.
//! The installer runs under `dash`, with a stand-in for `curl`.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BINARIES: [&str; 4] = [
    "callgate",
    "callgate-worker",
    "callgate-schema-worker",
    "callgate-typecheck",
];
/// What `uname` says, and the target whose archive that machine takes.
const MACHINES: [(&str, &str, &str); 6] = [
    ("Linux", "x86_64", "x86_64-unknown-linux-musl"),
    ("Linux", "amd64", "x86_64-unknown-linux-musl"),
    ("Linux", "aarch64", "aarch64-unknown-linux-musl"),
    ("Linux", "arm64", "aarch64-unknown-linux-musl"),
    ("Darwin", "arm64", "aarch64-apple-darwin"),
    ("Darwin", "x86_64", "x86_64-apple-darwin"),
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace")
        .to_path_buf()
}

fn xtask(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .current_dir(repository())
        .output()
        .expect("run xtask")
}

fn said(output: &Output) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    text(&output.stdout) + &text(&output.stderr)
}

fn script(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn sha256(path: &Path) -> String {
    let output = Command::new("python3")
        .args(["-I", "-c"])
        .arg("import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())")
        .arg(path)
        .output()
        .expect("python3");
    String::from_utf8(output.stdout)
        .expect("text")
        .trim()
        .to_owned()
}

/// Writes a tar.gz of `[name, kind, body or target]`, in that order.
fn tar(path: &Path, members: &[(String, &str, String)]) {
    const WRITE: &str = r"
import io, json, sys, tarfile
kinds = {'file': tarfile.REGTYPE, 'dir': tarfile.DIRTYPE, 'sym': tarfile.SYMTYPE,
         'hard': tarfile.LNKTYPE, 'fifo': tarfile.FIFOTYPE}
with tarfile.open(sys.argv[1], 'w:gz') as archive:
    for name, kind, body in json.load(open(sys.argv[2])):
        member, body = tarfile.TarInfo(name), body.encode()
        member.type, member.mode = kinds[kind], 0o755
        if kind in ('sym', 'hard'):
            member.linkname = body.decode()
            archive.addfile(member)
        else:
            member.size = len(body) if kind == 'file' else 0
            archive.addfile(member, io.BytesIO(body))
";
    let list = path.with_extension("json");
    fs::write(&list, serde_json::to_string(members).expect("JSON")).expect("write");
    let status = Command::new("python3")
        .args(["-I", "-c", WRITE])
        .args([path, &list])
        .status()
        .expect("python3");
    fs::remove_file(&list).expect("remove");
    assert!(status.success());
}

// --- the archives ----------------------------------------------------------------------------

/// The archive of `platform`, made of four stand-in binaries, and what is in it.
fn archive(platform: &str, at: &Path) -> Output {
    let binaries = at.join("binaries");
    fs::create_dir_all(&binaries).expect("create");
    for name in BINARIES {
        fs::write(binaries.join(name), format!("\x7fELF {name}")).expect("write");
    }
    xtask(&[
        "package",
        "archive",
        platform,
        binaries.join("callgate").to_str().expect("text"),
        at.join("out").to_str().expect("text"),
    ])
}

fn members(path: &Path) -> BTreeMap<String, (String, u32, u32)> {
    let output = Command::new("python3")
        .args(["-I", "-c"])
        .arg(
            "import json,sys,tarfile;a=tarfile.open(sys.argv[1]);\
             print(json.dumps([[m.name,m.type.decode(),m.mode,m.mtime+m.uid+m.gid] for m in a]))",
        )
        .arg(path)
        .output()
        .expect("python3");
    let all: Vec<(String, String, u32, u32)> =
        serde_json::from_slice(&output.stdout).expect("members");
    all.into_iter().map(|(n, k, m, o)| (n, (k, m, o))).collect()
}

#[test]
fn tru_004_each_archive_holds_the_four_binaries_and_every_license_file() {
    for (platform, target) in [
        ("linux-x64", "x86_64-unknown-linux-musl"),
        ("linux-arm64", "aarch64-unknown-linux-musl"),
        ("darwin-arm64", "aarch64-apple-darwin"),
        ("darwin-x64", "x86_64-apple-darwin"),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let output = archive(platform, dir.path());
        assert!(output.status.success(), "{}", said(&output));
        let top = format!("callgate-{VERSION}-{target}");
        let path = dir.path().join(format!("out/{top}.tar.gz"));
        let held = members(&path);
        let mut expected: BTreeSet<String> = BINARIES
            .iter()
            .chain(&["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"])
            .map(|name| format!("{top}/{name}"))
            .collect();
        for entry in fs::read_dir(repository().join("licenses")).expect("licenses") {
            let name = entry.expect("an entry").file_name();
            expected.insert(format!("{top}/licenses/{}", name.display()));
        }
        assert_eq!(held.keys().cloned().collect::<BTreeSet<_>>(), expected);
        for (name, (kind, mode, who_and_when)) in &held {
            let binary = BINARIES.iter().any(|b| *name == format!("{top}/{b}"));
            assert_eq!(kind, "0", "{name} is a regular file");
            assert_eq!(*mode, if binary { 0o755 } else { 0o644 }, "{name}");
            assert_eq!(*who_and_when, 0, "{name} says who built it, or when");
        }
        let verified = xtask(&["package", "verify", path.to_str().expect("text")]);
        assert!(verified.status.success(), "{}", said(&verified));
        // The same binaries make the same bytes.
        let first = sha256(&path);
        fs::remove_file(&path).expect("remove");
        assert!(archive(platform, dir.path()).status.success());
        assert_eq!(sha256(&path), first);
    }
}

#[test]
fn tru_004_an_archive_is_not_made_of_three_binaries_or_for_an_unknown_platform() {
    let dir = tempfile::tempdir().expect("a directory");
    let output = archive("win32-x64", dir.path());
    assert_ne!(output.status.code(), Some(0));
    assert!(
        said(&output).contains("unknown platform"),
        "{}",
        said(&output)
    );
    for missing in BINARIES {
        let dir = tempfile::tempdir().expect("a directory");
        for name in BINARIES.iter().filter(|name| **name != missing) {
            fs::write(dir.path().join(name), "x").expect("write");
        }
        let out = dir.path().join("out");
        let output = xtask(&[
            "package",
            "archive",
            "linux-x64",
            dir.path().join("callgate").to_str().expect("text"),
            out.to_str().expect("text"),
        ]);
        assert_ne!(output.status.code(), Some(0), "without {missing}");
        assert!(
            said(&output).contains(&format!("{missing} is not")),
            "{}",
            said(&output)
        );
        let left = fs::read_dir(&out).map_or(0, Iterator::count);
        assert_eq!(left, 0, "without {missing}: a file was left");
    }
}

/// `package verify` holds a release archive to exactly what it should be.
#[test]
fn tru_004_verify_refuses_a_release_archive_with_anything_else_in_it() {
    let top = format!("callgate-{VERSION}-x86_64-unknown-linux-musl");
    let good = good_members(&top);
    let verify = |members: &[(String, &str, String)]| {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join(format!("{top}.tar.gz"));
        tar(&path, members);
        xtask(&["package", "verify", path.to_str().expect("text")])
    };
    let output = verify(&good);
    assert!(output.status.success(), "{}", said(&output));
    for (name, kind, body) in bad_members(&top) {
        let mut members = good.clone();
        members.push((name.clone(), kind, body));
        assert_eq!(verify(&members).status.code(), Some(1), "{name} as {kind}");
    }
    for binary in BINARIES {
        let mut members = good.clone();
        members.retain(|(name, ..)| *name != format!("{top}/{binary}"));
        let output = verify(&members);
        assert_eq!(output.status.code(), Some(1), "without {binary}");
        assert!(said(&output).contains(binary), "{}", said(&output));
    }
}

// --- the installer ---------------------------------------------------------------------------

/// A whole archive's members, the binaries as scripts that say their version.
fn good_members(top: &str) -> Vec<(String, &'static str, String)> {
    let root = repository();
    let text = |name: &str| fs::read_to_string(root.join(name)).expect("a license file");
    let mut members: Vec<(String, &str, String)> = BINARIES
        .iter()
        .map(|name| {
            let body = format!("#!/bin/sh\necho {name} {VERSION}\n");
            (format!("{top}/{name}"), "file", body)
        })
        .collect();
    for name in ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES"] {
        members.push((format!("{top}/{name}"), "file", text(name)));
    }
    for entry in fs::read_dir(root.join("licenses")).expect("licenses") {
        let name = format!(
            "licenses/{}",
            entry.expect("an entry").file_name().display()
        );
        members.push((format!("{top}/{name}"), "file", text(&name)));
    }
    members
}

/// One more member, each a thing no archive of ours holds.
fn bad_members(top: &str) -> Vec<(String, &'static str, String)> {
    let one = |name: &str, kind, body: &str| (name.to_owned(), kind, body.to_owned());
    vec![
        one(&format!("{top}/more"), "file", "x"),
        one(&format!("{top}/callgate-worker2"), "file", "x"),
        one("callgate", "file", "x"),
        one(&format!("{top}/../callgate"), "file", "x"),
        one(&format!("{top}/licenses/../../../x"), "file", "x"),
        one(&format!("{top}/licenses/sub/x"), "file", "x"),
        one("../x", "file", "x"),
        one("/tmp/callgate-x", "file", "x"),
        one(&format!("{top}/licenses/a b"), "file", "x"),
        one(&format!("{top}/licenses/new\nline"), "file", "x"),
        one(&format!("{top}/licenses"), "dir", ""),
        one(&format!("{top}/licenses/x"), "sym", "/etc/passwd"),
        one(
            &format!("{top}/licenses/x"),
            "hard",
            &format!("{top}/callgate"),
        ),
        one(&format!("{top}/licenses/x"), "fifo", ""),
        // The same name again: the later one would win.
        one(&format!("{top}/LICENSE"), "file", "x"),
        one(&format!("{top}/callgate"), "file", "x"),
        one(&format!("{top}/callgate"), "sym", "/bin/true"),
    ]
}

/// A machine to install on: its home, its commands, and the release it reads.
struct Machine {
    dir: tempfile::TempDir,
    target: &'static str,
}

impl Machine {
    fn new((system, machine, target): (&str, &str, &'static str)) -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        for name in ["home", "commands", "release", "tmp"] {
            fs::create_dir(dir.path().join(name)).expect("create");
        }
        let it = Self { dir, target };
        fs::write(it.at("home/.profile"), "mine\n").expect("write");
        it.command(
            "uname",
            &format!("case \"$1\" in -s) echo {system};; -m) echo {machine};; esac"),
        );
        // Not an Apple silicon Mac that runs this shell under Rosetta 2.
        it.command("sysctl", "echo 0");
        it.command(
            "curl",
            &format!(
                "printf '%s\\n' \"$@\" >> '{0}/curl.log'\n\
                 for url; do :; done\n\
                 while [ \"$1\" != -o ]; do shift; done\n\
                 cp \"{0}/release/${{url##*/}}\" \"$2\"",
                it.dir.path().display()
            ),
        );
        it.release(&good_members(&it.top()));
        it
    }

    fn linux() -> Self {
        Self::new(MACHINES[0])
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn top(&self) -> String {
        format!("callgate-{VERSION}-{}", self.target)
    }

    fn command(&self, name: &str, body: &str) {
        script(
            &self.at("commands").join(name),
            &format!("#!/bin/sh\n{body}\n"),
        );
    }

    /// The release's archive for this machine, and the script made for it.
    fn release(&self, members: &[(String, &str, String)]) {
        let file = format!("{}.tar.gz", self.top());
        tar(&self.at("release").join(&file), members);
        let digest = sha256(&self.at("release").join(&file));
        let digests: String = MACHINES
            .iter()
            .map(|(.., target)| *target)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|target| {
                let digest = if target == self.target {
                    &digest
                } else {
                    &"0".repeat(64)
                };
                format!("{digest}  callgate-{VERSION}-{target}.tar.gz\n")
            })
            .collect();
        fs::write(self.at("SHA256SUMS"), digests).expect("write");
        let output = fill(&self.at("SHA256SUMS"), &self.at("installer.sh"));
        assert!(output.status.success(), "{}", said(&output));
    }

    fn run(&self, script: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let path = std::env::var("PATH").expect("PATH");
        Command::new("dash")
            .arg(script)
            .args(args)
            .env_clear()
            .env("PATH", format!("{}:{path}", self.at("commands").display()))
            .env("HOME", self.at("home"))
            .env("TMPDIR", self.at("tmp"))
            .envs(envs.iter().copied())
            .current_dir(self.dir.path())
            .output()
            .expect("run dash")
    }

    fn install(&self) -> Output {
        self.run(&self.at("installer.sh"), &[], &[])
    }

    /// Every file under the home, with its text, and any left temporary file.
    fn state(&self) -> BTreeMap<String, String> {
        let mut found = BTreeMap::new();
        let mut left = vec![self.at("home"), self.at("tmp")];
        while let Some(dir) = left.pop() {
            for entry in fs::read_dir(&dir).expect("read") {
                let path = entry.expect("an entry").path();
                let name = path.strip_prefix(self.dir.path()).expect("inside");
                if path.is_dir() {
                    if path
                        .file_name()
                        .is_some_and(|n| n != ".local" && n != "bin")
                    {
                        found.insert(name.display().to_string(), "a directory".to_owned());
                    }
                    left.push(path);
                } else {
                    let text = fs::read_to_string(&path).expect("text");
                    found.insert(name.display().to_string(), text);
                }
            }
        }
        found
    }

    /// An older version, installed.
    fn older(&self) {
        let bin = self.at("home/.local/bin");
        fs::create_dir_all(&bin).expect("create");
        for name in BINARIES {
            script(&bin.join(name), &format!("#!/bin/sh\necho {name} 0.0.0\n"));
        }
        fs::write(bin.join("other"), "mine\n").expect("write");
    }
}

fn fill(digests: &Path, out: &Path) -> Output {
    xtask(&[
        "release",
        "installer",
        "--version",
        VERSION,
        "--digests",
        digests.to_str().expect("text"),
        "--out",
        out.to_str().expect("text"),
    ])
}

fn installed() -> BTreeMap<String, String> {
    let mut expected: BTreeMap<String, String> = BINARIES
        .iter()
        .map(|name| {
            let text = format!("#!/bin/sh\necho {name} {VERSION}\n");
            (format!("home/.local/bin/{name}"), text)
        })
        .collect();
    expected.insert("home/.profile".to_owned(), "mine\n".to_owned());
    expected
}

#[test]
fn tru_004_the_installer_puts_the_four_binaries_in_place_and_nothing_else() {
    for machine in MACHINES {
        let it = Machine::new(machine);
        let output = it.install();
        assert!(output.status.success(), "{machine:?}: {}", said(&output));
        assert_eq!(it.state(), installed(), "{machine:?}");
        for name in BINARIES {
            let at = it.at("home/.local/bin").join(name);
            let mode = fs::metadata(at).expect("a file").permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{name}");
        }
        // It changes no profile; it says what to add.
        let bin = it.at("home/.local/bin");
        assert!(said(&output).contains(&format!("export PATH=\"{}:$PATH\"", bin.display())));
        // One download, over HTTPS only, whatever a redirect or ~/.curlrc says.
        let asked = fs::read_to_string(it.at("curl.log")).expect("curl ran");
        let asked: Vec<&str> = asked.lines().collect();
        assert_eq!(asked[0], "-q", "{asked:?}");
        let url = format!(
            "https://github.com/shihabshahrier/callgate/releases/download/v{VERSION}/{}.tar.gz",
            it.top()
        );
        assert_eq!(
            asked
                .iter()
                .filter(|word| word.contains("://"))
                .collect::<Vec<_>>(),
            [&url]
        );
        for pair in [["--proto", "=https"], ["--proto-redir", "=https"]] {
            assert!(
                asked.windows(2).any(|two| two == pair),
                "{pair:?} in {asked:?}"
            );
        }
        assert!(asked.contains(&"--tlsv1.2"), "{asked:?}");
    }
}

#[test]
fn tru_004_an_apple_silicon_mac_gets_its_own_binaries_from_an_x86_64_shell() {
    let it = Machine::new(("Darwin", "x86_64", "aarch64-apple-darwin"));
    it.command("sysctl", "[ \"$*\" = '-n hw.optional.arm64' ] && echo 1");
    let output = it.install();
    assert!(output.status.success(), "{}", said(&output));
    assert_eq!(it.state(), installed());
}

#[test]
fn tru_004_the_installer_replaces_an_older_version_and_takes_a_directory() {
    let it = Machine::linux();
    it.older();
    assert!(it.install().status.success());
    let mut expected = installed();
    expected.insert("home/.local/bin/other".to_owned(), "mine\n".to_owned());
    assert_eq!(it.state(), expected);

    let it = Machine::linux();
    let there = it.at("home/a b");
    let there = there.to_str().expect("text");
    let output = it.run(
        &it.at("installer.sh"),
        &[],
        &[("CALLGATE_INSTALL_DIR", there)],
    );
    assert!(output.status.success(), "{}", said(&output));
    assert!(it.at("home/a b/callgate").is_file());
    assert!(!it.at("home/.local").exists());
}

/// `curl … | sh` runs what arrived: a part of the script does nothing.
#[test]
fn tru_004_a_script_cut_short_writes_nothing() {
    let it = Machine::linux();
    it.older();
    let before = it.state();
    let whole = fs::read_to_string(it.at("installer.sh")).expect("the script");
    let last = whole.trim_end().rfind('\n').expect("more than one line") + 1;
    let mut cuts: Vec<usize> = whole.match_indices('\n').map(|(at, _)| at + 1).collect();
    cuts.retain(|cut| *cut <= last);
    assert_eq!(cuts.last(), Some(&last));
    // Inside a line too, and at every byte of the last one.
    cuts.extend((0..last).step_by(97));
    cuts.extend(last..last + "do_install_callgat".len());
    for cut in cuts {
        fs::write(it.at("cut.sh"), &whole[..cut]).expect("write");
        it.run(&it.at("cut.sh"), &[], &[]);
        assert!(!it.at("curl.log").exists(), "cut at {cut}: it downloaded");
        assert_eq!(it.state(), before, "cut at {cut}");
    }
}

#[test]
fn tru_004_nothing_is_unpacked_before_the_checksum_is_right() {
    let it = Machine::linux();
    it.older();
    let before = it.state();
    let file = it.at("release").join(format!("{}.tar.gz", it.top()));
    let mut bytes = fs::read(&file).expect("the archive");
    bytes.push(0);
    fs::write(&file, bytes).expect("write");
    let log = it.at("tar.log");
    it.command(
        "tar",
        &format!("echo \"$@\" >> '{}'; exit 1", log.display()),
    );
    let output = it.install();
    assert_eq!(output.status.code(), Some(1));
    assert!(said(&output).contains("checksum"), "{}", said(&output));
    assert!(!log.exists(), "tar read a file that is not ours");
    assert_eq!(it.state(), before);
}

/// The checksum is right in each of these: the archive itself is wrong.
#[test]
fn tru_004_an_archive_with_another_member_a_link_or_a_way_out_is_refused() {
    let it = Machine::linux();
    it.older();
    let before = it.state();
    let good = good_members(&it.top());
    for (name, kind, body) in bad_members(&it.top()) {
        let mut members = good.clone();
        members.push((name.clone(), kind, body));
        it.release(&members);
        let output = it.install();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{name} as {kind}: {}",
            said(&output)
        );
        assert_eq!(it.state(), before, "{name} as {kind}");
    }
    for binary in BINARIES {
        let mut members = good.clone();
        members.retain(|(name, ..)| *name != format!("{}/{binary}", it.top()));
        it.release(&members);
        assert_eq!(it.install().status.code(), Some(1), "without {binary}");
        assert_eq!(it.state(), before, "without {binary}");
    }
    // Binaries that do not run here, or are of another version.
    for body in ["#!/bin/sh\nexit 1\n", "#!/bin/sh\necho callgate 9.9.9\n"] {
        let mut members = good.clone();
        members[0].2 = body.to_owned();
        it.release(&members);
        assert_eq!(it.install().status.code(), Some(1), "{body}");
        assert_eq!(it.state(), before, "{body}");
    }
}

/// All four or none: it stops at each of the four moves, by a failure and by a
/// signal, and what was there still works.
#[test]
fn tru_004_an_install_that_stops_half_way_leaves_what_was_there() {
    let stops = [
        ("exit 1", 1),
        ("kill -TERM $PPID; exit 0", 143),
        // The move is made, and the script has not gone on from it yet.
        ("PATH=${PATH#*:} mv \"$@\"; kill -TERM $PPID; exit 0", 143),
    ];
    for (stop, code) in stops {
        for at in 1..=4 {
            for older in [true, false] {
                let it = Machine::linux();
                if older {
                    it.older();
                }
                let before = it.state();
                let real = "PATH=${PATH#*:} exec mv \"$@\"";
                it.command(
                    "mv",
                    &format!(
                        "echo x >> '{0}/moves'\n\
                         [ $(wc -l < '{0}/moves') -eq {at} ] && {{ {stop}; }}\n{real}",
                        it.dir.path().display()
                    ),
                );
                let output = it.install();
                let what = format!("{stop} at move {at}, older: {older}");
                assert_eq!(
                    output.status.code(),
                    Some(code),
                    "{what}: {}",
                    said(&output)
                );
                assert_eq!(it.state(), before, "{what}");
                assert!(it.at("moves").exists(), "{what}: no move was made");
            }
        }
    }
}

/// Finding 5 of 8215708258: a move fails, and then one that puts a binary
/// back. Each binary that was there is in its place, or the message says where
/// it is; the one that failed changes nothing for those after it.
#[test]
fn tru_004_a_binary_that_cannot_be_put_back_is_named_and_none_is_lost() {
    for forward in 1..=4 {
        for back in 1..=forward {
            let it = Machine::linux();
            it.older();
            let before = it.state();
            it.command(
                "mv",
                &format!(
                    "echo x >> '{0}/moves'\n\
                     case $(($(wc -l < '{0}/moves'))) in {forward} | {1}) exit 1;; esac\n\
                     PATH=${{PATH#*:}} exec mv \"$@\"",
                    it.dir.path().display(),
                    forward + back
                ),
            );
            let output = it.install();
            let what = format!("moves {forward} and {} fail", forward + back);
            assert_eq!(output.status.code(), Some(1), "{what}: {}", said(&output));
            let after = it.state();
            let mut away = 0;
            for name in BINARIES {
                let place = format!("home/.local/bin/{name}");
                let was = &before[&place];
                if after.get(&place) == Some(was) {
                    continue;
                }
                away += 1;
                let said = said(&output);
                let start = format!("the {name} that was there is in ");
                let copy = said
                    .lines()
                    .find_map(|line| line.strip_prefix(&start))
                    .unwrap_or_else(|| panic!("{what}: {name} is not there: {said}"));
                let copy = fs::read_to_string(Path::new(copy).join(name));
                assert_eq!(copy.ok().as_ref(), Some(was), "{what}: {name}");
            }
            // The last is the one whose own move failed: it never left.
            assert_eq!(away, usize::from(back < forward), "{what}");
            assert_eq!(after["home/.local/bin/other"], "mine\n", "{what}");
        }
    }
}

/// The same when a binary that was not there before cannot be taken away.
#[test]
fn tru_004_a_new_binary_that_cannot_be_removed_stops_no_other() {
    let it = Machine::linux();
    it.older();
    // The first that is moved.
    let first = "home/.local/bin/callgate-worker";
    fs::remove_file(it.at(first)).expect("remove");
    let mut before = it.state();
    it.command(
        "mv",
        &format!(
            "echo x >> '{0}/moves'\n[ $(wc -l < '{0}/moves') -eq 3 ] && exit 1\n\
             PATH=${{PATH#*:}} exec mv \"$@\"",
            it.dir.path().display()
        ),
    );
    it.command(
        "rm",
        "case \"$*\" in *bin/callgate-worker) exit 1;; esac\nPATH=${PATH#*:} exec rm \"$@\"",
    );
    let output = it.install();
    assert_eq!(output.status.code(), Some(1), "{}", said(&output));
    let line = format!(
        "{} is new, and could not be removed",
        it.at(first).display()
    );
    assert!(said(&output).contains(&line), "{}", said(&output));
    let new = it.state().remove(first).expect("the new one");
    before.insert(first.to_owned(), new);
    assert_eq!(it.state(), before);
}

#[test]
fn tru_004_the_installer_refuses_what_it_cannot_do_before_it_downloads() {
    let refused = |it: &Machine, script: &Path, args: &[&str], envs: &[(&str, &str)], why: &str| {
        let before = it.state();
        let output = it.run(script, args, envs);
        assert_eq!(output.status.code(), Some(1), "{why}: {}", said(&output));
        assert!(said(&output).contains(why), "{why}: {}", said(&output));
        assert!(!it.at("curl.log").exists(), "{why}: it downloaded");
        assert_eq!(it.state(), before, "{why}");
    };
    for (system, machine) in [
        ("Linux", "riscv64"),
        ("FreeBSD", "x86_64"),
        ("MINGW64_NT", "x86_64"),
    ] {
        let it = Machine::new((system, machine, MACHINES[0].2));
        refused(&it, &it.at("installer.sh"), &[], &[], machine);
    }
    let it = Machine::linux();
    let filled = it.at("installer.sh");
    refused(&it, &filled, &["--help"], &[], "CALLGATE_INSTALL_DIR");
    refused(
        &it,
        &filled,
        &[],
        &[("CALLGATE_INSTALL_DIR", "bin")],
        "absolute",
    );
    refused(
        &it,
        &repository().join("packaging/install.sh"),
        &[],
        &[],
        "release",
    );
    fs::create_dir_all(it.at("home/.local/bin/callgate-worker/x")).expect("create");
    refused(&it, &filled, &[], &[], "callgate-worker");
}

#[test]
fn tru_004_the_installer_asks_for_no_rights_and_has_no_way_round_its_checks() {
    let text = fs::read_to_string(repository().join("packaging/install.sh")).expect("the script");
    for word in [
        "sudo",
        "--insecure",
        " -k",
        "http://",
        "eval",
        ".bashrc",
        ".zshrc",
        ".profile",
    ] {
        assert!(!text.contains(word), "it says {word}");
    }
    // Every variable a caller can set. None of them is about a check.
    let mut upper: BTreeSet<&str> = BTreeSet::new();
    for part in text.split('$').skip(1) {
        let name = part.trim_start_matches('{');
        let end = name
            .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .unwrap_or(name.len());
        if end > 1 {
            upper.insert(&name[..end]);
        }
    }
    let known = BTreeSet::from(["CALLGATE_INSTALL_DIR", "HOME", "PATH", "TMPDIR"]);
    assert!(upper.is_subset(&known), "{upper:?}");
}

/// The version and the checksums come from the build, all of them or none.
#[test]
fn tru_004_the_installer_is_filled_with_what_the_build_recorded() {
    let it = Machine::linux();
    let text = fs::read_to_string(it.at("installer.sh")).expect("the script");
    let digests = fs::read_to_string(it.at("SHA256SUMS")).expect("the digests");
    for place in ["@VERSION", "@SHA256"] {
        assert!(!text.contains(place), "a {place} is not filled");
    }
    assert!(text.contains(VERSION));
    for line in digests.lines() {
        let (digest, _) = line.split_once("  ").expect("a digest");
        assert!(text.contains(digest), "{line}");
    }
    let first = digests.lines().next().expect("a line").to_owned() + "\n";
    let bad = digests.replacen('0', "g", 1);
    for wrong in [String::new(), first, digests.replace(VERSION, "9.9.9"), bad] {
        fs::write(it.at("wrong"), &wrong).expect("write");
        let output = fill(&it.at("wrong"), &it.at("not-made.sh"));
        assert_eq!(output.status.code(), Some(1), "{wrong}");
        assert!(!it.at("not-made.sh").exists(), "{wrong}");
    }
    // A script with a place that is gone, there twice, or for another target.
    let source = fs::read_to_string(repository().join("packaging/install.sh")).expect("read");
    let place = "@SHA256:aarch64-apple-darwin@";
    for changed in [
        source.replace(place, "none"),
        source.replace(place, &place.repeat(2)),
        source.replace("@VERSION@", "1.2.3"),
        source.clone() + "# @SHA256:riscv64@\n",
    ] {
        fs::create_dir_all(it.at("root/packaging")).expect("create");
        fs::write(it.at("root/packaging/install.sh"), changed).expect("write");
        let (root, sums, out) = (it.at("root"), it.at("SHA256SUMS"), it.at("not-made.sh"));
        let text = |path: &Path| path.to_str().expect("text").to_owned();
        let output = xtask(&[
            "release",
            "installer",
            "--root",
            &text(&root),
            "--version",
            VERSION,
            "--digests",
            &text(&sums),
            "--out",
            &text(&out),
        ]);
        assert_eq!(output.status.code(), Some(1), "{}", said(&output));
        assert!(!out.exists());
    }
}
