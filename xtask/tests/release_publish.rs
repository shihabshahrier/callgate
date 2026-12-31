//! TRU-004 (#538): what is published, by criteria 3 to 6 and points 3 and 4 of
//! 8214024108. Every command that would reach a registry is a stand-in here:
//! one script plays `curl`, `cargo`, `npm`, `gh` and `uvx`, and keeps what the
//! registries hold.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const REPOSITORY: &str = "shihabshahrier/callgate";
const PUBLISHING: [&str; 3] = ["crates-io", "npm", "github"];

/// `state.json`: `held` is `{url: body}`, `releases` GitHub's list, `status`
/// what a URL answers instead, `fail` a file whose upload fails, `lost` one
/// whose upload is accepted and never shown, `changed` a crate that is packaged
/// with other bytes, `cut` one whose upload to GitHub breaks off. `tags` is
/// what npm was told of each package. `log` has a line for each command that changes a registry.
const WORLD: &str = r##"#!/usr/bin/env python3
import base64, hashlib, json, os, sys
home, tool, args = os.environ["WORLD"], os.path.basename(sys.argv[0]), sys.argv[1:]
state = json.load(open(home + "/state.json"))
def save(): json.dump(state, open(home + "/state.json", "w"))
def log(text): open(home + "/log", "a").write(text + "\n")
def after(name): return args[args.index(name) + 1]
def sha256(body): return hashlib.sha256(body).hexdigest()
def broken(name):
    if state.get("fail") == name: sys.exit("refused " + name)
    return state.get("lost") == name
if tool == "curl":
    url = args[-1]
    assert args[0] == "-q" and after("--proto") == "=https" and url.startswith("https://"), args
    assert "-L" not in args and "--location" not in args, args
    open(home + "/asked", "a").write(url + "\n")
    body = state["held"].get(url)
    code = state.get("status", {}).get(url) or ("404" if body is None else "200")
    open(after("-o"), "w").write(body or "")
    print(code, end="")
elif tool == "cargo":
    names = [args[i + 1] for i, a in enumerate(args) if a == "-p"]
    assert "--locked" in args and "--no-verify" in args and "--allow-dirty" not in args, args
    version = state["version"]
    def body(name):
        text = open(f"{state['files']}/crates-io/{name}-{version}.crate", "rb").read()
        return text + b"!" if state.get("changed") == name else text
    if args[0] == "package":
        assert "CARGO_REGISTRY_TOKEN" not in os.environ
        os.makedirs(after("--target-dir") + "/package")
        for name in names:
            open(f"{after('--target-dir')}/package/{name}-{version}.crate", "wb").write(body(name))
    else:
        assert args[0] == "publish", args
        if "--dry-run" in args:
            log("dry cargo " + " ".join(names)); sys.exit()
        for name in names:
            lost = broken(f"{name}-{version}.crate")
            log("cargo " + name)
            if not lost:
                url = f"https://index.crates.io/ca/ll/{name}"
                line = json.dumps({"name": name, "vers": version, "cksum": sha256(body(name)), "yanked": False})
                state["held"][url] = state["held"].get(url, "") + line + "\n"
            save()
elif tool == "npm":
    assert args[0] == "publish" and after("--access") == "public" and "--ignore-scripts" in args, args
    path = args[1]; name = os.path.basename(path)
    # npm 11 asks a pre-release for the tag it goes under; "latest" is the rest's.
    if "-" in state["version"] and "--tag" not in args:
        sys.exit("npm error You must specify a tag using --tag when publishing a prerelease version.")
    tag = after("--tag") if "--tag" in args else "latest"
    if "--dry-run" in args:
        log("dry npm " + name)
        state.setdefault("tags", {})[name] = tag; save(); sys.exit()
    assert "--provenance" in args, args
    lost = broken(name)
    log("npm " + name)
    package = name[:-len(f"-{state['version']}.tgz")].replace("shahriar-labs-", "@shahriar-labs%2f")
    digest = base64.b64encode(hashlib.sha512(open(path, "rb").read()).digest()).decode()
    if not lost:
        state["held"][f"https://registry.npmjs.org/{package}/{state['version']}"] = json.dumps(
            {"version": state["version"], "dist": {"integrity": "sha512-" + digest}})
        state.setdefault("tags", {})[name] = tag
    save()
elif tool == "uvx":
    assert args[0].startswith("twine==") and args[1:3] == ["check", "--strict"], args
    log("dry twine " + " ".join(os.path.basename(a) for a in args[3:]))
elif tool == "gh":
    repository, tag = "shihabshahrier/callgate", "v" + state["version"]
    def release(): return next(r for r in state["releases"] if r["tag_name"] == tag)
    if args[0] == "api":
        assert args[1:] == ["--paginate", "--slurp", f"repos/{repository}/releases?per_page=100"], args
        print(json.dumps([state["releases"][:1], state["releases"][1:]])); sys.exit()
    assert args[0] == "release" and args[2] == tag and after("--repo") == repository, args
    if args[1] == "create":
        assert "--draft" in args
        log("gh create")
        state["releases"].append({"tag_name": tag, "draft": True, "assets": [], "prerelease": "--prerelease" in args,
            "target_commitish": after("--target"), "body": open(after("--notes-file")).read()})
    elif args[1] == "upload":
        assert "--clobber" not in args
        for path in args[3:args.index("--repo")]:
            name = os.path.basename(path); lost = broken(name)
            log("gh upload " + name)
            assert name not in [a["name"] for a in release()["assets"]], "422 already_exists"
            if state.get("cut") == name:
                release()["assets"].append({"name": name, "state": "starter", "digest": None})
                save(); sys.exit("the connection broke")
            if not lost:
                release()["assets"].append({"name": name, "state": "uploaded",
                    "digest": "sha256:" + sha256(open(path, "rb").read())})
            save()
    elif args[1] == "delete-asset":
        assert "--yes" in args, args
        log("gh delete " + args[3])
        release()["assets"] = [a for a in release()["assets"] if a["name"] != args[3]]
    else:
        assert args[1] == "edit" and "--draft=false" in args, args
        log("gh publish"); release()["draft"] = False
    save()
"##;

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace")
        .to_path_buf()
}

struct World {
    dir: tempfile::TempDir,
    version: &'static str,
}

fn text(path: &Path) -> &str {
    path.to_str().expect("text")
}

/// `sha512-<base64>`, as npm says it.
fn integrity(path: &Path) -> String {
    let output = Command::new("python3")
        .args(["-I", "-c"])
        .arg(
            "import base64,hashlib,sys;d=hashlib.sha512(open(sys.argv[1],'rb').read()).digest();\
             print('sha512-'+base64.b64encode(d).decode())",
        )
        .arg(path)
        .output()
        .expect("python3");
    String::from_utf8(output.stdout)
        .expect("text")
        .trim()
        .to_owned()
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

fn code(output: &Output) -> Option<i32> {
    output.status.code()
}

fn said(output: &Output) -> String {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    text(&output.stdout) + &text(&output.stderr)
}

impl World {
    /// The files of a release, each with its name as its text, and registries
    /// that hold none of them.
    fn new() -> Self {
        Self::of(VERSION)
    }

    fn of(version: &'static str) -> Self {
        let world = Self {
            dir: tempfile::tempdir().expect("a directory"),
            version,
        };
        for tool in ["curl", "cargo", "npm", "gh", "uvx"] {
            let path = world.at("commands").join(tool);
            fs::create_dir_all(world.at("commands")).expect("create");
            fs::write(&path, WORLD).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        world.set(&json!({
            "version": version, "files": world.at("files"), "held": {}, "releases": [],
        }));
        // A changelog that has this version, as the tree of a release does.
        fs::create_dir_all(world.at("root")).expect("create");
        fs::write(
            world.at("root/CHANGELOG.md"),
            format!(
                "# Changelog\n\n## [{version}] - 2027-02-03\n\n### Added\n\n- This one.\n\n\
                 ## [0.0.0] - 2026-01-01\n\n- An older one.\n"
            ),
        )
        .expect("write");
        for registry in ["crates-io", "pypi", "npm", "github"] {
            fs::create_dir_all(world.at("files").join(registry)).expect("create");
            for name in world.list(registry) {
                if name != "SHA256SUMS" {
                    fs::write(world.file(registry, &name), &name).expect("write");
                }
            }
        }
        world.record();
        let sums = world.sums();
        assert_eq!(code(&sums), Some(0), "{}", said(&sums));
        fs::write(world.at("SHA256SUMS"), &sums.stdout).expect("write");
        fs::write(world.file("github", "SHA256SUMS"), &sums.stdout).expect("write");
        world
    }

    /// What the jobs that made the files recorded: every one but the installer
    /// and the checksums, which the `files` job makes.
    fn record(&self) {
        let mut made = Vec::new();
        for registry in ["crates-io", "pypi", "npm", "github"] {
            for name in self.list(registry) {
                if name != "SHA256SUMS" && name != "callgate-installer.sh" {
                    made.push(self.file(registry, &name).display().to_string());
                }
            }
        }
        let mut args = vec!["digests"];
        args.extend(made.iter().map(String::as_str));
        let output = self.run(&args);
        assert_eq!(code(&output), Some(0), "{}", said(&output));
        fs::write(self.at("recorded"), &output.stdout).expect("write");
    }

    fn sums(&self) -> Output {
        let (files, recorded) = (self.at("files"), self.at("recorded"));
        let mut args = vec!["sums", "--version", self.version, "--files", text(&files)];
        args.extend(["--digests", text(&recorded)]);
        self.run(&args)
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn file(&self, registry: &str, name: &str) -> PathBuf {
        self.at("files").join(registry).join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        let path = std::env::var("PATH").expect("PATH");
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("release")
            .args(args)
            .env("PATH", format!("{}:{path}", self.at("commands").display()))
            .env("WORLD", self.dir.path())
            .env("CARGO_REGISTRY_TOKEN", "a-token")
            .current_dir(repository())
            .output()
            .expect("run xtask")
    }

    fn list(&self, registry: &str) -> Vec<String> {
        let output = self.run(&["list", registry, "--version", self.version]);
        assert_eq!(code(&output), Some(0), "{}", said(&output));
        String::from_utf8(output.stdout)
            .expect("text")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// `release <verb> <registry>` with what each of them is given.
    fn release(&self, verb: &str, registry: &str, more: &[&str]) -> Output {
        let (built, sums, root) = (
            self.at("files").join(registry),
            self.at("SHA256SUMS"),
            self.at("root"),
        );
        let mut args = vec![verb, registry, "--version", self.version];
        args.extend(["--built", text(&built), "--digests", text(&sums)]);
        args.extend(["--repository", REPOSITORY, "--commit", COMMIT]);
        args.extend(["--root", text(&root), "--seconds", "2", "--every", "1"]);
        args.extend(more);
        self.run(&args)
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.at("state.json")).expect("read")).expect("JSON")
    }

    fn set(&self, state: &Value) {
        fs::write(self.at("state.json"), state.to_string()).expect("write");
    }

    fn with(&self, key: &str, value: Value) {
        let mut state = self.state();
        state[key] = value;
        self.set(&state);
    }

    fn log(&self) -> Vec<String> {
        fs::read_to_string(self.at("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The files whose upload the log has, in order.
    fn uploaded(&self) -> Vec<String> {
        self.log()
            .iter()
            .filter_map(|line| match line.split_once(' ')? {
                ("cargo", name) => Some(format!("{name}-{}.crate", self.version)),
                ("npm", name) => Some(name.to_owned()),
                ("gh", rest) => rest.strip_prefix("upload ").map(str::to_owned),
                _ => None,
            })
            .collect()
    }
}

// ---- what goes out --------------------------------------------------------------------------

#[test]
fn tru_004_each_registry_gets_its_files_in_order_and_a_second_run_none() {
    for registry in PUBLISHING {
        let world = World::new();
        let output = world.release("publish", registry, &[]);
        assert_eq!(code(&output), Some(0), "{registry}: {}", said(&output));
        assert_eq!(world.uploaded(), world.list(registry), "{registry}");
        let log = world.log();
        let output = world.release("publish", registry, &[]);
        assert_eq!(code(&output), Some(0), "{registry}: {}", said(&output));
        assert_eq!(world.log(), log, "{registry}: a second run did something");
    }
}

/// Finding 2 of 8215708258: npm publishes a pre-release only under a tag, and
/// it is not `latest`, which `npm install callgate` takes.
#[test]
fn tru_004_a_pre_release_goes_to_every_registry() {
    let world = World::of("0.2.0-rc.1");
    let output = world.release("publish", "crates-io", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    assert_eq!(world.uploaded(), world.list("crates-io"));

    let out = world.at("out");
    let output = world.release("stage", "pypi", &["--out", text(&out)]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let wheels = world.list("pypi");
    let files: Vec<Value> = wheels
        .iter()
        .map(|name| {
            assert!(name.starts_with("callgate_mcp-0.2.0rc1-"), "{name}");
            json!({"filename": name, "yanked": false, "hashes": {"sha256": sha256(&out.join(name))}})
        })
        .collect();
    let mut held = world.state()["held"].clone();
    held["https://pypi.org/simple/callgate-mcp/"] = json!(json!({"files": files}).to_string());
    world.with("held", held);
    let output = world.release("confirm", "pypi", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));

    let output = world.release("dry-run", "npm", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let tagged = |world: &World, tag: &str| {
        let tags = world.state()["tags"].as_object().expect("tags").clone();
        assert_eq!(tags.len(), 5, "{tags:?}");
        assert!(tags.values().all(|one| one == tag), "{tags:?}");
    };
    tagged(&world, "next");
    world.with("tags", json!({}));
    let output = world.release("publish", "npm", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    tagged(&world, "next");

    let output = world.release("publish", "github", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let release = &world.state()["releases"][0];
    assert_eq!(release["prerelease"], true);
    assert_eq!(release["draft"], false);

    // One without a pre-release part goes out as npm does it by itself.
    let world = World::of("0.2.0");
    let output = world.release("publish", "npm", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    tagged(&world, "latest");
    let output = world.release("publish", "github", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    assert_eq!(world.state()["releases"][0]["prerelease"], false);
}

/// Criterion 5: each place a run can stop at, and the next one goes on there.
#[test]
fn tru_004_a_run_that_stopped_is_finished_by_the_next() {
    std::thread::scope(|scope| {
        for registry in PUBLISHING {
            scope.spawn(move || {
                let names = World::new().list(registry);
                for at in [0, 1, names.len() / 2, names.len() - 1] {
                    let world = World::new();
                    world.with("fail", json!(names[at]));
                    let output = world.release("publish", registry, &[]);
                    assert_eq!(code(&output), Some(1), "{registry} at {at}");
                    assert_eq!(world.uploaded(), names[..at], "{registry} at {at}");
                    assert!(!world.log().contains(&"gh publish".to_owned()), "{at}");
                    world.with("fail", json!(null));
                    let output = world.release("publish", registry, &[]);
                    assert_eq!(
                        code(&output),
                        Some(0),
                        "{registry} at {at}: {}",
                        said(&output)
                    );
                    assert_eq!(world.uploaded(), names, "{registry} at {at}");
                }
            });
        }
    });
}

/// An upload is done when the registry shows it, with our digest.
#[test]
fn tru_004_a_file_the_registry_never_shows_stops_the_release() {
    for registry in PUBLISHING {
        let world = World::new();
        let first = world.list(registry).remove(0);
        world.with("lost", json!(first));
        let output = world.release("publish", registry, &[]);
        assert_eq!(code(&output), Some(1), "{registry}");
        assert!(said(&output).contains(&first), "{}", said(&output));
        assert!(!world.log().contains(&"gh publish".to_owned()));
        if registry == "npm" {
            assert_eq!(
                world.uploaded().len(),
                1,
                "the next went out before this one was there"
            );
        }
    }
}

#[test]
fn tru_004_nothing_goes_out_that_the_build_did_not_record() {
    for registry in PUBLISHING {
        let world = World::new();
        let last = world.list(registry).pop().expect("a file");
        fs::write(world.file(registry, &last), "other bytes").expect("write");
        let output = world.release("publish", registry, &[]);
        assert_eq!(code(&output), Some(1), "{registry}");
        assert!(said(&output).contains(&last), "{}", said(&output));
        assert_eq!(world.log(), Vec::<String>::new(), "{registry}");
    }
    // Cargo packages again: what it would upload is held to the digest too.
    let world = World::new();
    world.with("changed", json!("callgate-cli"));
    let output = world.release("publish", "crates-io", &[]);
    assert_eq!(code(&output), Some(1));
    assert!(said(&output).contains("callgate-cli"), "{}", said(&output));
    assert_eq!(world.log(), Vec::<String>::new());
}

/// What each registry says of a file, as its own answer has it.
fn holds(world: &World, registry: &str, name: &str, digest: &str, yanked: bool) {
    let mut state = world.state();
    let held = &mut state["held"];
    match registry {
        "crates-io" => {
            let name = name.trim_end_matches(&format!("-{VERSION}.crate"));
            let other = json!({"name": name, "vers": "0.0.0", "cksum": "x", "yanked": true});
            let later = json!({"name": name, "vers": "99.0.0", "cksum": "y", "yanked": false});
            let one = json!({"name": name, "vers": VERSION, "cksum": digest, "yanked": yanked});
            held[format!("https://index.crates.io/ca/ll/{name}")] =
                json!(format!("{other}\n{one}\n{later}\n"));
        }
        "pypi" => {
            let older = json!({"filename": "callgate_mcp-0.0.0-py3-none-any.whl", "hashes": {}});
            let one = json!({"filename": name, "hashes": {"sha256": digest}, "yanked": yanked});
            held["https://pypi.org/simple/callgate-mcp/"] =
                json!(json!({"files": [older, one]}).to_string());
        }
        _ => {
            state["releases"] = json!([
                {"tag_name": "v0.0.0", "draft": false, "assets": []},
                {"tag_name": format!("v{VERSION}"), "draft": true, "target_commitish": COMMIT,
                 "assets": [{"name": name, "state": "uploaded", "digest": format!("sha256:{digest}")}]},
            ]);
        }
    }
    world.set(&state);
}

/// The same for npm: a file it holds with other bytes, whichever it is, stops
/// the release before anything goes out, and stays as it was.
#[test]
fn tru_004_another_package_of_ours_on_npm_stops_the_release() {
    let names = World::new().list("npm");
    for name in &names {
        let package = name
            .trim_end_matches(&format!("-{VERSION}.tgz"))
            .replace("shahriar-labs-", "@shahriar-labs%2f");
        let url = format!("https://registry.npmjs.org/{package}/{VERSION}");
        let world = World::new();
        fs::write(world.at("other"), "other bytes").expect("write");
        let ours = integrity(&world.file("npm", name));
        let theirs = integrity(&world.at("other"));
        for (integrity, expected) in [(theirs, 1), (ours, 0)] {
            let world = World::new();
            let body = json!({"version": VERSION, "dist": {"integrity": integrity}}).to_string();
            world.with("held", json!({ url.as_str(): body }));
            let output = world.release("publish", "npm", &[]);
            assert_eq!(code(&output), Some(expected), "{name}: {}", said(&output));
            assert_eq!(world.state()["held"][&url], body, "{name} was overwritten");
            if expected == 1 {
                assert!(said(&output).contains(name.as_str()), "{}", said(&output));
                assert_eq!(world.log(), Vec::<String>::new(), "{name}");
            } else {
                assert_eq!(world.uploaded().len(), names.len() - 1, "{name}");
            }
        }
    }
}

/// Point 4: the version is there with other bytes, so nothing goes out.
#[test]
fn tru_004_another_file_under_our_name_stops_the_release() {
    for registry in ["crates-io", "pypi", "github"] {
        let verb = if registry == "pypi" {
            "stage"
        } else {
            "publish"
        };
        let out = |world: &World| world.at("out").to_str().expect("text").to_owned();
        for (digest, yanked, expected) in [
            ("0".repeat(64), false, 1),
            (String::new(), true, 1),
            (String::new(), false, 0),
        ] {
            if registry == "github" && yanked {
                continue;
            }
            let world = World::new();
            let name = world.list(registry).remove(2);
            let ours = sha256(&world.file(registry, &name));
            let digest = if digest.is_empty() { &ours } else { &digest };
            holds(&world, registry, &name, digest, yanked);
            let before = world.state();
            let out = out(&world);
            let more: &[&str] = if registry == "pypi" {
                &["--out", &out]
            } else {
                &[]
            };
            let output = world.release(verb, registry, more);
            let what = format!("{registry} {digest} yanked {yanked}: {}", said(&output));
            assert_eq!(code(&output), Some(expected), "{what}");
            if expected == 1 {
                assert!(said(&output).contains(&name), "{what}");
                assert_eq!(world.log(), Vec::<String>::new(), "{what}");
                assert_eq!(world.state(), before, "{what}: it was changed");
            } else {
                assert!(!world.uploaded().contains(&name), "{what}");
            }
        }
    }
}

/// GitHub shows a file whose upload did not end, and that is not one. The next
/// run takes it out of its own draft and uploads it again.
#[test]
fn tru_004_half_an_upload_is_made_again_by_the_next_run() {
    let names = World::new().list("github");
    for at in [0, names.len() / 2, names.len() - 1] {
        let world = World::new();
        world.with("cut", json!(names[at]));
        let output = world.release("publish", "github", &[]);
        assert_eq!(code(&output), Some(1), "{at}");
        assert!(!world.log().contains(&"gh publish".to_owned()), "{at}");
        world.with("cut", json!(null));
        let output = world.release("publish", "github", &[]);
        assert_eq!(code(&output), Some(0), "{at}: {}", said(&output));
        let log = world.log();
        let gone: Vec<&String> = log.iter().filter(|l| l.starts_with("gh delete")).collect();
        assert_eq!(gone, [&format!("gh delete {}", names[at])], "{at}");
        let release = &world.state()["releases"][0];
        assert_eq!(release["draft"], false, "{at}");
        let assets = release["assets"].as_array().expect("files");
        assert_eq!(assets.len(), names.len(), "{at}");
        assert!(assets.iter().all(|one| one["state"] == "uploaded"), "{at}");
    }
}

/// Only in a draft, only in this commit's, only a file of the list, and only
/// when nothing else is wrong: otherwise it stops and takes nothing out.
#[test]
fn tru_004_half_an_upload_is_taken_out_of_our_own_draft_only() {
    let first = World::new().list("github").remove(0);
    let second = World::new().list("github").remove(1);
    let half = |name: &str| json!({"name": name, "state": "starter", "digest": null});
    let other = json!({"name": second, "state": "uploaded", "digest": format!("sha256:{}", "0".repeat(64))});
    let elsewhere = "f".repeat(40);
    for (what, draft, commit, assets) in [
        ("it is out", json!(false), COMMIT, json!([half(&first)])),
        ("it may be out", json!(null), COMMIT, json!([half(&first)])),
        ("another's", json!(true), &*elsewhere, json!([half(&first)])),
        ("on no list", json!(true), COMMIT, json!([half("x.tgz")])),
        (
            "another file",
            json!(true),
            COMMIT,
            json!([half(&first), other]),
        ),
        // What GitHub does not say is not taken for half.
        (
            "no state",
            json!(true),
            COMMIT,
            json!([{"name": first, "digest": null}]),
        ),
    ] {
        let world = World::new();
        world.with(
            "releases",
            json!([{"tag_name": format!("v{VERSION}"), "draft": draft,
                    "target_commitish": commit, "assets": assets}]),
        );
        let before = world.state();
        let output = world.release("publish", "github", &[]);
        assert_eq!(code(&output), Some(1), "{what}: {}", said(&output));
        assert_eq!(world.log(), Vec::<String>::new(), "{what}");
        assert_eq!(world.state(), before, "{what}");
    }
}

/// An answer that is not one is never "it holds nothing".
#[test]
fn tru_004_a_registry_that_cannot_be_read_stops_the_release() {
    let urls = [
        (
            "crates-io",
            "https://index.crates.io/ca/ll/callgate-worker".to_owned(),
        ),
        (
            "npm",
            format!("https://registry.npmjs.org/callgate/{VERSION}"),
        ),
        ("pypi", "https://pypi.org/simple/callgate-mcp/".to_owned()),
    ];
    for (registry, url) in urls {
        let world = World::new();
        let out = world.at("out");
        let (verb, more): (_, &[&str]) = match registry {
            "pypi" => ("stage", &["--out", text(&out)]),
            _ => ("publish", &[]),
        };
        for status in ["500", "301", "403", "000"] {
            world.with("status", json!({ url.as_str(): status }));
            let output = world.release(verb, registry, more);
            assert_eq!(code(&output), Some(1), "{registry} {status}");
            assert_eq!(world.log(), Vec::<String>::new(), "{registry} {status}");
        }
        for body in ["", "{", "[]", "{}", "<html>"] {
            let world = World::new();
            world.with("held", json!({ url.as_str(): body }));
            let output = world.release(verb, registry, more);
            // An index file with no line of our version holds nothing of it.
            let empty = registry == "crates-io" && body.is_empty();
            if !empty {
                assert_eq!(code(&output), Some(1), "{registry} {body:?}");
                assert_eq!(world.log(), Vec::<String>::new(), "{registry} {body:?}");
            }
        }
    }
}

// ---- PyPI: its action uploads what is staged -------------------------------------------------

#[test]
fn tru_004_pypi_gets_the_wheels_it_does_not_hold() {
    let world = World::new();
    let wheels = world.list("pypi");
    let out = world.at("out");
    let staged = || -> BTreeSet<String> {
        fs::read_dir(&out).map_or_else(
            |_| BTreeSet::new(),
            |all| {
                all.map(|one| one.expect("an entry").file_name().display().to_string())
                    .collect()
            },
        )
    };
    let output = world.release("stage", "pypi", &["--out", text(&out)]);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "any=true\n",
        "{}",
        said(&output)
    );
    assert_eq!(staged(), wheels.iter().cloned().collect());
    assert_eq!(world.release("confirm", "pypi", &[]).status.code(), Some(1));
    // A directory that has something in it is not staged over.
    assert_eq!(
        world
            .release("stage", "pypi", &["--out", text(&out)])
            .status
            .code(),
        Some(1)
    );

    let files: Vec<Value> = wheels
        .iter()
        .map(|name| json!({"filename": name, "yanked": false, "hashes": {"sha256": sha256(&world.file("pypi", name))}}))
        .collect();
    let url = "https://pypi.org/simple/callgate-mcp/";
    world.with(
        "held",
        json!({ url: json!({"files": files[1..]}).to_string() }),
    );
    fs::remove_dir_all(&out).expect("remove");
    let output = world.release("stage", "pypi", &["--out", text(&out)]);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "any=true\n");
    assert_eq!(staged(), BTreeSet::from([wheels[0].clone()]));

    world.with("held", json!({ url: json!({"files": files}).to_string() }));
    fs::remove_dir_all(&out).expect("remove");
    let output = world.release("stage", "pypi", &["--out", text(&out)]);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "any=false\n");
    let output = world.release("confirm", "pypi", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    // The project asks one page, and no sdist of ours is on it.
    let mut stray = files.clone();
    stray.push(
        json!({"filename": format!("callgate_mcp-{VERSION}.tar.gz"), "hashes": {"sha256": "0"}}),
    );
    world.with("held", json!({ url: json!({"files": stray}).to_string() }));
    assert_eq!(world.release("confirm", "pypi", &[]).status.code(), Some(1));
}

// ---- the GitHub release ----------------------------------------------------------------------

#[test]
fn tru_004_the_release_is_a_draft_until_it_holds_every_file() {
    let world = World::new();
    let output = world.release("publish", "github", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let log = world.log();
    assert_eq!(log.first().map(String::as_str), Some("gh create"));
    assert_eq!(log.last().map(String::as_str), Some("gh publish"));
    let release = &world.state()["releases"][0];
    assert_eq!(release["target_commitish"], COMMIT);
    assert_eq!(release["prerelease"], json!(VERSION.contains('-')));
    let body = release["body"].as_str().expect("notes");
    assert!(
        body.contains("- This one.") && !body.contains("- An older one."),
        "{body}"
    );
}

/// The image is no file of the release, so the notes name it, by its digest.
#[test]
fn tru_004_the_releases_notes_name_the_image_by_its_digest() {
    let world = World::new();
    let digest = "ab".repeat(32);
    let record = world.at("image");
    fs::write(&record, format!("{digest}  index\n")).expect("write");
    let output = world.release("publish", "github", &["--image", text(&record)]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let state = world.state();
    let body = state["releases"][0]["body"].as_str().expect("notes");
    let name = "ghcr.io/shihabshahrier/callgate";
    assert!(body.contains("- This one."), "{body}");
    assert!(
        body.contains(&format!("`{name}@sha256:{digest}`")),
        "{body}"
    );

    // With no record of one, there is no release that says nothing of it.
    let world = World::new();
    fs::write(world.at("image"), "").expect("write");
    let output = world.release("publish", "github", &["--image", text(&world.at("image"))]);
    assert_eq!(code(&output), Some(1), "{}", said(&output));
    assert_eq!(world.log(), Vec::<String>::new());
}

/// GitHub refuses notes of more than 125,000 characters.
#[test]
fn tru_004_notes_too_long_for_github_are_a_link_and_none_are_a_failure() {
    let world = World::new();
    let line = format!("- {}\n", "x".repeat(98));
    let long = format!("## [{VERSION}] - 2027-02-03\n\n{}", line.repeat(1300));
    fs::write(world.at("root/CHANGELOG.md"), long).expect("write");
    let output = world.release("publish", "github", &[]);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let state = world.state();
    let body = state["releases"][0]["body"].as_str().expect("notes");
    let link = format!("/blob/v{VERSION}/CHANGELOG.md");
    assert!(body.len() < 500 && body.contains(&link), "{body}");

    for text in [
        "# Changelog\n".to_owned(),
        format!("## [{VERSION}] - x\n\n## [0.0.0]\n\n- y\n"),
    ] {
        let world = World::new();
        fs::write(world.at("root/CHANGELOG.md"), text).expect("write");
        assert_eq!(
            world.release("publish", "github", &[]).status.code(),
            Some(1)
        );
        assert_eq!(world.log(), Vec::<String>::new());
    }
}

#[test]
fn tru_004_a_draft_of_another_commit_or_two_of_them_are_not_published() {
    let tag = format!("v{VERSION}");
    let draft = |commit: &str| json!({"tag_name": tag, "draft": true, "target_commitish": commit, "assets": []});
    let other = "f".repeat(40);
    for releases in [
        json!([draft(&other)]),
        json!([draft(COMMIT), draft(COMMIT)]),
    ] {
        let world = World::new();
        world.with("releases", releases);
        let output = world.release("publish", "github", &[]);
        assert_eq!(code(&output), Some(1), "{}", said(&output));
        assert_eq!(world.log(), Vec::<String>::new());
    }
    // One that is out already lacks nothing, or is a failure: it is not changed.
    let world = World::new();
    world.with(
        "releases",
        json!([{"tag_name": tag, "draft": false, "target_commitish": COMMIT, "assets": []}]),
    );
    assert_eq!(
        world.release("publish", "github", &[]).status.code(),
        Some(1)
    );
    assert_eq!(world.log(), Vec::<String>::new());
}

// ---- criterion 6: the dry run ----------------------------------------------------------------

#[test]
fn tru_004_a_dry_run_asks_each_registrys_own_and_uploads_nothing() {
    for registry in ["crates-io", "pypi", "npm"] {
        let world = World::new();
        let before = world.state();
        let output = world.release("dry-run", registry, &[]);
        assert_eq!(code(&output), Some(0), "{registry}: {}", said(&output));
        let mut after = world.state();
        after.as_object_mut().expect("an object").remove("tags");
        assert_eq!(after, before, "{registry}");
        let log = world.log();
        assert!(
            !log.is_empty() && log.iter().all(|line| line.starts_with("dry ")),
            "{log:?}"
        );
        let all = log.join(" ");
        for name in world.list(registry) {
            let name = name
                .trim_end_matches(&format!("-{VERSION}.crate"))
                .to_owned();
            assert!(all.contains(&name), "{registry}: {name} in {all}");
        }
    }
    let world = World::new();
    world.with("changed", json!("callgate-cli"));
    assert_eq!(
        world.release("dry-run", "crates-io", &[]).status.code(),
        Some(1)
    );
}

// ---- the files, from the build's jobs --------------------------------------------------------

/// What the build's jobs uploaded, as they are downloaded: a directory each.
fn uploads(world: &World) -> BTreeMap<String, String> {
    let mut recorded = BTreeMap::new();
    let mut add = |job: &str, name: &str| {
        let path = world.at("uploads").join(job).join("dist").join(name);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create");
        fs::write(&path, name).expect("write");
        recorded.insert(name.to_owned(), sha256(&path));
    };
    for registry in ["crates-io", "pypi", "npm", "github"] {
        for name in world.list(registry) {
            let ours = ["SHA256SUMS", "callgate-installer.sh"];
            if !ours.iter().any(|end| name.ends_with(end)) {
                add(registry, &name);
            }
        }
    }
    // A bare binary is uploaded too, for the image's job (#451, ruling 5).
    fs::write(world.at("uploads/github/callgate"), "x").expect("write");
    recorded
}

fn collect(world: &World, recorded: &BTreeMap<String, String>) -> Output {
    let lines: String = recorded
        .iter()
        .map(|(name, digest)| format!("{digest}  {name}\n"))
        .collect();
    // Each job's own lines, and an empty one between two jobs.
    fs::write(
        world.at("recorded"),
        format!("\n{}\n", lines.replacen('\n', "\n\n", 1)),
    )
    .expect("write");
    let _ = fs::remove_dir_all(world.at("made"));
    world.run(&[
        "collect",
        "--version",
        VERSION,
        "--from",
        text(&world.at("uploads")),
        "--digests",
        text(&world.at("recorded")),
        "--out",
        text(&world.at("made")),
    ])
}

#[test]
fn tru_004_the_files_are_those_the_build_recorded() {
    let world = World::new();
    let recorded = uploads(&world);
    let output = collect(&world, &recorded);
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let mut made = BTreeSet::new();
    for registry in ["crates-io", "pypi", "npm", "github"] {
        for entry in fs::read_dir(world.at("made").join(registry)).expect("read") {
            made.insert(entry.expect("an entry").file_name().display().to_string());
        }
    }
    assert_eq!(made, recorded.keys().cloned().collect());

    for name in recorded.keys() {
        let mut wrong = recorded.clone();
        wrong.insert(name.clone(), "0".repeat(64));
        assert_eq!(
            code(&collect(&world, &wrong)),
            Some(1),
            "{name} is another file"
        );
        wrong.remove(name);
        assert_eq!(
            code(&collect(&world, &wrong)),
            Some(1),
            "{name} is not recorded"
        );
    }
    // One file recorded twice, by two jobs.
    collect(&world, &recorded);
    let whole = fs::read_to_string(world.at("recorded")).expect("read");
    fs::write(world.at("recorded"), whole.repeat(2)).expect("write");
    let output = world.run(&[
        "collect",
        "--version",
        VERSION,
        "--from",
        text(&world.at("uploads")),
        "--digests",
        text(&world.at("recorded")),
        "--out",
        text(&world.at("again")),
    ]);
    assert_eq!(code(&output), Some(1));
    assert!(said(&output).contains("twice"), "{}", said(&output));
    let mut more = recorded.clone();
    more.insert("more.tgz".to_owned(), "0".repeat(64));
    assert_eq!(
        code(&collect(&world, &more)),
        Some(1),
        "one that is on no list"
    );

    let name = recorded.keys().next().expect("a file");
    fs::write(world.at("uploads/npm").join(name), name).expect("write");
    assert_eq!(
        code(&collect(&world, &recorded)),
        Some(1),
        "{name} is there twice"
    );
}

#[test]
fn tru_004_the_checksums_name_every_file_of_the_release_and_no_other() {
    let world = World::new();
    let sums = fs::read_to_string(world.at("SHA256SUMS")).expect("read");
    let names: Vec<&str> = sums
        .lines()
        .map(|line| line.split_once("  ").expect("two").1)
        .collect();
    let mut expected: Vec<String> = ["crates-io", "pypi", "npm", "github"]
        .iter()
        .flat_map(|registry| world.list(registry))
        .filter(|name| name != "SHA256SUMS")
        .collect();
    expected.sort();
    assert_eq!(names, expected);
    for registry in ["crates-io", "pypi", "npm", "github"] {
        let more = world.file(registry, "more.tgz");
        fs::write(&more, "x").expect("write");
        let output = world.sums();
        assert_eq!(code(&output), Some(1), "{registry}");
        assert!(said(&output).contains("on no list"), "{}", said(&output));
        fs::remove_file(more).expect("remove");
    }
    fs::remove_file(world.file("pypi", &world.list("pypi")[0])).expect("remove");
    assert_eq!(code(&world.sums()), Some(1));
}

/// Finding 4 of 8215708258: between `collect` and `sums` the files are in one
/// job, and a file changed there is not published with a digest made after. The
/// SBOMs count too: another job makes and records them.
#[test]
fn tru_004_a_file_changed_after_its_job_recorded_it_has_no_checksum() {
    let world = World::new();
    let recorded = fs::read_to_string(world.at("recorded")).expect("read");
    let mut changed = 0;
    for registry in ["crates-io", "pypi", "npm", "github"] {
        for name in world.list(registry) {
            if name == "SHA256SUMS" || name == "callgate-installer.sh" {
                continue;
            }
            let file = world.file(registry, &name);
            fs::write(&file, format!("{name}\n")).expect("write");
            let output = world.sums();
            assert_eq!(code(&output), Some(1), "{name}");
            assert!(output.stdout.is_empty(), "{name}: it wrote digests");
            assert!(said(&output).contains(&name), "{}", said(&output));
            fs::write(&file, &name).expect("write");
            // One no job recorded is not taken for one made here.
            let without: String = recorded
                .lines()
                .filter(|line| !line.ends_with(&format!("  {name}")))
                .map(|line| format!("{line}\n"))
                .collect();
            assert_eq!(without.lines().count() + 1, recorded.lines().count());
            fs::write(world.at("recorded"), without).expect("write");
            let output = world.sums();
            assert_eq!(code(&output), Some(1), "{name} is not recorded");
            assert!(output.stdout.is_empty(), "{name}: it wrote digests");
            assert!(said(&output).contains(&name), "{}", said(&output));
            fs::write(world.at("recorded"), &recorded).expect("write");
            changed += 1;
        }
    }
    assert_eq!(changed, recorded.lines().count());
    let output = world.sums();
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let sums = String::from_utf8(output.stdout).expect("text");
    for line in recorded.lines() {
        assert!(sums.lines().any(|one| one == line), "{line}");
    }
}

/// Criterion 7: the release's own files are four archives, the installer, an
/// SBOM for each binary and target, and the checksums.
#[test]
fn tru_004_the_github_release_has_the_archives_the_installer_and_the_sboms() {
    let mut expected =
        BTreeSet::from(["callgate-installer.sh".to_owned(), "SHA256SUMS".to_owned()]);
    for target in [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "aarch64-unknown-linux-musl",
        "x86_64-unknown-linux-musl",
    ] {
        expected.insert(format!("callgate-{VERSION}-{target}.tar.gz"));
        for binary in [
            "callgate",
            "callgate-worker",
            "callgate-schema-worker",
            "callgate-typecheck",
        ] {
            expected.insert(format!("{binary}-{VERSION}-{target}.cdx.json"));
        }
    }
    let listed = World::new().list("github");
    assert_eq!(listed.len(), expected.len());
    assert_eq!(listed.into_iter().collect::<BTreeSet<_>>(), expected);
}

// ---- criterion 4: the summary ----------------------------------------------------------------

#[test]
fn tru_004_the_summary_says_what_is_published_and_what_is_not() {
    let world = World::new();
    let names = world.list("npm");
    world.with("fail", json!(names[2]));
    assert_eq!(code(&world.release("publish", "crates-io", &[])), Some(0));
    assert_eq!(code(&world.release("publish", "npm", &[])), Some(1));
    world.with(
        "status",
        json!({"https://pypi.org/simple/callgate-mcp/": "500"}),
    );
    let summary = || {
        world.run(&[
            "summary",
            "--version",
            VERSION,
            "--files",
            text(&world.at("files")),
            "--digests",
            text(&world.at("SHA256SUMS")),
            "--repository",
            REPOSITORY,
        ])
    };
    let output = summary();
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    let text = String::from_utf8(output.stdout).expect("text");
    let line = |name: &str| {
        text.lines()
            .find(|line| line.contains(&format!("`{name}`")))
            .unwrap_or_else(|| panic!("{name} in {text}"))
            .to_owned()
    };
    for name in world.list("crates-io").iter().chain(&names[..2]) {
        assert!(line(name).contains("| published |"), "{}", line(name));
    }
    for name in names[2..].iter().chain(&world.list("github")) {
        assert!(
            line(name).contains("| **not published** |"),
            "{}",
            line(name)
        );
    }
    for name in world.list("pypi") {
        assert!(line(&name).contains("**not known**"), "{}", line(&name));
    }
    let other = &world.list("crates-io")[3];
    holds(&world, "crates-io", other, &"0".repeat(64), false);
    let output = summary();
    let text = String::from_utf8(output.stdout).expect("text");
    let line = text
        .lines()
        .find(|line| line.contains(&format!("`{other}`")));
    assert!(
        line.is_some_and(|line| line.contains("**another file**")),
        "{line:?}"
    );
    // With no files, as when the build failed, it still answers.
    fs::remove_dir_all(world.at("files")).expect("remove");
    let output = summary();
    assert_eq!(code(&output), Some(0), "{}", said(&output));
    assert!(String::from_utf8_lossy(&output.stdout).contains("not known"));
}
