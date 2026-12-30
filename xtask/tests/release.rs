//! TRU-004 (#538): `cargo xtask release`, which makes every decision of the
//! release workflow. The criteria are the issue's, as 8214024108 amends them.
//!
//! - `release decide` is the first job's: is this a release at all.
//! - `release missing` is each publishing job's: which files its registry
//!   does not hold yet. What the registry holds counts only when it is ours,
//!   by its digest.
//! - `release list` is what is published where, in order. The rows hold it to
//!   the packages' own manifests and to what the workflows build.
//!
//! What a command decides goes to stdout, in full or not at all, and why goes
//! to stderr.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use saphyr::{LoadableYamlNode, Yaml};
use serde_json::{Value, json};

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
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

/// A refusal: it fails, decides nothing, and says `why`.
#[track_caller]
fn refused(run: &Run, why: &str) {
    assert_eq!(run.code, Some(1), "{}{}", run.stdout, run.stderr);
    assert_eq!(run.stdout, "", "a refusal decides nothing");
    assert!(run.stderr.contains(why), "{why:?} in {}", run.stderr);
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace")
        .to_path_buf()
}

// ---- criterion 1: is this a release ------------------------------------------------------

/// A git repository whose `Cargo.toml` has a version.
struct Repo {
    dir: tempfile::TempDir,
}

impl Repo {
    fn new(version: &str) -> Self {
        let repo = Self {
            dir: tempfile::tempdir().expect("a directory"),
        };
        repo.git(&["init", "-q", "-b", "main"]);
        repo.commit(version);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .expect("run git");
        assert!(output.status.success(), "git {args:?}: {output:?}");
        String::from_utf8(output.stdout)
            .expect("text")
            .trim()
            .to_owned()
    }

    /// A commit whose workspace has `version`; the commit's id.
    fn commit(&self, version: &str) -> String {
        let manifest = format!("[workspace]\n\n[workspace.package]\nversion = {version:?}\n");
        fs::write(self.dir.path().join("Cargo.toml"), manifest).expect("write");
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "c"]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn decide(&self, args: &[&str]) -> Run {
        let root = self.dir.path().to_str().expect("UTF-8");
        xtask(&[&["release", "decide", "--root", root], args].concat())
    }

    fn push(&self, before: &str) -> Run {
        self.decide(&[
            "--event",
            "push",
            "--ref",
            "refs/heads/main",
            "--before",
            before,
        ])
    }

    fn dispatch(&self, git_ref: &str, version: &str, dry_run: bool) -> Run {
        let dry_run = if dry_run { "true" } else { "false" };
        self.decide(&[
            "--event",
            "workflow_dispatch",
            "--ref",
            git_ref,
            "--version",
            version,
            "--dry-run",
            dry_run,
        ])
    }
}

#[track_caller]
fn decides(run: &Run, build: bool, publish: bool, version: &str) {
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(
        run.stdout,
        format!("build={build}\npublish={publish}\nversion={version}\n"),
        "{}",
        run.stderr
    );
}

const MAIN: &str = "refs/heads/main";

#[test]
fn tru_004_a_push_that_raises_the_version_is_a_release() {
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["tag", "v0.1.0"]);
    // Not of a release, whatever a tag's name holds.
    repo.git(&["tag", "bench-labels-v9"]);
    repo.commit("0.2.0");
    decides(&repo.push(&before), true, true, "0.2.0");
    // The first release of all has no tag to be higher than.
    repo.git(&["tag", "-d", "v0.1.0"]);
    decides(&repo.push(&before), true, true, "0.2.0");
}

#[test]
fn tru_004_a_push_that_leaves_the_version_does_nothing() {
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.commit("0.1.0");
    let run = repo.push(&before);
    decides(&run, false, false, "0.1.0");
    assert!(run.stderr.contains("does not change"), "{}", run.stderr);
}

/// Finding 3 of 8215708258: with no release yet there is no tag to be below,
/// so the version before the push has to say it.
#[test]
fn tru_004_a_push_that_lowers_the_version_does_nothing() {
    for (from, to) in [
        ("0.1.0", "0.0.1"),
        ("0.10.0", "0.9.0"),
        ("0.2.0", "0.2.0-rc.1"),
        ("0.2.0-rc.10", "0.2.0-rc.9"),
    ] {
        let repo = Repo::new(from);
        let before = repo.git(&["rev-parse", "HEAD"]);
        repo.commit(to);
        let run = repo.push(&before);
        decides(&run, false, false, to);
        assert!(run.stderr.contains(from), "{from} in {}", run.stderr);
        // With an older release's tag it is no release either.
        repo.git(&["tag", "v0.0.0"]);
        decides(&repo.push(&before), false, false, to);
    }
}

/// A release's merge that fails is reverted, before its tag or after it.
#[test]
fn tru_004_the_revert_of_a_release_does_nothing() {
    for tag in [None, Some("v0.1.0")] {
        let repo = Repo::new("0.0.1");
        let first = repo.git(&["rev-parse", "HEAD"]);
        let merged = repo.commit("0.1.0");
        decides(&repo.push(&first), true, true, "0.1.0");
        if let Some(tag) = tag {
            repo.git(&["tag", tag]);
        }
        repo.git(&["revert", "--no-edit", "HEAD"]);
        decides(&repo.push(&merged), false, false, "0.0.1");
    }
}

/// The versions a push raises in several commits count as one change: what
/// `main` had before the push, not the last commit's parent.
#[test]
fn tru_004_a_push_of_two_commits_is_held_against_what_main_had() {
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.commit("0.2.0");
    repo.commit("0.2.0");
    decides(&repo.push(&before), true, true, "0.2.0");
}

#[test]
fn tru_004_a_version_with_its_tag_or_not_above_the_latest_does_nothing() {
    for (tags, version, why) in [
        (&["v0.2.0"][..], "0.2.0", "v0.2.0"),
        (&["v0.3.0"], "0.2.0", "v0.3.0"),
        // By number, not by letter, and whatever order the tags were made in.
        (&["v0.10.0", "v0.9.0"], "0.9.1", "v0.10.0"),
        // A release is above its own candidates, which are ordered too.
        (&["v0.2.0"], "0.2.0-rc.1", "v0.2.0"),
        (&["v0.2.0-rc.10"], "0.2.0-rc.9", "v0.2.0-rc.10"),
    ] {
        let repo = Repo::new("0.1.0");
        let before = repo.git(&["rev-parse", "HEAD"]);
        for tag in tags {
            repo.git(&["tag", tag]);
        }
        repo.commit(version);
        for run in [repo.push(&before), repo.dispatch(MAIN, version, false)] {
            decides(&run, false, false, version);
            assert!(run.stderr.contains(why), "{why} in {}", run.stderr);
        }
    }
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["tag", "v0.2.0-rc.10"]);
    repo.commit("0.2.0");
    decides(&repo.push(&before), true, true, "0.2.0");
}

/// What the latest release is cannot be known then.
#[test]
fn tru_004_a_release_tag_that_is_no_version_stops_the_release() {
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.git(&["tag", "v0.2"]);
    repo.commit("0.2.0");
    refused(&repo.push(&before), "v0.2");
}

#[test]
fn tru_004_a_dispatch_finishes_the_release_of_the_trees_version_only() {
    let repo = Repo::new("0.1.0");
    repo.git(&["tag", "v0.1.0"]);
    repo.commit("0.2.0");
    repo.commit("0.2.0");
    decides(&repo.dispatch(MAIN, "0.2.0", false), true, true, "0.2.0");
    for version in ["0.1.0", "0.3.0", "v0.2.0", "", "0.2.0 "] {
        refused(&repo.dispatch(MAIN, version, false), "0.2.0");
    }
}

#[test]
fn tru_004_only_main_publishes() {
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.commit("0.2.0");
    for git_ref in ["refs/heads/x", "refs/tags/main", "main", "refs/heads/main2"] {
        refused(&repo.dispatch(git_ref, "0.2.0", false), "refs/heads/main");
        let run = repo.decide(&["--event", "push", "--ref", git_ref, "--before", &before]);
        refused(&run, "refs/heads/main");
    }
}

#[test]
fn tru_004_a_dry_run_builds_on_any_branch_and_never_publishes() {
    let repo = Repo::new("0.2.0");
    for git_ref in [MAIN, "refs/heads/x"] {
        decides(&repo.dispatch(git_ref, "0.2.0", true), true, false, "0.2.0");
    }
    refused(&repo.dispatch(MAIN, "0.3.0", true), "0.2.0");
    // Released already: a dry run is a test of the workflow.
    repo.git(&["tag", "v0.2.0"]);
    decides(&repo.dispatch(MAIN, "0.2.0", true), true, false, "0.2.0");
}

#[test]
fn tru_004_no_other_event_is_a_release() {
    let repo = Repo::new("0.1.0");
    let before = repo.git(&["rev-parse", "HEAD"]);
    repo.commit("0.2.0");
    for event in ["pull_request_target", "workflow_run", "schedule", ""] {
        let run = repo.decide(&["--event", event, "--ref", MAIN, "--before", &before]);
        refused(&run, "event");
    }
}

/// A clone without `main`'s last commit (a shallow one), or a new branch's
/// zeros: whether the push changed the version is not known.
#[test]
fn tru_004_a_push_whose_start_is_not_there_stops_the_release() {
    let repo = Repo::new("0.1.0");
    repo.commit("0.2.0");
    for before in ["0000000000000000000000000000000000000000", "", "--all"] {
        refused(&repo.push(before), "before");
    }
}

/// The answer's lines are the workflow's outputs.
#[test]
fn tru_004_a_version_that_is_no_version_writes_no_output() {
    for version in ["0.2.0\npublish=true", "0.2", "0.2.0+build", "latest"] {
        let repo = Repo::new("0.1.0");
        let before = repo.git(&["rev-parse", "HEAD"]);
        repo.commit(version);
        refused(&repo.push(&before), "version");
        refused(&repo.dispatch(MAIN, version, true), "version");
    }
}

// ---- criterion 5: what is missing ----------------------------------------------------------

const REGISTRIES: [&str; 3] = ["crates-io", "pypi", "npm"];

/// The files of one registry as the build made them: a directory, the digests
/// the build recorded, and what a registry says when it holds them.
struct Built {
    dir: tempfile::TempDir,
    registry: &'static str,
    names: Vec<String>,
}

fn list(registry: &str) -> Vec<String> {
    let run = xtask(&["release", "list", registry, "--version", "0.2.0"]);
    assert_eq!(run.code, Some(0), "{registry}: {}", run.stderr);
    run.stdout.lines().map(str::to_owned).collect()
}

fn digest(tool: &str, path: &Path) -> String {
    let output = Command::new("python3")
        .args(["-I", "-c"])
        .arg("import hashlib,sys;print(hashlib.new(sys.argv[1],open(sys.argv[2],'rb').read()).hexdigest())")
        .arg(tool)
        .arg(path)
        .output()
        .expect("run python3");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("text")
        .trim()
        .to_owned()
}

impl Built {
    fn new(registry: &'static str) -> Self {
        let dir = tempfile::tempdir().expect("a directory");
        let names = list(registry);
        assert!(names.len() > 2, "{names:?}");
        fs::create_dir(dir.path().join("files")).expect("a directory");
        let built = Self {
            dir,
            registry,
            names,
        };
        let mut sums = String::new();
        for name in &built.names {
            fs::write(built.file(name), format!("the bytes of {name}")).expect("write");
            sums += &format!("{}  {name}\n", digest("sha256", &built.file(name)));
        }
        fs::write(built.dir.path().join("SHA256SUMS"), sums).expect("write");
        built
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join("files").join(name)
    }

    /// What this registry says of one of our files: npm has a SHA-512.
    fn ours(&self, name: &str) -> String {
        let tool = if self.registry == "npm" {
            "sha512"
        } else {
            "sha256"
        };
        format!("{tool}:{}", digest(tool, &self.file(name)))
    }

    fn missing(&self, held: &Value) -> Run {
        let path = |name: &str| {
            self.dir
                .path()
                .join(name)
                .to_str()
                .expect("UTF-8")
                .to_owned()
        };
        fs::write(path("held.json"), held.to_string()).expect("write");
        xtask(&[
            "release",
            "missing",
            self.registry,
            "--version",
            "0.2.0",
            "--built",
            &path("files"),
            "--digests",
            &path("SHA256SUMS"),
            "--held",
            &path("held.json"),
        ])
    }
}

#[track_caller]
fn prints(run: &Run, names: &[String]) {
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(run.stdout.lines().collect::<Vec<_>>(), names);
}

#[test]
fn tru_004_a_registry_that_holds_nothing_gets_every_file_in_order() {
    for registry in REGISTRIES {
        let built = Built::new(registry);
        prints(&built.missing(&json!({})), &built.names);
    }
}

#[test]
fn tru_004_a_second_run_publishes_only_what_is_missing() {
    for registry in REGISTRIES {
        let built = Built::new(registry);
        // Each place a first run can have stopped at.
        for stopped in 1..=built.names.len() {
            let (there, left) = built.names.split_at(stopped);
            let held: BTreeMap<_, _> = there.iter().map(|n| (n, built.ours(n))).collect();
            prints(&built.missing(&json!(held)), left);
        }
        // Not only a run that stopped: any one file.
        let first = &built.names[0];
        let held: BTreeMap<_, _> = built.names[1..]
            .iter()
            .map(|n| (n, built.ours(n)))
            .collect();
        prints(&built.missing(&json!(held)), std::slice::from_ref(first));
    }
}

/// The version is there, and it is not what was built: not a skip, and
/// nothing after it is published either.
#[test]
fn tru_004_a_version_that_is_there_and_is_not_ours_stops_the_release() {
    for registry in REGISTRIES {
        let built = Built::new(registry);
        let name = built.names.last().expect("a file");
        let ours = built.ours(name);
        let (tool, hex) = ours.split_once(':').expect("a digest");
        let first = if hex.starts_with('0') { "1" } else { "0" };
        for theirs in [
            json!(format!("{tool}:{first}{}", &hex[1..])),
            // No digest to compare is not a match.
            json!(null),
            json!(""),
            json!(hex),
            json!(format!("{tool}:")),
            json!(format!("{tool}:{}", &hex[1..])),
            json!(format!("md5:{hex}")),
        ] {
            let mut held = serde_json::Map::new();
            held.insert(name.clone(), theirs);
            refused(&built.missing(&Value::Object(held)), name);
        }
    }
}

#[test]
fn tru_004_a_file_there_that_no_build_of_ours_makes_stops_the_release() {
    for registry in REGISTRIES {
        let built = Built::new(registry);
        let stray = "callgate_mcp-0.2.0.tar.gz";
        let held = json!({ stray: format!("sha256:{}", "a".repeat(64)) });
        refused(&built.missing(&held), stray);
    }
}

#[test]
fn tru_004_only_the_files_the_build_recorded_are_published() {
    for registry in REGISTRIES {
        let one = Built::new(registry);
        let name = &one.names[1];
        fs::write(one.file(name), "other bytes").expect("write");
        refused(&one.missing(&json!({})), name);

        let gone = Built::new(registry);
        fs::remove_file(gone.file(name)).expect("remove");
        refused(&gone.missing(&json!({})), name);

        let more = Built::new(registry);
        fs::write(more.file("extra-0.2.0.tgz"), "x").expect("write");
        refused(&more.missing(&json!({})), "extra-0.2.0.tgz");

        let unrecorded = Built::new(registry);
        let sums = unrecorded.dir.path().join("SHA256SUMS");
        let kept: String = fs::read_to_string(&sums)
            .expect("read")
            .lines()
            .filter(|line| !line.ends_with(&format!("  {name}")))
            .map(|line| format!("{line}\n"))
            .collect();
        fs::write(&sums, kept).expect("write");
        refused(&unrecorded.missing(&json!({})), name);
    }
}

/// What a build job records of its files, in `sha256sum`'s format.
#[test]
fn tru_004_a_build_job_records_its_files_by_name() {
    let built = Built::new("npm");
    let paths: Vec<PathBuf> = built.names.iter().map(|name| built.file(name)).collect();
    let mut args = vec!["release", "digests"];
    args.extend(paths.iter().map(|path| path.to_str().expect("UTF-8")));
    let run = xtask(&args);
    let sums = fs::read_to_string(built.dir.path().join("SHA256SUMS")).expect("read");
    assert_eq!((run.code, run.stdout), (Some(0), sums));
    refused(&xtask(&["release", "digests", "/no/such"]), "/no/such");
}

// ---- criterion 7: the lists cannot drift -----------------------------------------------------

fn metadata() -> Vec<Value> {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1", "--locked"])
        .current_dir(repository())
        .output()
        .expect("run cargo metadata");
    assert!(output.status.success(), "{output:?}");
    let all: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    all["packages"].as_array().expect("packages").clone()
}

/// The names in `release list crates-io`: `<name>-0.2.0.crate`.
fn crates() -> Vec<String> {
    list("crates-io")
        .iter()
        .map(|file| {
            file.strip_suffix("-0.2.0.crate")
                .expect("a crate")
                .to_owned()
        })
        .collect()
}

#[test]
fn tru_004_the_published_crates_are_those_that_allow_it() {
    let allowed: BTreeSet<String> = metadata()
        .iter()
        .filter(|package| package["publish"].is_null())
        .map(|package| package["name"].as_str().expect("a name").to_owned())
        .collect();
    let listed = crates();
    assert_eq!(listed.iter().cloned().collect::<BTreeSet<_>>(), allowed);
    assert_eq!(listed.len(), allowed.len(), "a crate twice: {listed:?}");
}

/// Dev-dependencies too: the published manifest keeps one that has a version,
/// so its registry must hold it first (8148512565).
#[test]
fn tru_004_each_crate_is_published_after_every_crate_its_manifest_names() {
    let order = crates();
    let place = |name: &str| order.iter().position(|one| one == name);
    let mut late = Vec::new();
    for package in metadata() {
        let name = package["name"].as_str().expect("a name");
        let Some(own) = place(name) else { continue };
        for needs in package["dependencies"].as_array().expect("dependencies") {
            let needed = needs["name"].as_str().expect("a name");
            // One with a path and no version is not in the published manifest.
            let kept = needs["req"] != "*";
            if kept && needed != name && place(needed).is_some_and(|there| there > own) {
                late.push(format!("{name} before {needed}"));
            }
        }
    }
    assert!(late.is_empty(), "{late:?}");
}

#[test]
fn tru_004_npm_gets_each_platform_package_and_then_the_root() {
    let path = repository().join("packaging/npm/callgate/package.json");
    let root: Value = serde_json::from_str(&fs::read_to_string(path).expect("read")).expect("JSON");
    let platforms: BTreeSet<String> = root["optionalDependencies"]
        .as_object()
        .expect("the platform packages")
        .keys()
        .map(|name| {
            format!(
                "{}-0.2.0.tgz",
                name.trim_start_matches('@').replace('/', "-")
            )
        })
        .collect();
    let listed = list("npm");
    let (last, first) = listed.split_last().expect("packages");
    assert_eq!(last, "callgate-0.2.0.tgz");
    assert_eq!(first.iter().cloned().collect::<BTreeSet<_>>(), platforms);
    assert_eq!(first.len(), platforms.len(), "one twice: {listed:?}");
}

fn workflow(name: &str) -> Yaml<'static> {
    let path = repository().join(".github/workflows").join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
    let mut documents = Yaml::load_from_str(text.leak()).expect("YAML");
    assert_eq!(documents.len(), 1, "{name}");
    documents.remove(0)
}

fn keys(node: &Yaml<'_>) -> Vec<String> {
    node.as_mapping()
        .map(|map| {
            map.keys()
                .filter_map(Yaml::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn get<'n>(node: &'n Yaml<'static>, path: &[&str]) -> Option<&'n Yaml<'static>> {
    path.iter().try_fold(node, |at, key| at.as_mapping_get(key))
}

/// The four platforms, of `release list pypi` and npm's: a wheel and a package
/// for each, and a job of the build for each.
#[test]
fn tru_004_the_build_makes_what_is_published_and_nothing_else() {
    let platforms: BTreeSet<String> = list("npm")
        .iter()
        .filter_map(|file| file.strip_prefix("shahriar-labs-callgate-"))
        .map(|file| file.trim_end_matches("-0.2.0.tgz").to_owned())
        .collect();
    let wheels = list("pypi");
    assert_eq!(wheels.len(), platforms.len(), "{wheels:?}");
    assert!(
        wheels
            .iter()
            .all(|file| file.starts_with("callgate_mcp-0.2.0-") && file.ends_with(".whl")),
        "wheels only, no sdist: {wheels:?}"
    );
    let build = workflow("prerelease-build.yml");
    for job in ["binary", "wheel"] {
        let made: Vec<String> = get(&build, &["jobs", job, "strategy", "matrix", "include"])
            .and_then(Yaml::as_sequence)
            .unwrap_or_else(|| panic!("{job} has a matrix"))
            .iter()
            .filter_map(|entry| get(entry, &["platform"])?.as_str())
            .map(str::to_owned)
            .collect();
        assert_eq!(
            made.iter().cloned().collect::<BTreeSet<_>>(),
            platforms,
            "{job}"
        );
        assert_eq!(made.len(), platforms.len(), "{job}: one twice");
    }
}

/// Every job of `release.yml`, and each one's steps' text.
fn jobs() -> Vec<(String, Yaml<'static>, Vec<String>)> {
    let release = workflow("release.yml");
    let jobs = get(&release, &["jobs"]).expect("jobs");
    keys(jobs)
        .into_iter()
        .map(|name| {
            let job = get(jobs, &[&name]).expect("a job").clone();
            let runs = get(&job, &["steps"])
                .and_then(Yaml::as_sequence)
                .map(|steps| {
                    steps
                        .iter()
                        .filter_map(|step| get(step, &["run"])?.as_str())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            (name, job, runs)
        })
        .collect()
}

/// The publishing jobs, in the order of criterion 4, and what each one runs.
/// PyPI's own action uploads what `stage` gives it, and `confirm` looks.
const PUBLISHES: [(&str, &[&str]); 5] = [
    ("crates-io", &["publish crates-io"]),
    ("pypi", &["stage pypi", "confirm pypi"]),
    ("npm", &["publish npm"]),
    ("image", &["image publish", "image finish"]),
    ("github", &["publish github"]),
];

#[test]
fn tru_004_the_workflow_publishes_each_registrys_list_once_and_names_nothing_itself() {
    let mut asked: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (name, _, runs) in jobs() {
        let text = runs.join("\n");
        for verb in PUBLISHES.iter().flat_map(|(_, verbs)| *verbs) {
            if text.contains(&format!("cargo xtask release {verb} ")) {
                asked.entry(verb).or_default().push(name.clone());
            }
        }
        // What is published, and its order, is `xtask`'s to say.
        for own in [
            "cargo publish",
            "npm publish",
            "uv publish",
            "twine",
            "gh release",
            "skopeo",
            "docker ",
            "ghcr.io",
        ] {
            assert!(!text.contains(own), "{name} runs `{own}` itself");
        }
        for crate_name in crates() {
            assert!(
                !text.contains(&format!("-p {crate_name}")),
                "{name}: {crate_name}"
            );
        }
    }
    for (job, verbs) in PUBLISHES {
        for verb in verbs {
            assert_eq!(
                asked.get(verb),
                Some(&vec![job.to_owned()]),
                "{verb}: {asked:?}"
            );
        }
    }
}

fn list_of(node: Option<&Yaml<'static>>) -> Vec<String> {
    match node {
        Some(one) if one.as_str().is_some() => vec![one.as_str().expect("text").to_owned()],
        Some(all) => all
            .as_sequence()
            .into_iter()
            .flatten()
            .filter_map(Yaml::as_str)
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    }
}

/// Criteria 3 and 4: only these five jobs are in the environment the owner
/// approves, each after the one before it, after the commit's CI and after the
/// files; and `decide` said so.
#[test]
fn tru_004_the_publishing_jobs_run_in_order_after_everything_is_known() {
    let mut before: Option<&str> = None;
    let all = jobs();
    for (name, _) in PUBLISHES {
        let (_, job, _) = all.iter().find(|(one, ..)| one == name).expect(name);
        assert_eq!(
            get(job, &["environment"]).and_then(Yaml::as_str),
            Some("release")
        );
        let needs = list_of(get(job, &["needs"]));
        for one in ["decide", "files", "installer", "ci"]
            .into_iter()
            .chain(before)
        {
            assert!(
                needs.iter().any(|need| need == one),
                "{name} waits for {one}"
            );
        }
        // No `always()`, `failure()` or `cancelled()`: a failure stops it.
        assert_eq!(
            get(job, &["if"]).and_then(Yaml::as_str),
            Some("needs.decide.outputs.publish == 'true'"),
            "{name}"
        );
        before = Some(name);
    }
    for (name, job, runs) in &all {
        let publishes = PUBLISHES.iter().any(|(one, _)| one == name);
        assert_eq!(get(job, &["environment"]).is_some(), publishes, "{name}");
        // A step that may fail hides a failure from what follows.
        let steps = get(job, &["steps"]).and_then(Yaml::as_sequence);
        for step in steps.into_iter().flatten() {
            let hides = get(step, &["continue-on-error"]).is_some();
            assert!(
                !hides || name == "summary",
                "{name} goes on after a failure"
            );
        }
        if name == "ci" {
            assert!(runs.join("\n").contains("cargo xtask release wait-ci "));
        }
    }
}

/// Criterion 2: the build is called, not copied, and what its jobs recorded is
/// what it answers.
#[test]
fn tru_004_the_build_is_called_and_answers_each_files_digest() {
    let (_, build, _) = jobs()
        .into_iter()
        .find(|(name, ..)| name == "build")
        .expect("a build job");
    assert_eq!(
        get(&build, &["uses"]).and_then(Yaml::as_str),
        Some("$/.github/workflows/prerelease-build.yml")
    );
    assert!(get(&build, &["secrets"]).is_none());
    let called = workflow("prerelease-build.yml");
    let answer = get(
        &called,
        &["on", "workflow_call", "outputs", "digests", "value"],
    )
    .and_then(Yaml::as_str)
    .expect("the digests");
    let mut wanted = vec![
        "check.outputs.crates".to_owned(),
        "binary.outputs.npm".to_owned(),
    ];
    let made = get(
        &called,
        &["jobs", "binary", "strategy", "matrix", "include"],
    );
    for entry in made.and_then(Yaml::as_sequence).expect("a matrix") {
        let platform = get(entry, &["platform"])
            .and_then(Yaml::as_str)
            .expect("one");
        wanted.push(format!("binary.outputs.{platform}"));
        wanted.push(format!("wheel.outputs.{platform}"));
    }
    for output in &wanted {
        assert!(
            answer.contains(&format!("${{{{ jobs.{output} }}}}")),
            "{output}"
        );
        let mut parts = output.split('.');
        let (job, name) = (parts.next().expect("a job"), parts.nth(1).expect("a name"));
        let from = get(&called, &["jobs", job, "outputs", name]).and_then(Yaml::as_str);
        assert_eq!(
            from,
            Some(&*format!("${{{{ steps.digests.outputs.{name} }}}}"))
        );
    }
    assert_eq!(answer.matches("${{").count(), wanted.len(), "{answer}");
    // The images are files of no list, so they are an answer of their own.
    let images = get(
        &called,
        &["on", "workflow_call", "outputs", "images", "value"],
    )
    .and_then(Yaml::as_str)
    .expect("the images' digests");
    let made = get(&called, &["jobs", "image", "strategy", "matrix", "include"]);
    let made = made.and_then(Yaml::as_sequence).expect("a matrix");
    for entry in made {
        let platform = get(entry, &["platform"])
            .and_then(Yaml::as_str)
            .expect("one");
        let output = format!("${{{{ jobs.image.outputs.{platform} }}}}");
        assert!(images.contains(&output), "{output}");
        let from = get(&called, &["jobs", "image", "outputs", platform]).and_then(Yaml::as_str);
        assert_eq!(
            from,
            Some(&*format!("${{{{ steps.digests.outputs.{platform} }}}}"))
        );
    }
    assert_eq!(images.matches("${{").count(), made.len(), "{images}");
    // The build may write nothing and know no secret, whoever calls it.
    for job in keys(get(&called, &["jobs"]).expect("jobs")) {
        let permissions = get(&called, &["jobs", &job, "permissions"]).expect(&job);
        assert_eq!(keys(permissions), ["contents"], "{job}");
        let read = get(permissions, &["contents"]).and_then(Yaml::as_str);
        assert_eq!(read, Some("read"), "{job}");
        assert!(
            get(&called, &["jobs", &job, "environment"]).is_none(),
            "{job}"
        );
    }
}

/// The commands of a job's steps, one for each line, and the actions it uses.
fn commands(job: &Yaml<'static>) -> (Vec<String>, Vec<String>) {
    let (mut commands, mut actions) = (Vec::new(), Vec::new());
    let steps = get(job, &["steps"]).and_then(Yaml::as_sequence);
    for step in steps.into_iter().flatten() {
        if let Some(run) = get(step, &["run"]).and_then(Yaml::as_str) {
            let whole = run.replace("\\\n", " ");
            let lines = whole.lines().map(str::trim);
            commands.extend(lines.filter(|line| !line.is_empty()).map(str::to_owned));
        }
        if let Some(uses) = get(step, &["uses"]).and_then(Yaml::as_str) {
            actions.push(uses.split('@').next().unwrap_or(uses).to_owned());
        }
    }
    (commands, actions)
}

/// Finding 4 of 8215708258: the job that has the release's files, and gives
/// each its digest for the jobs after it, installs nothing. What makes the
/// SBOMs is other people's code, so it runs in a job that never has a file.
#[test]
fn tru_004_the_job_with_the_releases_files_runs_no_code_but_ours() {
    let all = jobs();
    let job = |name: &str| {
        let found = all.iter().find(|(one, ..)| one == name);
        &found.unwrap_or_else(|| panic!("a job {name}")).1
    };
    let (run, actions) = commands(job("files"));
    let known = [
        "rustup toolchain install",
        "cargo xtask ",
        "shellcheck ",
        "printf ",
        "cp ",
        "{ echo ",
    ];
    for line in &run {
        assert!(
            known.iter().any(|start| line.starts_with(start)),
            "files runs {line}"
        );
    }
    for action in &actions {
        let ours = ["checkout", "download-artifact", "upload-artifact"];
        assert!(
            ours.iter().any(|one| *action == format!("actions/{one}")),
            "files uses {action}"
        );
    }

    let (run, actions) = commands(job("sboms"));
    assert!(
        run.iter()
            .any(|line| line.starts_with("cargo install --locked cargo-cyclonedx --version "))
    );
    assert!(
        run.iter()
            .any(|line| line.starts_with("cargo xtask release sboms "))
    );
    assert!(
        run.iter()
            .any(|line| line.starts_with("cargo xtask release digests "))
    );
    assert_eq!(
        actions,
        ["actions/checkout", "actions/upload-artifact"],
        "it has the tree, and no file of the release"
    );
    assert_eq!(
        get(job("sboms"), &["outputs", "digests"]).and_then(Yaml::as_str),
        Some("${{ steps.digests.outputs.digests }}")
    );
    // It starts with no file, and `files` takes its by what it recorded.
    assert_eq!(list_of(get(job("sboms"), &["needs"])), ["decide"]);
    let needs = list_of(get(job("files"), &["needs"]));
    for one in ["decide", "build", "sboms"] {
        assert!(
            needs.iter().any(|need| need == one),
            "files waits for {one}"
        );
    }
    let steps = get(job("files"), &["steps"]).and_then(Yaml::as_sequence);
    let given: Vec<&str> = steps
        .expect("steps")
        .iter()
        .filter_map(|step| get(step, &["env"])?.as_mapping())
        .flat_map(|env| env.values().filter_map(Yaml::as_str))
        .collect();
    for one in ["build", "sboms"] {
        let digests = format!("${{{{ needs.{one}.outputs.digests }}}}");
        assert!(given.contains(&digests.as_str()), "{one}: {given:?}");
    }
    let sums = commands(job("files"))
        .0
        .into_iter()
        .find(|line| line.starts_with("cargo xtask release sums "))
        .expect("the checksums");
    assert!(sums.contains(" --digests recorded "), "{sums}");

    // Of the others, none that has a file installs a tool from a registry.
    for (name, job, _) in &all {
        let (run, actions) = commands(job);
        if actions.iter().any(|one| one == "actions/download-artifact") {
            for line in run {
                for word in [
                    "cargo install",
                    "npm install",
                    "npx ",
                    "pip install",
                    "curl ",
                ] {
                    assert!(!line.contains(word), "{name} runs {line}");
                }
            }
        }
    }
}

#[test]
fn tru_004_every_action_of_the_release_is_pinned_by_commit() {
    for name in ["release.yml", "prerelease-build.yml"] {
        let path = repository().join(".github/workflows").join(name);
        let text = fs::read_to_string(path).expect("read");
        let mut seen = 0;
        for line in text.lines() {
            let Some((_, uses)) = line.split_once("uses: ") else {
                continue;
            };
            seen += 1;
            if uses.starts_with("$/") {
                continue;
            }
            let (_, pin) = uses.split_once('@').expect("a pin");
            let (commit, version) = pin.split_once(" # v").expect("the version it is");
            assert!(
                commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
                "{uses}"
            );
            assert!(!version.is_empty());
        }
        assert!(seen > 3, "{name}");
    }
}

#[test]
fn tru_004_the_workflow_starts_on_main_and_by_hand_only() {
    let release = workflow("release.yml");
    let on = get(&release, &["on"]).expect("on");
    let mut events = keys(on);
    events.sort();
    assert_eq!(events, ["push", "workflow_dispatch"]);
    let branches = get(on, &["push", "branches"]).and_then(Yaml::as_sequence);
    let branches: Vec<_> = branches
        .expect("branches")
        .iter()
        .map(Yaml::as_str)
        .collect();
    assert_eq!(branches, [Some("main")]);
    assert_eq!(keys(get(on, &["push"]).expect("push")), ["branches"]);
}

/// Point 2 of 8214024108: permissions are an allow list.
#[test]
fn tru_004_only_a_publishing_job_can_ask_for_an_identity() {
    let release = workflow("release.yml");
    let top = get(&release, &["permissions"]).expect("permissions");
    assert!(
        top.as_mapping().is_some_and(|map| map.is_empty()),
        "{top:?}"
    );
    for (name, job, _) in jobs() {
        let permissions = get(&job, &["permissions"]).unwrap_or_else(|| panic!("{name} says"));
        assert!(
            permissions.as_mapping().is_some(),
            "{name}: {permissions:?}"
        );
        let publishes = get(&job, &["environment"]).is_some();
        for scope in keys(permissions) {
            let writes = get(permissions, &[&scope]).and_then(Yaml::as_str) == Some("write");
            assert!(!writes || publishes, "{name} may write {scope}");
        }
        for step in get(&job, &["steps"])
            .and_then(Yaml::as_sequence)
            .into_iter()
            .flatten()
        {
            let action = get(step, &["uses"]).and_then(Yaml::as_str).unwrap_or("");
            if action.starts_with("actions/checkout@") {
                let kept = get(step, &["with", "persist-credentials"]).and_then(Yaml::as_bool);
                assert_eq!(kept, Some(false), "{name} keeps the checkout's token");
            }
        }
    }
    let path = repository().join(".github/workflows/release.yml");
    let text = fs::read_to_string(path).expect("read");
    for word in ["secrets.", "secrets[", "secrets:"] {
        assert!(!text.contains(word), "a repository secret is read: {word}");
    }
}

fn job(name: &str) -> Yaml<'static> {
    let found = jobs().into_iter().find(|(one, ..)| one == name);
    found.unwrap_or_else(|| panic!("a job {name}")).1
}

/// The design 8216190440: the index is made, of what the build recorded, where
/// there is no token; what is pushed is held to what this job recorded.
#[test]
fn tru_004_the_images_index_is_made_before_there_is_a_token() {
    let index = job("image-index");
    let (run, actions) = commands(&index);
    let ours = ["checkout", "download-artifact", "upload-artifact"];
    for action in &actions {
        assert!(
            ours.iter().any(|one| *action == format!("actions/{one}")),
            "image-index uses {action}"
        );
    }
    let at = |start: &str| run.iter().position(|line| line.starts_with(start));
    let verified = at("cargo xtask package verify ").expect("the archives are verified");
    let made = at("cargo xtask release image make ").expect("the index is made");
    assert!(verified < made, "{run:?}");
    assert!(run[made].contains(" --digests recorded "), "{}", run[made]);
    assert_eq!(list_of(get(&index, &["needs"])), ["decide", "build"]);
    let text = format!("{index:?}");
    assert!(text.contains("needs.build.outputs.images"));
    let digests = get(&index, &["outputs", "digests"]).and_then(Yaml::as_str);
    assert_eq!(digests, Some("${{ steps.index.outputs.digests }}"));

    for name in ["image", "dry-run"] {
        let job = job(name);
        let needs = list_of(get(&job, &["needs"]));
        assert!(needs.iter().any(|need| need == "image-index"), "{name}");
        let given = get(&job, &["env", "IMAGE"]).and_then(Yaml::as_str);
        assert_eq!(given, Some("${{ needs.image-index.outputs.digests }}"));
    }
    let (run, _) = commands(&job("dry-run"));
    assert!(
        run.iter()
            .any(|line| line.starts_with("cargo xtask release image dry-run "))
    );
    // A release does not start with an image that could not be made.
    let needs = list_of(get(&job("crates-io"), &["needs"]));
    assert!(needs.iter().any(|need| need == "image-index"));
}

/// The ruling 8216220562: the digest is signed, by the name and the digest that
/// were pushed, between the push and `latest`; and only the steps that need the
/// registry's token have it.
#[test]
fn tru_004_the_image_is_signed_after_the_push_and_before_latest() {
    let image = job("image");
    let permissions = get(&image, &["permissions"]).expect("permissions");
    let mut scopes = keys(permissions);
    scopes.sort();
    assert_eq!(scopes, ["attestations", "contents", "id-token", "packages"]);
    let contents = get(permissions, &["contents"]).and_then(Yaml::as_str);
    assert_eq!(contents, Some("read"));
    let steps = get(&image, &["steps"]).and_then(Yaml::as_sequence);
    let steps = steps.expect("steps");
    let run = |step: &Yaml<'static>| {
        let run = get(step, &["run"]).and_then(Yaml::as_str);
        run.unwrap_or_default().to_owned()
    };
    let at = |verb: &str| {
        let verb = format!("cargo xtask release image {verb} ");
        let found = steps.iter().position(|step| run(step).contains(&verb));
        found.unwrap_or_else(|| panic!("{verb}"))
    };
    let signs = |step: &&Yaml<'static>| {
        let uses = get(step, &["uses"]).and_then(Yaml::as_str);
        uses.is_some_and(|uses| uses.starts_with("actions/attest@"))
    };
    assert_eq!(steps.iter().filter(signs).count(), 1);
    let signed = steps.iter().position(|step| signs(&step)).expect("one");
    assert!(at("publish") < signed && signed < at("finish"));
    let with = |name: &str| get(&steps[signed], &["with", name]);
    let text = |name: &str| with(name).and_then(Yaml::as_str);
    assert_eq!(text("subject-name"), Some("${{ steps.push.outputs.name }}"));
    assert_eq!(
        text("subject-digest"),
        Some("${{ steps.push.outputs.digest }}")
    );
    assert_eq!(with("push-to-registry").and_then(Yaml::as_bool), Some(true));
    for (place, step) in steps.iter().enumerate() {
        let env = get(step, &["env"]).map(keys).unwrap_or_default();
        let needs = [at("publish"), at("finish"), signed - 1].contains(&place);
        let given = env.iter().any(|name| name == "REGISTRY_TOKEN");
        assert_eq!(given, needs, "step {place}");
        assert!(!run(step).contains("${{"), "step {place}");
    }
    // The release and the summary say which image it is.
    let (run, _) = commands(&job("github"));
    let published = run.iter().find(|line| line.contains("publish github "));
    assert!(published.is_some_and(|line| line.contains(" --image ")));
    let (run, _) = commands(&job("summary"));
    let status = "cargo xtask release image status ";
    assert!(run.iter().any(|line| line.starts_with(status)), "{run:?}");
    // Nobody else may write a package.
    for (name, job, _) in jobs() {
        let scope = get(&job, &["permissions", "packages"]);
        assert_eq!(scope.is_some(), name == "image", "{name}");
    }
}

fn pages(dir: &Path, all: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            pages(&path, all);
        } else if path.extension().is_some_and(|end| end == "md") {
            all.push(path);
        }
    }
}

/// A page that names a signing tool the workflow does not run tells its reader
/// to trust a signature that is not there.
#[test]
fn tru_004_no_page_names_a_signing_tool_the_workflow_does_not_run() {
    let mut all = Vec::new();
    let root = repository();
    pages(&root.join("docs"), &mut all);
    for name in ["README.md", "SECURITY.md"] {
        all.push(root.join(name));
    }
    assert!(all.len() > 15, "{all:?}");
    let release = fs::read_to_string(root.join(".github/workflows/release.yml")).expect("read");
    for path in all {
        let text = fs::read_to_string(&path).expect("read").to_lowercase();
        for tool in ["cosign", "minisign", "gpg"] {
            let named = text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| word == tool);
            assert!(
                !named || release.contains(tool),
                "{} names {tool}",
                path.display()
            );
        }
    }
}
