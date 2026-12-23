//! Release packaging (#6): `cargo xtask package --check` and
//! `cargo xtask npm-platform`. Nothing here publishes; the owner publishes by hand.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde_json::{Value, json};

/// The workspace version, which every package carries.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The crates published to crates.io: `callgate`, `callgate-cli`,
/// `callgate-schema` (the schema worker's, #347) and the workspace crates
/// they depend on (decisions.md), each after what it depends on. Every other
/// workspace crate has `publish = false`.
pub const PUBLISHED_CRATES: &[&str] = &[
    "callgate-proto",
    "callgate-confine",
    "callgate-policy",
    "callgate-gate",
    "callgate-journal",
    "callgate-catalog",
    "callgate-exec",
    "callgate-mcp",
    "callgate-secrets",
    "callgate-worker",
    "callgate-schema",
    "callgate",
    "callgate-cli",
];

/// The binaries every package holds, side by side (decision on #112; #347):
/// `callgate-cli`'s `callgate` and `callgate-worker`, and `callgate-schema`'s
/// `callgate-schema-worker`. `callgate serve` finds both workers next to
/// itself.
pub const BINARIES: &[&str] = &["callgate", "callgate-worker", "callgate-schema-worker"];

const REPOSITORY: &str = "https://github.com/shihabshahrier/callgate";

/// maturin version used when `maturin` is not on the PATH (release.md).
const MATURIN: &str = "maturin@1.16.0";

/// One npm platform package: `@shahriar-labs/callgate-<name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpmPlatform {
    /// `<process.platform>-<process.arch>`, as Node reports them.
    pub name: &'static str,
    /// The Rust target the binary is built for.
    pub target: &'static str,
    pub os: &'static str,
    pub cpu: &'static str,
    pub exe: &'static str,
    /// The worker binary's file name, beside `exe`.
    pub worker: &'static str,
    /// The schema worker binary's file name, beside `exe` (#347).
    pub schema_worker: &'static str,
    pub label: &'static str,
}

/// The 0.0.1 targets (#6). Linux binaries are static (musl), so they run on
/// glibc and musl systems alike.
pub const NPM_PLATFORMS: &[NpmPlatform] = &[
    NpmPlatform {
        name: "darwin-arm64",
        target: "aarch64-apple-darwin",
        os: "darwin",
        cpu: "arm64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        label: "macOS arm64",
    },
    NpmPlatform {
        name: "darwin-x64",
        target: "x86_64-apple-darwin",
        os: "darwin",
        cpu: "x64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        label: "macOS x64",
    },
    NpmPlatform {
        name: "linux-arm64",
        target: "aarch64-unknown-linux-musl",
        os: "linux",
        cpu: "arm64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        label: "Linux arm64, static",
    },
    NpmPlatform {
        name: "linux-x64",
        target: "x86_64-unknown-linux-musl",
        os: "linux",
        cpu: "x64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        label: "Linux x64, static",
    },
    NpmPlatform {
        name: "win32-x64",
        target: "x86_64-pc-windows-msvc",
        os: "win32",
        cpu: "x64",
        exe: "callgate.exe",
        worker: "callgate-worker.exe",
        schema_worker: "callgate-schema-worker.exe",
        label: "Windows x64",
    },
];

impl NpmPlatform {
    pub fn package(&self) -> String {
        format!("@shahriar-labs/callgate-{}", self.name)
    }

    /// The `package.json` of this platform's package.
    pub fn manifest(&self) -> Value {
        json!({
            "name": self.package(),
            "version": VERSION,
            "description": format!(
                "The callgate binaries (callgate, callgate-worker and callgate-schema-worker) \
                 for {}. Installed by the `callgate` package.",
                self.label
            ),
            "license": "Apache-2.0",
            "repository": { "type": "git", "url": format!("git+{REPOSITORY}.git") },
            "os": [self.os],
            "cpu": [self.cpu],
            "files": ["bin/", "README.md"],
            "preferUnplugged": true,
            "publishConfig": { "access": "public" },
        })
    }
}

/// The platform npm would install on this machine, if it is one of ours.
pub fn host_platform() -> Option<&'static NpmPlatform> {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let cpu = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    NPM_PLATFORMS.iter().find(|p| p.os == os && p.cpu == cpu)
}

/// Problems with the root npm package's `package.json`: its version and its
/// optional dependencies must match [`VERSION`] and [`NPM_PLATFORMS`] exactly.
pub fn root_manifest_problems(manifest: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if manifest["name"] != "callgate" {
        problems.push(format!(
            "name is {}, expected \"callgate\"",
            manifest["name"]
        ));
    }
    if manifest["version"] != VERSION {
        problems.push(format!(
            "version is {}, expected \"{VERSION}\" (the workspace version)",
            manifest["version"]
        ));
    }
    if manifest["bin"]["callgate"] != "bin/callgate.js" {
        problems.push("bin.callgate must be \"bin/callgate.js\"".into());
    }
    let expected: Vec<String> = NPM_PLATFORMS.iter().map(NpmPlatform::package).collect();
    let optional = manifest["optionalDependencies"].as_object();
    let mut listed: Vec<String> = optional
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    listed.sort();
    let mut wanted = expected.clone();
    wanted.sort();
    if listed != wanted {
        problems.push(format!(
            "optionalDependencies are {listed:?}, expected exactly {wanted:?}"
        ));
    }
    for (name, version) in optional.into_iter().flatten() {
        if version != VERSION {
            problems.push(format!(
                "optionalDependencies.{name} is {version}, expected \"{VERSION}\""
            ));
        }
    }
    problems
}

/// `cargo xtask npm-platform <name> <binary> <out-dir>`: writes the platform
/// package for `name` with `binary` in it, ready for `npm pack`.
pub fn npm_platform(name: &str, binary: &Path, out: &Path) -> ExitCode {
    let Some(platform) = NPM_PLATFORMS.iter().find(|p| p.name == name) else {
        let names: Vec<&str> = NPM_PLATFORMS.iter().map(|p| p.name).collect();
        eprintln!(
            "error: unknown platform {name:?}; one of {}",
            names.join(", ")
        );
        return ExitCode::from(2);
    };
    match write_platform_package(platform, binary, out) {
        Ok(()) => {
            println!("{} {VERSION} in {}", platform.package(), out.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: cannot write {}: {err}", out.display());
            ExitCode::FAILURE
        }
    }
}

/// Writes `platform`'s package into `out`: `binary` as its `callgate`, and
/// the `callgate-worker` and `callgate-schema-worker` beside `binary` as its
/// workers, all in `bin/`.
fn write_platform_package(
    platform: &NpmPlatform,
    binary: &Path,
    out: &Path,
) -> std::io::Result<()> {
    let worker = binary.with_file_name(platform.worker);
    let schema_worker = binary.with_file_name(platform.schema_worker);
    for (path, name, build) in [
        (&worker, platform.worker, "callgate-cli"),
        (&schema_worker, platform.schema_worker, "callgate-schema"),
    ] {
        if !path.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "{name} is not beside {}: build {build} for the same target",
                    binary.display()
                ),
            ));
        }
    }
    let bin = out.join("bin");
    fs::create_dir_all(&bin)?;
    for (source, name) in [
        (binary, platform.exe),
        (worker.as_path(), platform.worker),
        (schema_worker.as_path(), platform.schema_worker),
    ] {
        let target = bin.join(name);
        fs::copy(source, &target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        }
    }
    let mut manifest = serde_json::to_string_pretty(&platform.manifest())?;
    manifest.push('\n');
    fs::write(out.join("package.json"), manifest)?;
    fs::write(
        out.join("README.md"),
        format!(
            "# {}\n\nThe `callgate` binary for {} (pre-alpha). Install the \
             [`callgate`](https://www.npmjs.com/package/callgate) package instead; it \
             depends on this one.\n",
            platform.package(),
            platform.label
        ),
    )?;
    Ok(())
}

/// `cargo xtask package --check`: validates every package without publishing.
pub fn check(root: &Path) -> ExitCode {
    let mut failed = Vec::new();
    let mut step = |name: &str, ok: bool| {
        println!("{} {name}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            failed.push(name.to_owned());
        }
    };

    step("npm root package.json", npm_root_ok(root));
    step("READMEs say pre-alpha", readmes_ok(root));
    if !root.join("LICENSE").is_file() {
        println!(
            "warn no LICENSE file: the packages declare Apache-2.0, but the file text must be \
             added before publishing (owner item O1)"
        );
    }

    let scratch = root.join("target/package-check");
    let _ = fs::remove_dir_all(&scratch);
    clear_extracted_packages();
    let mut package = Command::new("cargo");
    package.current_dir(root).arg("package");
    for name in PUBLISHED_CRATES {
        package.args(["-p", name]);
    }
    // A fresh target directory: the verify builds see our crates as registry
    // crates, which Cargo never rebuilds at the same version, so a shared
    // target/ would verify against an old build of them.
    package.arg("--target-dir").arg(scratch.join("cargo"));
    step(
        "cargo package (the published crates)",
        run(package.args(["--locked", "--allow-dirty"])),
    );
    let manifest = root.join("crates/callgate-cli/Cargo.toml");
    let wheels = scratch.join("wheels");
    // The schema worker goes into the wheel through maturin's `data`
    // directory (#347): built here, staged in `wheel-data/scripts/`.
    step(
        "schema worker staged for the wheel",
        stage_schema_worker(root),
    );
    let wheel_built = run(maturin(root)
        .args(["build", "--release", "--locked", "-m"])
        .arg(&manifest)
        .arg("-o")
        .arg(&wheels));
    step("maturin build (wheel)", wheel_built);
    step(
        "the wheel holds callgate, callgate-worker and callgate-schema-worker",
        wheel_built && wheel_holds_binaries(&wheels),
    );
    step(
        "maturin sdist",
        run(maturin(root)
            .args(["sdist", "-m"])
            .arg(&manifest)
            .arg("-o")
            .arg(&wheels)),
    );
    step(
        "npm pack --dry-run (callgate)",
        run(Command::new(npm())
            .current_dir(root.join("packaging/npm/callgate"))
            .args(["pack", "--dry-run"])),
    );
    match host_platform() {
        Some(platform) => {
            let built = run(Command::new("cargo").current_dir(root).args([
                "build",
                "--release",
                "--locked",
                "-p",
                "callgate-cli",
                "-p",
                "callgate-schema",
            ]));
            let binary = root.join("target/release").join(platform.exe);
            // Test hooks (`CALLGATE_TEST_KEYCHAIN` and the like, #32) exist only
            // in builds with the `test-hooks` feature, which a release never has.
            let mut clean = built;
            for name in [platform.exe, platform.worker, platform.schema_worker] {
                let path = root.join("target/release").join(name);
                match fs::read(&path).map(|bytes| has_test_hooks(&bytes)) {
                    Ok(true) => {
                        eprintln!(
                            "  {} contains `CALLGATE_TEST_`: a test hook is compiled in",
                            path.display()
                        );
                        clean = false;
                    }
                    Err(error) => {
                        eprintln!("  cannot read {}: {error}", path.display());
                        clean = false;
                    }
                    Ok(false) => {}
                }
            }
            step(
                "release binaries have no test hooks (no `CALLGATE_TEST_` string)",
                clean,
            );
            let out = scratch.join("npm").join(platform.name);
            let packed = built
                && write_platform_package(platform, &binary, &out).is_ok()
                && run(Command::new(npm())
                    .current_dir(&out)
                    .args(["pack", "--dry-run"]));
            step(
                &format!("npm pack --dry-run ({})", platform.package()),
                packed,
            );
        }
        None => println!("skip npm platform package: this machine is not one of the 0.0.1 targets"),
    }

    if failed.is_empty() {
        println!("all package checks passed");
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "error: {} package check(s) failed: {}",
            failed.len(),
            failed.join(", ")
        );
        ExitCode::FAILURE
    }
}

/// Builds `callgate-schema-worker` in release and copies it into
/// `crates/callgate-cli/wheel-data/scripts/`, where maturin's `data`
/// directory puts it in the wheel (#347), as
/// `.github/scripts/stage-schema-worker.sh` does on the release runners.
fn stage_schema_worker(root: &Path) -> bool {
    let built = run(Command::new("cargo").current_dir(root).args([
        "build",
        "--release",
        "--locked",
        "-p",
        "callgate-schema",
        "--bin",
        "callgate-schema-worker",
    ]));
    let name = format!("callgate-schema-worker{}", std::env::consts::EXE_SUFFIX);
    let scripts = root.join("crates/callgate-cli/wheel-data/scripts");
    built
        && fs::create_dir_all(&scripts).is_ok()
        && fs::copy(root.join("target/release").join(&name), scripts.join(&name)).is_ok()
}

/// Whether the wheel maturin wrote into `wheels` holds every binary of
/// [`BINARIES`] among its scripts.
fn wheel_holds_binaries(wheels: &Path) -> bool {
    let Some(wheel) = fs::read_dir(wheels).ok().and_then(|entries| {
        entries
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|e| e == "whl"))
    }) else {
        eprintln!("  no wheel in {}", wheels.display());
        return false;
    };
    // A wheel is a zip; Python reads it without another dependency here.
    let listing = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys, zipfile; print(\"\\n\".join(zipfile.ZipFile(sys.argv[1]).namelist()))",
        ])
        .arg(&wheel)
        .output();
    let Some(listing) = listing.ok().filter(|output| output.status.success()) else {
        eprintln!("  cannot list {}", wheel.display());
        return false;
    };
    let names = String::from_utf8_lossy(&listing.stdout);
    let missing: Vec<&&str> = BINARIES
        .iter()
        .filter(|binary| !scripts_hold(&names, binary))
        .collect();
    for binary in &missing {
        eprintln!("  {} has no {binary} script", wheel.display());
    }
    missing.is_empty()
}

/// Whether a wheel's file listing has `binary` under `<name>.data/scripts/`.
fn scripts_hold(names: &str, binary: &str) -> bool {
    names.lines().any(|name| {
        name.split_once(".data/scripts/")
            .is_some_and(|(_, file)| file == binary || file == format!("{binary}.exe"))
    })
}

fn npm_root_ok(root: &Path) -> bool {
    let path = root.join("packaging/npm/callgate/package.json");
    let manifest = fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|text| serde_json::from_str::<Value>(&text).map_err(|e| e.to_string()));
    match manifest {
        Ok(manifest) => {
            let problems = root_manifest_problems(&manifest);
            for problem in &problems {
                eprintln!("  {}: {problem}", path.display());
            }
            problems.is_empty()
        }
        Err(err) => {
            eprintln!("  {}: {err}", path.display());
            false
        }
    }
}

/// `cargo package` verifies each crate against the others through a local
/// registry. Cargo extracts that registry's sources once per name and
/// version, under `$CARGO_HOME/registry/src/<id>/`, and reuses them, so
/// changed code packaged at the same version would be verified against the
/// old copy. This removes our crates' copies from local registries first
/// (never from `index.crates.io-*`, which holds what crates.io served).
fn clear_extracted_packages() {
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .or_else(|| std::env::var_os("USERPROFILE"))
                .map(|home| PathBuf::from(home).join(".cargo"))
        });
    let Some(home) = home else {
        return;
    };
    let Ok(sources) = fs::read_dir(home.join("registry/src")) else {
        return;
    };
    for source in sources.flatten() {
        if source.file_name().to_string_lossy().starts_with("index.") {
            continue;
        }
        for name in PUBLISHED_CRATES {
            let _ = fs::remove_dir_all(source.path().join(format!("{name}-{VERSION}")));
        }
    }
}

fn readmes_ok(root: &Path) -> bool {
    let mut ok = true;
    let crates = PUBLISHED_CRATES
        .iter()
        .map(|name| format!("crates/{name}/README.md"));
    for readme in crates.chain(["packaging/npm/callgate/README.md".to_owned()]) {
        let text = fs::read_to_string(root.join(&readme)).unwrap_or_default();
        if !text.contains("Pre-alpha") {
            eprintln!("  {readme}: missing, or not marked pre-alpha");
            ok = false;
        }
    }
    ok
}

/// `maturin` from the PATH, or the pinned version through `uvx`.
fn maturin(root: &Path) -> Command {
    let on_path = Command::new("maturin")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let mut command = if on_path {
        Command::new("maturin")
    } else {
        let mut uvx = Command::new("uvx");
        uvx.arg(MATURIN);
        uvx
    };
    command.current_dir(root);
    command
}

fn npm() -> PathBuf {
    PathBuf::from(if cfg!(windows) { "npm.cmd" } else { "npm" })
}

fn run(command: &mut Command) -> bool {
    match command.status() {
        Ok(status) => status.success(),
        Err(err) => {
            eprintln!("  cannot run {:?}: {err}", command.get_program());
            false
        }
    }
}

/// The prefix of every test hook's variable name (#32).
const TEST_HOOK_MARKER: &[u8] = b"CALLGATE_TEST_";

/// Whether a binary has a test hook compiled in.
fn has_test_hooks(binary: &[u8]) -> bool {
    binary
        .windows(TEST_HOOK_MARKER.len())
        .any(|window| window == TEST_HOOK_MARKER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crd_001_a_binary_with_a_test_hook_is_caught() {
        assert!(has_test_hooks(b"\0\x7fELF..CALLGATE_TEST_KEYCHAIN\0mock"));
        assert!(!has_test_hooks(
            b"\0\x7fELF..CALLGATE_SECRET_GITHUB\0CALLGATE_TES"
        ));
    }

    fn root_manifest() -> Value {
        let text = include_str!("../../packaging/npm/callgate/package.json");
        serde_json::from_str(text).expect("valid JSON")
    }

    #[test]
    fn committed_root_package_matches_the_workspace() {
        assert_eq!(
            root_manifest_problems(&root_manifest()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn root_package_drift_is_reported() {
        let mut manifest = root_manifest();
        manifest["version"] = json!("9.9.9");
        manifest["optionalDependencies"]["@shahriar-labs/callgate-linux-x64"] = json!("0.0.0");
        manifest["optionalDependencies"]
            .as_object_mut()
            .expect("an object")
            .remove("@shahriar-labs/callgate-win32-x64");

        let problems = root_manifest_problems(&manifest);

        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("version is \"9.9.9\"")),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("optionalDependencies are")),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("callgate-linux-x64 is \"0.0.0\"")),
            "{problems:?}"
        );
    }

    #[test]
    fn platform_manifests_restrict_os_and_cpu() {
        let linux = NPM_PLATFORMS
            .iter()
            .find(|p| p.name == "linux-x64")
            .expect("linux-x64");
        let manifest = linux.manifest();
        assert_eq!(manifest["name"], "@shahriar-labs/callgate-linux-x64");
        assert_eq!(manifest["version"], VERSION);
        assert_eq!(manifest["os"], json!(["linux"]));
        assert_eq!(manifest["cpu"], json!(["x64"]));
        assert_eq!(manifest["publishConfig"]["access"], "public");
    }

    #[test]
    fn platform_names_are_node_platform_and_arch() {
        for p in NPM_PLATFORMS {
            assert_eq!(p.name, format!("{}-{}", p.os, p.cpu));
            assert_eq!(p.exe == "callgate.exe", p.os == "win32", "{}", p.name);
        }
    }

    #[test]
    fn exe_002_a_wheel_holds_both_binaries_as_scripts() {
        let both = "callgate-0.0.1.dist-info/METADATA\ncallgate-0.0.1.data/scripts/callgate\ncallgate-0.0.1.data/scripts/callgate-worker\ncallgate-0.0.1.data/scripts/callgate-schema-worker\n";
        assert!(BINARIES.iter().all(|b| scripts_hold(both, b)));
        let windows = "callgate-0.0.1.data/scripts/callgate.exe\ncallgate-0.0.1.data/scripts/callgate-worker.exe\ncallgate-0.0.1.data/scripts/callgate-schema-worker.exe\n";
        assert!(BINARIES.iter().all(|b| scripts_hold(windows, b)));
        // #347: a wheel without the schema worker is missing a binary.
        let two =
            "callgate-0.0.1.data/scripts/callgate\ncallgate-0.0.1.data/scripts/callgate-worker\n";
        assert!(!BINARIES.iter().all(|b| scripts_hold(two, b)));
        let one = "callgate-0.0.1.data/scripts/callgate\n";
        assert!(!scripts_hold(one, "callgate-worker"));
        assert!(
            !scripts_hold("callgate-worker\n", "callgate-worker"),
            "not a script"
        );
        for platform in NPM_PLATFORMS {
            assert_eq!(
                platform.worker,
                platform.exe.replace("callgate", "callgate-worker")
            );
            assert_eq!(
                platform.schema_worker,
                platform.exe.replace("callgate", "callgate-schema-worker")
            );
        }
    }

    #[test]
    fn writes_a_platform_package() {
        let dir = std::env::temp_dir().join(format!("xtask-npm-platform-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create a directory");
        let binary = dir.join("callgate-binary");
        fs::write(&binary, b"binary").expect("write");
        let platform = &NPM_PLATFORMS[0];
        // Without both workers beside it, there is no package (#347).
        assert!(write_platform_package(platform, &binary, &dir.join("none")).is_err());
        fs::write(dir.join(platform.worker), b"worker").expect("write");
        assert!(write_platform_package(platform, &binary, &dir.join("none")).is_err());
        fs::write(dir.join(platform.schema_worker), b"schema worker").expect("write");

        write_platform_package(platform, &binary, &dir.join("out")).expect("write the package");
        let worker = fs::read(dir.join("out/bin").join(platform.worker)).expect("the worker");
        assert_eq!(worker, b"worker");
        let schema_worker =
            fs::read(dir.join("out/bin").join(platform.schema_worker)).expect("the schema worker");
        assert_eq!(schema_worker, b"schema worker");

        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("out/package.json")).expect("read package.json"),
        )
        .expect("valid JSON");
        let copied = fs::read(dir.join("out/bin").join(platform.exe)).expect("read the binary");
        fs::remove_dir_all(&dir).expect("clean up");
        assert_eq!(manifest, platform.manifest());
        assert_eq!(copied, b"binary");
    }
}
