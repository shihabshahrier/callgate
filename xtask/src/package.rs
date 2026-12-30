//! Release packaging (#6): `cargo xtask package --check` and
//! `cargo xtask npm-platform`. Nothing here publishes; the owner publishes by hand.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde_json::{Value, json};

use crate::release::files::archive_name;

/// The workspace version, which every package carries.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The crates published to crates.io: `callgate`, `callgate-cli`,
/// `callgate-schema` (the schema worker's, #347) and the workspace crates
/// they depend on (decisions.md), each after what its published manifest names,
/// dev-dependencies included (8148512565 on #538). Every other
/// workspace crate has `publish = false`.
pub const PUBLISHED_CRATES: &[&str] = &[
    "callgate-proto",
    "callgate-confine",
    "callgate-policy",
    "callgate-gate",
    "callgate-journal",
    "callgate-exec",
    "callgate-secrets",
    "callgate-mcp",
    "callgate-worker",
    "callgate-schema",
    "callgate-catalog",
    "callgate-typecheck",
    "callgate",
    "callgate-cli",
];

/// The root npm package's directory, which holds copies of the license
/// files as each published crate does (answer 2 on #315).
const NPM_ROOT: &str = "packaging/npm/callgate";

/// The binaries every package holds, side by side (decision on #112; #347;
/// the rulings on #228): `callgate-cli`'s `callgate`, `callgate-worker` and
/// `callgate-typecheck`, and `callgate-schema`'s `callgate-schema-worker`.
/// `callgate serve` finds both workers and the type checker next to itself.
pub const BINARIES: &[&str] = &[
    "callgate",
    "callgate-worker",
    "callgate-schema-worker",
    "callgate-typecheck",
];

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
    /// The type checker binary's file name, beside `exe` (EXE-005).
    pub typecheck: &'static str,
    pub label: &'static str,
    /// What the wheel's file name says of its platform, as maturin writes it.
    pub wheel_tag: &'static str,
}

/// The 0.0.1 targets (#6). Linux binaries are static (musl), so they run on
/// glibc and musl systems alike. Windows comes after v0.1 (#617).
pub const NPM_PLATFORMS: &[NpmPlatform] = &[
    NpmPlatform {
        name: "darwin-arm64",
        target: "aarch64-apple-darwin",
        os: "darwin",
        cpu: "arm64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        typecheck: "callgate-typecheck",
        label: "macOS arm64",
        wheel_tag: "macosx_11_0_arm64",
    },
    NpmPlatform {
        name: "darwin-x64",
        target: "x86_64-apple-darwin",
        os: "darwin",
        cpu: "x64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        typecheck: "callgate-typecheck",
        label: "macOS x64",
        wheel_tag: "macosx_10_12_x86_64",
    },
    NpmPlatform {
        name: "linux-arm64",
        target: "aarch64-unknown-linux-musl",
        os: "linux",
        cpu: "arm64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        typecheck: "callgate-typecheck",
        label: "Linux arm64, static",
        wheel_tag: "manylinux2014_aarch64.manylinux_2_17_aarch64",
    },
    NpmPlatform {
        name: "linux-x64",
        target: "x86_64-unknown-linux-musl",
        os: "linux",
        cpu: "x64",
        exe: "callgate",
        worker: "callgate-worker",
        schema_worker: "callgate-schema-worker",
        typecheck: "callgate-typecheck",
        label: "Linux x64, static",
        wheel_tag: "manylinux2014_x86_64.manylinux_2_17_x86_64",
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
                "The callgate binaries (callgate, callgate-worker, callgate-schema-worker \
                 and callgate-typecheck) for {}. Installed by the `callgate` package.",
                self.label
            ),
            "license": "Apache-2.0",
            "repository": { "type": "git", "url": format!("git+{REPOSITORY}.git") },
            "os": [self.os],
            "cpu": [self.cpu],
            // npm adds LICENSE by itself, once there is one (O1).
            "files": ["bin/", "README.md", "NOTICE", "licenses/", THIRD_PARTY_NOTICES],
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
/// package for `name` with `binary` in it, ready for `npm pack`, with the
/// license files of the repository at `root` (ADR-020).
pub fn npm_platform(root: &Path, name: &str, binary: &Path, out: &Path) -> ExitCode {
    let Some(platform) = platform_named(name) else {
        return ExitCode::from(2);
    };
    match write_platform_package(root, platform, binary, out) {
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

/// The platform called `name`; an unknown one is said on stderr.
fn platform_named(name: &str) -> Option<&'static NpmPlatform> {
    let platform = NPM_PLATFORMS.iter().find(|p| p.name == name);
    if platform.is_none() {
        let names: Vec<&str> = NPM_PLATFORMS.iter().map(|p| p.name).collect();
        eprintln!(
            "error: unknown platform {name:?}; one of {}",
            names.join(", ")
        );
    }
    platform
}

/// Writes a tar.gz: `argv[1]`, of the files `argv[2]` lists as `[name in the
/// archive, mode, path]`. Nothing in it says who made it or when, so the same
/// files make the same bytes.
const WRITE_ARCHIVE: &str = r#"
import gzip, json, sys, tarfile
with open(sys.argv[1], "xb") as out:
    with gzip.GzipFile("", "wb", 9, out, 0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, mode, path in json.loads(sys.argv[2]):
                with open(path, "rb") as body:
                    member = tarfile.TarInfo(name)
                    member.size, member.mode = body.seek(0, 2), mode
                    body.seek(0)
                    archive.addfile(member, body)
"#;

/// `cargo xtask package archive <platform> <binary> <out-dir>` (#538): the
/// release archive of `platform`, `callgate-<version>-<target>.tar.gz`, with
/// `binary`, the three beside it and the license files, under one directory.
pub fn release_archive(root: &Path, name: &str, binary: &Path, out: &Path) -> ExitCode {
    let Some(platform) = platform_named(name) else {
        return ExitCode::from(2);
    };
    match write_release_archive(root, platform, binary, out) {
        Ok(path) => {
            println!("{}", path.display());
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("error: {why}");
            ExitCode::FAILURE
        }
    }
}

fn write_release_archive(
    root: &Path,
    platform: &NpmPlatform,
    binary: &Path,
    out: &Path,
) -> Result<PathBuf, String> {
    let file = archive_name(VERSION, platform.target);
    let top = file.trim_end_matches(".tar.gz");
    let mut members = Vec::new();
    for name in BINARIES {
        members.push(((*name).to_owned(), 0o755, binary.with_file_name(name)));
    }
    let mut license_files = required_license_files(root);
    license_files.push(THIRD_PARTY_NOTICES.to_owned());
    for name in license_files {
        let path = root.join(&name);
        members.push((name, 0o644, path));
    }
    members.sort();
    if let Some((name, _, path)) = members.iter().find(|(.., path)| !path.is_file()) {
        return Err(format!("{name} is not at {}", path.display()));
    }
    let members: Vec<Value> = members
        .iter()
        .map(|(name, mode, path)| json!([format!("{top}/{name}"), mode, path]))
        .collect();
    let failed = |error: std::io::Error| format!("cannot write {}: {error}", out.display());
    fs::create_dir_all(out).map_err(failed)?;
    let path = out.join(&file);
    let written = python()
        .args(["-I", "-c", WRITE_ARCHIVE])
        .arg(&path)
        .arg(Value::from(members).to_string())
        .status()
        .map_err(failed)?;
    if !written.success() {
        return Err(format!("cannot write {}", path.display()));
    }
    Ok(path)
}

/// Writes `platform`'s package into `out` with the license files of the
/// repository at `root` (ADR-020) and its `THIRD-PARTY-NOTICES` (#451): `binary`
/// as its `callgate`, and the `callgate-worker` and `callgate-schema-worker`
/// beside `binary` as its workers, and the `callgate-typecheck` beside it, all
/// in `bin/`.
fn write_platform_package(
    root: &Path,
    platform: &NpmPlatform,
    binary: &Path,
    out: &Path,
) -> std::io::Result<()> {
    let worker = binary.with_file_name(platform.worker);
    let schema_worker = binary.with_file_name(platform.schema_worker);
    let typecheck = binary.with_file_name(platform.typecheck);
    for (path, name, build) in [
        (&worker, platform.worker, "callgate-cli"),
        (&schema_worker, platform.schema_worker, "callgate-schema"),
        (&typecheck, platform.typecheck, "callgate-cli"),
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
    // NOTICE, each license text it names, and LICENSE once the root has
    // it (ADR-020; answer 2 on #315), and the third-party notices of the
    // binaries it holds (#451, ruling 2): all present, or there is no
    // package.
    let mut license_files = required_license_files(root);
    license_files.push(THIRD_PARTY_NOTICES.to_owned());
    for file in &license_files {
        if !root.join(file).is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{file} is not in the repository at {}", root.display()),
            ));
        }
    }
    let bin = out.join("bin");
    fs::create_dir_all(&bin)?;
    for (source, name) in [
        (binary, platform.exe),
        (worker.as_path(), platform.worker),
        (schema_worker.as_path(), platform.schema_worker),
        (typecheck.as_path(), platform.typecheck),
    ] {
        let target = bin.join(name);
        fs::copy(source, &target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        }
    }
    for file in &license_files {
        let target = out.join(file);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(root.join(file), target)?;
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
    // #315, criterion 4: every artifact holds NOTICE, and LICENSE once the
    // root has it (the architect's ruling (b) on #315).
    let held = listed(&required_license_files(root));
    let copies = license_copy_problems(root);
    for problem in &copies {
        eprintln!("  {problem}");
    }
    step(
        &format!("each published crate and the npm package hold a copy of {held}"),
        copies.is_empty(),
    );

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
    let packaged = run(package.args(["--locked", "--allow-dirty"]));
    step("cargo package (the published crates)", packaged);
    let crates = scratch.join("cargo/package");
    let crates_hold = PUBLISHED_CRATES
        .iter()
        .filter(|name| {
            !artifact_holds_license_files(
                root,
                Artifact::Crate,
                &crates.join(format!("{name}-{VERSION}.crate")),
            )
        })
        .count()
        == 0;
    step(
        &format!("the crate packages hold {held}"),
        packaged && crates_hold,
    );
    let manifest = root.join("crates/callgate-cli/Cargo.toml");
    let wheels = scratch.join("wheels");
    // The schema worker goes into the wheel through maturin's `data`
    // directory (#347): built here, staged in `wheel-data/scripts/`.
    step(
        "schema worker staged for the wheel",
        stage_schema_worker(root),
    );
    // The wheel takes THIRD-PARTY-NOTICES as a license file (#451, ruling
    // 4): staged beside pyproject.toml, never committed there.
    step(
        "THIRD-PARTY-NOTICES staged for the wheel",
        fs::copy(
            root.join(THIRD_PARTY_NOTICES),
            root.join("crates/callgate-cli").join(THIRD_PARTY_NOTICES),
        )
        .is_ok(),
    );
    let wheel_built = run(maturin(root)
        .args(["build", "--release", "--locked", "-m"])
        .arg(&manifest)
        .arg("-o")
        .arg(&wheels));
    step("maturin build (wheel)", wheel_built);
    step(
        "the wheel holds callgate, callgate-worker, callgate-schema-worker and callgate-typecheck",
        wheel_built && wheel_holds_binaries(&wheels),
    );
    step(
        &format!("the wheel holds {held}"),
        wheel_built
            && find_artifact(&wheels, ".whl")
                .is_some_and(|wheel| artifact_holds_license_files(root, Artifact::Wheel, &wheel)),
    );
    let build = || {
        run(Command::new("cargo").current_dir(root).args([
            "build",
            "--release",
            "--locked",
            "-p",
            "callgate-cli",
            "-p",
            "callgate-schema",
        ]))
    };
    for (name, ok) in npm_steps(
        root,
        &held,
        &scratch,
        host_platform(),
        build,
        npm_pack_files,
    ) {
        step(&name, ok);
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
    let Some(wheel) = find_artifact(wheels, ".whl") else {
        eprintln!("  no wheel in {}", wheels.display());
        return false;
    };
    let Some(names) = list_archive(&wheel) else {
        return false;
    };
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

/// A shipped artifact, as [`missing_license_files`] reads its file listing
/// (#315, criterion 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Artifact {
    /// A `.crate` from `cargo package`: its files under its one top
    /// directory, `<name>-<version>/`.
    Crate,
    /// A wheel: its license files in `<name>-<version>.dist-info/licenses/`
    /// (PEP 639).
    Wheel,
    /// A `.tar.gz` that is not a crate: #538's release archive, its license
    /// files under its one top directory. There is no sdist (#602).
    ReleaseArchive,
    /// An npm package, as `npm pack --dry-run --json` lists it (paths from
    /// the package's root): its license files at that root (answer 2 on
    /// #315).
    Npm,
    /// The container image's archive, an OCI layout as `docker save` writes
    /// it (#692): its license files in `usr/share/doc/callgate/`.
    Image,
}

/// Which of `LICENSE` and `NOTICE`, in that order, an artifact of `kind`
/// lacks where its format keeps license files, from its file listing
/// `names` (one path per line, as `tar tzf` or a wheel's `namelist` gives
/// it). A file of either name anywhere else in the artifact does not count
/// (#315, criterion 4: every artifact we ship holds both).
#[cfg(test)]
fn missing_license_files(kind: Artifact, names: &str) -> Vec<&'static str> {
    let missing = missing_files(kind, names, &["LICENSE".to_owned(), "NOTICE".to_owned()]);
    ["LICENSE", "NOTICE"]
        .into_iter()
        .filter(|file| missing.iter().any(|m| m == file))
        .collect()
}

/// The directory `path` holds `file` in (`""` at the artifact's root), or
/// `None` when `path` is not `file` in some directory.
fn directory_of<'a>(path: &'a str, file: &str) -> Option<&'a str> {
    match path.strip_suffix(file)? {
        "" => Some(""),
        rest => rest.strip_suffix('/'),
    }
}

/// Which of `wanted` (paths such as `NOTICE` or `licenses/MPL-2.0.txt`) an
/// artifact of `kind` lacks where its format keeps license files, from its
/// file listing `names`, in the order of `wanted`. A file of that path
/// anywhere else in the artifact does not count.
fn missing_files(kind: Artifact, names: &str, wanted: &[String]) -> Vec<String> {
    let paths = listing_paths(names);
    wanted
        .iter()
        .filter(|file| kept_copies(kind, &paths, file).is_empty())
        .cloned()
        .collect()
}

/// The paths of a file listing, one per line, without blank lines.
fn listing_paths(names: &str) -> Vec<&str> {
    names
        .lines()
        .map(str::trim_end)
        .filter(|path| !path.is_empty())
        .collect()
}

/// Where the container image keeps callgate's license files (#692).
const IMAGE_LICENSE_DIR: &str = "usr/share/doc/callgate";

/// The paths among `paths`, an artifact's listing, that are `file` where an
/// artifact of `kind` keeps license files.
fn kept_copies<'a>(kind: Artifact, paths: &[&'a str], file: &str) -> Vec<&'a str> {
    // The artifact's one top directory: `<name>-<version>/` or the like.
    let top = |dir: &str| !dir.is_empty() && !dir.contains('/');
    let keeps = |dir: &str| match kind {
        Artifact::Crate => top(dir),
        Artifact::Wheel => dir.split_once('/').is_some_and(|(info, rest)| {
            top(info) && info.ends_with(".dist-info") && rest == "licenses"
        }),
        Artifact::Npm => dir.is_empty(),
        Artifact::ReleaseArchive => top(dir),
        Artifact::Image => dir == IMAGE_LICENSE_DIR,
    };
    paths
        .iter()
        .copied()
        .filter(|path| directory_of(path, file).is_some_and(keeps))
        .collect()
}

/// The license files `check` requires in every artifact: `LICENSE` once the
/// repository root has that file (O1), `NOTICE`, and each license text the
/// root's `NOTICE` names (answer (a) on #315; ADR-020). Until the root has
/// `LICENSE` a missing one is the warning `check` prints, so the check
/// hardens in the commit that adds the file (the architect's ruling (b) on
/// #315).
fn required_license_files(root: &Path) -> Vec<String> {
    let mut required = Vec::new();
    if root.join("LICENSE").is_file() {
        required.push("LICENSE".to_owned());
    }
    required.push("NOTICE".to_owned());
    // A NOTICE that cannot be read names nothing more; the copy check
    // and every artifact still fail on it.
    let notice = fs::read_to_string(root.join("NOTICE")).unwrap_or_default();
    required.extend(notice_license_texts(&notice));
    required
}

/// The files of [`required_license_files`] that an artifact of `kind` lacks
/// where its format keeps license files, from its file listing `names`.
fn license_file_failures(root: &Path, kind: Artifact, names: &str) -> Vec<String> {
    missing_files(kind, names, &required_license_files(root))
}

/// `files` as a list in a sentence: `a`, `a and b`, `a, b and c`.
fn listed(files: &[String]) -> String {
    match files {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// Whether the artifact at `path` holds every file of
/// [`required_license_files`] where its format keeps license files; names
/// each one it lacks.
fn artifact_holds_license_files(root: &Path, kind: Artifact, path: &Path) -> bool {
    list_archive(path).is_some_and(|names| {
        listing_holds_license_files(root, kind, &path.display().to_string(), &names)
    })
}

/// Whether the artifact `what`, whose file listing is `names`, holds every
/// file of [`required_license_files`] where its format keeps license files;
/// names each one it lacks.
fn listing_holds_license_files(root: &Path, kind: Artifact, what: &str, names: &str) -> bool {
    let failures = license_file_failures(root, kind, names);
    for file in &failures {
        eprintln!("  {what} has no {file}");
    }
    failures.is_empty()
}

/// The file listing of a zip (a wheel) or a tar.gz (a `.crate`),
/// one path per line. Python reads both without another dependency here.
fn list_archive(path: &Path) -> Option<String> {
    let listing = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys, tarfile, zipfile\n\
             p = sys.argv[1]\n\
             names = zipfile.ZipFile(p).namelist() if zipfile.is_zipfile(p) else tarfile.open(p).getnames()\n\
             print(\"\\n\".join(names))",
        ])
        .arg(path)
        .output();
    let Some(listing) = listing.ok().filter(|output| output.status.success()) else {
        eprintln!("  cannot list {}", path.display());
        return None;
    };
    Some(String::from_utf8_lossy(&listing.stdout).into_owned())
}

/// The first file in `dir` whose name ends with `suffix`.
fn find_artifact(dir: &Path, suffix: &str) -> Option<PathBuf> {
    fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with(suffix))
        })
}

/// The license texts `notice` points to: each `licenses/<file>` it names,
/// once, in the order it names them. Every artifact carries each one beside
/// `NOTICE` (the architect's answer (a) on #315; ADR-020).
fn notice_license_texts(notice: &str) -> Vec<String> {
    let mut texts: Vec<String> = Vec::new();
    for (at, _) in notice.match_indices("licenses/") {
        let name: String = notice[at + "licenses/".len()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        let name = name.trim_end_matches('.');
        let text = format!("licenses/{name}");
        if !name.is_empty() && !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts
}

/// The npm part of `cargo xtask package --check` (answer 2 on #315):
/// `npm pack --dry-run` of the root package, then, on one of the 0.0.1
/// targets, of `platform`'s package written from a release build, each
/// followed by the check that its listing holds `held`. `build` makes the
/// release binaries and `pack` lists a package's directory; `check` passes
/// `cargo build --release` and [`npm_pack_files`]. Each step's name and
/// whether it passed, in order.
fn npm_steps(
    root: &Path,
    held: &str,
    scratch: &Path,
    platform: Option<&NpmPlatform>,
    build: impl FnOnce() -> bool,
    pack: impl Fn(&Path) -> Option<String>,
) -> Vec<(String, bool)> {
    let mut steps = Vec::new();
    let npm_root = pack(&root.join(NPM_ROOT));
    steps.push((
        "npm pack --dry-run (callgate)".to_owned(),
        npm_root.is_some(),
    ));
    steps.push((
        format!("the npm package callgate holds {held}"),
        npm_root.as_deref().is_some_and(|names| {
            listing_holds_license_files(root, Artifact::Npm, "callgate", names)
        }),
    ));
    let Some(platform) = platform else {
        println!("skip npm platform package: this machine is not one of the 0.0.1 targets");
        return steps;
    };
    let built = build();
    let binary = root.join("target/release").join(platform.exe);
    // Test hooks (`CALLGATE_TEST_KEYCHAIN` and the like, #32) and the taking
    // of an unmeasured prompt (#703) exist only in builds with a feature that
    // a release never has.
    let mut clean = built;
    for name in [
        platform.exe,
        platform.worker,
        platform.schema_worker,
        platform.typecheck,
    ] {
        let path = root.join("target/release").join(name);
        match fs::read(&path).map(|bytes| unshipped_features(&bytes)) {
            Ok(features) if !features.is_empty() => {
                eprintln!(
                    "  {} was built with {}, which no shipped binary has",
                    path.display(),
                    features.join(" and ")
                );
                clean = false;
            }
            Err(error) => {
                eprintln!("  cannot read {}: {error}", path.display());
                clean = false;
            }
            Ok(_) => {}
        }
    }
    steps.push((
        "release binaries have neither `test-hooks` nor `unmeasured-prompts`".to_owned(),
        clean,
    ));
    let out = scratch.join("npm").join(platform.name);
    let written = built
        && write_platform_package(root, platform, &binary, &out)
            .inspect_err(|error| eprintln!("  cannot write {}: {error}", out.display()))
            .is_ok();
    let packed = if written { pack(&out) } else { None };
    steps.push((
        format!("npm pack --dry-run ({})", platform.package()),
        packed.is_some(),
    ));
    steps.push((
        format!("the npm package {} holds {held}", platform.package()),
        packed.as_deref().is_some_and(|names| {
            listing_holds_license_files(root, Artifact::Npm, &platform.package(), names)
        }),
    ));
    steps
}

/// The files an npm package holds, one path per line, from what
/// `npm pack --dry-run --json` printed (`stdout`): each package's
/// `files[].path`. `None` when it is not that JSON.
fn npm_pack_listing(stdout: &str) -> Option<String> {
    let packages: Value = serde_json::from_str(stdout).ok()?;
    let mut listing = String::new();
    for package in packages.as_array()? {
        for file in package.get("files")?.as_array()? {
            listing.push_str(file.get("path")?.as_str()?);
            listing.push('\n');
        }
    }
    Some(listing)
}

/// What `npm pack --dry-run --json` lists of the package in `dir`, one path
/// per line; `None` (and why, on stderr) when it fails. Nothing is packed
/// or published, and npm needs no network for it.
fn npm_pack_files(dir: &Path) -> Option<String> {
    let output = Command::new(npm())
        .current_dir(dir)
        .args(["pack", "--dry-run", "--json"])
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            eprintln!(
                "  npm pack --dry-run in {} failed ({}): {}",
                dir.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            return None;
        }
        Err(error) => {
            eprintln!("  cannot run npm in {}: {error}", dir.display());
            return None;
        }
    };
    let listing = npm_pack_listing(&String::from_utf8_lossy(&output.stdout));
    if listing.is_none() {
        eprintln!(
            "  npm pack --dry-run --json in {} printed no file listing",
            dir.display()
        );
    }
    listing
}

/// Each place that must hold a copy of every file of
/// [`required_license_files`], byte for byte: each published crate's
/// directory and the root npm package's (answer 2 on #315). One line per
/// copy that is missing or differs from the root's.
fn license_copy_problems(root: &Path) -> Vec<String> {
    let places = PUBLISHED_CRATES
        .iter()
        .map(|name| format!("crates/{name}"))
        .chain([NPM_ROOT.to_owned()]);
    let mut problems = Vec::new();
    let required = required_license_files(root);
    let mut originals = Vec::new();
    for file in &required {
        match fs::read(root.join(file)) {
            Ok(original) => originals.push((file, original)),
            Err(_) => problems.push(format!("cannot read {file} at the repository root")),
        }
    }
    for place in places {
        for (file, original) in &originals {
            let copy = format!("{place}/{file}");
            match fs::read(root.join(&copy)) {
                Ok(bytes) if bytes == *original => {}
                Ok(_) => problems.push(format!(
                    "{copy} differs from {file}: copy {file} there again"
                )),
                Err(_) => problems.push(format!("{copy} is missing: copy {file} there")),
            }
        }
    }
    problems
}

// --- #451: the verifier --------------------------------------------------------------------
//
// The rulings on #451 (issuecomment-8087495327). The third-party notices and
// their generator are `notices.rs`'s.

#[cfg(test)]
use crate::notices::{crate_license_problems, notices_problems, taken_under};

/// The file of the third-party notices (#451, ruling 1): committed once, at
/// the repository root, and staged into every artifact that holds a binary.
pub const THIRD_PARTY_NOTICES: &str = "THIRD-PARTY-NOTICES";

/// The largest file `verify` reads out of an archive to compare it.
const VERIFY_READ_LIMIT: u64 = 16 * 1024 * 1024;

/// Reads an archive for `verify`: prints a JSON object with each regular
/// file's size (`sizes`) and first four bytes in hex (`heads`), and, in hex,
/// the bytes of each `THIRD-PARTY-NOTICES` in it and of an npm package's
/// `package/package.json` (`files`). A symbolic link (a tar's, or a zip
/// member whose mode says so), a hard link or a directory is skipped; a
/// zip's symbolic links are named (`links`), and so is each member of a tar
/// that is no regular file or has the name of an earlier one. A zip
/// (a wheel) or a tar.gz (the rest); Python reads both without another
/// dependency here.
const READ_ARCHIVE: &str = r#"
import json, stat, sys, tarfile, zipfile
path, limit = sys.argv[1], int(sys.argv[2])
def wanted(name):
    return name.rsplit("/", 1)[-1] == "THIRD-PARTY-NOTICES" or name == "package/package.json"
marks = [bytes.fromhex(mark) for mark in sys.argv[3:]]
def marked(body):
    return [mark.hex() for mark in marks if mark in body]
files, sizes, heads, held, links = {}, {}, {}, {}, []
if zipfile.is_zipfile(path):
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            if stat.S_ISLNK(info.external_attr >> 16):
                links.append(info.filename)
                continue
            sizes[info.filename] = info.file_size
            with archive.open(info) as member:
                body = member.read()
            heads[info.filename], held[info.filename] = body[:4].hex(), marked(body)
            if wanted(info.filename):
                if info.file_size > limit:
                    sys.exit(info.filename + " is too large to compare")
                files[info.filename] = archive.read(info).hex()
else:
    with tarfile.open(path) as archive:
        for member in archive.getmembers():
            if not member.isreg() or member.name in sizes:
                links.append(member.name)
            if not member.isfile():
                continue
            sizes[member.name] = member.size
            body = archive.extractfile(member).read()
            heads[member.name], held[member.name] = body[:4].hex(), marked(body)
            if wanted(member.name):
                if member.size > limit:
                    sys.exit(member.name + " is too large to compare")
                files[member.name] = archive.extractfile(member).read().hex()
json.dump({"files": files, "sizes": sizes, "heads": heads, "marks": held, "links": links}, sys.stdout)
"#;

/// Reads the container image's archive: `argv[1]` is an OCI layout in a tar
/// that holds one image, beside the build attestations Buildx adds. Applies
/// the image's layers in order, whiteouts and all, and prints the regular
/// files they leave as [`READ_ARCHIVE`] prints an archive's. Every blob it
/// reads is what its digest says. Anything else, a format it does not know
/// among them, ends it with a reason: it never answers for an image it did
/// not read whole (#692).
const READ_IMAGE: &str = r#"
import hashlib, io, json, sys, tarfile
path, limit = sys.argv[1], int(sys.argv[2])
marks = [bytes.fromhex(mark) for mark in sys.argv[3:]]
archive = tarfile.open(path, "r:")
def member(name):
    try:
        held = archive.extractfile(name)
    except KeyError:
        held = None
    if held is None:
        sys.exit("it has no " + name)
    return held.read()
def blob(entry):
    algorithm, _, digest = entry["digest"].partition(":")
    if algorithm != "sha256":
        sys.exit("a digest that is not sha256: " + entry["digest"])
    body = member("blobs/sha256/" + digest)
    if hashlib.sha256(body).hexdigest() != digest:
        sys.exit("a blob is not what its digest says: " + entry["digest"])
    return body
def images(listed):
    for entry in listed["manifests"]:
        if entry.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        body = json.loads(blob(entry))
        if "manifests" in body:
            yield from images(body)
        else:
            yield body
member("oci-layout")
found = list(images(json.loads(member("index.json"))))
if len(found) != 1:
    sys.exit("it holds %d images, not one" % len(found))
config = json.loads(blob(found[0]["config"]))
tree = {}
def drop(name, itself=True):
    # The image's root, an empty name, holds everything.
    for held in [held for held in tree if not name or held.startswith(name + "/") or itself and held == name]:
        del tree[held]
def placed(folder, full):
    while folder:
        if tree.get(folder, "folder") != "folder":
            sys.exit("a layer's member lies under a file or a link: " + full)
        folder = folder.rpartition("/")[0]
for entry in found[0]["layers"]:
    with tarfile.open(fileobj=io.BytesIO(blob(entry)), mode="r:*") as layer:
        members = []
        listed = layer.getmembers()
        # A damaged header after the first ends that listing without a word:
        # what follows the last member must be the end of the archive.
        layer.fileobj.seek(layer.offset)
        if layer.fileobj.read(1024) != bytes(1024):
            sys.exit("a layer is damaged or cut short: " + entry["digest"])
        for info in listed:
            parts = [part for part in info.name.split("/") if part not in ("", ".")]
            if ".." in parts:
                sys.exit("a layer's member leaves the image: " + info.name)
            if parts:
                members.append(("/".join(parts[:-1]), parts[-1], info))
        # A layer's whiteouts are of the layers below it, never of its own.
        for folder, name, info in members:
            if name.startswith(".wh."):
                placed(folder, (folder + "/" if folder else "") + name)
            if name == ".wh..wh..opq":
                drop(folder, itself=False)
            elif name.startswith(".wh."):
                drop((folder + "/" if folder else "") + name[4:])
        for folder, name, info in members:
            if name.startswith(".wh."):
                continue
            full = (folder + "/" if folder else "") + name
            placed(folder, full)
            if info.isdir():
                tree[full] = "folder"
                continue
            drop(full)
            if not info.isfile():
                tree[full] = "other"
                continue
            body = layer.extractfile(info)
            wanted = name == "THIRD-PARTY-NOTICES"
            if wanted and info.size > limit:
                sys.exit(full + " is too large to compare")
            whole = body.read()
            tree[full] = (
                info.size, whole[:4].hex(), whole.hex() if wanted else None,
                [mark.hex() for mark in marks if mark in whole],
            )
held = {name: file for name, file in tree.items() if isinstance(file, tuple)}
json.dump({
    "platform": "%s/%s" % (config.get("os"), config.get("architecture")),
    "files": {name: file[2] for name, file in held.items() if file[2] is not None},
    "sizes": {name: file[0] for name, file in held.items()},
    "heads": {name: file[1] for name, file in held.items()},
    "marks": {name: file[3] for name, file in held.items()},
}, sys.stdout)
"#;

/// What `verify` reads of an archive: each regular file's size and first
/// four bytes, and the files [`READ_ARCHIVE`] takes out of it, by their path
/// in the archive. A symbolic link, a hard link or a directory is not read:
/// a wanted file is held only as a regular file (8107898561 on #547).
struct ArchiveContents {
    files: std::collections::BTreeMap<String, Vec<u8>>,
    sizes: std::collections::BTreeMap<String, u64>,
    heads: std::collections::BTreeMap<String, Vec<u8>>,
    /// Which of [`BUILD_MARKS`] each file holds.
    marks: std::collections::BTreeMap<String, Vec<Vec<u8>>>,
    /// The symbolic links of a zip, and what a tar holds beside regular files
    /// of different names; a wheel's and a release archive's are looked at.
    links: Vec<String>,
    /// `<os>/<architecture>`, of a container image only.
    platform: Option<String>,
}

/// `bytes` as text, two hex digits each.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `text` as bytes, two hex digits each.
fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// The Python that reads archives for `package verify`: `python3`, or
/// `python` where there is no `python3` (the Windows release runner).
fn python() -> Command {
    static NAME: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    let name = NAME.get_or_init(|| {
        let runs = |name: &str| {
            Command::new(name)
                .args([
                    "-I",
                    "-c",
                    "import sys; sys.exit(sys.version_info < (3, 9))",
                ])
                .output()
                .is_ok_and(|output| output.status.success())
        };
        if runs("python3") || !runs("python") {
            "python3"
        } else {
            "python"
        }
    });
    Command::new(name)
}

/// The archive at `path`, read by `reader` ([`READ_ARCHIVE`] or
/// [`READ_IMAGE`]), or the last thing the reader said when it cannot be read.
fn read_archive(reader: &str, path: &Path) -> Result<ArchiveContents, String> {
    let output = python()
        .args(["-I", "-c", reader])
        .arg(path)
        .arg(VERIFY_READ_LIMIT.to_string())
        .args(BUILD_MARKS.map(|(mark, _)| to_hex(mark)))
        .output()
        .map_err(|error| format!("python: {error}"))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(said.lines().last().unwrap_or("no reason given").to_owned());
    }
    contents(&output.stdout).ok_or_else(|| "its reader's answer is not whole".to_owned())
}

/// What a reader printed, as [`ArchiveContents`].
fn contents(printed: &[u8]) -> Option<ArchiveContents> {
    let read: Value = serde_json::from_slice(printed).ok()?;
    let mut files = std::collections::BTreeMap::new();
    for (name, hex) in read["files"].as_object()? {
        files.insert(name.clone(), from_hex(hex.as_str()?)?);
    }
    let mut sizes = std::collections::BTreeMap::new();
    for (name, size) in read["sizes"].as_object()? {
        sizes.insert(name.clone(), size.as_u64()?);
    }
    let mut heads = std::collections::BTreeMap::new();
    for (name, hex) in read["heads"].as_object()? {
        heads.insert(name.clone(), from_hex(hex.as_str()?)?);
    }
    let mut marks = std::collections::BTreeMap::new();
    for (name, held) in read["marks"].as_object()? {
        let held: Option<Vec<_>> = held
            .as_array()?
            .iter()
            .map(|mark| from_hex(mark.as_str()?))
            .collect();
        marks.insert(name.clone(), held?);
    }
    let links = match &read["links"] {
        Value::Null => Vec::new(),
        named => named
            .as_array()?
            .iter()
            .map(|name| name.as_str().map(str::to_owned))
            .collect::<Option<_>>()?,
    };
    Some(ArchiveContents {
        files,
        sizes,
        heads,
        marks,
        links,
        platform: read["platform"].as_str().map(str::to_owned),
    })
}

/// Whether `head`, a file's first bytes, starts an executable: ELF,
/// Mach-O (either byte order, 32 or 64 bits, or universal) or PE.
fn is_executable(head: &[u8]) -> bool {
    const MAGIC: [&[u8]; 7] = [
        b"\x7fELF",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"MZ",
    ];
    MAGIC.iter().any(|magic| head.starts_with(magic))
}

/// Where an artifact of `kind` keeps its license files, for a failure.
fn where_kept(kind: Artifact) -> &'static str {
    match kind {
        Artifact::Crate => "under its top directory",
        Artifact::Wheel => "in its .dist-info/licenses/",
        Artifact::ReleaseArchive => "under its top directory",
        Artifact::Npm => "at the package's root (package/)",
        Artifact::Image => "in its usr/share/doc/callgate/",
    }
}

/// The binaries a wheel holds under `<name>-<version>.data/scripts/`.
const WHEEL_BINARIES: [&str; 4] = [
    "callgate",
    "callgate-worker",
    "callgate-schema-worker",
    "callgate-typecheck",
];

/// Whether a wheel whose file is called `file` may hold `member`: the
/// architect's ruling on the SBOM (#575). The four binaries, the metadata of
/// PEP 427, and the license files and notices are all of it. `licenses` is
/// what [`required_license_files`] names. A file maturin writes on its own,
/// such as an SBOM of one crate, is not among them.
fn wheel_may_hold(file: &str, member: &str, licenses: &[String]) -> bool {
    let mut parts = file.split('-');
    let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
        return false;
    };
    if let Some(script) = member.strip_prefix(&format!("{name}-{version}.data/scripts/")) {
        return WHEEL_BINARIES.contains(&script.strip_suffix(".exe").unwrap_or(script));
    }
    let Some(info) = member.strip_prefix(&format!("{name}-{version}.dist-info/")) else {
        return false;
    };
    match info.strip_prefix("licenses/") {
        Some(text) => text == THIRD_PARTY_NOTICES || licenses.iter().any(|file| file == text),
        None => ["METADATA", "WHEEL", "RECORD"].contains(&info),
    }
}

/// #451, criterion 1: what the artifact at `path` lacks, for
/// `cargo xtask package verify`, with the predicate `check` uses
/// ([`missing_files`] by the artifact's kind): each file of
/// [`required_license_files`] where its kind keeps license files, none of
/// them empty, and in an artifact that holds a binary a
/// `THIRD-PARTY-NOTICES` there. Any copy of `THIRD-PARTY-NOTICES`, wherever
/// it is and whatever the kind, is byte-equal to the root's. The kind comes
/// from the file name: `.crate`, `.whl`, `.tar.gz` (a release archive), `.tgz`
/// (an npm package) and `.oci.tar` (the container image, #692, read as its
/// layers leave it). An artifact holds a binary when it is a wheel, an image, an npm
/// package whose `package.json` names an `os` or a `cpu`, or one with a
/// member whose first bytes are an executable's ([`is_executable`]): the
/// reviewer's read of 2be87cad, finding 2, and the architect's ruling
/// 8107511683 on #547. Each failure names the artifact and the file. An artifact it
/// cannot read, or one it does not know, is one failure naming it; a bare
/// executable is one failure saying it is not a publishable artifact.
/// Empty when nothing is missing.
fn verify_failures(root: &Path, path: &Path) -> Vec<String> {
    use std::io::Read;
    let shown = path.display().to_string();
    let mut head = Vec::new();
    if let Err(error) = fs::File::open(path).and_then(|file| file.take(4).read_to_end(&mut head)) {
        return vec![format!("{shown}: cannot read it: {error}")];
    }
    if is_executable(&head) {
        return vec![format!(
            "{shown} is a bare executable, not a publishable artifact: a binary is published \
             only inside an archive that holds the license files (#451, ruling 5)"
        )];
    }
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let kind = if name.ends_with(".crate") {
        Artifact::Crate
    } else if name.ends_with(".whl") {
        Artifact::Wheel
    } else if name.ends_with(".tgz") {
        Artifact::Npm
    } else if name.ends_with(".tar.gz") {
        Artifact::ReleaseArchive
    } else if name.ends_with(".oci.tar") {
        Artifact::Image
    } else {
        return vec![format!(
            "{shown}: not an artifact `package verify` knows: a .crate, a wheel (.whl), \
             a release archive (.tar.gz), an npm package (.tgz) or a container image \
             (.oci.tar)"
        )];
    };
    let (reader, form) = if kind == Artifact::Image {
        (READ_IMAGE, "an image")
    } else {
        (READ_ARCHIVE, "a zip or a tar.gz")
    };
    let contents = match read_archive(reader, path) {
        Ok(contents) => contents,
        Err(error) => return vec![format!("{shown}: cannot read it as {form}: {error}")],
    };
    // `callgate-linux-<architecture>.oci.tar`: the release gives each
    // platform its image by that name.
    if kind == Artifact::Image {
        let platform = contents.platform.as_deref().unwrap_or("no platform");
        let named = platform.replace('/', "-");
        if !name.ends_with(&format!("-{named}.oci.tar")) {
            return vec![format!(
                "{shown} is an image for {platform}, and its name does not say -{named}.oci.tar"
            )];
        }
    }
    // An npm tarball holds the package under `package/`.
    let prefix = if kind == Artifact::Npm {
        "package/"
    } else {
        ""
    };
    // A wanted file is held only as a regular file: a link, a hard link or a
    // directory of its name is not a copy (8107898561 on #547).
    let names: Vec<&str> = contents
        .sizes
        .keys()
        .filter_map(|name| name.strip_prefix(prefix))
        .filter(|name| !name.is_empty())
        .collect();
    // A release archive (#538) says its target in its name.
    let release = NPM_PLATFORMS
        .iter()
        .any(|platform| archive_name(VERSION, platform.target) == name);
    let binary = match kind {
        _ if release => true,
        // An image is callgate's binaries and what they need.
        Artifact::Wheel | Artifact::Image => true,
        Artifact::Crate | Artifact::ReleaseArchive => false,
        Artifact::Npm => {
            let manifest = contents
                .files
                .get("package/package.json")
                .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
            let Some(manifest) = manifest.filter(Value::is_object) else {
                return vec![format!(
                    "{shown} has no package/package.json that can be read"
                )];
            };
            manifest.get("os").is_some() || manifest.get("cpu").is_some()
        }
    } || contents.heads.values().any(|head| is_executable(head));
    let mut wanted = required_license_files(root);
    if binary {
        wanted.push(THIRD_PARTY_NOTICES.to_owned());
    }
    let mut failures = Vec::new();
    // A binary built for our tests or our rounds is not one to publish
    // (CRD-001; DX-004, #703). Only an executable: a crate's source and the
    // documents may name either feature.
    for (member, held) in &contents.marks {
        let head = contents.heads.get(member);
        if !head.is_some_and(|head| is_executable(head)) {
            continue;
        }
        for (mark, feature) in BUILD_MARKS {
            if held.iter().any(|found| found == mark) {
                failures.push(format!(
                    "{shown}: its {member} was built with the feature `{feature}`, which no \
                     shipped binary has"
                ));
            }
        }
    }
    if kind == Artifact::Wheel {
        for link in &contents.links {
            failures.push(format!(
                "{shown} holds {link}, a symbolic link, and a wheel of ours holds none"
            ));
        }
        for member in contents.sizes.keys() {
            if !wheel_may_hold(&name, member, &wanted) {
                failures.push(format!(
                    "{shown} holds {member}, which no wheel of ours does: only the four \
                     binaries, METADATA, WHEEL and RECORD, and the license files"
                ));
            }
        }
    }
    // It holds the four binaries, the license files, and nothing else.
    if release {
        let top = name.trim_end_matches(".tar.gz");
        let licenses = wanted.iter().map(String::as_str);
        let ours: std::collections::BTreeSet<String> = BINARIES
            .iter()
            .copied()
            .chain(licenses)
            .map(|file| format!("{top}/{file}"))
            .collect();
        for member in &contents.links {
            failures.push(format!(
                "{shown} holds {member} as a link, a directory or a second file of that name"
            ));
        }
        for member in contents.sizes.keys().filter(|name| !ours.contains(*name)) {
            failures.push(format!(
                "{shown} holds {member}, which no release archive does"
            ));
        }
        for file in BINARIES {
            if !contents.sizes.contains_key(&format!("{top}/{file}")) {
                failures.push(format!("{shown} has no {file}"));
            }
        }
    }
    for file in &wanted {
        let copies = kept_copies(kind, &names, file);
        if copies.is_empty() {
            failures.push(format!("{shown} has no {file} {}", where_kept(kind)));
        }
        // A license file of zero bytes is not one (8107511683 on #547). An
        // empty THIRD-PARTY-NOTICES differs from the root's, below.
        for copy in copies.into_iter().filter(|_| file != THIRD_PARTY_NOTICES) {
            let member = format!("{prefix}{copy}");
            if contents.sizes.get(&member) == Some(&0) {
                failures.push(format!(
                    "{shown}: its {member} is empty: a license file holds a text"
                ));
            }
        }
    }
    // Every copy of THIRD-PARTY-NOTICES, wherever it is, is the root's.
    let copies: Vec<&String> = contents
        .files
        .keys()
        .filter(|member| member.rsplit('/').next() == Some(THIRD_PARTY_NOTICES))
        .collect();
    if !copies.is_empty() {
        match fs::read(root.join(THIRD_PARTY_NOTICES)) {
            Err(error) => failures.push(format!(
                "{shown}: cannot read the repository's {THIRD_PARTY_NOTICES} to compare its \
                 copy with: {error}"
            )),
            Ok(original) => {
                for member in copies {
                    if contents.files.get(member) != Some(&original) {
                        failures.push(format!(
                            "{shown}: its {member} differs from the repository's \
                             {THIRD_PARTY_NOTICES}: stage the root's file again"
                        ));
                    }
                }
            }
        }
    }
    failures
}

/// `cargo xtask package verify <artifact>…` (#451, criterion 1): each
/// artifact holds its license files where its kind keeps them, and one that
/// holds a binary a copy of `THIRD-PARTY-NOTICES` equal to the root's. Prints
/// each failure; fails when there is any.
pub fn verify(root: &Path, artifacts: &[&str]) -> ExitCode {
    let mut failed = false;
    for artifact in artifacts {
        let failures = verify_failures(root, Path::new(artifact));
        if failures.is_empty() {
            println!("ok   {artifact}");
        } else {
            failed = true;
            println!("FAIL {artifact}");
            for failure in failures {
                eprintln!("  {failure}");
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// What a binary holds only when it was built with a feature that no
/// shipped binary has, and that feature: the prefix of every test hook's
/// variable name (#32), and the first words of what a build for prompt
/// rounds says (DX-004; `UNMEASURED` in `crates/callgate/src/prompts.rs`).
const BUILD_MARKS: [(&[u8], &str); 2] = [
    (b"CALLGATE_TEST_", "test-hooks"),
    (b"this is a build for prompt rounds", "unmeasured-prompts"),
];

/// The features of [`BUILD_MARKS`] a binary was built with.
fn unshipped_features(binary: &[u8]) -> Vec<&'static str> {
    BUILD_MARKS
        .iter()
        .filter(|(mark, _)| binary.windows(mark.len()).any(|window| window == *mark))
        .map(|(_, feature)| *feature)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crd_001_a_binary_with_a_test_hook_is_caught() {
        assert_eq!(
            unshipped_features(b"\0\x7fELF..CALLGATE_TEST_KEYCHAIN\0mock"),
            ["test-hooks"]
        );
        assert!(unshipped_features(b"\0\x7fELF..CALLGATE_SECRET_GITHUB\0CALLGATE_TES").is_empty());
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
            .remove("@shahriar-labs/callgate-linux-arm64");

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
        let both = "callgate-0.0.1.dist-info/METADATA\ncallgate-0.0.1.data/scripts/callgate\ncallgate-0.0.1.data/scripts/callgate-worker\ncallgate-0.0.1.data/scripts/callgate-schema-worker\ncallgate-0.0.1.data/scripts/callgate-typecheck\n";
        assert!(BINARIES.iter().all(|b| scripts_hold(both, b)));
        let windows = "callgate-0.0.1.data/scripts/callgate.exe\ncallgate-0.0.1.data/scripts/callgate-worker.exe\ncallgate-0.0.1.data/scripts/callgate-schema-worker.exe\ncallgate-0.0.1.data/scripts/callgate-typecheck.exe\n";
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
            assert_eq!(
                platform.typecheck,
                platform.exe.replace("callgate", "callgate-typecheck")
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
        // The repository's own license files go into the package (ADR-020).
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        // Without both workers and the type checker beside it, there is no
        // package (#347; the rulings on #228).
        assert!(write_platform_package(&root, platform, &binary, &dir.join("none")).is_err());
        fs::write(dir.join(platform.worker), b"worker").expect("write");
        assert!(write_platform_package(&root, platform, &binary, &dir.join("none")).is_err());
        fs::write(dir.join(platform.schema_worker), b"schema worker").expect("write");
        assert!(write_platform_package(&root, platform, &binary, &dir.join("none")).is_err());
        fs::write(dir.join(platform.typecheck), b"typecheck").expect("write");

        write_platform_package(&root, platform, &binary, &dir.join("out"))
            .expect("write the package");
        let worker = fs::read(dir.join("out/bin").join(platform.worker)).expect("the worker");
        assert_eq!(worker, b"worker");
        let schema_worker =
            fs::read(dir.join("out/bin").join(platform.schema_worker)).expect("the schema worker");
        assert_eq!(schema_worker, b"schema worker");
        let typecheck =
            fs::read(dir.join("out/bin").join(platform.typecheck)).expect("the type checker");
        assert_eq!(typecheck, b"typecheck");

        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("out/package.json")).expect("read package.json"),
        )
        .expect("valid JSON");
        let copied = fs::read(dir.join("out/bin").join(platform.exe)).expect("read the binary");
        fs::remove_dir_all(&dir).expect("clean up");
        assert_eq!(manifest, platform.manifest());
        assert_eq!(copied, b"binary");
    }

    // --- #315, criterion 3: NOTICE stays true ----------------------------------------------

    /// The crates whose license asks for an entry in `NOTICE` (O21; #228,
    /// issuecomment-8006799977): `monty` embeds CPython standard modules
    /// (`MIT AND Python-2.0.1`), and `colored` is MPL-2.0 (the checker,
    /// #251). Each that `Cargo.lock` has must be named there at its locked
    /// version.
    const NOTICED: [&str; 2] = ["monty", "colored"];

    /// What makes `notice` untrue against `lock` (#315, criterion 3): a
    /// crate it names at a version `lock` does not have, or a [`NOTICED`]
    /// crate it names that `lock` does not have at all; and a [`NOTICED`]
    /// crate `lock` has that it does not name at its locked version.
    fn notice_problems(notice: &str, lock: &str) -> Vec<String> {
        use std::collections::{BTreeMap, BTreeSet};
        use toml::de::{DeTable, DeValue};
        let lock = DeTable::parse(lock).expect("Cargo.lock parses");
        let Some(DeValue::Array(packages)) = lock.get_ref().get("package").map(|v| v.get_ref())
        else {
            panic!("Cargo.lock has no packages");
        };
        let mut locked: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for package in packages {
            let DeValue::Table(package) = package.get_ref() else {
                panic!("a package that is not a table");
            };
            let field = |key: &str| match package.get(key).map(|v| v.get_ref()) {
                Some(DeValue::String(value)) => value.to_string(),
                _ => panic!("a package with no {key}"),
            };
            locked
                .entry(field("name"))
                .or_default()
                .insert(field("version"));
        }
        let names: BTreeSet<&str> = locked.keys().map(String::as_str).chain(NOTICED).collect();
        let mut problems = Vec::new();
        let mut named = BTreeSet::new();
        for (name, version) in mentions(notice, &names) {
            match locked.get(&name) {
                None => problems.push(format!(
                    "NOTICE names {name} {version}, which Cargo.lock does not have"
                )),
                Some(versions) if !versions.contains(&version) => problems.push(format!(
                    "NOTICE names {name} {version}; Cargo.lock has {}",
                    versions.iter().cloned().collect::<Vec<_>>().join(", ")
                )),
                Some(_) => {
                    named.insert(name);
                }
            }
        }
        for name in NOTICED {
            if locked.contains_key(name) && !named.contains(name) {
                problems.push(format!(
                    "NOTICE does not name {name} at its locked version ({})",
                    locked[name].iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
        }
        problems
    }

    /// Each crate of `names` that `text` names with a version: as
    /// `<crate> <version>`, `<crate> crate <version>`, `<crate> v<version>`,
    /// `<crate>@<version>`, or `<crate>/<version>` as in a crates.io link. A version is
    /// `major.minor.patch`, with any pre-release or build part.
    fn mentions(text: &str, names: &std::collections::BTreeSet<&str>) -> Vec<(String, String)> {
        // Words: runs of what a crate name or a version can hold. A name
        // such as `monty-types` stays one word, so it never reads as `monty`.
        let words: Vec<&str> = text
            .split(|c: char| !(c.is_ascii_alphanumeric() || "-_.+@".contains(c)))
            .map(|word| word.trim_end_matches('.'))
            .filter(|word| !word.is_empty())
            .collect();
        let version = |word: &str| {
            let word = word.strip_prefix('v').unwrap_or(word);
            let core = word.split(['-', '+']).next().unwrap_or_default();
            let parts: Vec<&str> = core.split('.').collect();
            (parts.len() == 3
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())))
            .then(|| word.to_owned())
        };
        let mut found = Vec::new();
        for (at, word) in words.iter().enumerate() {
            if let Some((name, after)) = word.split_once('@') {
                if names.contains(name)
                    && let Some(after) = version(after)
                {
                    found.push((name.to_owned(), after));
                }
            } else if names.contains(word) {
                // `<crate> <version>`, or `<crate> crate <version>`.
                let next = match words.get(at + 1) {
                    Some(&"crate") => words.get(at + 2),
                    next => next,
                };
                if let Some(next) = next.and_then(|next| version(next)) {
                    found.push(((*word).to_owned(), next));
                }
            }
        }
        found
    }

    /// #315, criterion 3: `NOTICE` at the repository root is true of
    /// `Cargo.lock`. Every crate and version it names is locked at that
    /// version, and each [`NOTICED`] crate the lock has is named at its
    /// locked version, so an upgrade that leaves `NOTICE` stale fails.
    #[test]
    fn exe_005_notice_names_each_crate_at_its_locked_version() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let notice = fs::read_to_string(root.join("NOTICE"))
            .expect("a NOTICE file at the repository root (#315, criterion 2)");
        let lock = fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
        assert_eq!(notice_problems(&notice, &lock), Vec::<String>::new());
    }

    /// The check of criterion 3 itself: a stale version, a crate the lock
    /// does not have, and a [`NOTICED`] crate left out are each caught, in
    /// each form a version may be written in.
    #[test]
    fn exe_005_a_stale_or_missing_notice_entry_is_caught() {
        let lock = |colored: bool| {
            let mut lock = String::from(
                "version = 4\n\n[[package]]\nname = \"monty\"\nversion = \"1.7.0\"\n\n\
                 [[package]]\nname = \"monty-types\"\nversion = \"1.7.0\"\n",
            );
            if colored {
                lock.push_str("\n[[package]]\nname = \"colored\"\nversion = \"3.1.1\"\n");
            }
            lock
        };
        let both = lock(true);
        let true_notice = "callgate\nCopyright 2026 Shahriar Labs\n\n\
                           The CPython standard modules that monty 1.7.0 embeds: ...\n\n\
                           colored 3.1.1 (MPL-2.0), source at \
                           https://crates.io/crates/colored/3.1.1\n";
        assert_eq!(notice_problems(true_notice, &both), Vec::<String>::new());
        for form in [
            "monty v1.7.0",
            "(monty 1.7.0),",
            "monty@1.7.0",
            "embedded by monty 1.7.0.",
            "in the `monty` crate 1.7.0",
            "https://crates.io/crates/monty/1.7.0",
        ] {
            let notice = format!("{form}\ncolored 3.1.1\n");
            assert_eq!(
                notice_problems(&notice, &both),
                Vec::<String>::new(),
                "{form}"
            );
        }
        // Stale: monty upgraded, NOTICE not.
        let stale = notice_problems("the `monty` crate 1.6.0\ncolored 3.1.1\n", &both);
        assert!(stale.iter().any(|p| p.contains("monty 1.6.0")), "{stale:?}");
        assert!(
            stale.iter().any(|p| p.contains("does not name monty")),
            "{stale:?}"
        );
        // Another crate's stale version is its own, not monty's.
        let other = notice_problems("monty 1.7.0, monty-types 1.6.0\ncolored 3.1.1\n", &both);
        assert_eq!(other.len(), 1, "{other:?}");
        assert!(other[0].contains("monty-types 1.6.0"), "{other:?}");
        // A NOTICED crate the lock has, left out.
        let left_out = notice_problems("monty 1.7.0\n", &both);
        assert_eq!(left_out.len(), 1, "{left_out:?}");
        assert!(
            left_out[0].contains("does not name colored"),
            "{left_out:?}"
        );
        // Named, but not shipped: colored before the checker (#251) locks it.
        let unshipped = notice_problems("monty 1.7.0\ncolored 3.1.1\n", &lock(false));
        assert_eq!(unshipped.len(), 1, "{unshipped:?}");
        assert!(
            unshipped[0].contains("colored 3.1.1, which Cargo.lock does not have"),
            "{unshipped:?}"
        );
        assert_eq!(
            notice_problems("monty 1.7.0\n", &lock(false)),
            Vec::<String>::new()
        );
    }

    // --- #315, criterion 4: every artifact holds LICENSE and NOTICE ----------------------

    /// #315, criterion 4: a crate package and the wheel each
    /// hold `LICENSE` and `NOTICE` where their format keeps license files,
    /// and one that lacks either is caught, naming what it lacks.
    #[test]
    fn exe_005_an_artifact_without_license_or_notice_is_caught() {
        let cases = [
            (
                Artifact::Crate,
                "callgate-mcp-0.0.1/Cargo.toml\ncallgate-mcp-0.0.1/Cargo.toml.orig\n\
                 callgate-mcp-0.0.1/src/lib.rs\ncallgate-mcp-0.0.1/README.md\n",
                "callgate-mcp-0.0.1/",
            ),
            (
                Artifact::Wheel,
                "callgate-0.0.1.dist-info/METADATA\ncallgate-0.0.1.dist-info/RECORD\n\
                 callgate-0.0.1.data/scripts/callgate\n",
                "callgate-0.0.1.dist-info/licenses/",
            ),
        ];
        for (kind, base, at) in cases {
            let both = format!("{base}{at}LICENSE\n{at}NOTICE\n");
            assert_eq!(
                missing_license_files(kind, &both),
                Vec::<&str>::new(),
                "{kind:?}: {both}"
            );
            let no_notice = format!("{base}{at}LICENSE\n");
            assert_eq!(
                missing_license_files(kind, &no_notice),
                ["NOTICE"],
                "{kind:?}"
            );
            let no_license = format!("{base}{at}NOTICE\n");
            assert_eq!(
                missing_license_files(kind, &no_license),
                ["LICENSE"],
                "{kind:?}"
            );
            assert_eq!(
                missing_license_files(kind, base),
                ["LICENSE", "NOTICE"],
                "{kind:?}"
            );
        }
    }

    /// A file named `LICENSE` or `NOTICE` elsewhere in an artifact is not
    /// its license file: under a crate's `src/`, in a wheel's package or
    /// straight in its `.dist-info/`.
    #[test]
    fn exe_005_a_license_file_elsewhere_in_the_artifact_does_not_count() {
        assert_eq!(
            missing_license_files(
                Artifact::Crate,
                "callgate-0.0.1/LICENSE\ncallgate-0.0.1/src/NOTICE\n"
            ),
            ["NOTICE"]
        );
        assert_eq!(
            missing_license_files(
                Artifact::Crate,
                "LICENSE\nNOTICE\ncallgate-0.0.1/Cargo.toml\n"
            ),
            ["LICENSE", "NOTICE"],
            "outside the crate's directory"
        );
        assert_eq!(
            missing_license_files(
                Artifact::Wheel,
                "callgate-0.0.1.dist-info/licenses/LICENSE\ncallgate/NOTICE\n"
            ),
            ["NOTICE"]
        );
        assert_eq!(
            missing_license_files(
                Artifact::Wheel,
                "callgate-0.0.1.dist-info/LICENSE\ncallgate-0.0.1.dist-info/licenses/NOTICE\n"
            ),
            ["LICENSE"],
            "a wheel's license files are in .dist-info/licenses/ (PEP 639)"
        );
    }

    // --- #315, criterion 4: what `check` fails on, by the root's LICENSE ---------------------

    /// Where each kind of artifact keeps its license files, for the tests below.
    const KEPT_AT: [(Artifact, &str, &str); 3] = [
        (
            Artifact::Crate,
            "callgate-mcp-0.0.1/Cargo.toml\n",
            "callgate-mcp-0.0.1/",
        ),
        (
            Artifact::Wheel,
            "callgate-0.0.1.dist-info/METADATA\n",
            "callgate-0.0.1.dist-info/licenses/",
        ),
        (Artifact::Npm, "package.json\nbin/callgate.js\n", ""),
    ];

    /// A listing of `base` and, where the kind keeps them, `files`.
    fn listing(base: &str, at: &str, files: &[&str]) -> String {
        files.iter().fold(base.to_owned(), |listing, file| {
            format!("{listing}{at}{file}\n")
        })
    }

    /// #315, criterion 4, ruling (b): while the repository root has no
    /// `LICENSE` (O1), `check` fails on an artifact that lacks `NOTICE`, and
    /// one that lacks only `LICENSE` passes (`check` warns about it).
    #[test]
    fn exe_005_without_a_root_license_check_fails_on_notice_only() {
        let root = tempfile::tempdir().expect("a temporary root");
        fs::write(root.path().join("NOTICE"), "callgate\n").expect("NOTICE");
        assert_eq!(required_license_files(root.path()), ["NOTICE"]);
        for (kind, base, at) in KEPT_AT {
            let failures = |files: &[&str]| {
                license_file_failures(root.path(), kind, &listing(base, at, files))
            };
            assert_eq!(failures(&[]), ["NOTICE"], "{kind:?}, neither file");
            assert_eq!(failures(&["LICENSE"]), ["NOTICE"], "{kind:?}, no NOTICE");
            assert_eq!(
                failures(&["NOTICE"]),
                Vec::<&str>::new(),
                "{kind:?}: no LICENSE is a warning while the root has none"
            );
        }
    }

    /// #315, criterion 4, ruling (b): once the root has `LICENSE`, `check`
    /// fails on an artifact that lacks either file, with no flag to set.
    #[test]
    fn exe_005_with_a_root_license_check_fails_on_either() {
        let root = tempfile::tempdir().expect("a temporary root");
        fs::write(root.path().join("NOTICE"), "callgate\n").expect("NOTICE");
        fs::write(root.path().join("LICENSE"), "Apache License\n").expect("LICENSE");
        assert_eq!(required_license_files(root.path()), ["LICENSE", "NOTICE"]);
        for (kind, base, at) in KEPT_AT {
            let failures = |files: &[&str]| {
                license_file_failures(root.path(), kind, &listing(base, at, files))
            };
            assert_eq!(
                failures(&[]),
                ["LICENSE", "NOTICE"],
                "{kind:?}, neither file"
            );
            assert_eq!(failures(&["NOTICE"]), ["LICENSE"], "{kind:?}, no LICENSE");
            assert_eq!(failures(&["LICENSE"]), ["NOTICE"], "{kind:?}, no NOTICE");
            assert_eq!(
                failures(&["LICENSE", "NOTICE"]),
                Vec::<&str>::new(),
                "{kind:?}, both"
            );
        }
    }

    /// #315, criterion 4: every published crate holds the root's `NOTICE`
    /// (and `LICENSE`, once the root has it), so its `.crate` does.
    #[test]
    fn exe_005_each_published_crate_holds_the_root_license_files() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        assert_eq!(license_copy_problems(&root), Vec::<String>::new());
    }

    /// The copy check itself, on a temporary root: a missing copy and a
    /// stale one are each caught, and copies of `LICENSE` are asked for once
    /// the root has it.
    #[test]
    fn exe_005_a_missing_or_stale_crate_copy_is_caught() {
        let root = tempfile::tempdir().expect("a temporary root");
        let at = |path: &str| root.path().join(path);
        fs::write(at("NOTICE"), "callgate 2\n").expect("NOTICE");
        for dir in COPIES_IN {
            fs::create_dir_all(at(dir)).expect("a crate or npm directory");
            fs::write(at(&format!("{dir}/NOTICE")), "callgate 2\n").expect("a copy");
        }
        assert_eq!(license_copy_problems(root.path()), Vec::<String>::new());

        // The root npm package's copy too (answer 2 on #315).
        fs::remove_file(at("packaging/npm/callgate/NOTICE")).expect("a copy removed");
        let problems = license_copy_problems(root.path());
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].contains("packaging/npm/callgate/NOTICE"),
            "{problems:?}"
        );
        fs::write(at("packaging/npm/callgate/NOTICE"), "callgate 2\n").expect("a copy");

        fs::write(at("crates/callgate-mcp/NOTICE"), "callgate 1\n").expect("a stale copy");
        fs::remove_file(at("crates/callgate/NOTICE")).expect("a copy removed");
        let problems = license_copy_problems(root.path());
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|p| p.contains("crates/callgate-mcp/NOTICE")),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("crates/callgate/NOTICE")),
            "{problems:?}"
        );

        fs::write(at("crates/callgate-mcp/NOTICE"), "callgate 2\n").expect("a copy");
        fs::write(at("crates/callgate/NOTICE"), "callgate 2\n").expect("a copy");
        fs::write(at("LICENSE"), "Apache License\n").expect("LICENSE");
        let problems = license_copy_problems(root.path());
        assert_eq!(problems.len(), COPIES_IN.len(), "{problems:?}");
        assert!(
            problems.iter().all(|p| p.contains("/LICENSE")),
            "{problems:?}"
        );
    }

    // --- #315, answer (a): every license text NOTICE names ships beside it -------------------

    /// `NOTICE` names its license texts as `licenses/<file>`: each once, in
    /// order, and none when it names none.
    #[test]
    fn exe_005_notice_names_its_license_texts() {
        let notice = "callgate\nLicense: licenses/Python-2.0.1.txt, CPython's LICENSE file.\n\
                      License: licenses/MPL-2.0.txt.\nAs in licenses/Python-2.0.1.txt\n";
        assert_eq!(
            notice_license_texts(notice),
            ["licenses/Python-2.0.1.txt", "licenses/MPL-2.0.txt"]
        );
        assert_eq!(notice_license_texts("callgate\n"), Vec::<String>::new());
    }

    /// #315, answer (a): `check` asks every artifact for each license text
    /// the root's `NOTICE` names, where its format keeps license files, after
    /// `LICENSE` (once the root has it) and `NOTICE`. One elsewhere in the
    /// artifact does not count.
    #[test]
    fn exe_005_an_artifact_without_a_license_text_notice_names_is_caught() {
        let root = tempfile::tempdir().expect("a temporary root");
        fs::write(
            root.path().join("NOTICE"),
            "callgate\nLicense: licenses/A-1.0.txt, as shipped.\nLicense: licenses/B.txt\n",
        )
        .expect("NOTICE");
        assert_eq!(
            required_license_files(root.path()),
            ["NOTICE", "licenses/A-1.0.txt", "licenses/B.txt"]
        );
        for (kind, base, at) in KEPT_AT {
            let failures = |files: &[&str]| {
                license_file_failures(root.path(), kind, &listing(base, at, files))
            };
            assert_eq!(
                failures(&["NOTICE", "licenses/A-1.0.txt", "licenses/B.txt"]),
                Vec::<&str>::new(),
                "{kind:?}, every one"
            );
            assert_eq!(
                failures(&["NOTICE", "licenses/B.txt"]),
                ["licenses/A-1.0.txt"],
                "{kind:?}, one left out"
            );
            assert_eq!(
                failures(&["NOTICE"]),
                ["licenses/A-1.0.txt", "licenses/B.txt"],
                "{kind:?}, none"
            );
        }
        assert_eq!(
            license_file_failures(
                root.path(),
                Artifact::Crate,
                "callgate-0.0.1/NOTICE\ncallgate-0.0.1/licenses/B.txt\n\
                 callgate-0.0.1/src/licenses/A-1.0.txt\n"
            ),
            ["licenses/A-1.0.txt"],
            "under src/"
        );
        assert_eq!(
            license_file_failures(
                root.path(),
                Artifact::Wheel,
                "callgate-0.0.1.dist-info/licenses/NOTICE\n\
                 callgate-0.0.1.dist-info/licenses/licenses/B.txt\n\
                 callgate-0.0.1.dist-info/licenses/A-1.0.txt\n"
            ),
            ["licenses/A-1.0.txt"],
            "a wheel keeps it at .dist-info/licenses/licenses/ (PEP 639 keeps the path)"
        );
        fs::write(root.path().join("LICENSE"), "Apache License\n").expect("LICENSE");
        assert_eq!(
            required_license_files(root.path()),
            ["LICENSE", "NOTICE", "licenses/A-1.0.txt", "licenses/B.txt"]
        );
    }

    /// The copy check asks each published crate for a copy of each license
    /// text the root's `NOTICE` names, equal to the root's, and says when
    /// the root lacks one.
    #[test]
    fn exe_005_a_missing_or_stale_license_text_copy_is_caught() {
        let root = tempfile::tempdir().expect("a temporary root");
        let at = |path: &str| root.path().join(path);
        let notice = "callgate\nLicense: licenses/A.txt\n";
        fs::write(at("NOTICE"), notice).expect("NOTICE");
        fs::create_dir_all(at("licenses")).expect("licenses/");
        fs::write(at("licenses/A.txt"), "a 2\n").expect("a license text");
        for dir in COPIES_IN {
            fs::create_dir_all(at(&format!("{dir}/licenses"))).expect("a crate or npm directory");
            fs::write(at(&format!("{dir}/NOTICE")), notice).expect("a copy");
            fs::write(at(&format!("{dir}/licenses/A.txt")), "a 2\n").expect("a copy");
        }
        assert_eq!(license_copy_problems(root.path()), Vec::<String>::new());

        fs::write(at("crates/callgate-mcp/licenses/A.txt"), "a 1\n").expect("a stale copy");
        fs::remove_file(at("crates/callgate/licenses/A.txt")).expect("a copy removed");
        let problems = license_copy_problems(root.path());
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(
            problems
                .iter()
                .any(|p| p.contains("crates/callgate-mcp/licenses/A.txt")),
            "{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("crates/callgate/licenses/A.txt")),
            "{problems:?}"
        );

        fs::remove_file(at("licenses/A.txt")).expect("the root's text removed");
        let problems = license_copy_problems(root.path());
        assert!(
            problems
                .iter()
                .any(|p| p.contains("licenses/A.txt") && p.contains("repository root")),
            "{problems:?}"
        );
    }

    /// N2 of the architect's read of #315: the real root NOTICE, while
    /// Cargo.lock has `monty` (whose embedded CPython modules are under the
    /// PSF License Agreement), has its entry and names
    /// `licenses/Python-2.0.1.txt`, and that file is at the root.
    #[test]
    fn exe_005_the_root_notice_names_the_python_license_while_monty_is_locked() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let lock = fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock");
        let monty = lock.contains("\nname = \"monty\"\n");
        let notice = fs::read_to_string(root.join("NOTICE")).expect("NOTICE");
        let texts = notice_license_texts(&notice);
        assert_eq!(
            texts.contains(&"licenses/Python-2.0.1.txt".to_owned()),
            monty,
            "Cargo.lock has monty: {monty}; NOTICE names {texts:?}"
        );
        if monty {
            assert!(
                notice.contains("Python-2.0.1 (PSF License Agreement), in the `monty` crate"),
                "NOTICE has no entry for monty"
            );
            assert!(
                root.join("licenses/Python-2.0.1.txt").is_file(),
                "licenses/Python-2.0.1.txt is not at the root"
            );
        }
        for text in &texts {
            assert!(
                root.join(text).is_file(),
                "NOTICE names {text}, which is not at the root"
            );
        }
    }

    // --- #315, answer 2: the npm packages carry NOTICE and licenses/ too ---------------------

    /// Every directory that holds copies of the root's license files, for
    /// the copy tests: each published crate's and the root npm package's.
    const COPIES_IN: [&str; 15] = [
        "crates/callgate-proto",
        "crates/callgate-confine",
        "crates/callgate-policy",
        "crates/callgate-gate",
        "crates/callgate-journal",
        "crates/callgate-exec",
        "crates/callgate-secrets",
        "crates/callgate-mcp",
        "crates/callgate-worker",
        "crates/callgate-schema",
        "crates/callgate-catalog",
        "crates/callgate-typecheck",
        "crates/callgate",
        "crates/callgate-cli",
        "packaging/npm/callgate",
    ];

    /// The copy tests' list is the published crates' and the npm package's.
    #[test]
    fn exe_005_copies_are_in_each_published_crate_and_the_npm_package() {
        let crates: Vec<String> = PUBLISHED_CRATES
            .iter()
            .map(|name| format!("crates/{name}"))
            .collect();
        assert_eq!(COPIES_IN[..crates.len()], crates[..]);
        assert_eq!(COPIES_IN[crates.len()..], ["packaging/npm/callgate"]);
    }

    /// `npm pack --dry-run --json` lists each package's files by their path
    /// from its root; anything else is no listing.
    #[test]
    fn exe_005_npm_pack_json_lists_the_package_files() {
        let json = r#"[
  {
    "id": "callgate@0.0.1",
    "name": "callgate",
    "files": [
      { "path": "NOTICE", "size": 10, "mode": 420 },
      { "path": "licenses/Python-2.0.1.txt", "size": 10, "mode": 420 },
      { "path": "package.json", "size": 10, "mode": 420 }
    ],
    "entryCount": 3
  }
]"#;
        assert_eq!(
            npm_pack_listing(json).as_deref(),
            Some("NOTICE\nlicenses/Python-2.0.1.txt\npackage.json\n")
        );
        assert_eq!(npm_pack_listing("npm warn something\n"), None);
        assert_eq!(npm_pack_listing("{}"), None);
        assert_eq!(npm_pack_listing(r#"[{"files": [{"size": 1}]}]"#), None);
    }

    /// An npm package keeps its license files at its root: one under
    /// `bin/`, or under a `package/` directory (the tarball's prefix, which
    /// the JSON listing does not have), does not count.
    #[test]
    fn exe_005_an_npm_package_keeps_license_files_at_its_root() {
        let wanted = ["NOTICE".to_owned(), "licenses/A.txt".to_owned()];
        assert_eq!(
            missing_files(
                Artifact::Npm,
                "package.json\nbin/NOTICE\npackage/NOTICE\nlicenses/A.txt\n",
                &wanted
            ),
            ["NOTICE"]
        );
        assert_eq!(
            missing_files(
                Artifact::Npm,
                "package.json\nNOTICE\nbin/licenses/A.txt\n",
                &wanted
            ),
            ["licenses/A.txt"]
        );
        assert_eq!(
            missing_files(Artifact::Npm, "NOTICE\nlicenses/A.txt\n", &wanted),
            Vec::<String>::new()
        );
    }

    /// #315, answer 2: a platform package carries the root's `NOTICE`, each
    /// license text it names and, once the root has it, `LICENSE`, and its
    /// `package.json` lists them; without a text `NOTICE` names there is no
    /// package.
    #[test]
    fn exe_005_a_platform_package_carries_the_license_files() {
        let root = tempfile::tempdir().expect("a temporary root");
        let at = |path: &str| root.path().join(path);
        let notice = "callgate\nLicense: licenses/A.txt\n";
        fs::write(at("NOTICE"), notice).expect("NOTICE");
        // A platform package also carries THIRD-PARTY-NOTICES (#451); its
        // own test is exe_005_a_platform_package_carries_the_third_party_notices.
        fs::write(at("THIRD-PARTY-NOTICES"), "third-party notices\n").expect("THIRD-PARTY-NOTICES");
        let bin = tempfile::tempdir().expect("a binary directory");
        let platform = &NPM_PLATFORMS[0];
        let binary = bin.path().join(platform.exe);
        for name in [
            platform.exe,
            platform.worker,
            platform.schema_worker,
            platform.typecheck,
        ] {
            fs::write(bin.path().join(name), name).expect("a binary");
        }
        let out = tempfile::tempdir().expect("an output directory");
        assert!(
            write_platform_package(root.path(), platform, &binary, &out.path().join("none"))
                .is_err(),
            "licenses/A.txt is missing from the root"
        );

        fs::create_dir_all(at("licenses")).expect("licenses/");
        fs::write(at("licenses/A.txt"), "a\n").expect("a license text");
        let package = out.path().join("package");
        write_platform_package(root.path(), platform, &binary, &package).expect("the package");
        assert_eq!(
            fs::read_to_string(package.join("NOTICE")).expect("NOTICE"),
            notice
        );
        assert_eq!(
            fs::read_to_string(package.join("licenses/A.txt")).expect("the license text"),
            "a\n"
        );
        assert!(
            !package.join("LICENSE").exists(),
            "the root has no LICENSE yet"
        );
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(package.join("package.json")).expect("package.json"),
        )
        .expect("JSON");
        for file in ["NOTICE", "licenses/"] {
            assert!(
                manifest["files"]
                    .as_array()
                    .expect("files")
                    .contains(&json!(file)),
                "{file} in {manifest}"
            );
        }

        fs::write(at("LICENSE"), "Apache License\n").expect("LICENSE");
        let licensed = out.path().join("licensed");
        write_platform_package(root.path(), platform, &binary, &licensed).expect("the package");
        assert_eq!(
            fs::read_to_string(licensed.join("LICENSE")).expect("LICENSE"),
            "Apache License\n"
        );
    }

    /// The re-review of #315: `cargo xtask package --check` runs `npm pack
    /// --dry-run` for the root package and for the platform package it
    /// writes from the release build, and checks each listing for the
    /// license files. A pack that fails fails its step and the check after
    /// it.
    #[test]
    fn exe_005_package_check_packs_the_root_and_the_platform_npm_package() {
        use std::cell::RefCell;

        let root = tempfile::tempdir().expect("a temporary root");
        let at = |path: &str| root.path().join(path);
        fs::write(at("NOTICE"), "callgate\n").expect("NOTICE");
        // The platform package also carries THIRD-PARTY-NOTICES from the
        // root (#451), and is not made without it.
        fs::write(at("THIRD-PARTY-NOTICES"), "third-party notices\n").expect("THIRD-PARTY-NOTICES");
        fs::create_dir_all(at(NPM_ROOT)).expect("the root package");
        let release = at("target/release");
        fs::create_dir_all(&release).expect("target/release");
        let platform = &NPM_PLATFORMS[0];
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let packed = RefCell::new(Vec::new());
        let build = || {
            for name in [
                platform.exe,
                platform.worker,
                platform.schema_worker,
                platform.typecheck,
            ] {
                fs::write(release.join(name), name).expect("a binary");
            }
            true
        };
        let pack = |dir: &Path| {
            packed.borrow_mut().push(dir.to_path_buf());
            Some("NOTICE\npackage.json\n".to_owned())
        };
        let steps = npm_steps(
            root.path(),
            "NOTICE",
            scratch.path(),
            Some(platform),
            build,
            pack,
        );
        let out = scratch.path().join("npm").join(platform.name);
        assert_eq!(packed.take(), [at(NPM_ROOT), out.clone()]);
        let names: Vec<&str> = steps.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "npm pack --dry-run (callgate)",
                "the npm package callgate holds NOTICE",
                "release binaries have neither `test-hooks` nor `unmeasured-prompts`",
                &format!("npm pack --dry-run ({})", platform.package()),
                &format!("the npm package {} holds NOTICE", platform.package()),
            ]
        );
        assert!(steps.iter().all(|(_, ok)| *ok), "{steps:?}");
        assert!(
            out.join("NOTICE").is_file(),
            "the platform package was written"
        );

        let _ = fs::remove_dir_all(&out);
        let failed = npm_steps(
            root.path(),
            "NOTICE",
            scratch.path(),
            Some(platform),
            || true,
            |_: &Path| None,
        );
        let passed: Vec<bool> = failed.iter().map(|(_, ok)| *ok).collect();
        assert_eq!(passed, [false, false, true, false, false], "{failed:?}");

        // DX-004 (#703, ruling 4) and #32: one binary of the four built with
        // a feature that no shipped binary has fails its step alone.
        for (mark, feature) in BUILD_MARKS {
            for name in [
                platform.exe,
                platform.worker,
                platform.schema_worker,
                platform.typecheck,
            ] {
                let _ = fs::remove_dir_all(&out);
                let steps = npm_steps(
                    root.path(),
                    "NOTICE",
                    scratch.path(),
                    Some(platform),
                    || {
                        build();
                        fs::write(release.join(name), [b"..", mark, b".."].concat()).is_ok()
                    },
                    |_: &Path| Some("NOTICE\npackage.json\n".to_owned()),
                );
                let passed: Vec<bool> = steps.iter().map(|(_, ok)| *ok).collect();
                assert_eq!(
                    passed,
                    [true, true, false, true, true],
                    "{name}, {feature}: {steps:?}"
                );
            }
        }

        // Off the 0.0.1 targets only the root package is packed.
        let packed = RefCell::new(Vec::new());
        let off = npm_steps(
            root.path(),
            "NOTICE",
            scratch.path(),
            None,
            || panic!("nothing is built off the targets"),
            |dir: &Path| {
                packed.borrow_mut().push(dir.to_path_buf());
                Some("NOTICE\n".to_owned())
            },
        );
        assert_eq!(packed.take(), [at(NPM_ROOT)]);
        assert_eq!(off.len(), 2, "{off:?}");
    }

    /// #315, answer 2: the root npm package's `package.json` lists `NOTICE`
    /// and `licenses/`, which npm does not add by itself (it adds
    /// `LICENSE`).
    #[test]
    fn exe_005_the_root_npm_package_lists_its_license_files() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(root.join("packaging/npm/callgate/package.json"))
                .expect("package.json"),
        )
        .expect("JSON");
        for file in ["NOTICE", "licenses/"] {
            assert!(
                manifest["files"]
                    .as_array()
                    .expect("files")
                    .contains(&json!(file)),
                "{file} in {manifest}"
            );
        }
    }

    // --- #451, criterion 1: `cargo xtask package verify` on the artifacts --------------------

    /// What a Python process writes an archive with: a zip for a `.whl`, a
    /// gzipped tar otherwise, of the `[path, text]` pairs in `argv[2]`.
    const WRITE_ARCHIVE: &str = r#"
import io, json, sys, tarfile, zipfile
path, files = sys.argv[1], json.loads(sys.argv[2])
if path.endswith(".whl"):
    with zipfile.ZipFile(path, "w") as archive:
        for name, text in files:
            archive.writestr(name, text)
else:
    with tarfile.open(path, "w:gz") as archive:
        for name, text in files:
            body = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
"#;

    /// Writes the archive `path` holding `files` (path in the archive, text).
    fn write_archive(path: &Path, files: &[(String, String)]) {
        let status = Command::new("python3")
            .args(["-I", "-c", WRITE_ARCHIVE])
            .arg(path)
            .arg(serde_json::to_string(files).expect("JSON"))
            .status()
            .expect("python3");
        assert!(status.success(), "cannot write {}", path.display());
    }

    /// The root's third-party notices in [`verify_root`].
    const ROOT_NOTICES: &str = "Third-party notices\n\nserde 1.0.228, under MIT\n\nMIT text\n";

    /// A repository root for the verifier: `LICENSE`, a `NOTICE` that names
    /// `licenses/MPL-2.0.txt`, that text, and `THIRD-PARTY-NOTICES`.
    fn verify_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a temporary root");
        let at = |path: &str| root.path().join(path);
        fs::write(at("LICENSE"), "Apache License\n").expect("LICENSE");
        fs::write(at("NOTICE"), "callgate\nSee licenses/MPL-2.0.txt.\n").expect("NOTICE");
        fs::create_dir(at("licenses")).expect("licenses/");
        fs::write(at("licenses/MPL-2.0.txt"), "Mozilla Public License\n").expect("MPL");
        fs::write(at("THIRD-PARTY-NOTICES"), ROOT_NOTICES).expect("THIRD-PARTY-NOTICES");
        root
    }

    /// One artifact of each kind the release ships: its file name, its other
    /// files, where it keeps its license files, and whether it holds a binary
    /// (ruling 2 on #451).
    struct Kind {
        name: &'static str,
        files: &'static [(&'static str, &'static str)],
        at: &'static str,
        binary: bool,
    }

    const KINDS: [Kind; 5] = [
        Kind {
            name: "callgate-mcp-0.0.1.crate",
            files: &[
                ("callgate-mcp-0.0.1/Cargo.toml", "[package]\n"),
                ("callgate-mcp-0.0.1/src/lib.rs", "\n"),
            ],
            at: "callgate-mcp-0.0.1/",
            binary: false,
        },
        Kind {
            name: "callgate-0.0.1-py3-none-manylinux_2_17_x86_64.whl",
            files: &[
                ("callgate-0.0.1.dist-info/METADATA", "Name: callgate\n"),
                ("callgate-0.0.1.data/scripts/callgate", "a binary\n"),
            ],
            at: "callgate-0.0.1.dist-info/licenses/",
            binary: true,
        },
        Kind {
            name: "callgate-0.0.1.tar.gz",
            files: &[
                ("callgate-0.0.1/PKG-INFO", "Name: callgate\n"),
                ("callgate-0.0.1/pyproject.toml", "[project]\n"),
            ],
            at: "callgate-0.0.1/",
            binary: false,
        },
        Kind {
            name: "callgate-0.0.1.tgz",
            files: &[
                (
                    "package/package.json",
                    r#"{"name": "callgate", "version": "0.0.1", "bin": {"callgate": "bin/callgate.js"}}"#,
                ),
                ("package/bin/callgate.js", "#!/usr/bin/env node\n"),
            ],
            at: "package/",
            binary: false,
        },
        Kind {
            name: "shahriar-labs-callgate-linux-x64-0.0.1.tgz",
            files: &[
                (
                    "package/package.json",
                    r#"{"name": "@shahriar-labs/callgate-linux-x64", "version": "0.0.1", "os": ["linux"], "cpu": ["x64"]}"#,
                ),
                ("package/bin/callgate", "a binary\n"),
            ],
            at: "package/",
            binary: true,
        },
    ];

    impl Kind {
        /// The license files `verify` asks of this kind, against [`verify_root`].
        fn required(&self) -> Vec<&'static str> {
            let mut required = vec!["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"];
            if self.binary {
                required.push("THIRD-PARTY-NOTICES");
            }
            required
        }

        /// Writes this artifact into `dir` with `license` files at `at`, each
        /// a copy of the root's, and returns its path.
        fn write(&self, root: &Path, dir: &Path, at: &str, license: &[&str]) -> PathBuf {
            let path = dir.join(self.name);
            let mut files: Vec<(String, String)> = self
                .files
                .iter()
                .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
                .collect();
            for file in license {
                let text = fs::read_to_string(root.join(file)).expect("a root license file");
                files.push((format!("{at}{file}"), text));
            }
            write_archive(&path, &files);
            path
        }
    }

    /// #451, criterion 1: an artifact of each kind that holds its license
    /// files where its kind keeps them passes, read from the archive itself.
    /// Only a kind that holds a binary needs `THIRD-PARTY-NOTICES` (ruling 2).
    #[test]
    fn exe_005_verify_passes_each_kind_of_artifact_that_holds_its_license_files() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for kind in &KINDS {
            let path = kind.write(root.path(), dir.path(), kind.at, &kind.required());
            assert_eq!(
                verify_failures(root.path(), &path),
                Vec::<String>::new(),
                "{}",
                kind.name
            );
        }
    }

    /// #451, criterion 1: an artifact that lacks one license file fails
    /// once, and the failure names the artifact and the file.
    #[test]
    fn exe_005_verify_names_the_artifact_and_the_license_file_it_lacks() {
        let root = verify_root();
        for kind in &KINDS {
            let required = kind.required();
            for lacking in &required {
                let dir = tempfile::tempdir().expect("an artifact directory");
                let held: Vec<&str> = required.iter().copied().filter(|f| f != lacking).collect();
                let path = kind.write(root.path(), dir.path(), kind.at, &held);
                let failures = verify_failures(root.path(), &path);
                assert_eq!(
                    failures.len(),
                    1,
                    "{} without {lacking}: {failures:?}",
                    kind.name
                );
                let shown = path.display().to_string();
                assert!(
                    failures[0].contains(&shown) && failures[0].contains(lacking),
                    "{} without {lacking}: {failures:?}",
                    kind.name
                );
            }
        }
    }

    /// #451, criterion 1, with `check`'s predicate: license files anywhere
    /// but where the kind keeps them do not count. An npm tarball's files
    /// count only under its `package/` directory.
    #[test]
    fn exe_005_verify_counts_license_files_only_where_the_kind_keeps_them() {
        let root = verify_root();
        let elsewhere: [(usize, &[&str]); 5] = [
            (0, &["callgate-mcp-0.0.1/src/", ""]),
            (1, &["callgate-0.0.1.dist-info/", "", "callgate/"]),
            (2, &["callgate-0.0.1/docs/"]),
            (3, &["package/docs/", ""]),
            (4, &["package/bin/", ""]),
        ];
        for (index, places) in elsewhere {
            let kind = &KINDS[index];
            for at in places {
                let dir = tempfile::tempdir().expect("an artifact directory");
                let path = kind.write(root.path(), dir.path(), at, &kind.required());
                let mut failures = verify_failures(root.path(), &path);
                // A wheel's misplaced file is also one no wheel holds (#575).
                failures.retain(|failure| !failure.contains(", which no wheel of ours does"));
                assert_eq!(
                    failures.len(),
                    kind.required().len(),
                    "{} with its license files at {at:?}: {failures:?}",
                    kind.name
                );
            }
        }
    }

    /// #451, ruling 2: the `.crate`s, a `.tar.gz` with no binary in it and
    /// the root npm package ship no compiled dependency, so they pass without
    /// `THIRD-PARTY-NOTICES`; a wheel and a platform package do not.
    #[test]
    fn exe_005_verify_asks_for_the_third_party_notices_only_where_a_binary_is() {
        let root = verify_root();
        for kind in &KINDS {
            let dir = tempfile::tempdir().expect("an artifact directory");
            let path = kind.write(
                root.path(),
                dir.path(),
                kind.at,
                &["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"],
            );
            let failures = verify_failures(root.path(), &path);
            if kind.binary {
                assert_eq!(failures.len(), 1, "{}: {failures:?}", kind.name);
                assert!(failures[0].contains("THIRD-PARTY-NOTICES"), "{failures:?}");
            } else {
                assert_eq!(failures, Vec::<String>::new(), "{}", kind.name);
            }
        }
    }

    /// The ruling on the SBOM (#575): a wheel that holds a file that is none
    /// of the four binaries, the metadata and the license files is refused,
    /// and the file is named. An SBOM is one, whoever wrote it.
    #[test]
    fn tru_004_verify_refuses_a_file_that_a_wheel_does_not_hold() {
        let root = verify_root();
        let kind = &KINDS[1];
        let license: Vec<(&str, &str)> = kind
            .required()
            .into_iter()
            .map(|file| (file, "<root>"))
            .collect();
        let failures = |members: &[(&str, &str)]| {
            let dir = tempfile::tempdir().expect("an artifact directory");
            let path = write_with(kind, root.path(), dir.path(), &license, members);
            verify_failures(root.path(), &path)
        };
        let whole = [
            ("callgate-0.0.1.data/scripts/callgate-worker", "a binary\n"),
            (
                "callgate-0.0.1.data/scripts/callgate-schema-worker.exe",
                "a binary\n",
            ),
            (
                "callgate-0.0.1.data/scripts/callgate-typecheck",
                "a binary\n",
            ),
            ("callgate-0.0.1.dist-info/WHEEL", "Wheel-Version: 1.0\n"),
            ("callgate-0.0.1.dist-info/RECORD", "\n"),
        ];
        assert_eq!(failures(&whole), Vec::<String>::new());
        for stray in [
            "callgate-0.0.1.dist-info/sboms/callgate-cli.cyclonedx.json",
            "callgate-0.0.1.dist-info/sboms/auditwheel.cdx.json",
            "callgate-0.0.1.dist-info/entry_points.txt",
            "callgate-0.0.1.dist-info/licenses/README.md",
            "callgate-0.0.1.data/scripts/callgate-bench",
            "callgate-0.0.1.data/purelib/callgate.py",
            "callgate-0.0.2.data/scripts/callgate",
            "callgate.libs/libz.so.1",
            "callgate/__init__.py",
        ] {
            let failures = failures(&[(stray, "{}\n")]);
            assert!(
                failures.len() == 1 && failures[0].contains(&format!(" holds {stray},")),
                "{stray}: {failures:?}"
            );
        }
        // No link at all, whatever its name: nothing read what it points at.
        for link in [
            "callgate-0.0.1.data/scripts/python3",
            "callgate-0.0.1.data/scripts/callgate-worker",
            "callgate-0.0.1.dist-info/METADATA",
        ] {
            let dir = tempfile::tempdir().expect("an artifact directory");
            let path = write_odd(
                kind,
                root.path(),
                dir.path(),
                &kind.required(),
                &[(link, "symlink", "/usr/bin/python3")],
            );
            let failures = verify_failures(root.path(), &path);
            assert!(
                failures.len() == 1
                    && failures[0].contains(&format!(" holds {link}, a symbolic link")),
                "{link}: {failures:?}"
            );
        }
    }

    /// #451, ruling 4: the copy in an artifact that holds a binary is
    /// byte-equal to the root's; one that differs by a byte, or is empty,
    /// fails, naming the artifact and the file.
    #[test]
    fn exe_005_verify_asks_for_a_copy_of_the_third_party_notices_equal_to_the_roots() {
        let root = verify_root();
        let differing = [ROOT_NOTICES.replace("1.0.228", "1.0.229"), String::new()];
        for kind in KINDS.iter().filter(|kind| kind.binary) {
            for text in &differing {
                let dir = tempfile::tempdir().expect("an artifact directory");
                let path = dir.path().join(kind.name);
                let mut files: Vec<(String, String)> = kind
                    .files
                    .iter()
                    .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
                    .collect();
                for file in ["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"] {
                    let copy = fs::read_to_string(root.path().join(file)).expect("a root file");
                    files.push((format!("{}{file}", kind.at), copy));
                }
                files.push((format!("{}THIRD-PARTY-NOTICES", kind.at), text.clone()));
                write_archive(&path, &files);
                let failures = verify_failures(root.path(), &path);
                assert_eq!(failures.len(), 1, "{}: {failures:?}", kind.name);
                assert!(
                    failures[0].contains(&path.display().to_string())
                        && failures[0].contains("THIRD-PARTY-NOTICES"),
                    "{failures:?}"
                );
            }
        }
    }

    /// #451, ruling 5: a bare executable is never published, so `verify`
    /// refuses one (ELF, Mach-O, PE) and says it is not a publishable
    /// artifact.
    /// An ELF head, as a member of a test archive.
    const ELF_MEMBER: &str = "\u{7f}ELF\u{2}\u{1}\u{1}\u{0}";

    /// `kind`'s files and the root's license files `license` (each under
    /// `kind.at`), with `extra` members, written as `kind.name` in `dir`.
    fn write_with(
        kind: &Kind,
        root: &Path,
        dir: &Path,
        license: &[(&str, &str)],
        extra: &[(&str, &str)],
    ) -> PathBuf {
        let path = dir.join(kind.name);
        let mut files: Vec<(String, String)> = kind
            .files
            .iter()
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect();
        for (file, text) in license {
            let text = if *text == "<root>" {
                fs::read_to_string(root.join(file)).expect("a root license file")
            } else {
                (*text).to_owned()
            };
            files.push((format!("{}{file}", kind.at), text));
        }
        files.extend(
            extra
                .iter()
                .map(|(n, t)| ((*n).to_owned(), (*t).to_owned())),
        );
        write_archive(&path, &files);
        path
    }

    /// Writes the archive `path` from `members`, each `(path in the archive,
    /// type, data)`: type `file` (data: its text), `symlink` or `hardlink`
    /// (data: the link's target) or `dir`. A wheel is a zip, which holds no
    /// hard link; its symbolic link is a member whose mode says so.
    const WRITE_ODD_ARCHIVE: &str = r#"
import io, json, sys, tarfile, zipfile
path, members = sys.argv[1], json.loads(sys.argv[2])
if path.endswith(".whl"):
    with zipfile.ZipFile(path, "w") as archive:
        for name, kind, data in members:
            if kind == "file":
                archive.writestr(name, data)
            elif kind == "symlink":
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                archive.writestr(info, data)
            elif kind == "dir":
                info = zipfile.ZipInfo(name + "/")
                info.create_system = 3
                info.external_attr = (0o40755 << 16) | 0x10
                archive.writestr(info, "")
            else:
                sys.exit("a zip holds no " + kind)
else:
    with tarfile.open(path, "w:gz") as archive:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            if kind == "file":
                body = data.encode()
                info.size = len(body)
                archive.addfile(info, io.BytesIO(body))
                continue
            if kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, data
            elif kind == "hardlink":
                info.type, info.linkname = tarfile.LNKTYPE, data
            elif kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
            else:
                sys.exit("unknown member type " + kind)
            archive.addfile(info)
"#;

    /// `kind`'s files, the root's files `copied` (each under `kind.at`) and
    /// `members` ([`WRITE_ODD_ARCHIVE`]), written as `kind.name` in `dir`.
    fn write_odd(
        kind: &Kind,
        root: &Path,
        dir: &Path,
        copied: &[&str],
        members: &[(&str, &str, &str)],
    ) -> PathBuf {
        let path = dir.join(kind.name);
        let mut all: Vec<(String, String, String)> = kind
            .files
            .iter()
            .map(|(name, text)| ((*name).to_owned(), "file".to_owned(), (*text).to_owned()))
            .collect();
        for file in copied {
            let text = fs::read_to_string(root.join(file)).expect("a root file");
            all.push((format!("{}{file}", kind.at), "file".to_owned(), text));
        }
        all.extend(
            members
                .iter()
                .map(|(n, k, d)| ((*n).to_owned(), (*k).to_owned(), (*d).to_owned())),
        );
        let status = Command::new("python3")
            .args(["-I", "-c", WRITE_ODD_ARCHIVE])
            .arg(&path)
            .arg(serde_json::to_string(&all).expect("JSON"))
            .status()
            .expect("python3");
        assert!(status.success(), "cannot write {}", path.display());
        path
    }

    /// #538's release archive: a binary and the license files in one top
    /// directory; `verify` reads it as a release archive by its name.
    const RELEASE: Kind = Kind {
        name: "callgate-x86_64-unknown-linux-gnu.tar.gz",
        files: &[],
        at: "callgate-x86_64-unknown-linux-gnu/",
        binary: true,
    };

    /// The archives that hold a binary, each with its binary's path in it:
    /// the release archive, the wheel and the platform npm package.
    fn binary_archives() -> [(Kind, &'static str); 3] {
        [
            (
                Kind { ..RELEASE },
                "callgate-x86_64-unknown-linux-gnu/callgate",
            ),
            (Kind { ..KINDS[1] }, "callgate-0.0.1.data/scripts/callgate"),
            (Kind { ..KINDS[4] }, "package/bin/callgate"),
        ]
    }

    /// DX-004 (#703, ruling 4), and the same for test hooks (#32): an
    /// artifact whose binary was built with a feature no shipped binary has
    /// fails, naming the member and the feature. A document that names one
    /// does not.
    #[test]
    fn dx_004_verify_refuses_a_binary_built_for_prompt_rounds() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for (mark, feature) in BUILD_MARKS {
            let mark = std::str::from_utf8(mark).expect("text");
            for (kind, binary) in binary_archives() {
                let license = ["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"];
                let notices = format!("{}THIRD-PARTY-NOTICES", kind.at);
                // A wheel holds no file of another name (#575).
                let document = if kind.name.ends_with(".whl") {
                    "callgate-0.0.1.dist-info/METADATA"
                } else {
                    "docs.md"
                };
                let write = |held: &str, said: &str| {
                    let members = [
                        (binary, "file", held),
                        (&notices, "file", ROOT_NOTICES),
                        (document, "file", said),
                    ];
                    write_odd(&kind, root.path(), dir.path(), &license, &members)
                };
                let built = format!("{ELF_MEMBER}..{mark}..");
                let failures = verify_failures(root.path(), &write(&built, ""));
                assert!(
                    failures.len() == 1
                        && failures[0].contains(binary)
                        && failures[0].contains(feature),
                    "{}: {failures:?}",
                    kind.name
                );
                let failures = verify_failures(root.path(), &write(ELF_MEMBER, mark));
                assert_eq!(failures, Vec::<String>::new(), "{}", kind.name);
            }
            assert_eq!(
                unshipped_features(format!("..{mark}..").as_bytes()),
                [feature]
            );
        }
    }

    /// `verify` fails `path` once, as an artifact that has no `file`. A
    /// wheel's link is also refused as a link (#575), whatever it stands for.
    fn assert_has_no(root: &Path, path: &Path, file: &str) {
        let mut failures = verify_failures(root, path);
        failures.retain(|failure| !failure.contains(", a symbolic link, and a wheel"));
        assert!(
            failures.len() == 1
                && failures[0].starts_with(&format!("{} has no {file} ", path.display())),
            "{}: {failures:?}",
            path.display()
        );
    }

    /// The architect's ruling 8107898561 on #547 (the reviewer's read of
    /// 02fd526a): a wanted file is held only when the archive has it as a
    /// regular file. A symbolic link named `THIRD-PARTY-NOTICES`, here to
    /// nowhere, in an archive that holds a binary is no copy of it.
    #[test]
    fn exe_005_verify_refuses_a_symbolic_link_in_place_of_the_third_party_notices() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for (kind, binary) in binary_archives() {
            let notices = format!("{}THIRD-PARTY-NOTICES", kind.at);
            let path = write_odd(
                &kind,
                root.path(),
                dir.path(),
                &["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"],
                &[
                    (binary, "file", ELF_MEMBER),
                    (&notices, "symlink", "../nowhere/THIRD-PARTY-NOTICES"),
                ],
            );
            assert_has_no(root.path(), &path, "THIRD-PARTY-NOTICES");
        }
    }

    /// Ruling 8107898561 on #547: a directory named `THIRD-PARTY-NOTICES`
    /// is no copy of it.
    #[test]
    fn exe_005_verify_refuses_a_directory_in_place_of_the_third_party_notices() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for (kind, binary) in binary_archives() {
            let notices = format!("{}THIRD-PARTY-NOTICES", kind.at);
            let path = write_odd(
                &kind,
                root.path(),
                dir.path(),
                &["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"],
                &[(binary, "file", ELF_MEMBER), (&notices, "dir", "")],
            );
            assert_has_no(root.path(), &path, "THIRD-PARTY-NOTICES");
        }
    }

    /// Ruling 8107898561 on #547: a hard link named `THIRD-PARTY-NOTICES`
    /// to an older list elsewhere in the archive is no copy of it. Staging
    /// copies the file, so no build makes one. A zip holds no hard link, so
    /// the wheel is not tried.
    #[test]
    fn exe_005_verify_refuses_a_hard_link_in_place_of_the_third_party_notices() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let older = ROOT_NOTICES.replace("1.0.228", "1.0.227");
        for (kind, binary) in binary_archives()
            .into_iter()
            .filter(|(kind, _)| !kind.name.ends_with(".whl"))
        {
            let notices = format!("{}THIRD-PARTY-NOTICES", kind.at);
            let kept = format!("{}docs/notices-0.0.0.txt", kind.at);
            let path = write_odd(
                &kind,
                root.path(),
                dir.path(),
                &["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"],
                &[
                    (binary, "file", ELF_MEMBER),
                    (&kept, "file", &older),
                    (&notices, "hardlink", &kept),
                ],
            );
            assert_has_no(root.path(), &path, "THIRD-PARTY-NOTICES");
        }
    }

    /// Ruling 8107898561 on #547: a symbolic link named `LICENSE` is no
    /// license file, in every kind of artifact.
    #[test]
    fn exe_005_verify_refuses_a_symbolic_link_in_place_of_a_license_file() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let binaries = binary_archives();
        let kinds = KINDS
            .iter()
            .map(|kind| (Kind { ..*kind }, None))
            .chain(std::iter::once((Kind { ..RELEASE }, Some(binaries[0].1))));
        for (kind, binary) in kinds {
            let license = format!("{}LICENSE", kind.at);
            let mut members = vec![(license.as_str(), "symlink", "../LICENSE")];
            if let Some(binary) = binary {
                members.push((binary, "file", ELF_MEMBER));
            }
            let path = write_odd(
                &kind,
                root.path(),
                dir.path(),
                &["NOTICE", "licenses/MPL-2.0.txt", "THIRD-PARTY-NOTICES"],
                &members,
            );
            assert_has_no(root.path(), &path, "LICENSE");
        }
    }

    /// The reviewer's read of 2be87cad, finding 2 (the architect's ruling
    /// 8107511683 on #547): whether an artifact holds a binary is decided by
    /// looking. An archive of any kind with a member whose first bytes are
    /// an executable's must carry `THIRD-PARTY-NOTICES` equal to the root's,
    /// whatever its file name or its `package.json` says. The two archives
    /// the reviewer made: #538's release archive, read as one by its
    /// name, and an npm package with `bin/callgate` and no `os` or `cpu`;
    /// and a crate with a binary in it.
    #[test]
    fn exe_005_verify_finds_a_binary_by_looking_in_every_kind_of_artifact() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let license = [
            ("LICENSE", "<root>"),
            ("NOTICE", "<root>"),
            ("licenses/MPL-2.0.txt", "<root>"),
        ];
        let release = Kind {
            name: "callgate-x86_64-unknown-linux-gnu.tar.gz",
            files: &[],
            at: "callgate-x86_64-unknown-linux-gnu/",
            binary: true,
        };
        let npm = Kind {
            name: "callgate-0.0.1.tgz",
            files: &[(
                "package/package.json",
                r#"{"name": "callgate", "version": "0.0.1"}"#,
            )],
            at: "package/",
            binary: true,
        };
        let krate = Kind {
            name: "tool-0.1.0.crate",
            files: &[("tool-0.1.0/Cargo.toml", "[package]\n")],
            at: "tool-0.1.0/",
            binary: true,
        };
        for (kind, binary) in [
            (&release, "callgate-x86_64-unknown-linux-gnu/callgate"),
            (&npm, "package/bin/callgate"),
            (&krate, "tool-0.1.0/bin/tool"),
        ] {
            let path = write_with(kind, root.path(), dir.path(), &license, &[]);
            assert_eq!(
                verify_failures(root.path(), &path),
                Vec::<String>::new(),
                "{} without a binary",
                kind.name
            );
            let path = write_with(
                kind,
                root.path(),
                dir.path(),
                &license,
                &[(binary, ELF_MEMBER)],
            );
            let failures = verify_failures(root.path(), &path);
            assert!(
                failures
                    .iter()
                    .any(|f| f.contains(&path.display().to_string())
                        && f.contains("has no THIRD-PARTY-NOTICES")),
                "{}: {failures:?}",
                kind.name
            );
            let mut with_notices = license.to_vec();
            with_notices.push(("THIRD-PARTY-NOTICES", "<root>"));
            let path = write_with(
                kind,
                root.path(),
                dir.path(),
                &with_notices,
                &[(binary, ELF_MEMBER)],
            );
            assert_eq!(
                verify_failures(root.path(), &path),
                Vec::<String>::new(),
                "{} with a binary and its notices",
                kind.name
            );
        }
    }

    /// The architect's ruling 8107511683 on #547, a note of the reviewer's
    /// read: a license file of zero bytes is not one. Each of `LICENSE`,
    /// `NOTICE` and the files under `licenses/` must be non-empty, in every
    /// kind of artifact.
    #[test]
    fn exe_005_verify_fails_on_an_empty_license_file() {
        let root = verify_root();
        for kind in &KINDS {
            for empty in ["LICENSE", "NOTICE", "licenses/MPL-2.0.txt"] {
                let dir = tempfile::tempdir().expect("an artifact directory");
                let license: Vec<(&str, &str)> = kind
                    .required()
                    .into_iter()
                    .map(|file| (file, if file == empty { "" } else { "<root>" }))
                    .collect();
                let path = write_with(kind, root.path(), dir.path(), &license, &[]);
                let failures = verify_failures(root.path(), &path);
                assert!(
                    failures
                        .iter()
                        .any(|f| f.contains(&path.display().to_string())
                            && f.contains(empty)
                            && f.contains("empty")),
                    "{} with an empty {empty}: {failures:?}",
                    kind.name
                );
            }
        }
    }

    /// The architect's ruling 8107511683 on #547, a note of the reviewer's
    /// read: a copy of `THIRD-PARTY-NOTICES` anywhere in an artifact of any
    /// kind is equal to the root's, a `.tar.gz`'s and a crate's included, and
    /// one outside where the kind keeps license files too.
    #[test]
    fn exe_005_verify_compares_every_copy_of_the_third_party_notices() {
        let root = verify_root();
        for kind in &KINDS {
            let license: Vec<(&str, &str)> = kind
                .required()
                .into_iter()
                .filter(|file| *file != THIRD_PARTY_NOTICES)
                .map(|file| (file, "<root>"))
                .collect();
            let mut with_stale = license.clone();
            with_stale.push((THIRD_PARTY_NOTICES, "an older list\n"));
            let dir = tempfile::tempdir().expect("an artifact directory");
            let path = write_with(kind, root.path(), dir.path(), &with_stale, &[]);
            let failures = verify_failures(root.path(), &path);
            assert!(
                failures
                    .iter()
                    .any(|f| f.contains(&path.display().to_string())
                        && f.contains("differs from the repository's")),
                "{} with a stale copy: {failures:?}",
                kind.name
            );
            let mut whole = license.clone();
            if kind.binary {
                whole.push((THIRD_PARTY_NOTICES, "<root>"));
            }
            let elsewhere = format!("{}docs/THIRD-PARTY-NOTICES", kind.at);
            let path = write_with(
                kind,
                root.path(),
                dir.path(),
                &whole,
                &[(elsewhere.as_str(), "an older list\n")],
            );
            let failures = verify_failures(root.path(), &path);
            assert!(
                failures
                    .iter()
                    .any(|f| f.contains(&elsewhere) && f.contains("differs from the repository's")),
                "{} with a stale copy at {elsewhere}: {failures:?}",
                kind.name
            );
        }
    }

    /// The reviewer's read of 2be87cad, finding 4 (the architect's ruling
    /// 8107511683 on #547): a stale root `THIRD-PARTY-NOTICES` is caught on
    /// the release path. The release workflow's `check` job installs the
    /// pinned cargo-about and runs `cargo xtask package notices --check`
    /// before anything is built.
    #[test]
    fn exe_005_the_release_workflow_checks_the_third_party_notices_before_it_builds() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workflow = fs::read_to_string(root.join(".github/workflows/prerelease-build.yml"))
            .expect("prerelease-build.yml");
        let jobs = workflow_jobs(&workflow);
        let (_, lines) = jobs
            .iter()
            .find(|(job, _)| job == "check")
            .expect("a check job");
        let at = |what: &str| lines.iter().position(|line| line.contains(what));
        // 0.9.3 builds its binary only with the `cli` feature: without it
        // `cargo install` exits 0 and installs nothing (8118609640).
        let install = at(&format!(
            "cargo install --locked cargo-about --version {} --features cli",
            crate::notices::CARGO_ABOUT_VERSION
        ));
        let check = at("cargo xtask package notices --check");
        let built = at("cargo xtask package --check");
        assert!(install.is_some(), "the check job installs no cargo-about");
        assert!(
            check.is_some(),
            "the check job runs no `package notices --check`"
        );
        assert!(built.is_some(), "the check job runs no `package --check`");
        assert!(install < check && check < built, "{lines:#?}");
    }

    /// The architect's ruling 8107511683 on #547, a note of the reviewer's
    /// read: git keeps `THIRD-PARTY-NOTICES`'s bytes as they are on every
    /// platform (`-text`), so a copy staged on Windows is equal to the root's.
    #[test]
    fn exe_005_the_third_party_notices_keep_their_bytes_on_every_platform() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let output = Command::new("git")
            .args(["check-attr", "text", "--", THIRD_PARTY_NOTICES])
            .current_dir(&root)
            .output()
            .expect("git check-attr");
        assert!(output.status.success(), "git check-attr failed");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            format!("{THIRD_PARTY_NOTICES}: text: unset")
        );
    }

    /// #451, criterion 1: an npm package whose `package.json` is missing,
    /// is not JSON or is not an object cannot say whether it holds a
    /// binary, so it fails once, naming the artifact and the manifest.
    #[test]
    fn exe_005_verify_fails_on_an_npm_package_whose_manifest_it_cannot_read() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for (name, manifest) in [
            ("no-manifest-0.0.1.tgz", None),
            ("not-json-0.0.1.tgz", Some("{not json")),
            ("not-an-object-0.0.1.tgz", Some("[]")),
        ] {
            let path = dir.path().join(name);
            let mut files = vec![("package/NOTICE".to_owned(), "callgate\n".to_owned())];
            if let Some(manifest) = manifest {
                files.push(("package/package.json".to_owned(), manifest.to_owned()));
            }
            write_archive(&path, &files);
            let failures = verify_failures(root.path(), &path);
            assert_eq!(failures.len(), 1, "{name}: {failures:?}");
            assert!(
                failures[0].contains(&path.display().to_string())
                    && failures[0].contains("package/package.json"),
                "{name}: {failures:?}"
            );
        }
    }

    /// #451, criterion 1: `package verify` fails the job when an artifact
    /// lacks a file, and passes when every artifact holds its files, so a
    /// release job's step stops before the upload.
    #[test]
    fn exe_005_verify_fails_the_command_when_an_artifact_lacks_a_file() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let mut whole = Vec::new();
        for kind in &KINDS {
            let path = kind.write(root.path(), dir.path(), kind.at, &kind.required());
            whole.push(path.display().to_string());
        }
        let whole: Vec<&str> = whole.iter().map(String::as_str).collect();
        assert_eq!(verify(root.path(), &whole), ExitCode::SUCCESS);
        let bare = dir.path().join("callgate");
        fs::write(&bare, b"\x7fELF\x02\x01\x01\x00").expect("an executable");
        let bare = bare.display().to_string();
        let mut with_bare = whole.clone();
        with_bare.push(&bare);
        assert_eq!(verify(root.path(), &with_bare), ExitCode::FAILURE);
        assert_eq!(verify(root.path(), &[bare.as_str()]), ExitCode::FAILURE);
    }

    #[test]
    fn exe_005_verify_refuses_a_bare_executable() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let executables: [(&str, &[u8]); 3] = [
            (
                "callgate",
                b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            ),
            (
                "callgate-darwin",
                b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01\x00\x00\x00\x00",
            ),
            (
                "callgate.exe",
                b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00",
            ),
        ];
        for (name, bytes) in executables {
            let path = dir.path().join(name);
            fs::write(&path, bytes).expect("an executable");
            let failures = verify_failures(root.path(), &path);
            assert!(!failures.is_empty(), "{name} passed");
            for failure in &failures {
                assert!(
                    failure.contains(&path.display().to_string())
                        && failure.contains("not a publishable artifact"),
                    "{name}: {failures:?}"
                );
            }
        }
    }

    /// #451, criterion 1: what `verify` cannot read, or does not know, fails
    /// and is named; it never passes for want of a listing.
    #[test]
    fn exe_005_verify_fails_on_an_artifact_it_cannot_read() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let unreadable: [(&str, Option<&[u8]>); 5] = [
            ("callgate-0.0.1-py3-none-any.whl", Some(b"not a zip")),
            ("callgate-0.0.1.tgz", Some(b"not gzip")),
            ("callgate-mcp-0.0.1.crate", Some(b"")),
            ("notes.txt", Some(b"a text file\n")),
            ("absent-0.0.1.tar.gz", None),
        ];
        for (name, bytes) in unreadable {
            let path = dir.path().join(name);
            if let Some(bytes) = bytes {
                fs::write(&path, bytes).expect("a file");
            }
            let failures = verify_failures(root.path(), &path);
            assert!(!failures.is_empty(), "{name} passed");
            assert!(
                failures
                    .iter()
                    .all(|failure| failure.contains(&path.display().to_string())),
                "{name}: {failures:?}"
            );
        }
    }

    /// The jobs of a workflow's text, each with its lines: a job is a key
    /// indented two spaces under `jobs:`.
    fn workflow_jobs(text: &str) -> Vec<(String, Vec<&str>)> {
        let mut jobs: Vec<(String, Vec<&str>)> = Vec::new();
        let mut in_jobs = false;
        for line in text.lines() {
            if line == "jobs:" {
                in_jobs = true;
                continue;
            }
            if !in_jobs {
                continue;
            }
            let header = line
                .strip_prefix("  ")
                .and_then(|rest| rest.strip_suffix(':'))
                .filter(|name| {
                    !name.is_empty()
                        && name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                });
            match header {
                Some(name) => jobs.push((name.to_owned(), Vec::new())),
                None => {
                    if let Some((_, lines)) = jobs.last_mut() {
                        lines.push(line);
                    }
                }
            }
        }
        jobs
    }

    /// The `path:` entries of the step whose `uses:` line starts `step`.
    fn upload_paths(step: &[&str]) -> Vec<String> {
        let indent = |line: &str| line.len() - line.trim_start().len();
        let start = indent(step[0]);
        let mut paths = Vec::new();
        let mut lines = step[1..]
            .iter()
            .take_while(|line| line.trim().is_empty() || indent(line) > start);
        while let Some(line) = lines.next() {
            let Some(value) = line.trim_start().strip_prefix("path:") else {
                continue;
            };
            let value = value.trim();
            if value == "|" || value == ">" {
                let at = indent(line);
                for more in lines.by_ref() {
                    if indent(more) <= at {
                        break;
                    }
                    paths.push(more.trim().to_owned());
                }
                break;
            }
            paths.push(value.to_owned());
        }
        paths
    }

    /// #451, criterion 1: every job of the release workflow that uploads an
    /// archive runs `cargo xtask package verify` on it first: a `run` line
    /// before the upload that holds `package verify` and the upload's path.
    /// The bare executable the `binary` job uploads stays inside the
    /// workflow (ruling 5), so only archives are asked about here.
    #[test]
    fn exe_005_each_release_job_verifies_the_archives_it_uploads() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workflow = fs::read_to_string(root.join(".github/workflows/prerelease-build.yml"))
            .expect("prerelease-build.yml");
        let archive = |path: &str| {
            [".crate", ".whl", ".tar.gz", ".tgz"]
                .iter()
                .any(|suffix| path.ends_with(suffix))
        };
        let mut uploading = std::collections::BTreeSet::new();
        let mut unverified = Vec::new();
        for (job, lines) in workflow_jobs(&workflow) {
            for (at, line) in lines.iter().enumerate() {
                if !line.contains("uses: actions/upload-artifact@") {
                    continue;
                }
                for path in upload_paths(&lines[at..])
                    .into_iter()
                    .filter(|p| archive(p))
                {
                    uploading.insert(job.clone());
                    let verified = lines[..at]
                        .iter()
                        .any(|line| line.contains("package verify") && line.contains(&path));
                    if !verified {
                        unverified.push(format!("{job}: {path}"));
                    }
                }
            }
        }
        for job in ["check", "binary", "wheel"] {
            assert!(uploading.contains(job), "no archive upload found in {job}");
        }
        assert_eq!(
            unverified,
            Vec::<String>::new(),
            "uploaded without `package verify`"
        );
    }

    // --- #451, criterion 2: THIRD-PARTY-NOTICES ------------------------------------------------

    /// #451, ruling 4: the platform package's build stages
    /// `THIRD-PARTY-NOTICES`, byte-equal to the root's, and lists it in its
    /// `files`; with no such file at the root there is no package.
    #[test]
    fn exe_005_a_platform_package_carries_the_third_party_notices() {
        let root = verify_root();
        let bin = tempfile::tempdir().expect("a binary directory");
        let platform = &NPM_PLATFORMS[0];
        let binary = bin.path().join(platform.exe);
        for name in [
            platform.exe,
            platform.worker,
            platform.schema_worker,
            platform.typecheck,
        ] {
            fs::write(bin.path().join(name), name).expect("a binary");
        }
        let out = tempfile::tempdir().expect("an output directory");
        let package = out.path().join("package");
        write_platform_package(root.path(), platform, &binary, &package).expect("the package");
        assert_eq!(
            fs::read(package.join("THIRD-PARTY-NOTICES")).expect("THIRD-PARTY-NOTICES"),
            ROOT_NOTICES.as_bytes()
        );
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(package.join("package.json")).expect("package.json"),
        )
        .expect("JSON");
        assert!(
            manifest["files"]
                .as_array()
                .expect("files")
                .contains(&json!("THIRD-PARTY-NOTICES")),
            "{manifest}"
        );

        fs::remove_file(root.path().join("THIRD-PARTY-NOTICES")).expect("remove");
        assert!(
            write_platform_package(root.path(), platform, &binary, &out.path().join("none"))
                .is_err(),
            "THIRD-PARTY-NOTICES is missing from the root"
        );
    }

    /// `text`, a TOML document, as JSON. xtask builds `toml` without serde,
    /// so the document is read with its `de` API, as `notice_problems`
    /// reads Cargo.lock. Numbers and dates are `null`: no check here reads
    /// one.
    fn toml_json(text: &str) -> serde_json::Value {
        use toml::de::{DeTable, DeValue};
        fn json(of: &DeValue<'_>) -> serde_json::Value {
            match of {
                DeValue::String(text) => serde_json::Value::String(text.to_string()),
                DeValue::Boolean(flag) => serde_json::Value::Bool(*flag),
                DeValue::Array(items) => items.iter().map(|item| json(item.get_ref())).collect(),
                DeValue::Table(entries) => table(entries),
                _ => serde_json::Value::Null,
            }
        }
        fn table(entries: &DeTable<'_>) -> serde_json::Value {
            let map: serde_json::Map<String, serde_json::Value> = entries
                .iter()
                .map(|(key, entry)| (key.get_ref().to_string(), json(entry.get_ref())))
                .collect();
            serde_json::Value::Object(map)
        }
        table(DeTable::parse(text).expect("TOML").get_ref())
    }

    /// #451, ruling 4: the wheel takes `THIRD-PARTY-NOTICES` as a license
    /// file (PEP 639), staged beside its `pyproject.toml` by the build.
    #[test]
    fn exe_005_the_wheel_takes_the_third_party_notices_as_a_license_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let pyproject = fs::read_to_string(root.join("crates/callgate-cli/pyproject.toml"))
            .expect("pyproject.toml");
        let pyproject = toml_json(&pyproject);
        let files = pyproject
            .get("project")
            .and_then(|project| project.get("license-files"))
            .and_then(serde_json::Value::as_array)
            .expect("license-files");
        assert!(
            files.contains(&serde_json::Value::String("THIRD-PARTY-NOTICES".to_owned())),
            "{files:?}"
        );
    }

    /// The wheel is published on PyPI as `callgate-mcp` (the architect's
    /// order on #206, with #451): PyPI compares names with their
    /// separators removed, so it refuses `callgate` beside the existing
    /// `call-gate`. The command the wheel installs stays `callgate`, and the
    /// README PyPI shows installs it from `callgate-mcp`.
    #[test]
    fn tru_004_the_wheel_is_published_on_pypi_as_callgate_mcp() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let cli = root.join("crates/callgate-cli");
        let pyproject =
            toml_json(&fs::read_to_string(cli.join("pyproject.toml")).expect("pyproject.toml"));
        let project = pyproject.get("project").expect("[project]");
        assert_eq!(
            project.get("name"),
            Some(&serde_json::json!("callgate-mcp"))
        );
        assert_eq!(
            project.get("readme"),
            Some(&serde_json::json!("README.md")),
            "PyPI shows the crate's README"
        );
        let cargo = toml_json(&fs::read_to_string(cli.join("Cargo.toml")).expect("Cargo.toml"));
        let bins: Vec<&str> = cargo
            .get("bin")
            .and_then(serde_json::Value::as_array)
            .expect("[[bin]] tables")
            .iter()
            .filter_map(|bin| bin.get("name").and_then(serde_json::Value::as_str))
            .collect();
        assert!(bins.contains(&"callgate"), "{bins:?}");
        let readme = fs::read_to_string(cli.join("README.md")).expect("README.md");
        assert!(
            readme.contains("uvx --from callgate-mcp callgate"),
            "the README installs the command from callgate-mcp:\n{readme}"
        );
        assert!(
            !readme.contains("uvx callgate") && !readme.contains("pip install callgate\n"),
            "the README names a PyPI project callgate:\n{readme}"
        );
        // No workflow, script or document installs the old name (the
        // reviewer's read of 2be87cad, finding 1: the wheel jobs ran
        // `pip install --no-index --find-links dist callgate`).
        let mut files = Vec::new();
        for dir in [
            ".github",
            "scripts",
            "docs",
            "packaging",
            "crates",
            "changelog.d",
        ] {
            text_files(&root.join(dir), &mut files);
        }
        for file in ["README.md", "CONTRIBUTING.md"] {
            if root.join(file).is_file() {
                files.push(root.join(file));
            }
        }
        let mut stale = Vec::new();
        for file in &files {
            let Ok(text) = fs::read_to_string(file) else {
                continue;
            };
            for (n, line) in text.lines().enumerate() {
                if installs_the_old_name(line) {
                    let shown = file.strip_prefix(&root).unwrap_or(file).display();
                    stale.push(format!("{shown}:{}: {}", n + 1, line.trim()));
                }
            }
        }
        assert_eq!(
            stale,
            Vec::<String>::new(),
            "installs the PyPI project callgate"
        );
        for line in [
            "pip install --no-index --find-links dist callgate",
            "$RUN \"$bin/python\" -m pip install --no-index --find-links dist callgate",
            "uvx callgate --version",
            "`pip install callgate`",
            "pip install callgate==0.0.1",
            "uvx callgate@0.0.1 --version",
            "uv tool install callgate@0.0.1",
            "uv tool run callgate --version",
            "pipx run callgate --version",
            "pip install Callgate",
            // The npm launcher's help, a full stop after the project (the
            // reviewer's finding on #604, taken in 8128723537).
            "callgate: no binary. Other ways to install: cargo install callgate-cli \
             callgate-schema, uvx callgate.",
        ] {
            assert!(installs_the_old_name(line), "{line}");
        }
        for line in [
            "pip install --no-index --find-links dist callgate-mcp",
            "uvx --from callgate-mcp callgate --version",
            "uv tool run --from callgate-mcp callgate --version",
            "pipx run --spec callgate-mcp callgate --version",
            "uv tool install callgate-mcp@0.0.1",
            "cargo install callgate-cli",
            "npx callgate --version",
            "callgate: no binary. Other ways to install: cargo install callgate-cli \
             callgate-schema, uvx --from callgate-mcp callgate.",
        ] {
            assert!(!installs_the_old_name(line), "{line}");
        }
    }

    /// The files below `dir` to read for an install line: workflows,
    /// scripts, documents and manifests, not build output.
    fn text_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if !matches!(
                    name.as_str(),
                    "target" | "node_modules" | ".venv" | "snapshots"
                ) {
                    text_files(&path, out);
                }
            } else if ["yml", "yaml", "sh", "md", "toml", "py", "js", "json", "ps1"]
                .iter()
                .any(|ext| name.ends_with(&format!(".{ext}")))
            {
                out.push(path);
            }
        }
    }

    /// Whether `line` installs the PyPI project `callgate` with pip, pipx,
    /// `uv pip` or `uv tool install`, or runs it with `uvx`, `uv tool run`
    /// or `pipx run` without `--from` or `--spec`. PyPI names compare
    /// without case. A word's quotes and commas, and a full stop at its end,
    /// are not part of it (the reviewer's finding on #604: the npm
    /// launcher's help ends `uvx callgate.`).
    fn installs_the_old_name(line: &str) -> bool {
        let project = |word: &str| {
            word.split(['=', '<', '>', '[', '~', '!', '@'])
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("callgate"))
        };
        // Each command alone: a code span, or a part between shell
        // separators.
        line.split([';', '|', '&', '`', '(', ')']).any(|command| {
            let words: Vec<&str> = command
                .split_whitespace()
                .map(|word| {
                    word.trim_matches(|c| matches!(c, '"' | '\'' | ','))
                        .trim_end_matches('.')
                })
                .filter(|word| !word.is_empty())
                .collect();
            words.iter().enumerate().any(|(at, word)| {
                let rest = &words[at + 1..];
                let installs =
                    ((word.ends_with("pip") || word.ends_with("pip3") || *word == "pipx")
                        && rest.first() == Some(&"install"))
                        || (*word == "uv"
                            && rest.first() == Some(&"tool")
                            && rest.get(1) == Some(&"install"));
                if installs && rest.iter().any(|w| project(w)) {
                    return true;
                }
                // A runner, and the words after it: `uvx`, `uv tool run`,
                // `pipx run`.
                let runs = match *word {
                    "uvx" => Some(rest),
                    "uv" if rest.first() == Some(&"tool") && rest.get(1) == Some(&"run") => {
                        Some(&rest[2..])
                    }
                    "pipx" if rest.first() == Some(&"run") => Some(&rest[1..]),
                    _ => None,
                };
                runs.is_some_and(|rest| {
                    match rest.iter().position(|w| *w == "--from" || *w == "--spec") {
                        Some(from) => rest.get(from + 1),
                        None => rest.iter().find(|w| !w.starts_with('-')),
                    }
                    .is_some_and(|w| project(w))
                })
            })
        })
    }

    /// #451, ruling 4: `THIRD-PARTY-NOTICES` is committed once, at the
    /// repository root; a build stages any other copy.
    #[test]
    fn exe_005_the_third_party_notices_are_committed_once_at_the_root() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let listed = Command::new("git")
            .args(["ls-files", "-z"])
            .current_dir(&root)
            .output()
            .expect("git ls-files");
        assert!(listed.status.success(), "git ls-files failed");
        let copies: Vec<String> = String::from_utf8_lossy(&listed.stdout)
            .split('\0')
            .filter(|path| path.rsplit('/').next() == Some("THIRD-PARTY-NOTICES"))
            .map(str::to_owned)
            .collect();
        assert_eq!(copies, ["THIRD-PARTY-NOTICES"]);
    }

    /// The index lines of a `THIRD-PARTY-NOTICES` text: each
    /// `<name> <version>, under <license>`, as `(name, version, license)`.
    fn index_lines(text: &str) -> Vec<(String, String, String)> {
        text.lines()
            .filter_map(|line| {
                let (crate_part, license) = line.split_once(", under ")?;
                let (name, version) = crate_part.split_once(' ')?;
                let semver = version.split(['-', '+']).next().unwrap_or_default();
                let parts: Vec<&str> = semver.split('.').collect();
                let well_formed = parts.len() == 3
                    && parts
                        .iter()
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    && !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    && !license.trim().is_empty();
                well_formed.then(|| {
                    (
                        name.to_owned(),
                        version.to_owned(),
                        license.trim().to_owned(),
                    )
                })
            })
            .collect()
    }

    /// #451, criterion 2, on the committed file: every index line names a
    /// crate at a version `Cargo.lock` has, in order and once; the crates
    /// whose licenses `NOTICE` already covers are there at their locked
    /// versions; and no workspace crate, nor `zstd-sys`, which only the
    /// type checker's build uses (ruling 3; ADR-020), is. That the file
    /// holds the whole closure is `cargo xtask package notices --check`'s.
    #[test]
    fn exe_005_the_root_third_party_notices_are_true_of_cargo_lock() {
        use std::collections::BTreeSet;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let notices = fs::read_to_string(root.join("THIRD-PARTY-NOTICES"))
            .expect("THIRD-PARTY-NOTICES at the repository root (#451, ruling 4)");
        let lock = toml_json(&fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock"));
        let field = |package: &serde_json::Value, key: &str| {
            package
                .get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_else(|| panic!("a package with no {key}"))
                .to_owned()
        };
        let locked: BTreeSet<(String, String)> = lock
            .get("package")
            .and_then(serde_json::Value::as_array)
            .expect("packages")
            .iter()
            .map(|package| (field(package, "name"), field(package, "version")))
            .collect();
        let index = index_lines(&notices);
        assert!(!index.is_empty(), "no index line in THIRD-PARTY-NOTICES");
        let named: Vec<(String, String)> = index
            .iter()
            .map(|(n, v, _)| (n.clone(), v.clone()))
            .collect();
        for entry in &named {
            assert!(
                locked.contains(entry),
                "{} {} is not in Cargo.lock",
                entry.0,
                entry.1
            );
        }
        let mut sorted = named.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(named, sorted, "index lines out of order, or given twice");
        for name in NOTICED {
            let versions: Vec<&String> = locked
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v)
                .collect();
            for version in versions {
                assert!(
                    named.contains(&(name.to_owned(), version.clone())),
                    "{name} {version} has no index line"
                );
            }
        }
        for (name, _) in &named {
            assert!(
                !name.starts_with("callgate") && name != "xtask" && name != "zstd-sys",
                "{name} is not a third-party crate that ships"
            );
        }
    }

    /// The closure of the tests below.
    const CLOSURE: [(&str, &str); 3] = [
        ("anyhow", "1.0.98"),
        ("serde", "1.0.228"),
        ("syn", "2.0.100"),
    ];

    /// #451, criterion 2 (the drift check's predicate): a crate of the
    /// closure left out, a stale version, a crate not in the closure, an
    /// entry given twice and entries out of order are each caught, and the
    /// problem names the crate.
    #[test]
    fn exe_005_a_crate_of_the_closure_with_no_entry_fails() {
        let file = |lines: &[&str]| {
            let mut text = String::from("Third-party notices\n\n");
            for line in lines {
                text.push_str(line);
                text.push_str("\n\nthe license text\n\n");
            }
            text
        };
        let all = [
            "anyhow 1.0.98, under MIT",
            "serde 1.0.228, under MIT",
            "syn 2.0.100, under MIT",
        ];
        assert_eq!(
            notices_problems(&CLOSURE, &file(&all)),
            Vec::<String>::new()
        );

        let cases: [(&str, Vec<&str>, &[&str]); 5] = [
            ("left out", vec![all[0], all[2]], &["serde 1.0.228"]),
            (
                "stale",
                vec![all[0], "serde 1.0.200, under MIT", all[2]],
                &["serde 1.0.228", "serde 1.0.200"],
            ),
            (
                "not in the closure",
                vec![all[0], "regex 1.11.1, under MIT", all[1], all[2]],
                &["regex 1.11.1"],
            ),
            (
                "given twice",
                vec![all[0], all[1], all[1], all[2]],
                &["serde 1.0.228"],
            ),
            ("out of order", vec![all[1], all[0], all[2]], &[]),
        ];
        for (case, lines, named) in cases {
            let problems = notices_problems(&CLOSURE, &file(&lines));
            assert!(!problems.is_empty(), "{case}: passed");
            for crate_version in named {
                assert!(
                    problems.iter().any(|p| p.contains(crate_version)),
                    "{case}: {crate_version} not named in {problems:?}"
                );
            }
        }
    }

    // --- #451, criterion 3: each text from the crate's own files -------------------------------

    const MIT_TEXT: &str = "MIT License\n\nCopyright (c) 2026 The Authors\n\n\
        Permission is hereby granted, free of charge, to any person obtaining a copy\n\
        of this software and associated documentation files (the \"Software\"), to deal\n\
        in the Software without restriction, including without limitation the rights\n\
        to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n\
        copies of the Software, and to permit persons to whom the Software is\n\
        furnished to do so, subject to the following conditions:\n\n\
        The above copyright notice and this permission notice shall be included in all\n\
        copies or substantial portions of the Software.\n\n\
        THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n\
        IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n\
        FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n\
        AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n\
        LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n\
        OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n\
        SOFTWARE.\n";

    const ISC_TEXT: &str = "ISC License\n\nCopyright (c) 2026 The Authors\n\n\
        Permission to use, copy, modify, and/or distribute this software for any\n\
        purpose with or without fee is hereby granted, provided that the above\n\
        copyright notice and this permission notice appear in all copies.\n\n\
        THE SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHOR DISCLAIMS ALL WARRANTIES\n\
        WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF\n\
        MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR\n\
        ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES\n\
        WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN\n\
        ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF\n\
        OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.\n";

    /// The generator's config in the tests below.
    const ABOUT: &str = "accepted = [\"MIT\", \"ISC\"]\n";

    /// A made-up crate's packaged source in `dir`: a `Cargo.toml` with
    /// `license` and the given files.
    fn made_up_crate(dir: &Path, name: &str, license: &str, files: &[(&str, &str)]) -> PathBuf {
        let crate_dir = dir.join(format!("{name}-0.1.0"));
        fs::create_dir_all(crate_dir.join("src")).expect("the crate's directory");
        fs::write(
            crate_dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nlicense = \"{license}\"\n"),
        )
        .expect("Cargo.toml");
        fs::write(crate_dir.join("src/lib.rs"), "//! A crate.\n").expect("lib.rs");
        fs::write(
            crate_dir.join("README.md"),
            "# A crate\n\nIt does things.\n",
        )
        .expect("README");
        for (file, text) in files {
            fs::write(crate_dir.join(file), text).expect("a file");
        }
        crate_dir
    }

    /// #451, criterion 3: a crate passes only when each text its license
    /// needs is in its own files; one with no license file is refused by
    /// name, with no text filled in; an `AND` needs every text; an `OR`
    /// needs the text of the license taken; a license not accepted fails.
    #[test]
    fn exe_005_a_crate_with_no_license_text_of_its_own_is_refused_by_name() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let passing = [
            made_up_crate(dir.path(), "one-file", "MIT", &[("LICENSE", MIT_TEXT)]),
            made_up_crate(
                dir.path(),
                "either",
                "ISC OR MIT",
                &[("LICENSE-MIT", MIT_TEXT)],
            ),
            made_up_crate(
                dir.path(),
                "both",
                "MIT AND ISC",
                &[("LICENSE-MIT", MIT_TEXT), ("LICENSE-ISC", ISC_TEXT)],
            ),
        ];
        for crate_dir in &passing {
            assert_eq!(
                crate_license_problems(crate_dir, ABOUT),
                Vec::<String>::new(),
                "{}",
                crate_dir.display()
            );
        }
        let refused = [
            made_up_crate(dir.path(), "no-text-crate", "MIT", &[]),
            made_up_crate(
                dir.path(),
                "half-of-and",
                "MIT AND ISC",
                &[("LICENSE-MIT", MIT_TEXT)],
            ),
            made_up_crate(
                dir.path(),
                "not-accepted",
                "GPL-3.0-only",
                &[("LICENSE", "GNU GPL\n")],
            ),
        ];
        for crate_dir in &refused {
            let name = crate_dir.file_name().expect("a name").to_string_lossy();
            let named = name.replacen("-0.1.0", " 0.1.0", 1);
            let problems = crate_license_problems(crate_dir, ABOUT);
            assert!(!problems.is_empty(), "{name} passed");
            assert!(
                problems.iter().all(|p| p.contains(&named)),
                "{name}: {problems:?}"
            );
        }
    }

    /// The SHA-256 of `bytes`, in lowercase hex, as `about.toml` writes it.
    fn sha256_hex(bytes: &[u8]) -> String {
        use std::io::Write;
        let mut child = Command::new("python3")
            .args([
                "-I",
                "-c",
                "import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("python3");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write");
        let output = child.wait_with_output().expect("python3");
        String::from_utf8(output.stdout)
            .expect("hex")
            .trim()
            .to_owned()
    }

    /// #451, criterion 3: a clarification committed in `about.toml` stands
    /// for a crate's text only when the file it names is in the crate with
    /// that sha256; a wrong hash or a missing file is refused by name.
    #[test]
    fn exe_005_a_clarification_counts_only_with_its_files_hash() {
        let dir = tempfile::tempdir().expect("a crates directory");
        let notes = format!("Notes.\n\n{MIT_TEXT}");
        let crate_dir = made_up_crate(dir.path(), "clarified", "MIT", &[("NOTES.txt", &notes)]);
        let about = |path: &str, checksum: &str| {
            format!(
                "{ABOUT}\n[clarified.clarify]\nlicense = \"MIT\"\n\n\
                 [[clarified.clarify.files]]\npath = \"{path}\"\nlicense = \"MIT\"\n\
                 checksum = \"{checksum}\"\n"
            )
        };
        let good = sha256_hex(notes.as_bytes());
        assert_eq!(
            crate_license_problems(&crate_dir, &about("NOTES.txt", &good)),
            Vec::<String>::new()
        );
        assert!(
            !crate_license_problems(&crate_dir, ABOUT).is_empty(),
            "no clarification and no license file passed"
        );
        let wrong = sha256_hex(b"another file");
        for (path, checksum) in [
            ("NOTES.txt", wrong.as_str()),
            ("MISSING.txt", good.as_str()),
        ] {
            let problems = crate_license_problems(&crate_dir, &about(path, checksum));
            assert!(!problems.is_empty(), "{path} with {checksum} passed");
            assert!(
                problems.iter().all(|p| p.contains("clarified 0.1.0")),
                "{problems:?}"
            );
        }
    }

    /// #451, criterion 3: one order decides every choice, and the result
    /// says which license a crate is taken under.
    #[test]
    fn exe_005_one_order_decides_which_license_a_choice_is_taken_under() {
        let cases: [(&str, &[&str], &str); 6] = [
            ("MIT OR Apache-2.0", &["Apache-2.0", "MIT"], "Apache-2.0"),
            ("MIT OR Apache-2.0", &["MIT", "Apache-2.0"], "MIT"),
            ("MIT OR GPL-3.0-only", &["Apache-2.0", "MIT"], "MIT"),
            (
                "(MIT OR Apache-2.0) AND Unicode-3.0",
                &["Apache-2.0", "MIT", "Unicode-3.0"],
                "Apache-2.0 AND Unicode-3.0",
            ),
            ("MIT AND ISC", &["ISC", "MIT"], "MIT AND ISC"),
            (
                "Apache-2.0 WITH LLVM-exception",
                &["Apache-2.0 WITH LLVM-exception"],
                "Apache-2.0 WITH LLVM-exception",
            ),
        ];
        for (expression, accepted, taken) in cases {
            assert_eq!(
                taken_under(expression, accepted).as_deref(),
                Ok(taken),
                "{expression} with {accepted:?}"
            );
        }
        for expression in ["GPL-3.0-only", "MIT AND GPL-3.0-only"] {
            let error = taken_under(expression, &["MIT", "Apache-2.0"]).expect_err("not accepted");
            assert!(error.contains("GPL-3.0-only"), "{expression}: {error}");
        }
    }

    /// #451, criterion 3: the licenses the generator accepts are
    /// `deny.toml`'s, its `allow` list and each crate's exception; it leaves
    /// out build and dev dependencies, and reads the closure over the
    /// release targets of release.md (ruling 3).
    #[test]
    fn exe_005_the_generator_accepts_what_cargo_deny_allows() {
        use std::collections::BTreeSet;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let read = |file: &str| {
            toml_json(
                &fs::read_to_string(root.join(file))
                    .unwrap_or_else(|_| panic!("{file} at the repository root (#451, ruling 1)")),
            )
        };
        let about = read("about.toml");
        let deny = read("deny.toml");
        let strings = |value: &serde_json::Value| -> BTreeSet<String> {
            value
                .as_array()
                .expect("a list")
                .iter()
                .map(|v| v.as_str().expect("a string").to_owned())
                .collect()
        };
        let licenses = deny.get("licenses").expect("deny.toml's [licenses]");
        assert_eq!(
            strings(about.get("accepted").expect("about.toml's accepted")),
            strings(licenses.get("allow").expect("deny.toml's allow")),
            "about.toml's accepted and deny.toml's allow differ"
        );
        let exceptions: BTreeSet<(String, BTreeSet<String>)> = licenses
            .get("exceptions")
            .and_then(serde_json::Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|exception| {
                        let name = exception.get("crate").and_then(serde_json::Value::as_str);
                        let allow = exception.get("allow").expect("an exception's allow");
                        (
                            name.expect("an exception's crate").to_owned(),
                            strings(allow),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let per_crate: BTreeSet<(String, BTreeSet<String>)> = about
            .as_object()
            .expect("about.toml is a table")
            .iter()
            .filter_map(|(name, value)| {
                let accepted = value.as_object()?.get("accepted")?;
                Some((name.clone(), strings(accepted)))
            })
            .collect();
        assert_eq!(
            per_crate, exceptions,
            "about.toml's crate exceptions and deny.toml's differ"
        );
        for key in ["ignore-build-dependencies", "ignore-dev-dependencies"] {
            assert_eq!(
                about.get(key).and_then(serde_json::Value::as_bool),
                Some(true),
                "{key}"
            );
        }
        let targets: BTreeSet<String> =
            strings(about.get("targets").expect("about.toml's targets"));
        let release: BTreeSet<String> = [
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
            "aarch64-unknown-linux-musl",
            "x86_64-pc-windows-msvc",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(
            targets, release,
            "about.toml's targets are not release.md's"
        );
    }

    /// Writes an image's archive at `path` as `docker save` and Buildx do: a
    /// tar that is an OCI layout. `layers` are the image's layers from the
    /// base up, each a list of members as [`WRITE_ODD_ARCHIVE`] takes them.
    /// Beside the image's manifest the index has a build attestation's, as
    /// Buildx adds one. `fault` breaks one thing: `missing` leaves out the
    /// last layer's blob, `changed` alters it under its old digest,
    /// `config missing` and `config changed` do so to the config's, `damaged`
    /// spoils the header of the last layer's second member and `cut` ends the
    /// layer inside it, both under the right digest, `two` lists a second
    /// image, and `none` lists no image.
    const WRITE_IMAGE: &str = r#"
import gzip, hashlib, io, json, sys, tarfile
path, layers, fault = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3]
blobs = {}
def put(body, media):
    digest = hashlib.sha256(body).hexdigest()
    blobs[digest] = body
    return {"mediaType": media, "digest": "sha256:" + digest, "size": len(body)}
def packed(members, fault=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as layer:
        for name, kind, data in members:
            info = tarfile.TarInfo(name)
            body = data.encode() if kind == "file" else b""
            info.size = len(body)
            if kind == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, data
            elif kind == "hardlink":
                info.type, info.linkname = tarfile.LNKTYPE, data
            elif kind == "dir":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
            layer.addfile(info, io.BytesIO(body))
    raw = bytearray(raw.getvalue())
    if fault in ("damaged", "cut"):
        second = tarfile.open(fileobj=io.BytesIO(raw)).getmembers()[1].offset
        if fault == "cut":
            del raw[second + 100:]
        else:
            raw[second + 148:second + 156] = b"spoiled!"
    return gzip.compress(bytes(raw), mtime=0)
OCI = "application/vnd.oci.image."
def image(layers, os, fault=None):
    config = put(json.dumps({"os": os, "architecture": "amd64"}).encode(), OCI + "config.v1+json")
    parts = [put(packed(members, fault if members is layers[-1] else None), OCI + "layer.v1.tar+gzip") for members in layers]
    manifest = {"schemaVersion": 2, "mediaType": OCI + "manifest.v1+json", "config": config, "layers": parts}
    return dict(put(json.dumps(manifest).encode(), OCI + "manifest.v1+json"),
                platform={"os": os, "architecture": "amd64"}), parts, config
main, parts, config = image(layers, "linux", fault)
proof, _, _ = image([[["proof.json", "file", "{}"]]], "unknown")
proof["annotations"] = {"vnd.docker.reference.type": "attestation-manifest"}
listed = {"none": [proof], "two": [main, image([[["other", "file", "x"]]], "linux")[0]]}.get(fault, [main, proof])
inner = put(json.dumps({"schemaVersion": 2, "mediaType": OCI + "index.v1+json", "manifests": listed}).encode(), OCI + "index.v1+json")
last = parts[-1]["digest"].split(":")[1]
if fault == "missing":
    del blobs[last]
elif fault == "changed":
    blobs[last] = packed([["changed", "file", "x"]])
elif fault == "config missing":
    del blobs[config["digest"].split(":")[1]]
elif fault == "config changed":
    blobs[config["digest"].split(":")[1]] = b"{}"
with tarfile.open(path, "w") as archive:
    def add(name, body):
        info = tarfile.TarInfo(name)
        info.size = len(body)
        archive.addfile(info, io.BytesIO(body))
    add("oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
    add("index.json", json.dumps({"schemaVersion": 2, "manifests": [inner]}).encode())
    for digest, body in blobs.items():
        add("blobs/sha256/" + digest, body)
"#;

    /// Where an image keeps callgate's license files.
    const IMAGE_AT: &str = "usr/share/doc/callgate/";

    /// The license files `verify` asks of an image: it holds the binaries.
    const IMAGE_LICENSES: [&str; 4] = [
        "LICENSE",
        "NOTICE",
        "licenses/MPL-2.0.txt",
        "THIRD-PARTY-NOTICES",
    ];

    type Layer = Vec<(String, String, String)>;

    fn member(name: &str, kind: &str, data: &str) -> (String, String, String) {
        (name.to_owned(), kind.to_owned(), data.to_owned())
    }

    /// The layers of a right image, without the license files `lacking`: a
    /// base, the license files at `at`, and the binaries.
    fn image_layers(root: &Path, at: &str, lacking: &[&str]) -> Vec<Layer> {
        let licenses = IMAGE_LICENSES
            .iter()
            .filter(|file| !lacking.contains(file))
            .map(|file| {
                let text = fs::read_to_string(root.join(file)).expect("a root license file");
                member(&format!("{at}{file}"), "file", &text)
            })
            .collect();
        vec![
            vec![member(
                "etc/ssl/certs/ca-certificates.crt",
                "file",
                "roots\n",
            )],
            licenses,
            vec![member("usr/local/bin/callgate", "file", ELF_MEMBER)],
        ]
    }

    /// Writes the image of `layers` in `dir`, and what `verify` says of it.
    fn image_failures(root: &Path, dir: &Path, layers: &[Layer], fault: &str) -> Vec<String> {
        image_failures_as("callgate-linux-amd64.oci.tar", root, dir, layers, fault)
    }

    /// [`image_failures`] of an archive of that name.
    fn image_failures_as(
        name: &str,
        root: &Path,
        dir: &Path,
        layers: &[Layer],
        fault: &str,
    ) -> Vec<String> {
        let path = dir.join(name);
        let status = Command::new("python3")
            .args(["-I", "-c", WRITE_IMAGE])
            .arg(&path)
            .arg(serde_json::to_string(layers).expect("JSON"))
            .arg(fault)
            .status()
            .expect("python3");
        assert!(status.success(), "cannot write {}", path.display());
        let failures = verify_failures(root, &path);
        let shown = path.display().to_string();
        assert!(
            failures.iter().all(|failure| failure.contains(&shown)),
            "a failure does not name the artifact: {failures:?}"
        );
        failures
    }

    /// DX-004 (#703, ruling 4), and #32: `verify` reads an image with a
    /// script of its own, which looks for a build that nothing ships too.
    #[test]
    fn dx_004_verify_refuses_an_image_built_for_prompt_rounds() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for (mark, feature) in BUILD_MARKS {
            let mark = std::str::from_utf8(mark).expect("text");
            let built = format!("{ELF_MEMBER}..{mark}..");
            let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
            layers.push(vec![member("usr/local/bin/callgate", "file", &built)]);
            let failures = image_failures(root.path(), dir.path(), &layers, "");
            assert!(
                failures.len() == 1
                    && failures[0].contains("usr/local/bin/callgate")
                    && failures[0].contains(feature),
                "{failures:?}"
            );
            // A layer over it holds the binary that ships, and a document
            // may name the feature.
            layers.push(vec![
                member("usr/local/bin/callgate", "file", ELF_MEMBER),
                member(&format!("{IMAGE_AT}README.md"), "file", mark),
            ]);
            assert_eq!(
                image_failures(root.path(), dir.path(), &layers, ""),
                Vec::<String>::new()
            );
        }
    }

    /// #692, criterion 3: an image that holds each license file under
    /// `usr/share/doc/callgate/` passes, whichever layers they are in and
    /// with a build attestation beside it. One that lacks a file fails once,
    /// naming it.
    #[test]
    fn ops_004_verify_asks_an_image_for_each_license_file() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let layers = image_layers(root.path(), IMAGE_AT, &[]);
        assert_eq!(
            image_failures(root.path(), dir.path(), &layers, ""),
            Vec::<String>::new()
        );
        for file in IMAGE_LICENSES {
            let layers = image_layers(root.path(), IMAGE_AT, &[file]);
            let failures = image_failures(root.path(), dir.path(), &layers, "");
            assert!(
                failures.len() == 1
                    && failures[0].contains(&format!("has no {file} "))
                    && failures[0].contains(IMAGE_AT),
                "without {file}: {failures:?}"
            );
        }
        // An image whose binaries went missing owes its notices all the same.
        let mut layers = image_layers(root.path(), IMAGE_AT, &["THIRD-PARTY-NOTICES"]);
        layers.pop();
        let failures = image_failures(root.path(), dir.path(), &layers, "");
        assert!(
            failures.len() == 1 && failures[0].contains("has no THIRD-PARTY-NOTICES "),
            "{failures:?}"
        );
    }

    /// #692, criterion 3: a license file anywhere else in an image does not
    /// count, a base's own under `usr/share/doc/` among them.
    #[test]
    fn ops_004_verify_counts_an_images_license_files_only_in_callgates_directory() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for at in [
            "",
            "usr/share/doc/",
            "usr/share/doc/base/",
            "x/usr/share/doc/callgate/",
        ] {
            let layers = image_layers(root.path(), at, &[]);
            let failures = image_failures(root.path(), dir.path(), &layers, "");
            assert_eq!(failures.len(), IMAGE_LICENSES.len(), "{at:?}: {failures:?}");
        }
    }

    /// #692, criterion 3: an image's `THIRD-PARTY-NOTICES` is the root's,
    /// byte for byte, and none of its license files is empty. A wrong copy
    /// that a later layer replaces with the root's is not in the image.
    #[test]
    fn ops_004_verify_compares_the_copy_an_image_ends_with() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let notices = format!("{IMAGE_AT}THIRD-PARTY-NOTICES");
        let stale = ROOT_NOTICES.replace("1.0.228", "1.0.227");
        let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
        layers.push(vec![member(&notices, "file", &stale)]);
        let failures = image_failures(root.path(), dir.path(), &layers, "");
        assert!(
            failures.len() == 1 && failures[0].contains("THIRD-PARTY-NOTICES differs"),
            "{failures:?}"
        );
        layers.push(vec![member(&notices, "file", ROOT_NOTICES)]);
        assert_eq!(
            image_failures(root.path(), dir.path(), &layers, ""),
            Vec::<String>::new()
        );
        layers.push(vec![member(&format!("{IMAGE_AT}LICENSE"), "file", "")]);
        let failures = image_failures(root.path(), dir.path(), &layers, "");
        assert!(
            failures.len() == 1 && failures[0].contains("LICENSE is empty"),
            "{failures:?}"
        );
    }

    /// The reviewer's read of d6cb12d7, case b: a layer whose listing stops
    /// early, at a damaged header or in the middle of one, is refused, though
    /// its blob is what its digest says.
    #[test]
    fn ops_004_verify_refuses_a_layer_that_is_damaged_past_its_first_member() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
        layers.push(vec![member("a", "file", "1"), member("b", "file", "2")]);
        assert_eq!(
            image_failures(root.path(), dir.path(), &layers, ""),
            Vec::<String>::new()
        );
        for fault in ["damaged", "cut"] {
            let failures = image_failures(root.path(), dir.path(), &layers, fault);
            assert!(
                failures.len() == 1 && failures[0].contains("cannot read it as an image: "),
                "{fault}: {failures:?}"
            );
        }
    }

    /// The same read, case c: an opaque marker at the image's root hides
    /// every file of the layers below it.
    #[test]
    fn ops_004_verify_reads_an_opaque_marker_at_an_images_root() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
        layers.push(vec![member(".wh..wh..opq", "file", "")]);
        let failures = image_failures(root.path(), dir.path(), &layers, "");
        assert_eq!(failures.len(), IMAGE_LICENSES.len(), "{failures:?}");
    }

    /// The same read, case d: a whiteout under a link is refused, as a file
    /// there is: what it takes away depends on who follows the link.
    #[test]
    fn ops_004_verify_refuses_a_whiteout_under_a_link() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        for marker in ["doc/.wh.NOTICE", "doc/.wh..wh..opq", "doc/NOTICE"] {
            let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
            layers.push(vec![member("doc", "symlink", "usr/share/doc/callgate")]);
            layers.push(vec![member(marker, "file", "")]);
            let failures = image_failures(root.path(), dir.path(), &layers, "");
            assert!(
                failures.len() == 1 && failures[0].contains("lies under a file or a link"),
                "{marker}: {failures:?}"
            );
        }
    }

    /// The architect's ruling 8167791335: an image is for the architecture
    /// its archive's name says, and a name that says none is refused.
    #[test]
    fn ops_004_verify_refuses_an_image_for_another_architecture_than_its_name() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let layers = image_layers(root.path(), IMAGE_AT, &[]);
        for name in ["callgate-linux-arm64.oci.tar", "callgate.oci.tar"] {
            let failures = image_failures_as(name, root.path(), dir.path(), &layers, "");
            assert!(
                failures.len() == 1 && failures[0].contains("an image for linux/amd64"),
                "{name}: {failures:?}"
            );
        }
    }

    /// #692, criterion 3: a license file a later layer takes away is not in
    /// the image: by its own whiteout, by its directory's, by an opaque
    /// directory, or by a link or a directory put in its place.
    #[test]
    fn ops_004_verify_reads_an_image_as_its_layers_leave_it() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let at = |name: &str| format!("{IMAGE_AT}{name}");
        let one = 1;
        let all = IMAGE_LICENSES.len();
        let cases = [
            (member(&at(".wh.THIRD-PARTY-NOTICES"), "file", ""), one),
            (
                member(&at("THIRD-PARTY-NOTICES"), "symlink", "LICENSE"),
                one,
            ),
            (
                member(&at("THIRD-PARTY-NOTICES"), "hardlink", "etc/motd"),
                one,
            ),
            (member(&at("THIRD-PARTY-NOTICES"), "dir", ""), one),
            (member("usr/share/doc/.wh.callgate", "file", ""), all),
            (member(&at(".wh..wh..opq"), "file", ""), all),
            (member("usr/share/doc/callgate", "symlink", "base"), all),
        ];
        for (last, lost) in cases {
            let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
            layers.push(vec![last.clone()]);
            let failures = image_failures(root.path(), dir.path(), &layers, "");
            assert_eq!(failures.len(), lost, "{last:?}: {failures:?}");
        }
        // An opaque directory hides the layers below it, not its own.
        let mut layers = image_layers(root.path(), IMAGE_AT, &[]);
        let mut again = image_layers(root.path(), IMAGE_AT, &[]).remove(1);
        again.push(member(&at(".wh..wh..opq"), "file", ""));
        layers.push(again);
        assert_eq!(
            image_failures(root.path(), dir.path(), &layers, ""),
            Vec::<String>::new()
        );
    }

    /// #692, criterion 3: an archive that is not one whole image is one
    /// failure: a layer that is missing or is not what its digest says, no
    /// image or two of them, and a file that is no archive.
    #[test]
    fn ops_004_verify_refuses_an_image_it_cannot_read_whole() {
        let root = verify_root();
        let dir = tempfile::tempdir().expect("an artifact directory");
        let layers = image_layers(root.path(), IMAGE_AT, &[]);
        for (fault, reason) in [
            ("missing", "it has no blobs/sha256/"),
            ("changed", "a blob is not what its digest says"),
            ("two", "it holds 2 images, not one"),
            ("none", "it holds 0 images, not one"),
            ("config missing", "it has no blobs/sha256/"),
            ("config changed", "a blob is not what its digest says"),
        ] {
            let failures = image_failures(root.path(), dir.path(), &layers, fault);
            assert!(
                failures.len() == 1
                    && failures[0].contains(&format!("cannot read it as an image: {reason}")),
                "{fault}: {failures:?}"
            );
        }
        let path = dir.path().join("callgate-linux-arm64.oci.tar");
        fs::write(&path, "no archive").expect("a file");
        let failures = verify_failures(root.path(), &path);
        assert!(
            failures.len() == 1 && failures[0].contains("cannot read it as an image"),
            "{failures:?}"
        );
    }

    /// #692, the ruling on its base: the image's CA roots come from
    /// `webpki-root-certs`, which no binary links. The notices hold it at its
    /// locked version, with its text, and say where it ships.
    #[test]
    fn ops_004_the_third_party_notices_name_the_images_root_certificates() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let notices = fs::read_to_string(root.join("THIRD-PARTY-NOTICES")).expect("the notices");
        let lock = toml_json(&fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock"));
        let version = lock["package"]
            .as_array()
            .expect("packages")
            .iter()
            .find(|package| package["name"] == "webpki-root-certs")
            .and_then(|package| package["version"].as_str())
            .expect("webpki-root-certs in Cargo.lock");
        let line = format!("webpki-root-certs {version}, under CDLA-Permissive-2.0");
        assert!(notices.lines().any(|l| l == line), "no line {line:?}");
        let text = format!("  webpki-root-certs {version}: LICENSE in its package");
        assert!(notices.lines().any(|l| l == text), "no line {text:?}");
        let header = notices
            .split("\nCrates\n------\n")
            .next()
            .expect("a header");
        for words in [
            "container image",
            "webpki-root-certs",
            "/etc/ssl/certs/ca-certificates.crt",
        ] {
            assert!(header.contains(words), "the header lacks {words:?}");
        }
    }

    /// #692, criteria 1, 3 and 7: the `image` job builds both platforms on
    /// their own runners, from what `binary` made, verifies the archive and
    /// tests it before it uploads it, and pushes nothing.
    #[test]
    fn ops_004_the_image_job_verifies_and_tests_what_it_uploads() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workflow = fs::read_to_string(root.join(".github/workflows/prerelease-build.yml"))
            .expect("prerelease-build.yml");
        let jobs = workflow_jobs(&workflow);
        let (_, lines) = jobs
            .iter()
            .find(|(job, _)| job == "image")
            .expect("an `image` job");
        let at = |words: &[&str]| {
            lines
                .iter()
                .position(|line| words.iter().all(|word| line.contains(word)))
                .unwrap_or_else(|| panic!("the image job has no line with {words:?}"))
        };
        at(&["needs: binary"]);
        at(&["runner: ubuntu-24.04,"]);
        at(&["runner: ubuntu-24.04-arm,"]);
        let steps = [
            at(&["uses: actions/download-artifact@"]),
            at(&["scripts/image-build.sh"]),
            at(&["package verify", ".oci.tar"]),
            at(&["docker load"]),
            at(&["scripts/image-smoke.py"]),
            at(&["uses: actions/upload-artifact@"]),
        ];
        assert!(steps.is_sorted(), "the steps are out of order: {steps:?}");
        for word in [
            "docker push",
            "--push",
            "docker login",
            "secrets.",
            "packages: write",
            "--privileged",
        ] {
            assert!(
                !lines.iter().any(|line| line.contains(word)),
                "the image job has {word:?}"
            );
        }
    }
}
