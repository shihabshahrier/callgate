//! Developer automation for the callgate workspace: `cargo xtask <command>`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod advisories;
mod bench;
mod bench_ab;
mod changelog;
mod check_fuzz;
mod ci;
mod conformance;
mod join_errors;
mod notices;
mod oracle;
mod package;
mod protected_diff;
mod quickstart;
mod reconcile;
mod release;
mod roots;
mod schema_deps;
mod search_eval;
mod site;
mod worker;

const GIB: u64 = 1024 * 1024 * 1024;

/// Heavy jobs stop below this much free space (8 GiB, what `df -h` shows as `8.0G`).
const MIN_FREE_BYTES: u64 = 8 * GIB;

/// Directories never searched for `target/` directories.
const SKIP_DIRS: &[&str] = &[".git", "node_modules", ".venv"];

const USAGE: &str = "usage: cargo xtask <command>

commands:
  advisories [--base <rev>]              cargo-deny's advisories check (#343): a finding fails
                                         when the change from <rev> (default origin/main)
                                         touches a Cargo.lock, a Cargo.toml or deny.toml, and
                                         is a warning otherwise; an empty <rev> (a push to
                                         main) fails on every finding
  bench-check                            run the G7 benches (gate overhead, Tier 0 latency)
                                         in release mode against overview.md's budgets,
                                         write target/bench/phase1.json; fails on any miss
  ci [--base <rev>]                      run every check .github/workflows/ci.yml runs on a
                                         pull request (base: origin/main) and print a report
                                         headed by the commit, to post on the pull request
  check-fuzz [--root <dir>]              check that every type marked UntrustedParser has a
                                         fuzz target and every target names what it fuzzes
                                         (TRU-003; root: the workspace)
  changelog --check [--base <rev>]       validate the changelog.d/ fragments; with --base,
                                         also fail when crates/ changed since <rev> and no
                                         fragment was added
  changelog --release [--date <date>]    move the fragments into CHANGELOG.md under the
                                         workspace version (date YYYY-MM-DD, default today
                                         in UTC) and delete them
  disk                                   print the size of each target/ directory and the
                                         free space; fails when free space is under 8 GiB
  join-errors                            check that no JoinError is shown as text but through
                                         callgate_proto::join_error_text (#43)
  mcp-conformance                        run the official MCP conformance suite against
                                         callgate serve (passthrough, in front of the
                                         everything server) on both protocol revisions
  oracle-diff <cases.json> <out.json>    decide BikroyBuddy's oracle cases with callgate's own
                                         config loader and gate, and write the results
                                         (docs/reference/oracle-diff.md)
  site stage --root <repo> --out <dir>  stage the documentation site's pages, theme and images
                                         at the repository's paths (DX-003, #693)
  site build [--root <repo>]             stage and build the site into target/site/book with
                                         mdBook 0.5.4 (site/README.md has the steps)
  site check [--root <repo>] [--book <dir>] [--default-theme <dir>]
                                         check the built site: its policy, references, files,
                                         theme and links
  quickstart --page <quickstart.html> --mock <mock-mcp-server> [--wheels <dir>]
             [--secrets file|keychain] [--limit-s <seconds>]
                                         run the site's quickstart page's blocks in an empty
                                         HOME, play its client, and fail past 60 s (DX-003)
  reconcile --journal <db> --calls <jsonl> [--server <name>]
                                         pair a gate run's downstream calls (BikroyBuddy's
                                         export-calls) with callgate's allow decisions (I1)
  package --check                        build and validate the crates.io, PyPI and npm
                                         packages without publishing anything
  package verify <artifact>...           check that each built artifact (.crate, wheel,
                                         release archive, npm tarball, image) holds the license
                                         files its kind keeps, and THIRD-PARTY-NOTICES
                                         where a binary is (#451)
  package roots <file>                   write the container image's CA roots, those of
                                         webpki-root-certs at its locked version, as one
                                         PEM bundle (#692)
  package notices [--check]              write THIRD-PARTY-NOTICES with cargo-about from
                                         Cargo.lock and about.toml; --check compares it
                                         with the committed file and names the crates
                                         that differ (#451)
  npm-platform <name> <binary> <out-dir> write the npm platform package for <name>
                                         (for example linux-x64) with <binary> and the
                                         callgate-worker beside it in it
  protected-diff [--cases N --seed S]    the random-input differential of the gate's
                                         protected-path check against real Node and
                                         Python readers (GAT-002): the corpus of earlier
                                         misses, then 100000 cases at seed 309; any miss
                                         fails (needs python3 and node)
  release decide [--root <dir>] --event <event> --ref <ref> [--before <commit>]
                 [--version <version> --dry-run true|false]
                                         whether this run of release.yml builds and
                                         publishes (TRU-004)
  release prepare <version> [--date <date>] [--root <dir>]
                                         write <version> wherever the tree holds the
                                         workspace's, and move the changelog's fragments
                                         under it; commits nothing
  release wait-ci --repository <owner/name> --commit <commit> --seconds <n> --every <n>
                                         wait until the ci.yml run of that push to main
                                         has passed; fails when it ends otherwise, or
                                         when it has not passed in <n> seconds
  release installer --version <version> --digests <file> --out <file>
                                         write packaging/install.sh with the version and
                                         the digest of each archive in it
  release sboms --version <version> --out <dir>
                                         write the SBOM of each binary and target, by
                                         cargo-cyclonedx, cut to what cargo tree resolves
  release digests <file>…                the SHA-256 digest and the name of each file
  release collect --version <version> --from <dir> --digests <file> --out <dir>
                                         take the files the other jobs uploaded, each
                                         with the digest its job recorded, into a
                                         directory for each registry
  release sums --version <version> --files <dir> --digests <file>
                                         the SHA256SUMS of those directories; fails when
                                         a file is missing, on no list, or not the one
                                         its job recorded
  release image make --version <version> --built <dir> --digests <file> --out <dir>
                                         one index of the two container images of
                                         <dir>, as an OCI layout; prints its record
  release image publish|finish --version <version> --layout <dir> --digests <file>
                               --seconds <n> --every <n>
                                         push that layout under its version and read it
                                         back; then, once anyone can read it, move
                                         latest. Asks as GITHUB_ACTOR, with the token in
                                         REGISTRY_TOKEN
  release image login --out <file>       the file with that token for actions/attest
  release image status --version <version> --digests <file>
                                         the image's line of the summary
  release image dry-run --version <version> --layout <dir> --digests <file>
                                         the same copy, into a layout here
  release publish crates-io|npm|github <options>
  release stage pypi <options> --out <dir>
  release confirm <registry> <options>
  release dry-run crates-io|pypi|npm <options>
                                         upload what the registry does not hold; copy it
                                         to <dir>, for PyPI's action; wait until the
                                         registry shows all of it; or each registry's
                                         own dry run. <options>: --version <version>
                                         --built <dir> --digests <SHA256SUMS>
                                         --repository <owner/name> --commit <commit>
                                         --seconds <n> --every <n> [--root <dir>]
  release summary --version <version> --files <dir> --digests <SHA256SUMS>
                  --repository <owner/name>
                                         a table of what is published and what is not
  release list <registry> --version <version>
                                         the files crates-io, pypi, npm or github gets,
                                         in order
  release missing <registry> --version <version> --built <dir> --digests <SHA256SUMS>
                  --held <json>          those the registry does not hold; fails when it
                                         holds one that is not this build's
  version                                print the workspace version
  worker-deps                            check that callgate-worker depends only on the
                                         allowlist in xtask/data/worker-dependencies.txt
  typecheck-deps                         check that callgate-typecheck depends only on the
                                         allowlist in xtask/data/typecheck-dependencies.txt
  schema-deps                            check that neither callgate nor callgate-cli links
                                         jsonschema: only the schema worker does (ADR-019)
  search-eval [--check | --write [--move-floor]] [--json] [--data <dir>] [--baseline <file>]
              [--broken reversed|no-descriptions]
                                         recall@5 and recall@10 of the catalog's search on
                                         LiveMCPBench (DIS-005); --check fails unless
                                         bench/search/baseline.json holds exactly this
                                         report, and when a number is more than 2 points
                                         under the file's floor; --write writes the report
                                         there and keeps the floor, which --move-floor sets
                                         to this report's numbers; --broken searches with a
                                         ranking broken on purpose, which --check must fail
  bench-ab-build <dir>                   build this checkout's bench binaries and workers in
                                         release into <dir> (#347, criterion 10)
  bench-ab <base-dir> <head-dir>         alternate two bench-ab-build directories, three
                                         rounds under load 4: a checked call's added cost
  install-check                          cargo install callgate-cli and callgate-schema into a
                                         temporary root, check the four binaries are there
                                         and execute_code runs";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["advisories"] => advisories::run(&workspace_root(), ci::DEFAULT_BASE),
        ["advisories", "--base", base] => advisories::run(&workspace_root(), base),
        ["bench-check"] => bench::check(&workspace_root()),
        ["ci"] => ci::run(&workspace_root(), ci::DEFAULT_BASE),
        ["ci", "--base", base] => ci::run(&workspace_root(), base),
        ["changelog", "--check"] => changelog::check(&workspace_root(), None),
        ["changelog", "--check", "--base", base] => changelog::check(&workspace_root(), Some(base)),
        ["changelog", "--release"] => changelog::release(&workspace_root(), None),
        ["changelog", "--release", "--date", date] => {
            changelog::release(&workspace_root(), Some(date))
        }
        ["check-fuzz"] => check_fuzz::check(&workspace_root()),
        ["check-fuzz", "--root", root] => check_fuzz::check(Path::new(root)),
        ["disk"] => disk(&workspace_root()),
        ["join-errors"] => join_errors::check(&workspace_root()),
        ["mcp-conformance"] => conformance::run(&workspace_root()),
        ["oracle-diff", cases, out] => oracle::run(&workspace_root(), cases, out),
        ["package", "--check"] => package::check(&workspace_root()),
        ["package", "verify", artifacts @ ..] if !artifacts.is_empty() => {
            package::verify(&workspace_root(), artifacts)
        }
        ["package", "archive", platform, binary, out] => package::release_archive(
            &workspace_root(),
            platform,
            Path::new(binary),
            Path::new(out),
        ),
        ["package", "roots", out] => roots::run(&workspace_root(), Path::new(out)),
        ["package", "notices"] => notices::run(&workspace_root(), false),
        ["package", "notices", "--check"] => notices::run(&workspace_root(), true),
        ["protected-diff"] => protected_diff::run(
            &workspace_root(),
            protected_diff::CASES,
            protected_diff::SEED,
        ),
        ["protected-diff", "--cases", cases, "--seed", seed] => {
            match (cases.parse(), seed.parse()) {
                (Ok(cases), Ok(seed)) => protected_diff::run(&workspace_root(), cases, seed),
                _ => {
                    eprintln!("{USAGE}");
                    ExitCode::from(2)
                }
            }
        }
        ["protected-diff-gate"] => protected_diff::gate(),
        ["quickstart", rest @ ..] => quickstart::run(rest),
        ["reconcile", rest @ ..] => reconcile::run(rest),
        ["site", rest @ ..] => site::run(&workspace_root(), rest),
        ["worker-deps"] => worker::deps(&workspace_root()),
        ["typecheck-deps"] => worker::closure_deps(&workspace_root(), &worker::TYPECHECK),
        ["search-eval", rest @ ..] => {
            search_eval::run(&workspace_root(), rest).unwrap_or_else(|| {
                eprintln!("{USAGE}");
                ExitCode::from(2)
            })
        }
        ["schema-deps"] => schema_deps::run(&workspace_root()),
        ["release", rest @ ..] => release::run(rest).unwrap_or_else(|| {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }),
        ["bench-ab-build", out] => bench_ab::build(&workspace_root(), Path::new(out)),
        ["bench-ab", base, head] => bench_ab::run(Path::new(base), Path::new(head)),
        ["install-check"] => worker::install(&workspace_root()),
        ["version"] => {
            println!("{}", package::VERSION);
            ExitCode::SUCCESS
        }
        ["npm-platform", name, binary, out] => {
            package::npm_platform(&workspace_root(), name, Path::new(binary), Path::new(out))
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives one level below the workspace root")
        .to_path_buf()
}

fn disk(root: &Path) -> ExitCode {
    println!("target directories in {}", root.display());
    let targets = find_target_dirs(root);
    if targets.is_empty() {
        println!("  (none)");
    }
    for dir in &targets {
        let shown = dir.strip_prefix(root).unwrap_or(dir);
        println!("  {:<40} {:>10}", shown.display(), human(dir_size(dir)));
    }

    let free = match fs4::available_space(root) {
        Ok(free) => free,
        Err(err) => {
            eprintln!(
                "error: cannot read free space for {}: {err}",
                root.display()
            );
            return ExitCode::FAILURE;
        }
    };
    println!(
        "free space: {} (minimum {})",
        human(free),
        human(MIN_FREE_BYTES)
    );
    verdict(free)
}

/// The exit code for `free` bytes of free space: failure under [`MIN_FREE_BYTES`].
fn verdict(free: u64) -> ExitCode {
    if enough_free_space(free, MIN_FREE_BYTES) {
        ExitCode::SUCCESS
    } else {
        eprintln!("error: free space is under the minimum; free disk before heavy builds");
        ExitCode::FAILURE
    }
}

/// True when `free` bytes meet the `min` threshold.
fn enough_free_space(free: u64, min: u64) -> bool {
    free >= min
}

/// Cargo target directories under `root`, recognised by the `CACHEDIR.TAG` Cargo writes.
fn find_target_dirs(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if !kind.is_dir() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            if SKIP_DIRS.iter().any(|skip| name == *skip) {
                continue;
            }
            if name == "target" && path.join("CACHEDIR.TAG").is_file() {
                found.push(path);
            } else {
                stack.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Apparent size in bytes of every file under `dir`, like `du --apparent-size`.
/// Symbolic links are not followed, and a file with several hard links (Cargo
/// hard-links build outputs) counts once.
fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    let mut seen = HashSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() && first_link(&meta, &mut seen) {
                total += meta.len();
            }
        }
    }
    total
}

/// False when `meta` is another hard link to a file already counted.
#[cfg(unix)]
fn first_link(meta: &fs::Metadata, seen: &mut HashSet<(u64, u64)>) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() <= 1 || seen.insert((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn first_link(_meta: &fs::Metadata, _seen: &mut HashSet<(u64, u64)>) -> bool {
    true
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_space_under_minimum_fails() {
        assert!(!enough_free_space(MIN_FREE_BYTES - 1, MIN_FREE_BYTES));
        assert!(!enough_free_space(0, MIN_FREE_BYTES));
    }

    #[test]
    fn free_space_at_or_over_minimum_passes() {
        assert!(enough_free_space(MIN_FREE_BYTES, MIN_FREE_BYTES));
        assert!(enough_free_space(MIN_FREE_BYTES + 1, MIN_FREE_BYTES));
        assert!(enough_free_space(u64::MAX, MIN_FREE_BYTES));
    }

    #[test]
    fn verdict_fails_only_under_eight_gib() {
        assert_eq!(verdict(MIN_FREE_BYTES), ExitCode::SUCCESS);
        assert_eq!(verdict(MIN_FREE_BYTES - 1), ExitCode::FAILURE);
    }

    #[cfg(unix)]
    #[test]
    fn dir_size_counts_hard_links_once() {
        let dir = std::env::temp_dir().join(format!("xtask-dir-size-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).expect("create directories");
        fs::write(dir.join("a"), [0u8; 1000]).expect("write a file");
        fs::hard_link(dir.join("a"), dir.join("sub/a-link")).expect("hard link");
        fs::write(dir.join("b"), [0u8; 24]).expect("write a file");
        std::os::unix::fs::symlink(dir.join("b"), dir.join("b-symlink")).expect("symlink");

        let size = dir_size(&dir);
        fs::remove_dir_all(&dir).expect("clean up");

        assert_eq!(size, 1024);
    }

    /// #451: the verifier and the generator are commands of their own.
    #[test]
    fn exe_005_usage_names_package_verify_and_package_notices() {
        for command in ["package verify <artifact>", "package notices [--check]"] {
            assert!(USAGE.contains(command), "{command} is not in the usage");
        }
    }

    #[test]
    fn minimum_is_eight_gib() {
        assert_eq!(MIN_FREE_BYTES, 8_589_934_592);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(1536 * 1024), "1.5 MiB");
        assert_eq!(human(MIN_FREE_BYTES), "8.0 GiB");
    }
}
