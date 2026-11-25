//! #228 spike: `monty-type-checking` 1.5 in a confined process.
//! Reads `{"scripts": [...], "modules": {"server": ["tool", ...]}}` on
//! stdin; with `--confine`, applies the worker's confinement plus thread
//! creation before checking; prints one JSON line per script and a summary.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Instant;

use monty_type_checking::{SourceFile, TypeCheckContext, TypeChecker};
use monty_types::{ModuleStub, TypeCheckingConfig};

fn main() {
    let mb: usize = std::env::var("SPIKE_STACK_MB").ok().and_then(|v| v.parse().ok()).unwrap_or(8);
    std::thread::Builder::new().stack_size(mb * 1024 * 1024).spawn(run).expect("thread").join().expect("joined");
}

fn run() {
    let args: Vec<String> = std::env::args().collect();
    let confine = args.iter().any(|a| a == "--confine");
    let fresh = args.iter().any(|a| a == "--fresh");
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).expect("stdin");
    let corpus: serde_json::Value = serde_json::from_str(&input).expect("json");
    let threads_before = threads();
    if confine {
        if let Err(error) = confine::confine() {
            eprintln!("confine failed: {error}");
            std::process::exit(2);
        }
    }
    let modules: BTreeMap<String, Vec<String>> =
        serde_json::from_value(corpus["modules"].clone()).expect("modules");
    let mut stubs: Vec<ModuleStub> = Vec::new();
    for (module, tools) in &modules {
        let mut source = String::from("from typing import Any
");
        for tool in tools {
            source.push_str(&format!("def {tool}(*args: Any, **kwargs: Any) -> Any: ...
"));
        }
        for name in [module.clone(), format!("tools.{module}")] {
            if let Ok(stub) = ModuleStub::new(name, source.clone()) {
                stubs.push(stub);
            }
        }
    }
    // `tools`, a package whose submodules are the servers, so `tools.X`
    // resolves with or without `import tools`.
    let package: String = modules
        .keys()
        .map(|module| format!("from . import {module} as {module}\n"))
        .collect();
    if let Ok(stub) = ModuleStub::new("tools", package) {
        stubs.push(stub);
    }
    // `callgate`, as the worker binds it.
    if let Ok(stub) = ModuleStub::new(
        "callgate",
        "from typing import Any
def read_output(handle: str, offset: int = 0, limit: int = 65536) -> str: ...
",
    ) {
        stubs.push(stub);
    }
    // The names the worker binds before a script runs, star-imported.
    let mut bound = String::from("import tools as tools
import callgate as callgate
");
    for module in modules.keys() {
        bound.push_str(&format!("import {module} as {module}\n"));
    }
    let bound_file = SourceFile::new(&bound, "callgate_bound.pyi");
    let scripts: Vec<String> = serde_json::from_value(corpus["scripts"].clone()).expect("scripts");
    let mut checker = TypeChecker::default();
    let mut times = Vec::new();
    let mut flagged = 0;
    for (index, script) in scripts.iter().enumerate() {
        if fresh {
            checker = TypeChecker::default();
        }
        let source = SourceFile::new(script, "main.py");
        let context = TypeCheckContext {
            stubs: Some(&bound_file),
            module_stubs: &stubs,
            ..TypeCheckContext::default()
        };
        let begun = Instant::now();
        let result = checker.run_with(&source, &context, TypeCheckingConfig::default());
        let ms = begun.elapsed().as_secs_f64() * 1000.0;
        if index < std::env::var("SPIKE_SHOW").ok().and_then(|v| v.parse().ok()).unwrap_or(0usize) {
            if let Ok(Some(found)) = &result {
                eprintln!("--- script {index}:
{script}
=> {found}");
            }
        }
        let diagnostics = match &result {
            Ok(Some(_)) => "diagnostics",
            Ok(None) => "clean",
            Err(_) => "error",
        };
        if diagnostics != "clean" {
            flagged += 1;
        }
        times.push(ms);
        println!(
            "{}",
            serde_json::json!({"index": index, "ms": ms, "result": diagnostics, "bytes": script.len()})
        );
    }
    let mut sorted = times.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| sorted[((sorted.len() as f64 - 1.0) * p).round() as usize];
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    println!(
        "{}",
        serde_json::json!({
            "summary": true, "scripts": times.len(), "flagged": flagged,
            "first_ms": times.first(), "p50_ms": pct(0.5), "p95_ms": pct(0.95), "max_ms": pct(1.0),
            "peak_rss_mb": usage.ru_maxrss as f64 / 1024.0,
            "threads_before": threads_before,
            "threads_after": if confine { None } else { threads() },
            "confined": confine, "fresh_checker_each": fresh,
        })
    );
}

/// Threads in this process, from /proc (unconfined only).
fn threads() -> Option<usize> {
    std::fs::read_dir("/proc/self/task").ok().map(|d| d.count())
}

mod confine {
    //! The worker's confinement (callgate-worker/src/confine.rs), with
    //! thread creation (`clone`/`clone3` with `CLONE_THREAD`) and the calls
    //! a thread's start needs.
    use std::collections::BTreeMap;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
        RulesetStatus, Scope,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
        SeccompFilter, SeccompRule, TargetArch,
    };

    const LANDLOCK_ABI: ABI = ABI::V6;

    pub fn confine() -> Result<(), String> {
        nix::sys::prctl::set_no_new_privs().map_err(|e| e.to_string())?;
        let rlimit = |resource, value: u64| {
            let limit = libc::rlimit { rlim_cur: value, rlim_max: value };
            if unsafe { libc::setrlimit(resource, &limit) } != 0 {
                return Err(format!("setrlimit {resource}"));
            }
            Ok(())
        };
        rlimit(libc::RLIMIT_CORE, 0)?;
        rlimit(libc::RLIMIT_AS, 4 * 1024 * 1024 * 1024)?;
        rlimit(libc::RLIMIT_CPU, 3600)?;
        let status = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(LANDLOCK_ABI))
            .and_then(|r| r.handle_access(AccessNet::from_all(LANDLOCK_ABI)))
            .and_then(|r| r.scope(Scope::from_all(LANDLOCK_ABI)))
            .and_then(|r| r.create())
            .and_then(|r| r.restrict_self())
            .map_err(|e| e.to_string())?;
        if status.ruleset == RulesetStatus::NotEnforced {
            return Err("landlock not enforced".into());
        }
        seccomp()
    }

    fn seccomp() -> Result<(), String> {
        let fd_is = |fd: u64| {
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, fd)
                .and_then(|condition| SeccompRule::new(vec![condition]))
                .map_err(|e| e.to_string())
        };
        // clone(flags, ...): only with CLONE_THREAD set (a thread, never a process).
        let thread = SeccompCondition::new(
            0,
            SeccompCmpArgLen::Qword,
            SeccompCmpOp::MaskedEq(libc::CLONE_THREAD as u64),
            libc::CLONE_THREAD as u64,
        )
        .and_then(|condition| SeccompRule::new(vec![condition]))
        .map_err(|e| e.to_string())?;
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        rules.insert(libc::SYS_read, vec![fd_is(0)?]);
        rules.insert(libc::SYS_write, vec![fd_is(1)?, fd_is(2)?]);
        if std::env::var_os("SPIKE_NOCLONE").is_none() {
            rules.insert(libc::SYS_clone, vec![thread]);
        }
        for syscall in std::env::var("SPIKE_EXTRA")
            .ok()
            .into_iter()
            .flat_map(|s| s.split(',').map(str::to_owned).collect::<Vec<_>>())
            .filter_map(|s| s.parse::<i64>().ok())
            .chain([
                libc::SYS_close,
                libc::SYS_exit,
                libc::SYS_exit_group,
                libc::SYS_brk,
                libc::SYS_mmap,
                libc::SYS_munmap,
                libc::SYS_mremap,
                libc::SYS_mprotect,
                libc::SYS_madvise,
                libc::SYS_futex,
                libc::SYS_clock_gettime,
                libc::SYS_clock_getres,
                libc::SYS_clock_nanosleep,
                libc::SYS_nanosleep,
                libc::SYS_gettimeofday,
                libc::SYS_getrandom,
                libc::SYS_sched_yield,
                libc::SYS_rt_sigaction,
                libc::SYS_rt_sigprocmask,
                libc::SYS_rt_sigreturn,
                libc::SYS_sigaltstack,
                libc::SYS_restart_syscall,
                // A thread's start.
                libc::SYS_set_robust_list,
                libc::SYS_rseq,
                libc::SYS_sched_getaffinity,
                libc::SYS_gettid,
            ])
        {
            rules.entry(syscall).or_default();
        }
        let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| e.to_string())?;
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Errno(libc::EPERM as u32),
            SeccompAction::Allow,
            arch,
        )
        .map_err(|e| e.to_string())?;
        let program: BpfProgram = filter.try_into().map_err(|e: seccompiler::BackendError| e.to_string())?;
        seccompiler::apply_filter(&program).map_err(|e| e.to_string())
    }
}
