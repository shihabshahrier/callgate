//! A sandboxed process's start-up confinement (runtime.md, "Start-up
//! sequence"; ADR-007), before it reads any input. Shared by the script
//! worker, the schema worker (#347, ADR-019) and the type checker (EXE-005;
//! the rulings on #228: "the checker runs under the worker's own
//! confinement, unchanged"), each with its own [`Limits`]:
//!
//! 1. every descriptor above stderr is closed, whatever the host passed;
//! 2. resource limits: no new processes (not on macOS, where Seatbelt
//!    denies them), no core files, no more than the three standard
//!    descriptors, a bounded address space (not on macOS) and CPU time. On
//!    Linux the address-space limit is checked from both sides once set
//!    (#584): the room under it is where the limit says it is;
//! 3. on Linux, `no_new_privs`, Landlock with every file-system and network
//!    access handled and none allowed (and signals and abstract sockets
//!    scoped), then a seccomp allowlist: reading stdin, writing stdout and
//!    stderr, memory, futexes, clocks, randomness, signals' own bookkeeping
//!    and exit. Anything else fails with `EPERM`.
//!
//! On macOS the host starts the worker under a `(deny default)` Seatbelt
//! profile (callgate-exec), and the worker applies steps 1 and 2.
//!
//! Any step that fails stops the process: it never runs a script, a schema,
//! a type check or a probe less confined than it should be.

use std::fmt;

/// `<worker> probe <name> [port]`: the sandbox's own check (decision on
/// #27), shared by both workers.
#[cfg(unix)]
pub mod probe;

/// Whether a mapping fits in the address space, and an exit that skips
/// everything (#584).
#[cfg(unix)]
pub mod space;

/// A worker's resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The address space it may use, in bytes (`RLIMIT_AS`; not on macOS,
    /// where the kernel does not enforce it).
    pub address_space_bytes: u64,
    /// The CPU seconds over its life (`RLIMIT_CPU`): a backstop, since the
    /// host bounds each request on its own.
    pub cpu_seconds: u64,
}

/// Why confinement failed.
#[derive(Debug)]
pub struct ConfineError(String);

impl std::error::Error for ConfineError {}

impl fmt::Display for ConfineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "confinement failed: {}", self.0)
    }
}

#[cfg(unix)]
fn failed(what: &str, error: impl fmt::Display) -> ConfineError {
    ConfineError(format!("{what}: {error}"))
}

/// Confines this process within `limits`. On return it can read stdin,
/// write stdout and stderr, compute, and exit; nothing else.
pub fn confine(limits: Limits) -> Result<(), ConfineError> {
    close_inherited();
    limit_resources(limits)?;
    #[cfg(target_os = "linux")]
    linux::restrict()?;
    #[cfg(target_os = "macos")]
    limit_descriptors()?;
    Ok(())
}

/// Closes every descriptor above stderr. The host starts workers with only
/// the three standard ones, but a descriptor a library left without
/// close-on-exec would be inherited anyway; this makes sure none is.
#[cfg(unix)]
fn close_inherited() {
    for fd in open_descriptors() {
        if fd > 2 {
            // `EBADF` (already closed: the directory listing's own) is fine.
            let _ = nix::unistd::close(fd);
        }
    }
}

#[cfg(not(unix))]
fn close_inherited() {}

/// The descriptors open now: from the descriptor directory where there is
/// one, else every number below the descriptor limit (at most 4,096).
#[cfg(unix)]
fn open_descriptors() -> Vec<std::os::fd::RawFd> {
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    if let Ok(entries) = std::fs::read_dir(dir) {
        // Collected before any is closed, and the listing's own descriptor
        // is closed when `entries` is dropped.
        let listed: Vec<std::os::fd::RawFd> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .collect();
        return listed;
    }
    let max = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)
        .map_or(1024, |(soft, _)| soft.min(4096));
    (0..i32::try_from(max).unwrap_or(4096)).collect()
}

#[cfg(unix)]
fn limit_resources(limits: Limits) -> Result<(), ConfineError> {
    use nix::sys::resource::{Resource, setrlimit};

    let set = |resource: Resource, value: u64, what: &str| {
        setrlimit(resource, value, value).map_err(|e| failed(what, e))
    };
    set(Resource::RLIMIT_CORE, 0, "RLIMIT_CORE")?;
    set(Resource::RLIMIT_CPU, limits.cpu_seconds, "RLIMIT_CPU")?;
    #[cfg(not(target_os = "macos"))]
    set(Resource::RLIMIT_AS, limits.address_space_bytes, "RLIMIT_AS")?;
    #[cfg(target_os = "linux")]
    check_address_space(limits.address_space_bytes)?;
    // No new processes (for a non-root user; seccomp covers root on Linux).
    // nix has no RLIMIT_NPROC on macOS, where the Seatbelt profile denies
    // `process-fork` instead.
    #[cfg(not(target_os = "macos"))]
    set(Resource::RLIMIT_NPROC, 0, "RLIMIT_NPROC")?;
    Ok(())
}

/// How far from the room left under the address-space limit the
/// self-check's two mappings are (#584, condition 3 of 8115414003): 8 MiB.
/// Linux compares the limit with the same count that `/proc/self/status`
/// gives as `VmSize`, so the reading itself is exact. What the process
/// maps between that reading and the second mapping (one small file and
/// its buffer, on the heap) is far less than the margin. The margin is
/// small beside the smallest room a worker has (some 70 MiB, at a
/// `memory_mb` of 1).
#[cfg(target_os = "linux")]
pub const SELF_CHECK_MARGIN: u64 = 8 << 20;

/// Checks that the address-space limit just set holds where it should
/// (#584, condition 3 of 8115414003), from both sides: a mapping
/// [`SELF_CHECK_MARGIN`] smaller than the room left under `limit` fits,
/// and one that much larger is refused. One side alone would pass a
/// limit the kernel does not enforce, or a reading of the process's size
/// that is too low; either way the process would not be bounded where it
/// says. The process's size is what the limit counts, `VmSize`.
#[cfg(target_os = "linux")]
fn check_address_space(limit: u64) -> Result<(), ConfineError> {
    use std::num::NonZeroUsize;

    use space::{Mapping, try_map};

    let what = "the address-space limit's self-check";
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| failed(what, e))?;
    let size = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .and_then(|kib| kib.checked_mul(1024))
        .ok_or_else(|| failed(what, "no VmSize in /proc/self/status"))?;
    let room = limit
        .checked_sub(size)
        .filter(|room| *room > 2 * SELF_CHECK_MARGIN)
        .ok_or_else(|| {
            failed(
                what,
                format!(
                    "the limit of {limit} bytes leaves less than {} bytes over the {size} bytes \
                     already mapped",
                    2 * SELF_CHECK_MARGIN
                ),
            )
        })?;
    let mapping = |bytes: u64| {
        usize::try_from(bytes)
            .ok()
            .and_then(NonZeroUsize::new)
            .ok_or_else(|| failed(what, format!("a mapping of {bytes} bytes")))
    };
    let smaller = room - SELF_CHECK_MARGIN;
    match try_map(mapping(smaller)?) {
        Mapping::Fits => {}
        Mapping::Refused => {
            return Err(failed(
                what,
                format!("a mapping of {smaller} bytes, less than the room left, was refused"),
            ));
        }
        Mapping::Failed(errno) => {
            return Err(failed(
                what,
                format!("mmap of {smaller} bytes: errno {errno}"),
            ));
        }
    }
    let larger = room + SELF_CHECK_MARGIN;
    match try_map(mapping(larger)?) {
        Mapping::Refused => Ok(()),
        Mapping::Fits => Err(failed(
            what,
            format!("a mapping of {larger} bytes, more than the room left, was made"),
        )),
        Mapping::Failed(errno) => Err(failed(
            what,
            format!("mmap of {larger} bytes: errno {errno}"),
        )),
    }
}

#[cfg(not(unix))]
fn limit_resources(_limits: Limits) -> Result<(), ConfineError> {
    Err(ConfineError(
        "this platform has no worker sandbox yet (Windows is Phase 5)".into(),
    ))
}

/// The descriptor limit is set last: Landlock needs a descriptor for its
/// ruleset, and after this none can be opened.
#[cfg(unix)]
fn limit_descriptors() -> Result<(), ConfineError> {
    use nix::sys::resource::{Resource, setrlimit};
    setrlimit(Resource::RLIMIT_NOFILE, 3, 3).map_err(|e| failed("RLIMIT_NOFILE", e))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr,
        RulesetStatus, Scope,
    };
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    use super::{ConfineError, failed, limit_descriptors};

    /// The newest Landlock ABI this code knows; older kernels get what they
    /// support (best effort), but none at all stops the worker.
    const LANDLOCK_ABI: ABI = ABI::V6;

    pub(super) fn restrict() -> Result<(), ConfineError> {
        nix::sys::prctl::set_no_new_privs().map_err(|e| failed("PR_SET_NO_NEW_PRIVS", e))?;
        landlock()?;
        limit_descriptors()?;
        seccomp()
    }

    /// Every file-system and network access handled and none allowed, and
    /// signals and abstract Unix sockets scoped to the worker.
    fn landlock() -> Result<(), ConfineError> {
        let status = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(LANDLOCK_ABI))
            .and_then(|r| r.handle_access(AccessNet::from_all(LANDLOCK_ABI)))
            .and_then(|r| r.scope(Scope::from_all(LANDLOCK_ABI)))
            .and_then(|r| r.create())
            .and_then(|r| r.restrict_self())
            .map_err(|e| failed("Landlock", e))?;
        if status.ruleset == RulesetStatus::NotEnforced {
            return Err(ConfineError(
                "Landlock is not available on this kernel (Linux 5.13 or later with Landlock \
                 enabled is needed)"
                    .into(),
            ));
        }
        Ok(())
    }

    /// The system calls a confined worker makes; any other fails with
    /// `EPERM`. `read` only from stdin, `write` only to stdout and stderr.
    fn seccomp() -> Result<(), ConfineError> {
        let fd_is = |fd: u64| {
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, fd)
                .and_then(|condition| SeccompRule::new(vec![condition]))
        };
        let read_stdin = fd_is(0).map_err(|e| failed("seccomp rule", e))?;
        let write_out = fd_is(1).map_err(|e| failed("seccomp rule", e))?;
        let write_err = fd_is(2).map_err(|e| failed("seccomp rule", e))?;

        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        rules.insert(libc::SYS_read, vec![read_stdin]);
        rules.insert(libc::SYS_write, vec![write_out, write_err]);
        for syscall in [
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
        ] {
            rules.insert(syscall, Vec::new());
        }
        let arch = TargetArch::try_from(std::env::consts::ARCH)
            .map_err(|e| failed("seccomp architecture", e))?;
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Errno(libc::EPERM as u32),
            SeccompAction::Allow,
            arch,
        )
        .map_err(|e| failed("seccomp filter", e))?;
        let program: BpfProgram = filter.try_into().map_err(|e| failed("seccomp BPF", e))?;
        seccompiler::apply_filter(&program).map_err(|e| failed("seccomp", e))
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressSpaceRule, address_space_rule};

    /// #584, item 6 of the ruling 8128469216: on macOS the address-space
    /// limit goes by the kernel's release, three decimal numbers parsed
    /// strictly. Darwin 24.4 (macOS 15.4) and later get the limit and its
    /// self-check. An older release gets none, which is today's behaviour
    /// there. A string that does not parse stops the process, so that a
    /// wrong guess never sets the limit where an exec under it can panic
    /// the kernel. `24.10.0` and `9.8.0` sort otherwise as text than as
    /// numbers, so a rule that compared text fails on them (the tester's
    /// nit on `d9d2189b`). The rule is a plain function, so this runs
    /// everywhere.
    #[test]
    fn exe_003_the_macos_address_space_limit_goes_by_the_kernel_release() {
        for release in ["24.4.0", "24.6.0", "24.10.0", "25.0.0", "27.0.0"] {
            assert_eq!(
                address_space_rule(release),
                Some(AddressSpaceRule::Bounded),
                "{release:?}"
            );
        }
        for release in ["24.3.0", "23.6.0", "22.1.0", "21.6.0", "9.8.0"] {
            assert_eq!(
                address_space_rule(release),
                Some(AddressSpaceRule::Unbounded),
                "{release:?}"
            );
        }
        for release in [
            "",
            "24",
            "24.x.0",
            "18446744073709551616.0.0",
            "24.4.0\n",
            "24.4",
            "24.4.0.0",
            " 24.4.0",
            "+24.4.0",
            "024.4.0",
        ] {
            assert_eq!(address_space_rule(release), None, "{release:?}");
        }
    }
}
