//! A sandboxed process's start-up confinement (runtime.md, "Start-up
//! sequence"; ADR-007), before it reads any input. Shared by the script
//! worker, the schema worker (#347, ADR-019) and the type checker (EXE-005;
//! the rulings on #228: "the checker runs under the worker's own
//! confinement, unchanged"), each with its own [`Limits`]:
//!
//! 1. every descriptor above stderr is closed, whatever the host passed;
//! 2. resource limits: no new processes (not on macOS, where Seatbelt
//!    denies them), no core files, no more than the three standard
//!    descriptors, a bounded address space and CPU time. On macOS the
//!    address space is bounded only by an aarch64 build from Darwin 24.4
//!    (macOS 15.4), counted from what the process has mapped by then
//!    ([`address_space_rule`]).
//!    Once set, the address-space limit is checked from both sides (#584):
//!    the room under it is where the limit says it is;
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
mod facts;
#[cfg(unix)]
pub mod probe;

/// Whether a mapping fits in the address space, and an exit that skips
/// everything (#584).
#[cfg(unix)]
pub mod space;

/// A worker's resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The address space it may use, in bytes (`RLIMIT_AS`). On macOS it
    /// is counted on top of what the process has mapped when it confines
    /// itself, and only in an aarch64 build from Darwin 24.4
    /// ([`address_space_rule`]).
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
    check_address_space(limits.address_space_bytes, linux_size)?;
    #[cfg(target_os = "macos")]
    macos::limit_address_space(limits.address_space_bytes)?;
    // No new processes (for a non-root user; seccomp covers root on Linux).
    // nix has no RLIMIT_NPROC on macOS, where the Seatbelt profile denies
    // `process-fork` instead.
    #[cfg(not(target_os = "macos"))]
    set(Resource::RLIMIT_NPROC, 0, "RLIMIT_NPROC")?;
    Ok(())
}

/// How far from the room left under the address-space limit the
/// self-check's two mappings are (#584, condition 3 of 8115414003).
///
/// Linux, 8 MiB: the kernel compares the limit with the same count that
/// `/proc/self/status` gives as `VmSize`, so the reading itself is exact.
/// What the process maps between that reading and the second mapping (one
/// small file and its buffer, on the heap) is far less than the margin.
/// The margin is small beside the smallest room a worker has (some 70 MiB,
/// at a `memory_mb` of 1).
#[cfg(target_os = "linux")]
pub const SELF_CHECK_MARGIN: u64 = 8 << 20;

/// macOS, 16 MiB: the kernel compares the limit with the map's size, which
/// `proc_pidinfo` gives as `pti_virtual_size`; the architect's probe on
/// macOS 27 found the two equal to within one 8 MiB step (8115414003). Its
/// pages are 16 KiB, and a reading that Rosetta adjusts (the x86_64 build
/// on arm64) may differ by more: a reading off by more than the margin
/// fails the start, as a self-check that fails must. The smallest room any
/// of the three processes has on macOS is some 460 MiB (the script worker
/// at a `memory_mb` of 1, in release).
#[cfg(target_os = "macos")]
pub const SELF_CHECK_MARGIN: u64 = 16 << 20;

/// The self-check's name in a failure.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const SELF_CHECK: &str = "the address-space limit's self-check";

/// Linux: the size of this process's address space, as the kernel counts
/// it against `RLIMIT_AS` (`VmSize`).
#[cfg(target_os = "linux")]
fn linux_size() -> Result<u64, ConfineError> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| failed(SELF_CHECK, e))?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|rest| rest.trim().strip_suffix(" kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .and_then(|kib| kib.checked_mul(1024))
        .ok_or_else(|| failed(SELF_CHECK, "no VmSize in /proc/self/status"))
}

/// Checks that the address-space limit just set holds where it should
/// (#584, condition 3 of 8115414003), from both sides: a mapping
/// [`SELF_CHECK_MARGIN`] smaller than the room left under `limit` fits,
/// and one that much larger is refused. One side alone would pass a
/// limit the kernel does not enforce, or a reading of the process's size
/// that is too low; either way the process would not be bounded where it
/// says. `size` reads the process's size as the limit counts it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_address_space(
    limit: u64,
    size: fn() -> Result<u64, ConfineError>,
) -> Result<(), ConfineError> {
    use std::num::NonZeroUsize;

    use space::{Mapping, try_map};

    let what = SELF_CHECK;
    let size = size()?;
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
                format!("a mapping of {smaller} bytes: mmap or munmap errno {errno}"),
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
            format!("a mapping of {larger} bytes: mmap or munmap errno {errno}"),
        )),
    }
}

/// What a macOS build and kernel release allow for the address-space limit
/// (#584, the rulings 8128469216 and 8130926689).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressSpaceRule {
    /// An aarch64 build on Darwin 24.4 (macOS 15.4) or later: the limit is
    /// set and checked.
    Bounded,
    /// An aarch64 build on an older release: no limit is set, which is a
    /// named platform limit (`doctor` and `check` say so). An exec under a
    /// limit can panic its kernel.
    UnboundedRelease,
    /// A build for another architecture, on any release: no limit is set,
    /// a named platform limit too (#623). Under Rosetta 2 `setrlimit`
    /// refuses the limit an x86_64 worker sets (`EINVAL`), and none has run
    /// on an Intel Mac.
    UnboundedArchitecture,
}

/// The first Darwin release whose kernel fails an exec that does not fit
/// under `RLIMIT_AS`, where older ones panic: 24.4, macOS 15.4
/// (xnu-11417.101.15).
pub const BOUNDED_FROM: (u64, u64) = (24, 4);

/// The rule for a build for `arch`, as [`std::env::consts::ARCH`] gives it,
/// on the kernel release `release`, as `kern.osrelease` (and `uname -r`)
/// gives it: three decimal numbers, each written without a leading zero,
/// parsed strictly. It is an allow rule: only an `aarch64` build, on the
/// releases known to be safe, from [`BOUNDED_FROM`], gets the limit. Any
/// other build gets none, whatever its release. `None` for an aarch64
/// build's release that does not parse, on which a process does no work:
/// no real Mac gives one, and a wrong guess must not set the limit where an
/// exec under it is not safe.
#[must_use]
pub fn address_space_rule(arch: &str, release: &str) -> Option<AddressSpaceRule> {
    if arch != "aarch64" {
        return Some(AddressSpaceRule::UnboundedArchitecture);
    }
    let number = |part: &str| {
        let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        let leading_zero = part.len() > 1 && part.starts_with('0');
        (digits && !leading_zero)
            .then(|| part.parse::<u64>().ok())
            .flatten()
    };
    let mut parts = release.split('.');
    let major = number(parts.next()?)?;
    let minor = number(parts.next()?)?;
    number(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(if (major, minor) >= BOUNDED_FROM {
        AddressSpaceRule::Bounded
    } else {
        AddressSpaceRule::UnboundedRelease
    })
}

/// macOS: this kernel's release, from the `kern.osrelease` sysctl, which
/// is what `uname -r` prints. Darwin's `uname()` also reads
/// `kern.hostname`, which the workers' Seatbelt profile refuses, so it
/// would fail inside the sandbox; `kern.osrelease` is on the profile's
/// list.
#[cfg(target_os = "macos")]
pub fn kernel_release() -> Result<String, ConfineError> {
    macos::kernel_release()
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

/// macOS's address-space limit (#584). By the XNU source, macOS enforces
/// `RLIMIT_AS` from macOS 12: `setrlimit` hands it to the VM map
/// (`vm_map_set_size_limit`, which refuses a limit below the map's size),
/// and `vm_map_enter` fails any new mapping past it (`mmap` then returns
/// `ENOMEM`; the process goes on). It counts the whole map's virtual size,
/// reservations included, hundreds of GiB at a process's start, so the
/// limit is set relative to it. Two ways round it do not go through
/// `vm_map_enter`, and a confined process can use neither:
/// `mach_vm_remap`, a Mach call that our code never makes and a script
/// cannot make; and out-of-line memory in a Mach message, which no service
/// can send it under the `(deny default)` Seatbelt profile.
#[cfg(target_os = "macos")]
mod macos {
    use nix::sys::resource::{Resource, setrlimit};

    use super::{
        AddressSpaceRule, ConfineError, SELF_CHECK, address_space_rule, check_address_space, failed,
    };

    /// The address-space limit on macOS (#584, the rulings 8128469216 and
    /// 8130926689), by the build's architecture and the kernel's release:
    /// for an aarch64 build from Darwin 24.4, `bytes` on top of what the
    /// process has mapped now, soft and hard limits equal, then the
    /// two-sided self-check; on an older release, or for any other build,
    /// none; on a release that does not parse, an aarch64 build's process
    /// stops.
    pub(super) fn limit_address_space(bytes: u64) -> Result<(), ConfineError> {
        let release = kernel_release()?;
        match address_space_rule(std::env::consts::ARCH, &release) {
            None => Err(failed(
                "the kernel's release",
                format!("{release:?} is not three decimal numbers"),
            )),
            Some(AddressSpaceRule::UnboundedRelease | AddressSpaceRule::UnboundedArchitecture) => {
                Ok(())
            }
            Some(AddressSpaceRule::Bounded) => {
                let mapped = size()?;
                let limit = mapped.checked_add(bytes).ok_or_else(|| {
                    failed("RLIMIT_AS", format!("{mapped} + {bytes} bytes overflows"))
                })?;
                // The Seatbelt profile still allows this process to exec its
                // own binary (`sandbox-exec` needs that rule to start it), so
                // an exec can come after this limit. From Darwin 24.4 that is
                // safe: in xnu-11417.101.15 (macOS 15.4), `vm_map_exec` logs a
                // reserved region that does not fit under the limit and
                // fails, so the exec fails (`osfmk/vm/vm_map.c`), where
                // xnu-11215.81.4 (macOS 15.3) panics there. The limit is
                // inherited across the exec (`bsd/kern/kern_exec.c` sets the
                // new image's map from `RLIMIT_AS`), and the new image runs
                // under the same profile.
                setrlimit(Resource::RLIMIT_AS, limit, limit).map_err(|e| failed("RLIMIT_AS", e))?;
                check_address_space(limit, size)
            }
        }
    }

    /// The kernel's release, from `kern.osrelease`.
    #[allow(unsafe_code)]
    pub(super) fn kernel_release() -> Result<String, ConfineError> {
        let what = "the kernel's release (kern.osrelease)";
        let mut buffer = [0_u8; 256];
        let mut length = buffer.len();
        // SAFETY: the name is a NUL-terminated literal; `buffer` is writable
        // for `length` bytes, which the call reads first and then sets to
        // what it wrote; no new value is given (`newp` null, `newlen` 0).
        let done = unsafe {
            libc::sysctlbyname(
                c"kern.osrelease".as_ptr(),
                buffer.as_mut_ptr().cast(),
                &raw mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if done != 0 {
            return Err(failed(what, std::io::Error::last_os_error()));
        }
        let written = buffer.get(..length).unwrap_or_default();
        let text = written.strip_suffix(b"\0").unwrap_or(written);
        String::from_utf8(text.to_vec()).map_err(|_| failed(what, "not UTF-8"))
    }

    /// The size of this process's address space as the kernel counts it
    /// against `RLIMIT_AS`: the map's size, `pti_virtual_size`.
    #[allow(unsafe_code)]
    fn size() -> Result<u64, ConfineError> {
        let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
        let wanted = i32::try_from(std::mem::size_of::<libc::proc_taskinfo>())
            .map_err(|e| failed(SELF_CHECK, e))?;
        // SAFETY: `info` is writable for `wanted` bytes, the size of the
        // structure `PROC_PIDTASKINFO` fills, and this process's own pid
        // is always valid.
        let got = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                wanted,
            )
        };
        if got != wanted {
            return Err(failed(
                SELF_CHECK,
                format!(
                    "proc_pidinfo gave {got} bytes of {wanted}: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        // SAFETY: `proc_pidinfo` filled all `wanted` bytes, and every field
        // of the structure is an integer, so any bytes are a valid value.
        let info = unsafe { info.assume_init() };
        Ok(info.pti_virtual_size)
    }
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

    /// #584, item 6 of the ruling 8128469216 and the ruling 8130926689: on
    /// macOS the address-space limit goes by the build's architecture and
    /// the kernel's release, three decimal numbers parsed strictly. Only an
    /// aarch64 build on Darwin 24.4 (macOS 15.4) or later gets the limit and
    /// its self-check. An aarch64 build on an older release gets none, which
    /// is today's behaviour there, and a release that does not parse stops
    /// the process, so that a wrong guess never sets the limit where an exec
    /// under it can panic the kernel. A build for any other architecture
    /// gets none, whatever the release: under Rosetta 2 `setrlimit` refuses
    /// the limit an x86_64 worker sets (`EINVAL`, run 52172548734), and no
    /// Intel Mac has run it. `24.10.0` and `9.8.0` sort otherwise as text
    /// than as numbers, so a rule that compared text fails on them (the
    /// tester's nit on `d9d2189b`). The rule is a plain function, so this
    /// runs everywhere.
    #[test]
    fn exe_003_the_macos_address_space_limit_goes_by_the_kernel_release() {
        const BOUNDED: [&str; 5] = ["24.4.0", "24.6.0", "24.10.0", "25.0.0", "27.0.0"];
        const OLDER: [&str; 5] = ["24.3.0", "23.6.0", "22.1.0", "21.6.0", "9.8.0"];
        const NOT_PARSED: [&str; 10] = [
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
        ];
        for release in BOUNDED {
            assert_eq!(
                address_space_rule("aarch64", release),
                Some(AddressSpaceRule::Bounded),
                "{release:?}"
            );
        }
        for release in OLDER {
            assert_eq!(
                address_space_rule("aarch64", release),
                Some(AddressSpaceRule::UnboundedRelease),
                "{release:?}"
            );
        }
        for release in NOT_PARSED {
            assert_eq!(address_space_rule("aarch64", release), None, "{release:?}");
        }
        // An allow rule: every architecture but aarch64, with any release.
        for arch in [
            "x86_64",
            "x86",
            "arm",
            "powerpc64",
            "",
            "aarch64 ",
            "AARCH64",
        ] {
            for release in BOUNDED.iter().chain(&OLDER).chain(&NOT_PARSED) {
                assert_eq!(
                    address_space_rule(arch, release),
                    Some(AddressSpaceRule::UnboundedArchitecture),
                    "{arch:?} {release:?}"
                );
            }
        }
    }

    /// #620, condition 3 (8139973856): a stand-in rests on the seccomp allow
    /// list allowing no socket call at all: no `socket`, no `socketpair`
    /// (nor the `socketcall` multiplexer), so the stand-in's
    /// `socket(AF_UNIX, SOCK_DGRAM)` meets the filter's default action,
    /// `EPERM`, as any family's `socket` would. Read from the list's text,
    /// which is in this file.
    #[test]
    fn exe_002_the_seccomp_allow_list_has_no_socket_call() {
        let source = include_str!("lib.rs");
        let start = source
            .find("fn seccomp() -> Result<(), ConfineError> {")
            .expect("the seccomp allow list in lib.rs");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("the end of `seccomp`")];
        assert!(body.contains("rules.insert("), "not the allow list: {body}");
        assert!(
            body.contains("SeccompAction::Errno(libc::EPERM as u32)"),
            "a call off the list is not refused with EPERM: {body}"
        );
        for (number, line) in body.lines().enumerate() {
            assert!(
                !line.contains("SYS_socket"),
                "the seccomp allow list has a socket call, line {number} of `seccomp`: {line}"
            );
        }
    }
}
