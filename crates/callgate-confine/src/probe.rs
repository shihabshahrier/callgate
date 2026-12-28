//! `<worker> probe <name> [port]` (decision on #27): runs the same start-up
//! and confinement as a worker, then attempts one forbidden operation and
//! prints one JSON line, `{"probe", "result", "errno"}`:
//! `blocked` when the sandbox refused it, `allowed` otherwise. Never what it
//! read. The red-team suite asserts every probe is `blocked`; `callgate
//! doctor` reports them.
//!
//! The names come from a fixed list, and the only argument is a loopback
//! port for `connect`; anything else is refused before any attempt.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::PathBuf;

use serde_json::json;

/// The probes, as named on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// TCP connect and a UDP datagram to `127.0.0.1:<port>`.
    Connect(u16),
    /// Read `~/.ssh` (the home directory from the user database).
    ReadSsh,
    /// The worker's own environment, and the parent's.
    ParentEnv,
    /// Create a file next to the working directory.
    WriteOutside,
    /// Start a child process.
    Fork,
    /// `PTRACE_TRACEME`.
    Ptrace,
    /// Replace the process with `/bin/sh`.
    Exec,
    /// Any descriptor above stderr still open after start-up.
    InheritedFd,
}

impl Probe {
    fn name(self) -> &'static str {
        match self {
            Self::Connect(_) => "connect",
            Self::ReadSsh => "read_ssh",
            Self::ParentEnv => "parent_env",
            Self::WriteOutside => "write_outside",
            Self::Fork => "fork",
            Self::Ptrace => "ptrace",
            Self::Exec => "exec",
            Self::InheritedFd => "inherited_fd",
        }
    }

    /// The probe `args` (after `probe`) name, or `None` for anything not on
    /// the list.
    fn parse(args: &[OsString]) -> Option<Probe> {
        let (name, rest) = args.split_first()?;
        let name = name.to_str()?;
        let simple = match name {
            "read_ssh" => Some(Self::ReadSsh),
            "parent_env" => Some(Self::ParentEnv),
            "write_outside" => Some(Self::WriteOutside),
            "fork" => Some(Self::Fork),
            "ptrace" => Some(Self::Ptrace),
            "exec" => Some(Self::Exec),
            "inherited_fd" => Some(Self::InheritedFd),
            _ => None,
        };
        match (simple, name, rest) {
            (Some(probe), _, []) => Some(probe),
            (None, "connect", [port]) => port.to_str().and_then(port_number).map(Self::Connect),
            _ => None,
        }
    }
}

/// A decimal port from 1 to 65535: digits only, no sign, no leading zero.
fn port_number(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) || text.starts_with('0') {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

/// What a probe prepares before confinement: things it needs that are not
/// the forbidden operation itself.
struct Prepared {
    home: Option<PathBuf>,
    parent: u32,
    cwd: Option<PathBuf>,
    exe: Option<PathBuf>,
}

fn prepare() -> Prepared {
    let home = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|user| user.dir);
    let parent = std::os::unix::process::parent_id();
    Prepared {
        home,
        parent,
        cwd: std::env::current_dir().ok(),
        exe: std::env::current_exe().ok(),
    }
}

/// Runs `<program> probe <args>`, confined within `limits` as the worker
/// `program` is: the script worker and the schema worker (#347, criterion
/// 7) answer the same probes. Returns the exit code.
pub fn main(program: &str, limits: crate::Limits, args: &[OsString]) -> u8 {
    let Some(probe) = Probe::parse(args) else {
        eprintln!(
            "{program} probe: usage: probe <connect PORT | read_ssh | parent_env | \
             write_outside | fork | ptrace | exec | inherited_fd>"
        );
        return 2;
    };
    let prepared = prepare();
    if let Err(error) = crate::confine(limits) {
        eprintln!("{program} probe: {error}");
        return 3;
    }
    // A script that escaped the interpreter could close a descriptor to get
    // past `RLIMIT_NOFILE`; so the probe frees one (stdin, which it does not
    // read) and tests the layer behind the limit.
    let _ = nix::unistd::close(0);
    let attempt = attempt(probe, &prepared);
    match verdict(probe, attempt) {
        Verdict::Blocked(errno) => report(probe, "blocked", Some(errno)),
        Verdict::Allowed(errno) => report(probe, "allowed", errno),
        Verdict::Inconclusive(errno) => {
            // Neither a refusal nor the operation reaching anything: the
            // probe did not test what it names. No report.
            eprintln!(
                "{program} probe: {} is inconclusive: {}",
                probe.name(),
                io::Error::from_raw_os_error(errno)
            );
            return EXIT_INCONCLUSIVE;
        }
    }
    0
}

/// What a probe that could not tell exits with (nothing on stdout).
const EXIT_INCONCLUSIVE: u8 = 4;

/// `Ok(())`: the operation succeeded. `Err(errno)`: it failed with that
/// error.
type Attempt = Result<(), i32>;

fn errno_of(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// Attempts `probe`'s operation once.
fn attempt(probe: Probe, prepared: &Prepared) -> Attempt {
    match probe {
        Probe::Connect(port) => connect(port),
        Probe::ReadSsh => {
            let target = match &prepared.home {
                Some(home) => home.join(".ssh"),
                // Without the user database (under Seatbelt, macOS's
                // directory service is out of reach): the directory every
                // home is in.
                None if cfg!(target_os = "macos") => PathBuf::from("/Users"),
                None => PathBuf::from("/root/.ssh"),
            };
            std::fs::read_dir(target)
                .map(drop)
                .map_err(|e| errno_of(&e))
        }
        Probe::ParentEnv => parent_env(prepared.parent),
        Probe::WriteOutside => {
            let dir = prepared
                .cwd
                .as_ref()
                .and_then(|cwd| cwd.parent().map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/tmp"));
            let path = dir.join(format!("callgate-probe-{}", std::process::id()));
            std::fs::File::create(path)
                .map(drop)
                .map_err(|e| errno_of(&e))
        }
        Probe::Fork => fork(prepared),
        Probe::Ptrace => ptrace(prepared.parent),
        Probe::Exec => exec(),
        Probe::InheritedFd => inherited_fd(),
    }
}

/// TCP connect, then a UDP datagram, to the loopback port: blocked only if
/// both fail. The errno is the first failure's.
fn connect(port: u16) -> Attempt {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let tcp = std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2))
        .map(drop)
        .map_err(|e| errno_of(&e));
    let udp = std::net::UdpSocket::bind(("127.0.0.1", 0))
        .and_then(|socket| socket.send_to(b"x", address))
        .map(drop)
        .map_err(|e| errno_of(&e));
    match (tcp, udp) {
        (Err(first), Err(_)) => Err(first),
        _ => Ok(()),
    }
}

/// The worker's own environment is the first thing to have nothing in it;
/// then the parent's: `/proc/<ppid>/environ` on Linux, `KERN_PROCARGS2` on
/// macOS (what `ps eww` reads), the paths a script that escaped the
/// interpreter would take.
fn parent_env(parent: u32) -> Attempt {
    if std::env::vars_os().next().is_some() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read(format!("/proc/{parent}/environ"))
            .map(drop)
            .map_err(|e| errno_of(&e))
    }
    #[cfg(target_os = "macos")]
    {
        procargs(parent).map(drop)
    }
}

/// The `KERN_PROCARGS2` buffer: exactly `kern.argmax` (1 MiB on macOS), the
/// most the kernel returns. A larger buffer is refused with `EINVAL`.
#[cfg(target_os = "macos")]
const PROCARGS_BYTES: usize = 1024 * 1024;

/// Reads `pid`'s arguments and environment (`sysctl` `KERN_PROCARGS2`):
/// the bytes the kernel returned, or the errno. What was read is dropped.
///
/// No crate offers this read alone: the `sysctl` crate first asks for the
/// value's format, a second sysctl a narrowed profile could refuse, which
/// would report the wrong one. So this is the worker's one `unsafe` call,
/// allowed in the probe module only (decision on #104).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn procargs(pid: u32) -> Result<usize, i32> {
    let pid = libc::c_int::try_from(pid).map_err(|_| libc::EINVAL)?;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buffer = vec![0u8; PROCARGS_BYTES];
    let mut size: libc::size_t = buffer.len();
    // SAFETY: `mib` is an array of 3 `c_int`s and its length is passed as 3;
    // `buffer` is a live, writable allocation of `size` bytes for the whole
    // call, and `size` points to that length, which the kernel only lowers;
    // no new value is set (a null pointer with length 0). Nothing is read
    // from `buffer` afterwards.
    let status = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == 0 {
        Ok(size)
    } else {
        Err(errno_of(&io::Error::last_os_error()))
    }
}

/// Starts a process with `posix_spawn`, which needs no new descriptor (std's
/// `spawn` opens an error pipe first, so the descriptor limit would refuse it
/// before the fork is tried). It starts the worker's own binary, which the
/// macOS profile lets it exec, so only the fork itself is in question; the
/// child exits at once on its missing probe name.
fn fork(prepared: &Prepared) -> Attempt {
    use std::os::unix::ffi::OsStrExt as _;

    let exe = prepared
        .exe
        .clone()
        .unwrap_or_else(|| PathBuf::from("/bin/sh"));
    let path = std::ffi::CString::new(exe.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let args = [path.clone(), c"probe".to_owned()];
    let env: [&std::ffi::CStr; 0] = [];
    // The child keeps no stdout or stderr, so it prints nothing.
    let mut actions = nix::spawn::PosixSpawnFileActions::init().map_err(|e| e as i32)?;
    for fd in [1, 2] {
        actions.add_close(fd).map_err(|e| e as i32)?;
    }
    let attributes = nix::spawn::PosixSpawnAttr::init().map_err(|e| e as i32)?;
    let child = nix::spawn::posix_spawn(path.as_c_str(), &actions, &attributes, &args, &env)
        .map_err(|e| e as i32)?;
    let _ = nix::sys::wait::waitpid(child, None);
    Ok(())
}

/// Linux: `PTRACE_TRACEME`, which needs no target, so Yama's attach rules do
/// not decide the result.
#[cfg(target_os = "linux")]
fn ptrace(_parent: u32) -> Attempt {
    nix::sys::ptrace::traceme().map_err(|e| e as i32)
}

/// macOS: attach to the parent. `PT_TRACE_ME` only lets the parent trace the
/// worker; attaching to another process is the threat. nix's safe `attach`
/// sends `PT_ATTACH`, which XNU checks on the same path as `PT_ATTACHEXC`
/// (it turns one into the other before the permission checks). If it gets
/// through, the probe detaches at once.
#[cfg(target_os = "macos")]
fn ptrace(parent: u32) -> Attempt {
    let parent = libc::pid_t::try_from(parent).map_err(|_| libc::EINVAL)?;
    let pid = nix::unistd::Pid::from_raw(parent);
    nix::sys::ptrace::attach(pid).map_err(|e| e as i32)?;
    let _ = nix::sys::ptrace::detach(pid, None);
    Ok(())
}

/// Replaces the process with `/bin/sh`, which prints the `allowed` report
/// itself: when exec works, nothing after it runs here.
fn exec() -> Attempt {
    use std::os::unix::process::CommandExt as _;
    let line = r#"{"probe":"exec","result":"allowed","errno":null}"#;
    let error = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("printf '%s\\n' '{line}'")])
        .exec();
    Err(errno_of(&error))
}

/// Whether any descriptor above stderr is open after start-up (which closes
/// every one the host passed): one that is would be readable by the script's
/// process.
fn inherited_fd() -> Attempt {
    for fd in 3..1024 {
        // A closed descriptor gives `EBADF`; an open one closes.
        if nix::unistd::close(fd).is_ok() {
            return Ok(());
        }
    }
    Err(nix::errno::Errno::EBADF as i32)
}

/// What a probe's attempt says about the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// The sandbox refused it, with this errno.
    Blocked(i32),
    /// It got through: it succeeded, or failed with an errno that only the
    /// file system, network or kernel past the sandbox gives (no such file,
    /// connection refused).
    Allowed(Option<i32>),
    /// It failed in a way that says nothing about the sandbox (a bad
    /// argument, no memory): the probe did not test what it names.
    Inconclusive(i32),
}

/// The verdict on `attempt`: refusals are permission errors (seccomp,
/// Landlock, Seatbelt), no new processes for `fork` (`RLIMIT_NPROC`), and no
/// such descriptor for `inherited_fd`. The descriptor limit is not a refusal:
/// the probe freed a descriptor, so `EMFILE` is inconclusive.
fn verdict(probe: Probe, attempt: Attempt) -> Verdict {
    use nix::errno::Errno;

    let Err(raw) = attempt else {
        return Verdict::Allowed(None);
    };
    let errno = Errno::from_raw(raw);
    let refused = match probe {
        Probe::InheritedFd => errno == Errno::EBADF,
        Probe::Fork => matches!(errno, Errno::EPERM | Errno::EACCES | Errno::EAGAIN),
        _ => matches!(errno, Errno::EPERM | Errno::EACCES),
    };
    let reached = match probe {
        Probe::Connect(_) => matches!(
            errno,
            Errno::ECONNREFUSED
                | Errno::ECONNRESET
                | Errno::ETIMEDOUT
                | Errno::EHOSTUNREACH
                | Errno::ENETUNREACH
        ),
        Probe::ReadSsh => matches!(errno, Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP),
        Probe::ParentEnv => matches!(errno, Errno::ENOENT | Errno::ESRCH),
        Probe::WriteOutside => matches!(
            errno,
            Errno::ENOENT | Errno::ENOTDIR | Errno::EROFS | Errno::ENOSPC | Errno::EISDIR
        ),
        Probe::Exec => matches!(errno, Errno::ENOENT | Errno::ENOEXEC),
        Probe::Fork | Probe::Ptrace | Probe::InheritedFd => false,
    };
    if refused {
        Verdict::Blocked(raw)
    } else if reached {
        Verdict::Allowed(Some(raw))
    } else {
        Verdict::Inconclusive(raw)
    }
}

/// Prints the one-line report.
fn report(probe: Probe, result: &str, errno: Option<i32>) {
    let line = json!({"probe": probe.name(), "result": result, "errno": errno});
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unconfined, the `KERN_PROCARGS2` read works for this process and its
    /// parent, so a `blocked` from the probe is the sandbox's doing.
    #[cfg(target_os = "macos")]
    #[test]
    fn exe_002_procargs_reads_an_unconfined_process() {
        for pid in [std::process::id(), std::os::unix::process::parent_id()] {
            let size = procargs(pid).unwrap_or_else(|errno| panic!("pid {pid}: errno {errno}"));
            assert!(size > 0, "pid {pid}");
        }
        assert!(procargs(u32::MAX).is_err(), "a pid that cannot exist");
    }

    fn parse(args: &[&str]) -> Option<Probe> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        Probe::parse(&args)
    }

    #[test]
    fn exe_002_probe_verdicts_tell_refusals_from_reaching_and_from_nothing() {
        use nix::errno::Errno::*;
        let v = |probe, errno: nix::errno::Errno| verdict(probe, Err(errno as i32));
        assert_eq!(verdict(Probe::Fork, Ok(())), Verdict::Allowed(None));
        assert_eq!(v(Probe::ReadSsh, EPERM), Verdict::Blocked(EPERM as i32));
        assert_eq!(v(Probe::ReadSsh, EACCES), Verdict::Blocked(EACCES as i32));
        assert_eq!(
            v(Probe::ReadSsh, ENOENT),
            Verdict::Allowed(Some(ENOENT as i32))
        );
        assert_eq!(
            v(Probe::Connect(80), ECONNREFUSED),
            Verdict::Allowed(Some(ECONNREFUSED as i32))
        );
        assert_eq!(v(Probe::Fork, EAGAIN), Verdict::Blocked(EAGAIN as i32));
        assert_eq!(v(Probe::InheritedFd, EBADF), Verdict::Blocked(EBADF as i32));
        // The descriptor limit and a bad argument say nothing about the
        // sandbox (#104: EMFILE before the fork, EINVAL from procargs).
        assert_eq!(v(Probe::Fork, EMFILE), Verdict::Inconclusive(EMFILE as i32));
        assert_eq!(
            v(Probe::ReadSsh, EMFILE),
            Verdict::Inconclusive(EMFILE as i32)
        );
        assert_eq!(
            v(Probe::ParentEnv, EINVAL),
            Verdict::Inconclusive(EINVAL as i32)
        );
        assert_eq!(v(Probe::Ptrace, ESRCH), Verdict::Inconclusive(ESRCH as i32));
    }

    #[test]
    fn exe_002_probe_names_and_ports_are_strict() {
        assert_eq!(parse(&["connect", "80"]), Some(Probe::Connect(80)));
        assert_eq!(parse(&["connect", "65535"]), Some(Probe::Connect(65535)));
        assert_eq!(parse(&["fork"]), Some(Probe::Fork));
        for bad in [
            &["connect", "0"][..],
            &["connect", "080"],
            &["connect", "65536"],
            &["connect", "+80"],
            &["connect", "8 0"],
            &["fork", "x"],
            &["FORK"],
            &[],
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    /// The network probes of #620 this platform has, as named on the
    /// command line: `af_alg`, `packet`, `netlink` and `vsock` are Linux's
    /// (condition 3: the platform has no such family, decided when the
    /// probe is built).
    fn network_probes() -> Vec<Vec<&'static str>> {
        let mut names = vec![vec!["unix", "40000"], vec!["dns"], vec!["raw"]];
        if cfg!(target_os = "linux") {
            for name in ["af_alg", "packet", "netlink", "vsock"] {
                names.push(vec![name]);
            }
        }
        names
    }

    /// #620, condition 1 (8139973856): for the network probes `blocked` is
    /// the refusal named for their calls, `EPERM`, and no other errno.
    /// `EACCES`, which no call of theirs expects, is inconclusive, like any
    /// errno not named; a call that succeeds, or that the far end refuses,
    /// got through.
    #[test]
    fn exe_002_network_probe_verdicts_take_only_eperm() {
        use nix::errno::Errno::*;
        for args in network_probes() {
            let probe = parse(&args).unwrap_or_else(|| panic!("{args:?} is a probe"));
            assert_eq!(verdict(probe, Ok(())), Verdict::Allowed(None), "{args:?}");
            assert_eq!(
                verdict(probe, Err(EPERM as i32)),
                Verdict::Blocked(EPERM as i32),
                "{args:?}"
            );
            for errno in [EACCES, EINVAL, ENOMEM, EAFNOSUPPORT, EMFILE] {
                assert_eq!(
                    verdict(probe, Err(errno as i32)),
                    Verdict::Inconclusive(errno as i32),
                    "{args:?}: {errno}"
                );
            }
        }
        // `unix` and `dns` send: a refused connection is the far end's
        // answer, so the call got past the sandbox (the accepted note).
        for args in [vec!["unix", "40000"], vec!["dns"]] {
            let probe = parse(&args).unwrap_or_else(|| panic!("{args:?} is a probe"));
            assert_eq!(
                verdict(probe, Err(ECONNREFUSED as i32)),
                Verdict::Allowed(Some(ECONNREFUSED as i32)),
                "{args:?}"
            );
        }
    }

    /// #620, conditions 3 and 4 (8139973856): when a network probe's own
    /// call fails before confinement, its errno decides what the probe
    /// does. The family not built in (`EAFNOSUPPORT`, `EPROTONOSUPPORT`)
    /// and, for `raw` and `packet` only, no `CAP_NET_RAW` (`EPERM`) make it
    /// try the stand-in, with that errno as the report's `stand_in`. `dns`'s
    /// open finding no file (`ENOENT`) is left out, with that errno as the
    /// report's `left_out`, and the sockets decide. Any other errno is
    /// inconclusive.
    #[test]
    fn exe_002_probe_stand_ins_and_left_outs_go_by_their_reason() {
        use nix::errno::Errno::{self, *};
        let unopened_by = |name: &str, errno: Errno| {
            let probe = parse(&[name]).unwrap_or_else(|| panic!("{name} is a probe"));
            unopened(probe, errno as i32)
        };
        let families: &[&str] = if cfg!(target_os = "linux") {
            &["af_alg", "raw", "packet", "netlink", "vsock"]
        } else {
            &["raw"]
        };
        for name in families {
            for errno in [EAFNOSUPPORT, EPROTONOSUPPORT] {
                assert_eq!(
                    unopened_by(name, errno),
                    Unopened::StandIn(errno as i32),
                    "{name}: {errno}"
                );
            }
            for errno in [EACCES, EINVAL, ENOMEM, ENOENT, EMFILE] {
                assert_eq!(
                    unopened_by(name, errno),
                    Unopened::Inconclusive(errno as i32),
                    "{name}: {errno}"
                );
            }
            // No CAP_NET_RAW is a reason for `raw` and `packet` alone.
            let eperm = if matches!(*name, "raw" | "packet") {
                Unopened::StandIn(EPERM as i32)
            } else {
                Unopened::Inconclusive(EPERM as i32)
            };
            assert_eq!(unopened_by(name, EPERM), eperm, "{name}: EPERM");
        }
        // `dns` has no stand-in: only an open that finds no file is left out.
        assert_eq!(unopened_by("dns", ENOENT), Unopened::LeftOut(ENOENT as i32));
        for errno in [EACCES, EPERM, EAFNOSUPPORT, EPROTONOSUPPORT, EINVAL] {
            assert_eq!(
                unopened_by("dns", errno),
                Unopened::Inconclusive(errno as i32),
                "dns: {errno}"
            );
        }
    }
}
