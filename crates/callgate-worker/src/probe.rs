//! `callgate-worker probe <name> [port]` (decision on #27): runs the same
//! start-up and confinement as a worker, then attempts one forbidden
//! operation and prints one JSON line, `{"probe", "result", "errno"}`:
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

use crate::confine;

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

/// Runs `callgate-worker probe <args>`. Returns the exit code.
pub(crate) fn main(args: &[OsString]) -> u8 {
    let Some(probe) = Probe::parse(args) else {
        eprintln!(
            "callgate-worker probe: usage: probe <connect PORT | read_ssh | parent_env | \
             write_outside | fork | ptrace | exec | inherited_fd>"
        );
        return 2;
    };
    let prepared = prepare();
    if let Err(error) = confine::confine() {
        eprintln!("callgate-worker probe: {error}");
        return 3;
    }
    let errno = attempt(probe, &prepared);
    report(probe, errno);
    0
}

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
        Probe::Fork => {
            let exe = prepared
                .exe
                .clone()
                .unwrap_or_else(|| PathBuf::from("/bin/sh"));
            // The child is refused at once by its own argument check; what
            // counts is whether it could be started.
            std::process::Command::new(exe)
                .arg("probe")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map(|mut child| {
                    let _ = child.wait();
                })
                .map_err(|e| errno_of(&e))
        }
        Probe::Ptrace => ptrace(),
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

/// Largest `KERN_PROCARGS2` answer read: macOS's `ARG_MAX` (1 MiB) covers a
/// process's arguments and environment, plus room for the header.
#[cfg(target_os = "macos")]
const PROCARGS_BYTES: usize = 1024 * 1024 + 4096;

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

/// `PTRACE_TRACEME`, which needs no target, so Yama's attach rules do not
/// decide the result.
fn ptrace() -> Attempt {
    nix::sys::ptrace::traceme().map_err(|e| e as i32)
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

/// Whether `errno` is the sandbox refusing: permission (seccomp, Landlock,
/// Seatbelt), a resource limit the worker set (no descriptors, no processes),
/// or, for `inherited_fd`, no such descriptor.
fn refused(probe: Probe, errno: i32) -> bool {
    use nix::errno::Errno;
    let errno = Errno::from_raw(errno);
    match probe {
        Probe::InheritedFd => errno == Errno::EBADF,
        Probe::Fork => matches!(errno, Errno::EPERM | Errno::EACCES | Errno::EAGAIN),
        _ => matches!(errno, Errno::EPERM | Errno::EACCES | Errno::EMFILE),
    }
}

/// Prints the one-line report.
fn report(probe: Probe, attempt: Attempt) {
    let (result, errno) = match attempt {
        Ok(()) => ("allowed", None),
        Err(errno) if refused(probe, errno) => ("blocked", Some(errno)),
        Err(errno) => ("allowed", Some(errno)),
    };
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
}
