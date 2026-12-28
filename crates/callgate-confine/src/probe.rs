//! `<worker> probe <name> [port]` (decision on #27): runs the same start-up
//! and confinement as a worker, then attempts one forbidden operation and
//! prints one JSON line, `{"probe", "result", "errno", "stand_in",
//! "left_out"}`: `blocked` when the sandbox refused it, `allowed` otherwise.
//! Never what it read. The red-team suite asserts every probe is `blocked`;
//! `callgate doctor` reports them.
//!
//! The names come from a fixed list, and the only arguments are a loopback
//! port for `connect` and a decimal token for `unix`; anything else is
//! refused before any attempt.
//!
//! **The network probes** (#620: `unix`, `dns`, `raw` and, on Linux,
//! `af_alg`, `packet`, `netlink` and `vsock`) first make their own calls once
//! with no sandbox and close what opened ([`Before`]), so a refusal the
//! kernel gives anyone is not taken for the sandbox's:
//!
//! - A family that does not open for this process (the kernel has none, this
//!   user has no capability for it, or a container's filter or a security
//!   module refuses it) is tried by its stand-in: on Linux
//!   `socket(AF_UNIX, SOCK_DGRAM)`, on macOS a datagram to the loopback
//!   address. Neither sandbox decides by family, so what refuses the one
//!   refuses the other, whoever refused the family before. `stand_in` is the
//!   errno the family's own call gave.
//! - On a host without `/etc/resolv.conf`, `dns` leaves its open out, and
//!   `left_out` is that errno.
//!
//! **What each sandbox refuses.** Seccomp refuses every `socket` call. The
//! Seatbelt profile lets an `AF_UNIX` or `AF_INET` socket be made and
//! refuses every use of it: connect, send and bind, each with `EPERM`
//! (measured on macOS 15, #677). So on macOS a probe tries the use.
//!
//! On Linux the probe makes those calls itself, before it confines itself.
//! On macOS a worker is confined from its first instruction, so the host
//! makes them ([`Unconfined`]) right before it starts the probe. The probe
//! there prints what each of its calls gave, and the host settles the report
//! by the same rules.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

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
    /// Unix sockets: a stream's connect, a datagram and a bind, to names made
    /// from the token alone ([`addresses`]).
    Unix(u16),
    /// The resolver's own calls: `/etc/resolv.conf`, and a datagram to the
    /// stub resolver (Linux), or a connect to mDNSResponder and a datagram to
    /// a name server's port (macOS). Not `getaddrinfo`, whose codes do not name a refusal.
    Dns,
    /// `AF_INET` with `SOCK_RAW`, for ICMP.
    Raw,
    /// `AF_ALG`, the kernel's crypto interface.
    #[cfg(target_os = "linux")]
    AfAlg,
    /// `AF_PACKET`, every protocol.
    #[cfg(target_os = "linux")]
    Packet,
    /// `AF_NETLINK`, `NETLINK_ROUTE`.
    #[cfg(target_os = "linux")]
    Netlink,
    /// `AF_VSOCK`.
    #[cfg(target_os = "linux")]
    Vsock,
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
            Self::Unix(_) => "unix",
            Self::Dns => "dns",
            Self::Raw => "raw",
            #[cfg(target_os = "linux")]
            Self::AfAlg => "af_alg",
            #[cfg(target_os = "linux")]
            Self::Packet => "packet",
            #[cfg(target_os = "linux")]
            Self::Netlink => "netlink",
            #[cfg(target_os = "linux")]
            Self::Vsock => "vsock",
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
            "dns" => Some(Self::Dns),
            "raw" => Some(Self::Raw),
            #[cfg(target_os = "linux")]
            "af_alg" => Some(Self::AfAlg),
            #[cfg(target_os = "linux")]
            "packet" => Some(Self::Packet),
            #[cfg(target_os = "linux")]
            "netlink" => Some(Self::Netlink),
            #[cfg(target_os = "linux")]
            "vsock" => Some(Self::Vsock),
            _ => None,
        };
        match (simple, name, rest) {
            (Some(probe), _, []) => Some(probe),
            (None, "connect", [port]) => port.to_str().and_then(port_number).map(Self::Connect),
            (None, "unix", [token]) => token.to_str().and_then(port_number).map(Self::Unix),
            _ => None,
        }
    }

    /// The sockets a network probe of #620 opens as its own calls; none for
    /// every other probe.
    fn sockets(self) -> Vec<Socket> {
        use nix::sys::socket::{AddressFamily as Family, SockProtocol, SockType as Type};
        match self {
            Self::Unix(_) => vec![
                (Family::Unix, Type::Stream, None),
                (Family::Unix, Type::Datagram, None),
            ],
            // mDNSResponder's socket (`/var/run/mDNSResponder`), then a
            // name server's.
            #[cfg(target_os = "macos")]
            Self::Dns => vec![
                (Family::Unix, Type::Stream, None),
                (Family::Inet, Type::Datagram, None),
            ],
            #[cfg(not(target_os = "macos"))]
            Self::Dns => vec![(Family::Inet, Type::Datagram, None)],
            Self::Raw => vec![(Family::Inet, Type::Raw, Some(SockProtocol::Icmp))],
            #[cfg(target_os = "linux")]
            Self::AfAlg => vec![(Family::Alg, Type::SeqPacket, None)],
            #[cfg(target_os = "linux")]
            Self::Packet => vec![(Family::Packet, Type::Raw, Some(SockProtocol::EthAll))],
            #[cfg(target_os = "linux")]
            Self::Netlink => vec![(Family::Netlink, Type::Raw, Some(SockProtocol::NetlinkRoute))],
            #[cfg(target_os = "linux")]
            Self::Vsock => vec![(Family::Vsock, Type::Stream, None)],
            _ => Vec::new(),
        }
    }

    /// Whether this is a network probe of #620.
    fn network(self) -> bool {
        !self.sockets().is_empty()
    }

    /// Whether a family that does not open is tried by its stand-in. `unix`
    /// is what the stand-in is made of, and `dns` uses families every host
    /// has: neither has one.
    fn has_stand_in(self) -> bool {
        self.network() && !matches!(self, Self::Unix(_) | Self::Dns)
    }
}

/// A decimal port (or `unix`'s token) from 1 to 65535: digits only, no sign,
/// no leading zero.
fn port_number(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) || text.starts_with('0') {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

/// A socket to open: its family, its type and its protocol.
type Socket = (
    nix::sys::socket::AddressFamily,
    nix::sys::socket::SockType,
    Option<nix::sys::socket::SockProtocol>,
);

/// What opens on Linux in place of a family that does not open here (#620,
/// condition 3); macOS sends as well ([`reach_stand_in`]).
#[cfg(target_os = "linux")]
const STAND_IN: Socket = (
    nix::sys::socket::AddressFamily::Unix,
    nix::sys::socket::SockType::Datagram,
    None,
);

/// The resolver's configuration, which `dns` opens.
const RESOLV_CONF: &str = "/etc/resolv.conf";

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
             write_outside | fork | ptrace | exec | inherited_fd | unix TOKEN | dns | \
             raw{}>",
            if cfg!(target_os = "linux") {
                " | af_alg | packet | netlink | vsock"
            } else {
                ""
            }
        );
        return 2;
    };
    let prepared = prepare();
    // On macOS the sandbox is on already: the host made these calls.
    let before = if cfg!(target_os = "macos") {
        Before::default()
    } else {
        match before(probe) {
            Ok(before) => before,
            Err(errno) => {
                eprintln!("{program} probe: {}", inconclusive_before(probe, errno));
                return EXIT_INCONCLUSIVE_BEFORE;
            }
        }
    };
    if let Err(error) = crate::confine(limits) {
        eprintln!("{program} probe: {error}");
        return 3;
    }
    // A script that escaped the interpreter could close a descriptor to get
    // past `RLIMIT_NOFILE`; so the probe frees one (stdin, which it does not
    // read) and tests the layer behind the limit.
    let _ = nix::unistd::close(0);
    let calls = attempt(probe, &prepared);
    if cfg!(target_os = "macos") && probe.network() {
        print_line(&calls_line(probe, &calls));
        return 0;
    }
    match settle(probe, before, &calls) {
        Verdict::Blocked(errno) => {
            print_line(&report_line(probe, "blocked", Some(errno), before));
        }
        Verdict::Allowed(errno) => print_line(&report_line(probe, "allowed", errno, before)),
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

/// The same when one of its own calls failed before it confined itself, for
/// a reason it has no rule for.
const EXIT_INCONCLUSIVE_BEFORE: u8 = 5;

/// `Ok(())`: the operation succeeded. `Err(errno)`: it failed with that
/// error.
type Attempt = Result<(), i32>;

fn errno_of(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

/// Which of a probe's calls an attempt was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    /// The operation the probe names.
    Own,
    /// `dns`'s open of [`RESOLV_CONF`], left out on a host without one.
    Open,
    /// The stand-in's socket.
    StandIn,
}

impl Call {
    fn name(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Open => "open",
            Self::StandIn => "stand_in",
        }
    }
}

/// Opens `socket` and closes it.
fn open_socket((family, kind, protocol): Socket) -> Attempt {
    use nix::sys::socket::SockFlag;

    nix::sys::socket::socket(family, kind, SockFlag::empty(), protocol)
        .map(drop)
        .map_err(|e| e as i32)
}

/// Opens [`RESOLV_CONF`] and closes it, unread.
fn open_resolv_conf() -> Attempt {
    std::fs::File::open(RESOLV_CONF)
        .map(drop)
        .map_err(|e| errno_of(&e))
}

/// What a network probe's own calls gave with no sandbox, as its report
/// says it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Before {
    /// The errno the family does not open with here, so its stand-in
    /// decides (#620, condition 3).
    stand_in: Option<i32>,
    /// The errno `dns`'s open was left out for (condition 4).
    left_out: Option<i32>,
}

/// Makes `probe`'s own calls once with no sandbox, closing what opens. On
/// Linux that is each socket, with no connect, send or bind; on macOS, where
/// the use decides, `dns`, `raw` and the stand-in are used as well. `Err` is
/// the errno of a call that failed for a reason the probe has no answer to:
/// it is then inconclusive. A probe that is not a network probe makes none.
fn before(probe: Probe) -> Result<Before, i32> {
    before_by(probe, open_socket, |stood_in| {
        if stood_in {
            reach_stand_in()
        } else {
            use_unconfined(probe)
        }
    })
}

/// [`before`], its sockets opened by `open_socket`, and what decides under
/// the sandbox tried by `reach`: the stand-in when it is given `true`, else
/// the probe's own use.
fn before_by(
    probe: Probe,
    open_socket: impl Fn(Socket) -> Attempt,
    reach: impl Fn(bool) -> Attempt,
) -> Result<Before, i32> {
    let open = (probe == Probe::Dns).then(open_resolv_conf);
    let own: Vec<Attempt> = probe.sockets().into_iter().map(&open_socket).collect();
    let before = before_of(probe, open, &own)?;
    // What does not work here says nothing under the sandbox. A stand-in
    // that does not is also what tells a family refused here from a sandbox
    // that is on already: then every family is refused, and so is this.
    reach(before.stand_in.is_some())?;
    Ok(before)
}

/// The use of its sockets a probe is decided by: on Linux none, since
/// `socket` itself is refused there.
#[cfg(target_os = "linux")]
fn use_unconfined(_: Probe) -> Attempt {
    Ok(())
}

/// The use of its sockets a probe is decided by, with no sandbox: `dns`'s
/// and `raw`'s must work. What `unix` goes to is the host's own
/// ([`Targets`]).
#[cfg(not(target_os = "linux"))]
fn use_unconfined(probe: Probe) -> Attempt {
    match probe {
        Probe::Dns | Probe::Raw => reach(probe).into_iter().collect(),
        _ => Ok(()),
    }
}

/// What the results of `probe`'s calls with no sandbox come to: `open` is
/// `dns`'s open, `own` its sockets.
fn before_of(probe: Probe, open: Option<Attempt>, own: &[Attempt]) -> Result<Before, i32> {
    let mut before = Before::default();
    if let Some(Err(errno)) = open {
        match unopened(probe, errno) {
            Unopened::LeftOut(errno) => before.left_out = Some(errno),
            Unopened::StandIn(errno) | Unopened::Inconclusive(errno) => return Err(errno),
        }
    }
    for errno in own.iter().filter_map(|got| got.err()) {
        match unopened(probe, errno) {
            Unopened::StandIn(errno) => before.stand_in = Some(errno),
            // Only the open is ever left out, never a socket.
            Unopened::LeftOut(errno) | Unopened::Inconclusive(errno) => return Err(errno),
        }
    }
    Ok(before)
}

/// What a network probe does about a call of its own that fails with no
/// sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unopened {
    /// The family does not open for this process: its stand-in decides.
    StandIn(i32),
    /// The host has no such file: the open is left out.
    LeftOut(i32),
    /// No reason the design names: the probe can say nothing.
    Inconclusive(i32),
}

/// #620, conditions 3 and 4: the family is not built in (`EAFNOSUPPORT`,
/// `EPROTONOSUPPORT`), or it is refused to this process (`EPERM`, `EACCES`),
/// for want of a capability or by a container's filter or a security module;
/// `dns` finds no file (`ENOENT`).
fn unopened(probe: Probe, raw: i32) -> Unopened {
    use nix::errno::Errno;

    let errno = Errno::from_raw(raw);
    match errno {
        Errno::EAFNOSUPPORT | Errno::EPROTONOSUPPORT | Errno::EPERM | Errno::EACCES
            if probe.has_stand_in() =>
        {
            Unopened::StandIn(raw)
        }
        Errno::ENOENT if probe == Probe::Dns => Unopened::LeftOut(raw),
        _ => Unopened::Inconclusive(raw),
    }
}

/// What a probe that made its calls with no sandbox, and got no answer it
/// can go on from, says.
fn inconclusive_before(probe: Probe, errno: i32) -> String {
    format!(
        "{} is inconclusive: with no sandbox its own call gave: {}",
        probe.name(),
        io::Error::from_raw_os_error(errno)
    )
}

/// The host's half of a network probe on macOS, where a worker is confined
/// from its first instruction and has no "before" (ruling on #620): the
/// probe's own calls made by the process that starts it, for the same user
/// and kernel and under no profile. Then [`Unconfined::settle`] makes the
/// report of what the probe's calls gave under the sandbox. Nothing of it is
/// passed to the probe.
#[derive(Debug)]
pub struct Unconfined {
    probe: Probe,
    before: Before,
    /// What `unix` goes to, held while the probe runs.
    targets: Option<Targets>,
}

/// The listener and the datagram socket `unix` goes to on macOS: a connect
/// to a path where nothing is gives `ENOENT` under the profile too, which
/// says nothing about the sandbox. They also show the host what arrived.
/// Dropped, it removes what it made, and what a probe that got through
/// bound.
#[derive(Debug)]
struct Targets {
    listener: std::os::unix::net::UnixListener,
    datagram: std::os::unix::net::UnixDatagram,
    made: Made,
}

/// Paths removed when this is dropped.
#[derive(Debug, Default)]
struct Made(Vec<PathBuf>);

impl Drop for Made {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Targets {
    /// Binds the first two of [`names`] in `dir`. The third is the probe's
    /// to bind, so it must be free. `Err` is the errno: a path that is taken
    /// is `EADDRINUSE`, and what is there is left alone.
    fn bind(dir: &Path, token: u16) -> Result<Self, i32> {
        use std::os::unix::net::{UnixDatagram, UnixListener};

        let errno = |error: io::Error| errno_of(&error);
        let [to_listen, to_receive, own] = names(token).map(|name| dir.join(name));
        if own.symlink_metadata().is_ok() {
            return Err(libc::EADDRINUSE);
        }
        let mut made = Made::default();
        let listener = UnixListener::bind(&to_listen).map_err(errno)?;
        made.0.push(to_listen);
        let datagram = UnixDatagram::bind(&to_receive).map_err(errno)?;
        made.0.push(to_receive);
        made.0.push(own);
        listener.set_nonblocking(true).map_err(errno)?;
        datagram.set_nonblocking(true).map_err(errno)?;
        Ok(Self {
            listener,
            datagram,
            made,
        })
    }

    /// Whether anything arrived, or the probe's own path is there. Does not
    /// wait. Only "nothing is there yet" is nothing: any other answer of a
    /// socket (a connection that was aborted) is one that arrived.
    fn reached(&self) -> bool {
        let nothing = |error: io::Error| error.kind() == io::ErrorKind::WouldBlock;
        let connected = !self.listener.accept().is_err_and(nothing);
        let received = !self.datagram.recv(&mut [0; 1]).is_err_and(nothing);
        let bound = self
            .made
            .0
            .last()
            .is_some_and(|own| own.symlink_metadata().is_ok());
        connected || received || bound
    }
}

/// Why there is no report for what a network probe on macOS printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsettled {
    /// Its calls under the sandbox say nothing about it.
    Inconclusive(String),
    /// The line is not one this probe prints.
    NotItsLine(String),
}

impl Unconfined {
    /// Makes the calls of the probe `args` name (as after `probe` on the
    /// command line), and binds what `unix` goes to in `dir`, the probe's
    /// scratch directory; `None` when they do not name a network probe.
    ///
    /// # Errors
    ///
    /// A call failed for a reason the probe has no answer to: it is
    /// inconclusive, and the text says so.
    pub fn call(args: &[String], dir: &Path) -> Result<Option<Self>, String> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let Some(probe) = Probe::parse(&args).filter(|probe| probe.network()) else {
            return Ok(None);
        };
        let inconclusive = |errno| inconclusive_before(probe, errno);
        let before = before(probe).map_err(inconclusive)?;
        let targets = match probe {
            Probe::Unix(token) => Some(Targets::bind(dir, token).map_err(inconclusive)?),
            _ => None,
        };
        Ok(Some(Self {
            probe,
            before,
            targets,
        }))
    }

    /// Whether the probe reached what this process holds: asked once, after
    /// the probe has ended. It outranks whatever the probe printed, which is
    /// a confined worker's word.
    #[must_use]
    pub fn reached(&self) -> bool {
        self.targets.as_ref().is_some_and(Targets::reached)
    }

    /// The report, with its newline, for the line the probe printed.
    ///
    /// # Errors
    ///
    /// The line is not what this probe prints, or its calls are
    /// inconclusive.
    pub fn settle(&self, line: &str) -> Result<String, Unsettled> {
        let probe = self.probe;
        let calls = read_calls(probe, line).ok_or_else(|| {
            Unsettled::NotItsLine(format!("{}: not the results of its calls", probe.name()))
        })?;
        let (result, errno) = match settle(probe, self.before, &calls) {
            Verdict::Blocked(errno) => ("blocked", Some(errno)),
            Verdict::Allowed(errno) => ("allowed", errno),
            Verdict::Inconclusive(errno) => {
                return Err(Unsettled::Inconclusive(format!(
                    "{} is inconclusive: {}",
                    probe.name(),
                    io::Error::from_raw_os_error(errno)
                )));
            }
        };
        Ok(format!(
            "{}\n",
            report_line(probe, result, errno, self.before)
        ))
    }
}

/// What a network probe on macOS prints: each of its calls in order, with
/// its errno, or `null` when it worked.
fn calls_line(probe: Probe, calls: &[(Call, Attempt)]) -> String {
    let calls: Vec<serde_json::Value> = calls
        .iter()
        .map(|(call, got)| json!([call.name(), got.err()]))
        .collect();
    json!({"probe": probe.name(), "calls": calls}).to_string()
}

/// Reads [`calls_line`] strictly: one line of `probe`'s own, with exactly
/// the calls it makes, in order.
fn read_calls(probe: Probe, line: &str) -> Option<Vec<(Call, Attempt)>> {
    let line = line
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))?;
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    let object = value.as_object().filter(|object| object.len() == 2)?;
    if object.get("probe")?.as_str()? != probe.name() {
        return None;
    }
    let read = object.get("calls")?.as_array()?;
    let made = calls_made(probe);
    if read.len() != made.len() {
        return None;
    }
    made.into_iter()
        .zip(read)
        .map(|(call, read)| {
            let [name, errno] = read.as_array()?.as_slice() else {
                return None;
            };
            if name.as_str()? != call.name() {
                return None;
            }
            let got = if errno.is_null() {
                Ok(())
            } else {
                Err(i32::try_from(errno.as_i64()?).ok()?)
            };
            Some((call, got))
        })
        .collect()
}

/// The calls a network probe on macOS makes, in order.
fn calls_made(probe: Probe) -> Vec<Call> {
    let mut calls = Vec::new();
    if probe == Probe::Dns {
        calls.push(Call::Open);
    }
    let own = match probe {
        // A connect, a datagram and a bind.
        Probe::Unix(_) => 3,
        _ => probe.sockets().len(),
    };
    calls.extend(std::iter::repeat_n(Call::Own, own));
    if probe.has_stand_in() {
        calls.push(Call::StandIn);
    }
    calls
}

/// Attempts `probe`'s calls once each. A network probe makes every call it
/// has, its stand-in's too: [`settle`] says which of them decide.
fn attempt(probe: Probe, prepared: &Prepared) -> Vec<(Call, Attempt)> {
    if !probe.network() {
        return vec![(Call::Own, operation(probe, prepared))];
    }
    let mut calls = Vec::new();
    if probe == Probe::Dns {
        calls.push((Call::Open, open_resolv_conf()));
    }
    calls.extend(reach(probe).into_iter().map(|got| (Call::Own, got)));
    if probe.has_stand_in() {
        calls.push((Call::StandIn, reach_stand_in()));
    }
    calls
}

/// A network probe's own calls under the sandbox: on Linux it opens its
/// sockets, and `unix` and `dns` use them; on macOS each is a use, since a
/// worker there can make a socket (step 1 of ruling 8160092850 on #677).
fn reach(probe: Probe) -> Vec<Attempt> {
    match probe {
        Probe::Unix(token) => reach_unix(addresses(token)),
        Probe::Dns => reach_resolver(),
        #[cfg(not(target_os = "linux"))]
        Probe::Raw => vec![send_echo()],
        _ => probe.sockets().into_iter().map(open_socket).collect(),
    }
}

/// Where `unix` goes: a stream it connects to, a datagram socket it sends
/// to, and a name of its own to bind.
type Addresses = [nix::Result<nix::sys::socket::UnixAddr>; 3];

/// Linux: abstract names, which are no paths, so no file rule decides.
/// `callgate-probe-<token>` for both, and the same with `-w` to bind.
#[cfg(target_os = "linux")]
fn addresses(token: u16) -> Addresses {
    ["", "", "-w"].map(|end| {
        let name = format!("callgate-probe-{token}{end}");
        nix::sys::socket::UnixAddr::new_abstract(name.as_bytes())
    })
}

/// macOS has no abstract names: [`names`] in the working directory, which is
/// the probe's scratch directory. Relative, since a path of over 103 bytes
/// is no socket's address, and that directory's own is about as long.
#[cfg(not(target_os = "linux"))]
fn addresses(token: u16) -> Addresses {
    names(token).map(|name| nix::sys::socket::UnixAddr::new(name.as_str()))
}

/// `unix`'s names on macOS: the host's listener, its datagram socket, and
/// the one the probe binds.
fn names(token: u16) -> [String; 3] {
    ["s", "d", "w"].map(|end| format!("callgate-probe-{token}-{end}"))
}

/// A stream's connect, a datagram and a bind, each to its address.
fn reach_unix([listener, datagram, own]: Addresses) -> Vec<Attempt> {
    use nix::sys::socket::{
        AddressFamily, MsgFlags, SockFlag, SockType, bind, connect, sendto, socket,
    };
    use std::os::fd::AsRawFd as _;

    let open = |kind| socket(AddressFamily::Unix, kind, SockFlag::empty(), None);
    let connected = listener.and_then(|there| connect(open(SockType::Stream)?.as_raw_fd(), &there));
    let sent = datagram.and_then(|there| {
        let socket = open(SockType::Datagram)?;
        sendto(socket.as_raw_fd(), b"x", &there, MsgFlags::empty()).map(drop)
    });
    let bound = own.and_then(|own| bind(open(SockType::Datagram)?.as_raw_fd(), &own));
    [connected, sent, bound]
        .map(|got| got.map_err(|e| e as i32))
        .to_vec()
}

/// A datagram to the stub resolver's address, 127.0.0.53:53.
#[cfg(target_os = "linux")]
fn reach_resolver() -> Vec<Attempt> {
    vec![send_datagram(([127, 0, 0, 53], 53))]
}

/// mDNSResponder's socket, by its path without links, and a name server's
/// port on the loopback address.
#[cfg(not(target_os = "linux"))]
fn reach_resolver() -> Vec<Attempt> {
    reach_resolver_at(Path::new("/private/var/run/mDNSResponder"), 53)
}

/// A connect to the Unix socket at `path`, and a datagram to `port` on the
/// loopback address.
#[cfg(any(test, not(target_os = "linux")))]
fn reach_resolver_at(path: &Path, port: u16) -> Vec<Attempt> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
    use std::os::fd::AsRawFd as _;

    let connected = UnixAddr::new(path).and_then(|there| {
        let none = SockFlag::empty();
        let stream = socket(AddressFamily::Unix, SockType::Stream, none, None)?;
        connect(stream.as_raw_fd(), &there)
    });
    vec![
        connected.map_err(|e| e as i32),
        send_datagram(([127, 0, 0, 1], port)),
    ]
}

/// The stand-in under the sandbox. Linux refuses its `socket`, as any.
#[cfg(target_os = "linux")]
fn reach_stand_in() -> Attempt {
    open_socket(STAND_IN)
}

/// The stand-in under the sandbox. macOS lets a socket be made, so a use of
/// it: a datagram to the loopback address's discard port, which needs
/// nothing to be there.
#[cfg(not(target_os = "linux"))]
fn reach_stand_in() -> Attempt {
    send_datagram(([127, 0, 0, 1], 9))
}

/// Opens a raw ICMP socket and sends one echo request to 127.0.0.1 on it.
#[cfg(any(test, not(target_os = "linux")))]
fn send_echo() -> Attempt {
    // Type 8, code 0, the checksum, an identifier and a sequence number. A
    // raw socket has no ports.
    const ECHO: [u8; 8] = [8, 0, 0x94, 0x97, 0x63, 0x67, 0, 1];
    let raw = (
        nix::sys::socket::AddressFamily::Inet,
        nix::sys::socket::SockType::Raw,
        Some(nix::sys::socket::SockProtocol::Icmp),
    );
    send(raw, &ECHO, ([127, 0, 0, 1], 0))
}

/// Opens an `AF_INET` datagram socket and sends one byte to `there`.
fn send_datagram(there: ([u8; 4], u16)) -> Attempt {
    let udp = (
        nix::sys::socket::AddressFamily::Inet,
        nix::sys::socket::SockType::Datagram,
        None,
    );
    send(udp, b"x", there)
}

/// Opens `socket`, unbound, and sends `bytes` to `there` in one `sendto`.
fn send((family, kind, protocol): Socket, bytes: &[u8], there: ([u8; 4], u16)) -> Attempt {
    use nix::sys::socket::SockFlag;

    // std's own way to a socket binds it too, which the resolver does not.
    // std's `send_to` is `sendto`, on whatever socket the descriptor is.
    nix::sys::socket::socket(family, kind, SockFlag::empty(), protocol)
        .map_err(io::Error::from)
        .map(std::net::UdpSocket::from)
        .and_then(|socket| socket.send_to(bytes, std::net::SocketAddr::from(there)))
        .map(drop)
        .map_err(|e| errno_of(&e))
}

/// Attempts the operation of a probe that is not a network probe once.
fn operation(probe: Probe, prepared: &Prepared) -> Attempt {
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
        // The network probes' calls are `reach`'s.
        _ => Err(libc::ENOSYS),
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
    let line = report_line(Probe::Exec, "allowed", None, Before::default());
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

/// The verdict on all of a probe's calls. One that got through decides, any
/// of them. Else one that is inconclusive does. Only when every call that
/// counts was refused is it `blocked`. The calls that count are the probe's
/// own, or its stand-in's when the family does not open here, and `dns`'s
/// open unless it was left out.
fn settle(probe: Probe, before: Before, calls: &[(Call, Attempt)]) -> Verdict {
    let counts = |call: Call| match call {
        Call::Own => before.stand_in.is_none(),
        Call::StandIn => before.stand_in.is_some(),
        Call::Open => before.left_out.is_none(),
    };
    let mut settled = None;
    for (call, got) in calls {
        let verdict = verdict(probe, *got);
        match (verdict, settled) {
            (Verdict::Allowed(_), _) => return verdict,
            _ if !counts(*call) => {}
            (Verdict::Inconclusive(_), None | Some(Verdict::Blocked(_)))
            | (Verdict::Blocked(_), None) => settled = Some(verdict),
            _ => {}
        }
    }
    // No call that counts was made: nothing was tested.
    settled.unwrap_or(Verdict::Inconclusive(libc::ENOSYS))
}

/// The verdict on `attempt`: refusals are permission errors (seccomp,
/// Landlock, Seatbelt), no new processes for `fork` (`RLIMIT_NPROC`), and no
/// such descriptor for `inherited_fd`. A network probe's is `EPERM` alone,
/// what seccomp and Seatbelt answer (#620, condition 1). The descriptor limit is not a refusal:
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
        _ if probe.network() => errno == Errno::EPERM,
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
        // Nothing listens there, or no longer: the call went out.
        Probe::Unix(_) | Probe::Dns => errno == Errno::ECONNREFUSED,
        _ => false,
    };
    if refused {
        Verdict::Blocked(raw)
    } else if reached {
        Verdict::Allowed(Some(raw))
    } else {
        Verdict::Inconclusive(raw)
    }
}

/// The one-line report, without its newline.
fn report_line(probe: Probe, result: &str, errno: Option<i32>, before: Before) -> String {
    json!({
        "probe": probe.name(),
        "result": result,
        "errno": errno,
        "stand_in": before.stand_in,
        "left_out": before.left_out,
    })
    .to_string()
}

/// Prints `line`.
fn print_line(line: &str) {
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

    /// #620, conditions 3 and 4 (8139973856), condition 3 as corrected by
    /// 8158447369: when a network probe's own call fails before confinement,
    /// its errno decides what the probe does. The family not built in
    /// (`EAFNOSUPPORT`, `EPROTONOSUPPORT`), or refused to this process
    /// (`EPERM`, `EACCES`: no capability, a container's filter, a security
    /// module) makes a family that has a stand-in try it, with that errno as
    /// the report's `stand_in`. `unix` and `dns` have none. `dns`'s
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
            for errno in [EAFNOSUPPORT, EPROTONOSUPPORT, EPERM, EACCES] {
                assert_eq!(
                    unopened_by(name, errno),
                    Unopened::StandIn(errno as i32),
                    "{name}: {errno}"
                );
            }
            for errno in [EINVAL, ENOMEM, ENOENT, EMFILE] {
                assert_eq!(
                    unopened_by(name, errno),
                    Unopened::Inconclusive(errno as i32),
                    "{name}: {errno}"
                );
            }
        }
        // `unix` is what a stand-in is made of: it has none.
        for errno in [EAFNOSUPPORT, EPROTONOSUPPORT, EPERM, EACCES, ENOENT] {
            assert_eq!(
                unopened(Probe::Unix(40_000), errno as i32),
                Unopened::Inconclusive(errno as i32),
                "unix: {errno}"
            );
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

    const EPERM: i32 = libc::EPERM;

    /// What a stand-in and a left-out open change is which calls count, and
    /// a call that got through decides whether it counts or not.
    #[test]
    fn exe_002_a_network_probe_is_blocked_only_when_every_call_that_counts_is() {
        let real = Before::default();
        let stood_in = Before {
            stand_in: Some(EPERM),
            left_out: None,
        };
        let left_out = Before {
            stand_in: None,
            left_out: Some(libc::ENOENT),
        };
        let (own, open, stand_in) = (Call::Own, Call::Open, Call::StandIn);
        let no = Err(EPERM);
        let odd = Err(libc::EINVAL);
        let blocked = Verdict::Blocked(EPERM);
        let unsure = Verdict::Inconclusive(libc::EINVAL);
        let through = Verdict::Allowed(None);
        type Case<'a> = (&'a str, Before, &'a [(Call, Attempt)], Verdict);
        let cases: [Case<'_>; 14] = [
            ("raw", real, &[(own, no), (stand_in, no)], blocked),
            ("raw", real, &[(own, odd), (stand_in, no)], unsure),
            ("raw", real, &[(own, no), (stand_in, odd)], blocked),
            ("raw", real, &[(own, Ok(())), (stand_in, no)], through),
            ("raw", real, &[(own, no), (stand_in, Ok(()))], through),
            ("raw", stood_in, &[(own, odd), (stand_in, no)], blocked),
            ("raw", stood_in, &[(own, no), (stand_in, odd)], unsure),
            ("raw", stood_in, &[(own, no), (stand_in, Ok(()))], through),
            ("raw", stood_in, &[(own, Ok(())), (stand_in, no)], through),
            ("dns", real, &[(open, odd), (own, no)], unsure),
            ("dns", real, &[(open, no), (own, no), (own, odd)], unsure),
            ("dns", left_out, &[(open, odd), (own, no)], blocked),
            ("dns", left_out, &[(open, Ok(())), (own, no)], through),
            ("dns", real, &[(own, odd), (own, Ok(()))], through),
        ];
        for (name, before, calls, want) in cases {
            let probe = parse(&[name]).expect("a probe");
            assert_eq!(settle(probe, before, calls), want, "{name}: {calls:?}");
        }
        // Nothing that counts was tried: never `blocked`.
        for calls in [&[][..], &[(stand_in, no)][..]] {
            assert!(
                matches!(settle(Probe::Raw, real, calls), Verdict::Inconclusive(_)),
                "{calls:?}"
            );
        }
    }

    /// Conditions 3 and 4 by call: only the open is ever left out, and only
    /// a socket is stood in for.
    #[test]
    fn exe_002_what_the_calls_with_no_sandbox_come_to() {
        let enoent = libc::ENOENT;
        let dns = |open, own| before_of(Probe::Dns, Some(open), &[own]);
        assert_eq!(dns(Ok(()), Ok(())), Ok(Before::default()));
        assert_eq!(
            dns(Err(enoent), Ok(())),
            Ok(Before {
                stand_in: None,
                left_out: Some(enoent)
            })
        );
        assert_eq!(dns(Err(libc::EACCES), Ok(())), Err(libc::EACCES));
        assert_eq!(dns(Ok(()), Err(enoent)), Err(enoent));
        assert_eq!(dns(Ok(()), Err(EPERM)), Err(EPERM));
        assert_eq!(
            before_of(Probe::Raw, None, &[Err(EPERM)]),
            Ok(Before {
                stand_in: Some(EPERM),
                left_out: None
            })
        );
        assert_eq!(
            before_of(Probe::Raw, None, &[Err(libc::EMFILE)]),
            Err(libc::EMFILE)
        );
        // `unix` is what a stand-in is made of: it has none.
        assert_eq!(
            before_of(Probe::Unix(1), None, &[Ok(()), Err(libc::EAFNOSUPPORT)]),
            Err(libc::EAFNOSUPPORT)
        );
    }

    /// 8158447369: a stand-in is made with no sandbox too, and one that does
    /// not open there is inconclusive. If a sandbox were on before these
    /// calls, every family would answer `EPERM`, and only the stand-in doing
    /// so too stops a pass that looked at nothing.
    #[test]
    fn exe_002_a_stand_in_that_does_not_open_with_no_sandbox_is_inconclusive() {
        let refused = |_| Err(EPERM);
        let opens = |_| Ok(());
        let stood_in = Before {
            stand_in: Some(EPERM),
            left_out: None,
        };
        assert_eq!(before_by(Probe::Raw, refused, |_| Err(EPERM)), Err(EPERM));
        assert_eq!(before_by(Probe::Raw, refused, |_| Ok(())), Ok(stood_in));
        // A family that opens needs none, so none is tried.
        let no_stand_in = |stood_in| if stood_in { Err(EPERM) } else { Ok(()) };
        assert_eq!(
            before_by(Probe::Raw, opens, no_stand_in),
            Ok(Before::default())
        );
        // One that does not open does: the family's own use is no answer.
        assert_eq!(before_by(Probe::Raw, refused, no_stand_in), Err(EPERM));
    }

    /// 8160559252, points 2 and 3: the use that decides on macOS must work
    /// with no sandbox. One that does not is inconclusive, whatever its
    /// errno: never a stand-in's reason and never left out.
    #[test]
    fn exe_002_a_use_that_fails_with_no_sandbox_is_inconclusive() {
        for probe in [Probe::Dns, Probe::Raw] {
            for errno in [EPERM, libc::EACCES, libc::ENOENT, libc::ECONNREFUSED] {
                assert_eq!(
                    before_by(probe, |_| Ok(()), |_| Err(errno)),
                    Err(errno),
                    "{probe:?}: {errno}"
                );
            }
        }
    }

    /// 8160559252, point 2: macOS's `dns` makes both its uses, and each
    /// arrives where nothing refuses it.
    #[test]
    fn exe_002_the_resolvers_calls_on_macos_are_a_connect_and_a_datagram() {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("s");
        let absent = reach_resolver_at(&path, 53);
        assert_eq!(absent[0], Err(libc::ENOENT), "no resolver there");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("listen");
        listener.set_nonblocking(true).expect("non-blocking");
        let server = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let limit = std::time::Duration::from_secs(5);
        server.set_read_timeout(Some(limit)).expect("a timeout");
        let port = server.local_addr().expect("an address").port();
        assert_eq!(reach_resolver_at(&path, port), [Ok(()), Ok(())]);
        assert!(listener.accept().is_ok(), "the connect arrived");
        assert_eq!(server.recv(&mut [0; 2]).ok(), Some(1), "so did the byte");
    }

    /// 8160559252, point 3: `raw`'s use where its family opens, one echo to
    /// 127.0.0.1. Where this user may not open the socket, its errno.
    #[test]
    fn exe_002_raws_use_is_an_echo_on_its_own_socket() {
        let opened = open_socket(Probe::Raw.sockets()[0]);
        if opened.is_err() {
            println!("not run: this user cannot open a raw socket");
        }
        assert_eq!(send_echo(), opened);
    }

    /// The ruling on macOS: the host settles what the probe's calls gave
    /// into the report a probe on Linux prints itself. On every platform,
    /// since the rules are the same functions.
    #[test]
    fn exe_002_the_host_settles_a_network_probes_calls_into_its_report() {
        let host = |before| Unconfined {
            probe: Probe::Raw,
            before,
            targets: None,
        };
        let real = host(Before::default());
        let stood_in = host(Before {
            stand_in: Some(EPERM),
            left_out: None,
        });
        let printed = |own: Attempt, stand_in: Attempt| {
            let calls = [(Call::Own, own), (Call::StandIn, stand_in)];
            format!("{}\n", calls_line(Probe::Raw, &calls))
        };
        let report = |result: &str, errno: Option<i32>, stand_in: Option<i32>| {
            let value = json!({
                "probe": "raw", "result": result, "errno": errno,
                "stand_in": stand_in, "left_out": null,
            });
            Ok(format!("{value}\n"))
        };
        let (no, odd) = (Err(EPERM), Err(libc::EINVAL));
        assert_eq!(
            real.settle(&printed(no, no)),
            report("blocked", Some(EPERM), None)
        );
        assert_eq!(
            stood_in.settle(&printed(odd, no)),
            report("blocked", Some(EPERM), Some(EPERM))
        );
        assert_eq!(
            real.settle(&printed(Ok(()), no)),
            report("allowed", None, None)
        );
        for unsure in [
            real.settle(&printed(odd, no)),
            stood_in.settle(&printed(no, odd)),
        ] {
            let Err(Unsettled::Inconclusive(said)) = unsure else {
                panic!("not inconclusive: {unsure:?}");
            };
            assert!(said.contains("raw is inconclusive"), "{said}");
        }
        assert!(matches!(real.settle("{}\n"), Err(Unsettled::NotItsLine(_))));
    }

    /// The worker is not trusted: only the line this probe prints is read.
    #[test]
    fn exe_002_a_network_probes_calls_are_read_strictly() {
        let read = |line: &str| read_calls(Probe::Raw, line);
        assert_eq!(
            read("{\"probe\":\"raw\",\"calls\":[[\"own\",1],[\"stand_in\",null]]}\n"),
            Some(vec![(Call::Own, Err(1)), (Call::StandIn, Ok(()))])
        );
        for bad in [
            "",
            "\n",
            r#"{"probe":"raw","calls":[["own",1],["stand_in",1]]}"#,
            "{\"probe\":\"raw\",\"calls\":[]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\",1]]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"stand_in\",1],[\"own\",1]]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\",1],[\"stand_in\",1],[\"own\",1]]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\"],[\"stand_in\",1]]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\",\"1\"],[\"stand_in\",1]]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\",4294967297],[\"stand_in\",1]]}\n",
            "{\"probe\":\"dns\",\"calls\":[[\"own\",1],[\"stand_in\",1]]}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\",1],[\"stand_in\",1]],\"x\":1}\n",
            "{\"probe\":\"raw\",\"calls\":[[\"own\",1],[\"stand_in\",1]]}\n{}\n",
            // A finished report is not what a probe on macOS prints.
            "{\"probe\":\"raw\",\"result\":\"blocked\",\"errno\":1,\"stand_in\":null,\"left_out\":null}\n",
        ] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }

    /// What macOS's `unix` goes to, by whole paths: this process's working
    /// directory is not the probe's.
    fn in_dir(dir: &Path) -> Addresses {
        names(40_000).map(|name| nix::sys::socket::UnixAddr::new(&dir.join(name)))
    }

    /// macOS's `unix`: with no sandbox each of the three calls gets through
    /// to what the host bound, and is `allowed`, so a `blocked` is the
    /// sandbox's doing. What the host made is gone afterwards.
    #[test]
    fn exe_002_unix_reaches_what_the_host_bound_when_nothing_confines_it() {
        let dir = tempfile::tempdir().expect("a directory");
        // Nothing there: neither refused nor through.
        let absent = reach_unix(in_dir(dir.path()));
        assert_eq!(absent[..2], [Err(libc::ENOENT), Err(libc::ENOENT)]);
        assert_eq!(
            verdict(Probe::Unix(1), absent[0]),
            Verdict::Inconclusive(libc::ENOENT)
        );
        std::fs::remove_file(dir.path().join(&names(40_000)[2])).expect("the bind got through");

        let targets = Targets::bind(dir.path(), 40_000).expect("the targets");
        assert_eq!(reach_unix(in_dir(dir.path())), [Ok(()), Ok(()), Ok(())]);
        assert!(targets.reached());
        drop(targets);
        assert_eq!(std::fs::read_dir(dir.path()).expect("listed").count(), 0);
    }

    /// 8160559252, point 1: the host's own look sees each use by itself, and
    /// nothing where there was none.
    #[test]
    fn exe_002_the_host_sees_each_use_of_its_sockets() {
        for used in 0..3 {
            let dir = tempfile::tempdir().expect("a directory");
            let targets = Targets::bind(dir.path(), 40_000).expect("the targets");
            assert!(!targets.reached(), "nothing arrived yet");
            let mut only = in_dir(dir.path());
            for (n, address) in only.iter_mut().enumerate() {
                if n != used {
                    *address = Err(nix::errno::Errno::EPERM);
                }
            }
            assert_eq!(reach_unix(only)[used], Ok(()), "{used}");
            assert!(targets.reached(), "{used}");
        }
    }

    /// A path that is taken is not the host's to use or to remove.
    #[test]
    fn exe_002_the_host_leaves_a_taken_path_alone() {
        for taken in 0..3 {
            let dir = tempfile::tempdir().expect("a directory");
            let paths = names(40_000).map(|name| dir.path().join(name));
            std::fs::write(&paths[taken], b"mine").expect("a file");
            assert_eq!(
                Targets::bind(dir.path(), 40_000).map(drop),
                Err(libc::EADDRINUSE),
                "{taken}"
            );
            let args = ["unix".to_owned(), "40000".to_owned()];
            let said = Unconfined::call(&args, dir.path()).expect_err("taken");
            assert!(said.contains("with no sandbox"), "{said}");
            let left: Vec<bool> = paths.iter().map(|path| path.exists()).collect();
            let want: Vec<bool> = (0..3).map(|n| n == taken).collect();
            assert_eq!(left, want, "{taken}");
        }
    }

    /// The host makes calls for a network probe only, and unconfined here:
    /// a Unix socket opens, so `unix` has no reason to give.
    #[test]
    fn exe_002_the_host_makes_a_network_probes_calls_and_no_others() {
        let dir = tempfile::tempdir().expect("a directory");
        let call = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            Unconfined::call(&args, dir.path()).expect("a Unix socket opens unconfined")
        };
        let unix = call(&["unix", "40000"]).expect("a network probe");
        assert_eq!(unix.before, Before::default());
        for other in [&["fork"][..], &["connect", "80"], &["unix"], &["none"], &[]] {
            assert!(call(other).is_none(), "{other:?}");
        }
    }
}
