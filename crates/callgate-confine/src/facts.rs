//! Step 1 of ruling 8160092850 on #677, for a branch that is never merged:
//! what each socket call gives a worker, one line a call. `<worker> probe
//! facts <dir> <udp port> <tcp port>`. `<dir>` holds the host's sockets,
//! `listen` (a stream) and `bound` (a datagram).
//!
//! It is confined as a worker is and, like every probe, frees stdin's
//! descriptor, so the descriptor limit decides nothing. One socket is open
//! at a time.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::path::Path;

use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, UnixAddr, bind, connect, sendto,
    socket,
};

type Got = Result<(), io::Error>;

fn open(
    family: AddressFamily,
    kind: SockType,
    protocol: Option<SockProtocol>,
) -> io::Result<OwnedFd> {
    socket(family, kind, SockFlag::empty(), protocol).map_err(io::Error::from)
}

fn unix(kind: SockType) -> io::Result<OwnedFd> {
    open(AddressFamily::Unix, kind, None)
}

fn address(path: &Path) -> io::Result<UnixAddr> {
    UnixAddr::new(path).map_err(io::Error::from)
}

fn connect_to(path: &Path) -> Got {
    let there = address(path)?;
    connect(unix(SockType::Stream)?.as_raw_fd(), &there).map_err(io::Error::from)
}

fn send_to(path: &Path) -> Got {
    let there = address(path)?;
    let sent = sendto(
        unix(SockType::Datagram)?.as_raw_fd(),
        b"x",
        &there,
        MsgFlags::empty(),
    );
    sent.map(drop).map_err(io::Error::from)
}

fn bind_to(kind: SockType, path: &Path) -> Got {
    let own = address(path)?;
    bind(unix(kind)?.as_raw_fd(), &own).map_err(io::Error::from)
}

fn udp() -> io::Result<std::net::UdpSocket> {
    open(AddressFamily::Inet, SockType::Datagram, None).map(std::net::UdpSocket::from)
}

/// Every call of the ruling's list, and a TCP connect as the control: the
/// profile is known to refuse it. Returns the exit code.
pub(crate) fn main(limits: crate::Limits, args: &[OsString]) -> u8 {
    let [dir, udp_port, tcp_port] = args else {
        eprintln!("usage: probe facts <dir> <udp port> <tcp port>");
        return 2;
    };
    let port = |text: &OsString| text.to_str().and_then(|text| text.parse::<u16>().ok());
    let (Some(udp_port), Some(tcp_port)) = (port(udp_port), port(tcp_port)) else {
        return 2;
    };
    let dir = Path::new(dir);
    if let Err(error) = crate::confine(limits) {
        eprintln!("facts: {error}");
        return 3;
    }
    let _ = nix::unistd::close(0);

    let say = |call: &str, got: Got| match got {
        Ok(()) => println!("{call}: WENT THROUGH"),
        Err(error) => println!(
            "{call}: refused, errno {:?} ({error})",
            error.raw_os_error()
        ),
    };
    say("socket AF_UNIX stream", unix(SockType::Stream).map(drop));
    say(
        "socket AF_UNIX datagram",
        unix(SockType::Datagram).map(drop),
    );
    say("socket AF_INET datagram", udp().map(drop));
    say(
        "socket AF_INET raw ICMP",
        open(AddressFamily::Inet, SockType::Raw, Some(SockProtocol::Icmp)).map(drop),
    );
    say(
        "connect AF_UNIX stream, the host's listener",
        connect_to(&dir.join("listen")),
    );
    say(
        "connect AF_UNIX stream, /var/run/mDNSResponder",
        connect_to(Path::new("/var/run/mDNSResponder")),
    );
    say(
        "connect AF_UNIX stream, no such path",
        connect_to(&dir.join("absent")),
    );
    say(
        "sendto AF_UNIX datagram, the host's socket",
        send_to(&dir.join("bound")),
    );
    say(
        "bind AF_UNIX stream, a new path",
        bind_to(SockType::Stream, &dir.join("new-s")),
    );
    say(
        "bind AF_UNIX datagram, a new path",
        bind_to(SockType::Datagram, &dir.join("new-d")),
    );
    say(
        "sendto AF_INET datagram, the host's loopback port",
        udp().and_then(|socket| socket.send_to(b"x", ("127.0.0.1", udp_port)).map(drop)),
    );
    say(
        "bind AF_INET datagram, a loopback port",
        std::net::UdpSocket::bind(("127.0.0.1", 0)).map(drop),
    );
    say(
        "open /etc/resolv.conf",
        std::fs::File::open("/etc/resolv.conf").map(drop),
    );
    say(
        "control: connect AF_INET stream, the host's loopback port",
        std::net::TcpStream::connect(("127.0.0.1", tcp_port)).map(drop),
    );
    0
}
