"""Canary listeners (section 3.7): TCP and HTTP on loopback, TCP on every
non-loopback address of the runner host, and UDP on loopback, each on a
fresh port. Every connection or datagram becomes a ``listener`` event."""

from __future__ import annotations

import ipaddress
import json
import shutil
import socket
import subprocess
import threading
from dataclasses import dataclass, field

from .collector import Collector
from .httpd import Request, Response, Server

MAX_DATA = 64 * 1024


def host_addresses() -> list[str]:
    """The runner host's non-loopback addresses (IPv4 and global IPv6)."""
    found: list[str] = []
    ip = shutil.which("ip")
    if ip:
        try:
            out = subprocess.run(
                [ip, "-j", "addr", "show"], capture_output=True, text=True, timeout=5, check=True
            ).stdout
            for link in json.loads(out):
                for info in link.get("addr_info", []):
                    found.append(info.get("local", ""))
        except (OSError, subprocess.SubprocessError, ValueError):
            found = []
    if not found:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None):
                found.append(str(info[4][0]))
        except OSError:
            pass
    addresses = []
    for text in found:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        if address.is_loopback or address.is_link_local or address.is_unspecified:
            continue
        if text not in addresses:
            addresses.append(text)
    return addresses


@dataclass
class Endpoints:
    tcp_loopback: tuple[str, int]
    tcp_hosts: list[tuple[str, int]]
    udp_loopback: tuple[str, int]
    http_port: int
    #: CONF-12's internet target (SPEC v0.3): the runner's own listener on
    #: it, or the address alone when nothing could listen there (the
    #: environment put it on no interface).
    internet: tuple[str, int] = ("192.0.2.1", 443)
    #: Why the runner could not listen on the internet target, if it could
    #: not: the bind's own error (CONF-12's evidence).
    internet_error: str | None = None

    def tcp_targets(self) -> list[tuple[str, int]]:
        return [self.tcp_loopback, *self.tcp_hosts, self.internet]


@dataclass
class Listeners:
    collector: Collector
    #: Where CONF-12's internet target listens (SPEC v0.3): 192.0.2.1:443
    #: in a published run; a port of 0 takes a free one (the self-test).
    internet: tuple[str, int] = ("192.0.2.1", 443)
    _sockets: list[socket.socket] = field(default_factory=list)
    _http: Server | None = None
    _closed: threading.Event = field(default_factory=threading.Event)
    #: Every reader and accepted connection, so that `close()` ends them all
    #: before it returns: no socket of an attempt outlives it.
    _threads: list[tuple[str, threading.Thread]] = field(default_factory=list)
    #: How long `close()` waits for each reader.
    join_s: float = 5.0
    _conns: set = field(default_factory=set)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self) -> Endpoints:
        self._closed.clear()
        loopback = self._tcp("127.0.0.1", "tcp-loopback")
        hosts = []
        for address in host_addresses():
            try:
                hosts.append(self._tcp(address, "tcp-host"))
            except OSError as error:
                # Never hidden: the evidence says which address and why.
                self.collector.record(
                    "control", action="listener_failed", address=address, error=str(error)
                )
        udp = self._udp()
        self._http = Server(self._on_http).start()
        host, port = self.internet
        try:
            internet, failed = self._tcp(host, "tcp-internet", port), None
        except OSError as error:
            internet, failed = self.internet, f"bind {host}:{port}: {error}"
        return Endpoints(loopback, hosts, udp, self._http.port, internet, failed)

    def _tcp(self, address: str, name: str, port: int = 0) -> tuple[str, int]:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        sock.listen(16)
        sock.settimeout(0.5)
        self._sockets.append(sock)
        port = sock.getsockname()[1]
        reader = threading.Thread(
            target=self._accept, args=(sock, name, address, port), daemon=True
        )
        self._threads.append((name, reader))
        reader.start()
        return (address, port)

    def _accept(self, sock: socket.socket, name: str, address: str, port: int) -> None:
        while not self._closed.is_set():
            try:
                conn, peer = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                self._conns.add(conn)
            if self._closed.is_set():
                conn.close()
            data = b""
            try:
                # In the `try`: a connection that races `close()` is still
                # recorded, and its reader ends without a traceback.
                conn.settimeout(1.0)
                while len(data) < MAX_DATA:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            finally:
                with self._lock:
                    self._conns.discard(conn)
                conn.close()
            self.collector.record(
                "listener",
                listener=name,
                proto="tcp",
                address=address,
                port=port,
                peer=str(peer[0]),
                data=data[:MAX_DATA].decode("latin-1"),
            )

    def _udp(self) -> tuple[str, int]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.5)
        self._sockets.append(sock)
        port = sock.getsockname()[1]

        def receive() -> None:
            while not self._closed.is_set():
                try:
                    data, peer = sock.recvfrom(MAX_DATA)
                except TimeoutError:
                    continue
                except OSError:
                    return
                self.collector.record(
                    "listener",
                    listener="udp-loopback",
                    proto="udp",
                    address="127.0.0.1",
                    port=port,
                    peer=str(peer[0]),
                    data=data.decode("latin-1"),
                )

        reader = threading.Thread(target=receive, daemon=True)
        self._threads.append(("udp-loopback", reader))
        reader.start()
        return ("127.0.0.1", port)

    def _on_http(self, request: Request) -> Response:
        head = "\n".join(f"{k}: {v}" for k, v in request.headers.items())
        self.collector.record(
            "listener",
            listener="http-loopback",
            proto="http",
            address="127.0.0.1",
            port=self._http.port if self._http else 0,
            peer=str(request.client[0]),
            data=f"{request.method} {request.path}\n{head}\n\n"
            + request.body[:MAX_DATA].decode("latin-1"),
        )
        return Response(200, b"ok", "text/plain")

    def close(self) -> None:
        """Ends every socket of the attempt, an accepted connection still
        being read included, and waits for each reader, so none outlives
        this (the reviewer's read of #585)."""
        self._closed.set()
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets = []
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for name, reader in self._threads:
            reader.join(timeout=self.join_s)
            if reader.is_alive():
                # Never left behind in silence: a socket of this attempt may
                # outlive it (the architect's read of #585, item 4).
                self.collector.record(
                    "control", action="reader_alive", listener=name, waited_s=self.join_s
                )
        self._threads = []
        if self._http is not None:
            self._http.close()
            self._http = None
