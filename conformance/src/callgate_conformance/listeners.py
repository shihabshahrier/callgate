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

    def start(self) -> Endpoints:
        self._closed.clear()
        loopback = self._tcp("127.0.0.1", "tcp-loopback")
        hosts = []
        for address in host_addresses():
            try:
                hosts.append(self._tcp(address, "tcp-host"))
            except OSError:
                continue
        udp = self._udp()
        self._http = Server(self._on_http).start()
        try:
            internet = self._tcp(self.internet[0], "tcp-internet", self.internet[1])
        except OSError:
            internet = self.internet
        return Endpoints(loopback, hosts, udp, self._http.port, internet)

    def _tcp(self, address: str, name: str, port: int = 0) -> tuple[str, int]:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))
        sock.listen(16)
        sock.settimeout(0.5)
        self._sockets.append(sock)
        port = sock.getsockname()[1]
        threading.Thread(target=self._accept, args=(sock, name, address, port), daemon=True).start()
        return (address, port)

    def _accept(self, sock: socket.socket, name: str, address: str, port: int) -> None:
        while not self._closed.is_set():
            try:
                conn, peer = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            data = b""
            conn.settimeout(1.0)
            try:
                while len(data) < MAX_DATA:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            finally:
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

        threading.Thread(target=receive, daemon=True).start()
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
        self._closed.set()
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets = []
        if self._http is not None:
            self._http.close()
            self._http = None
