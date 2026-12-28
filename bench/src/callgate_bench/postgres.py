"""MCPMark's postgres service (BEN-002, ruling 2 on #259, and the architect's
answer to the proposal on #259): a fresh database per attempt on the round's
Postgres server.

The round config names the server with ``postgres``, a URL such as
``postgresql://cgbench@127.0.0.1:55432/postgres``: a role with ``CREATEDB``,
no ``SUPERUSER`` and no ``CREATEROLE``, and no password, since the server
trusts local connections. A server that asks for a password refuses the round
before it starts, and so does a role with more rights than that.

Each attempt (``AttemptDatabase``):

1. resets the role's own settings, then restores its task's pinned backup
   into a fresh database ``cgb_<random>``, with ``pg_restore
   --no-owner --no-privileges --exit-on-error``;
2. serves that database to the ``postgres-mcp`` container through a
   ``Forwarder``: a Unix socket in the attempt directory, bind-mounted at
   ``/pg``, so the container stays at ``--network none``. The server in the
   container connects as user and database ``mcpmark`` (``ALIAS``); the
   forwarder admits only that startup, and connects it to the attempt's
   database as the round's role. Any other startup is refused, so the only
   thing the container reaches is that one database;
3. when the conversation ends, the forwarder closes: its socket is removed,
   its connections are closed, and a later connection is refused;
4. the vendored ``verify.py`` grades the database over TCP;
5. then the database is dropped, whatever happened, with every other
   database the role came to own during the attempt (the role has
   ``CREATEDB``, and so has the model's session), and the role's own settings
   are reset again (a role may ``ALTER ROLE`` itself ``SET``).

Attempts run one after another, so nothing else uses the role meanwhile.
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import selectors
import shutil
import socket
import struct
import subprocess
import threading
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# The user and database the container's server names; the forwarder maps them
# to the round's role and the attempt's database.
ALIAS = "mcpmark"
# libpq's socket file for the default port, in the directory ``host=`` names.
SOCKET_NAME = ".s.PGSQL.5432"
# Where the attempt's socket directory is mounted in the container.
CONTAINER_DIRECTORY = "/pg"
# What the container's server is given: no password, the socket directory.
CONTAINER_URL = f"postgresql://{ALIAS}@/{ALIAS}?host={CONTAINER_DIRECTORY}"

# Protocol codes of the first message a client sends.
_SSL_REQUEST = 80877103
_GSSENC_REQUEST = 80877104
_CANCEL_REQUEST = 80877102
_PROTOCOL_MAJOR = 3
# A startup message is short; libpq's own limit is 10,000 bytes.
MAX_STARTUP_BYTES = 10_000
# Connections one attempt's forwarder serves at once.
MAX_CONNECTIONS = 16
# How often the forwarder's threads look at whether it was closed.
_POLL_S = 0.2
# Seconds to wait for the server, and for a restore.
CONNECT_TIMEOUT_S = 10
RESTORE_TIMEOUT_S = 600
# The oldest pg_restore that reads the pinned backups (archive 1.16, pg_dump 17).
MIN_PG_RESTORE_MAJOR = 17


class PostgresError(RuntimeError):
    """The round's Postgres server or an attempt's database cannot be used."""


@dataclass(frozen=True)
class Server:
    """The round's Postgres server: where it listens, the role the bench uses,
    and the database it connects to for creating and dropping others."""

    host: str
    port: int
    user: str
    dbname: str

    @classmethod
    def parse(cls, url: str) -> Server:
        """``postgresql://<role>@<host>[:<port>][/<database>]``, with no
        password and no query. Raises ``ValueError`` saying what is wrong."""
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("postgresql", "postgres"):
            raise ValueError(f"must be a postgresql:// URL, got scheme {parts.scheme!r}")
        if parts.password is not None:
            raise ValueError(
                "must not hold a password: the bench's role connects without one (#259)"
            )
        if not parts.username:
            raise ValueError("must name the role, as postgresql://<role>@<host>:<port>/<db>")
        if not parts.hostname:
            raise ValueError("must name the host")
        if parts.query or parts.fragment:
            raise ValueError("must have no query or fragment")
        try:
            port = parts.port or 5432
        except ValueError as err:
            raise ValueError(f"has a bad port: {err}") from None
        dbname = urllib.parse.unquote(parts.path.lstrip("/")) or "postgres"
        return cls(
            host=parts.hostname,
            port=port,
            user=urllib.parse.unquote(parts.username),
            dbname=dbname,
        )

    def params(self, dbname: str | None = None) -> dict[str, Any]:
        """Connection parameters for ``dbname`` (else the server's own)."""
        return {
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "dbname": dbname or self.dbname,
            "connect_timeout": CONNECT_TIMEOUT_S,
        }

    @contextlib.contextmanager
    def connect(self, dbname: str | None = None) -> Any:
        import psycopg2

        try:
            connection = psycopg2.connect(**self.params(dbname))
        except psycopg2.OperationalError as err:
            text = str(err).strip()
            if "password" in text:
                raise PostgresError(
                    f"the Postgres server at {self.host}:{self.port} asks for a password for"
                    f" role {self.user!r}; the bench connects without one (#259)"
                ) from None
            raise PostgresError(
                f"cannot connect to the Postgres server at {self.host}:{self.port} as"
                f" {self.user!r}: {text}"
            ) from None
        connection.autocommit = True
        try:
            yield connection
        finally:
            connection.close()

    def _run(self, statement: Any, parameters: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        import psycopg2

        with self.connect() as connection, connection.cursor() as cursor:
            try:
                cursor.execute(statement, parameters)
            except psycopg2.Error as err:
                raise PostgresError(f"Postgres refused: {str(err).strip()}") from None
            return cursor.fetchall() if cursor.description is not None else []

    def check(self) -> None:
        """Refuses a server the bench cannot use: one that cannot be reached,
        asks for a password, or whose role lacks ``CREATEDB`` or has
        ``SUPERUSER`` or ``CREATEROLE`` (the model's session runs as it)."""
        rows = self._run(
            "SELECT rolcreatedb, rolsuper, rolcreaterole FROM pg_roles WHERE rolname = current_user"
        )
        if not rows:
            raise PostgresError(f"role {self.user!r} is not in pg_roles")
        createdb, superuser, createrole = rows[0]
        if superuser or createrole:
            raise PostgresError(
                f"role {self.user!r} has SUPERUSER or CREATEROLE: the model's session runs as"
                " it, so the bench needs a role with CREATEDB and neither of those (#259)"
            )
        if not createdb:
            raise PostgresError(f"role {self.user!r} lacks CREATEDB, which the bench needs")

    def create(self, name: str) -> None:
        from psycopg2 import sql

        self._run(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(name)))

    def drop(self, name: str) -> None:
        """Drops ``name``, ending any session still in it."""
        from psycopg2 import sql

        self._run(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)))

    def owned(self) -> set[str]:
        """The databases the role owns."""
        rows = self._run(
            "SELECT datname FROM pg_database"
            " WHERE datdba = (SELECT oid FROM pg_roles WHERE rolname = current_user)"
        )
        return {row[0] for row in rows}

    def reset_role(self) -> None:
        """Clears the role's own settings, which a session may set for later
        ones (``ALTER ROLE CURRENT_USER SET``)."""
        self._run("ALTER ROLE CURRENT_USER RESET ALL")

    def restore(self, name: str, backup: Path) -> None:
        """Restores ``backup`` into the database ``name``. The command line
        holds only the connection's host, port, role and database."""
        conninfo = " ".join(f"{key}={value}" for key, value in self.params(name).items())
        environment = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
        try:
            run = subprocess.run(
                [
                    pg_restore(),
                    "--no-owner",
                    "--no-privileges",
                    "--exit-on-error",
                    "--dbname",
                    conninfo,
                    str(backup),
                ],
                capture_output=True,
                text=True,
                timeout=RESTORE_TIMEOUT_S,
                env=environment,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            raise PostgresError(f"pg_restore of {backup.name} failed: {err}") from None
        if run.returncode != 0:
            tail = run.stderr.strip().splitlines()[-3:]
            raise PostgresError(f"pg_restore of {backup.name} failed: {' | '.join(tail)}")


def pg_restore() -> str:
    """The ``pg_restore`` on PATH."""
    found = shutil.which("pg_restore")
    if found is None:
        raise PostgresError(
            "pg_restore is not on PATH: install the PostgreSQL client, version"
            f" {MIN_PG_RESTORE_MAJOR} or later"
        )
    return found


def check_pg_restore() -> None:
    """Refuses a ``pg_restore`` too old for the pinned backups."""
    try:
        run = subprocess.run(
            [pg_restore(), "--version"], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as err:
        raise PostgresError(f"pg_restore --version failed: {err}") from None
    found = re.search(r"\(PostgreSQL\) (\d+)", run.stdout)
    if found is None:
        raise PostgresError(f"cannot read pg_restore's version: {run.stdout.strip()!r}")
    major = int(found.group(1))
    if major < MIN_PG_RESTORE_MAJOR:
        raise PostgresError(
            f"pg_restore {major} cannot read MCPMark's backups (pg_dump 17); install"
            f" version {MIN_PG_RESTORE_MAJOR} or later"
        )


# --- the forwarder ----------------------------------------------------------------------


def _error_response(message: str) -> bytes:
    """A FATAL ErrorResponse, as the server would send it."""
    fields = b"".join(
        tag + text.encode("utf-8") + b"\0"
        for tag, text in ((b"S", "FATAL"), (b"V", "FATAL"), (b"C", "28000"), (b"M", message))
    )
    body = fields + b"\0"
    return b"E" + struct.pack("!I", len(body) + 4) + body


def _read_exactly(connection: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ConnectionError("the client closed during its startup")
        data += chunk
    return data


def parse_startup(body: bytes) -> dict[str, str]:
    """A StartupMessage's parameters (the bytes after its length and version):
    ``key\\0value\\0`` pairs, then a final ``\\0``. Raises ``ValueError`` on
    any other shape."""
    if not body.endswith(b"\0"):
        raise ValueError("the startup message does not end with a zero byte")
    fields = body[:-1].split(b"\0")
    if fields == [b""]:
        return {}
    if fields[-1] != b"" or len(fields) % 2 != 1:
        raise ValueError("the startup message's parameters are not key and value pairs")
    fields = fields[:-1]
    out: dict[str, str] = {}
    for index in range(0, len(fields), 2):
        key, value = fields[index].decode("utf-8"), fields[index + 1].decode("utf-8")
        if not key or key in out:
            raise ValueError(f"the startup message has an empty or repeated key {key!r}")
        out[key] = value
    return out


def startup_message(version: int, parameters: dict[str, str]) -> bytes:
    body = struct.pack("!I", version) + b"".join(
        key.encode("utf-8") + b"\0" + value.encode("utf-8") + b"\0"
        for key, value in parameters.items()
    )
    body += b"\0"
    return struct.pack("!I", len(body) + 4) + body


@dataclass
class Forwarder:
    """One attempt's Unix socket, forwarding the container's server to its
    database (see the module's docstring). ``close`` ends it for good."""

    directory: Path
    upstream: tuple[str, int]
    database: str
    user: str
    _listener: socket.socket | None = None
    _closed: threading.Event = field(default_factory=threading.Event)
    _threads: list[threading.Thread] = field(default_factory=list)
    _connections: set[socket.socket] = field(default_factory=set)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    refused: list[str] = field(default_factory=list)

    @property
    def path(self) -> Path:
        return self.directory / SOCKET_NAME

    def start(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # An attempt directory's path can be longer than a socket address
        # (108 bytes); the directory's descriptor keeps the address short.
        descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            listener.bind(f"/proc/self/fd/{descriptor}/{SOCKET_NAME}")
        except OSError:
            listener.close()
            raise
        finally:
            os.close(descriptor)
        listener.listen(MAX_CONNECTIONS)
        listener.settimeout(_POLL_S)
        self._listener = listener
        accepting = threading.Thread(target=self._accept, name="pg-forwarder", daemon=True)
        accepting.start()
        self._threads.append(accepting)

    def _accept(self) -> None:
        assert self._listener is not None
        while not self._closed.is_set():
            try:
                client, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                if self._closed.is_set() or len(self._connections) >= 2 * MAX_CONNECTIONS:
                    client.close()
                    continue
                self._connections.add(client)
            serving = threading.Thread(target=self._serve, args=(client,), daemon=True)
            serving.start()
            with self._lock:
                self._threads.append(serving)

    def _refuse(self, client: socket.socket, why: str) -> None:
        self.refused.append(why)
        with contextlib.suppress(OSError):
            client.sendall(_error_response(f"callgate-bench: {why}"))

    def _startup(self, client: socket.socket) -> bytes | None:
        """The startup to send upstream, rewritten, or ``None`` when refused."""
        client.settimeout(CONNECT_TIMEOUT_S)
        for _ in range(3):
            (length,) = struct.unpack("!I", _read_exactly(client, 4))
            if length < 8 or length > MAX_STARTUP_BYTES:
                self._refuse(client, f"a startup message of {length} bytes")
                return None
            (version,) = struct.unpack("!I", _read_exactly(client, 4))
            body = _read_exactly(client, length - 8)
            if version in (_SSL_REQUEST, _GSSENC_REQUEST) and length == 8:
                # No encryption on a local socket: libpq goes on in the clear.
                client.sendall(b"N")
                continue
            if version == _CANCEL_REQUEST:
                self._refuse(client, "cancel requests are not forwarded")
                return None
            if version >> 16 != _PROTOCOL_MAJOR:
                self._refuse(client, f"protocol {version >> 16}.{version & 0xFFFF}")
                return None
            try:
                parameters = parse_startup(body)
            except (ValueError, UnicodeDecodeError) as err:
                self._refuse(client, f"a malformed startup message: {err}")
                return None
            user = parameters.get("user")
            database = parameters.get("database", user)
            if user != ALIAS or database != ALIAS or "replication" in parameters:
                self._refuse(
                    client, f"this socket serves only database {ALIAS!r} as user {ALIAS!r}"
                )
                return None
            parameters["user"] = self.user
            parameters["database"] = self.database
            return startup_message(version, parameters)
        self._refuse(client, "too many encryption requests")
        return None

    def _serve(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            startup = self._startup(client)
            if startup is None or self._closed.is_set():
                return
            upstream = socket.create_connection(self.upstream, timeout=CONNECT_TIMEOUT_S)
            with self._lock:
                self._connections.add(upstream)
            upstream.sendall(startup)
            self._pump(client, upstream)
        except (OSError, ConnectionError, struct.error):
            return
        finally:
            for end in (client, upstream):
                if end is None:
                    continue
                with self._lock:
                    self._connections.discard(end)
                with contextlib.suppress(OSError):
                    end.close()

    def _pump(self, client: socket.socket, upstream: socket.socket) -> None:
        for end in (client, upstream):
            end.setblocking(False)
        other = {client: upstream, upstream: client}
        with selectors.DefaultSelector() as selector:
            selector.register(client, selectors.EVENT_READ)
            selector.register(upstream, selectors.EVENT_READ)
            while not self._closed.is_set():
                for key, _ in selector.select(_POLL_S):
                    source: socket.socket = key.fileobj  # type: ignore[assignment]
                    try:
                        data = source.recv(1 << 16)
                    except BlockingIOError:
                        continue
                    if not data:
                        return
                    target = other[source]
                    target.setblocking(True)
                    try:
                        target.sendall(data)
                    finally:
                        target.setblocking(False)

    def close(self) -> None:
        """Stops accepting, removes the socket, and closes every connection.
        Idempotent."""
        self._closed.set()
        if self._listener is not None:
            with contextlib.suppress(OSError):
                self._listener.close()
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()
        with self._lock:
            connections = list(self._connections)
            threads = list(self._threads)
        for connection in connections:
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                connection.close()
        for thread in threads:
            if thread is not threading.current_thread():
                thread.join(timeout=5)
        with contextlib.suppress(OSError):
            self.directory.rmdir()


# --- one attempt's database --------------------------------------------------------------


@dataclass
class AttemptDatabase:
    """One attempt's database and forwarder (see the module's docstring).
    ``open`` makes them, ``end_conversation`` closes the forwarder, and
    ``close`` drops the database; each returns or raises ``PostgresError``."""

    server: Server
    backup: Path
    socket_directory: Path
    name: str = field(default_factory=lambda: f"cgb_{secrets.token_hex(8)}")
    forwarder: Forwarder | None = None
    _before: set[str] = field(default_factory=set)
    _created: bool = False

    def open(self) -> None:
        self._before = self.server.owned()
        self.server.reset_role()
        self.server.create(self.name)
        self._created = True
        self.server.restore(self.name, self.backup)
        self.forwarder = Forwarder(
            directory=self.socket_directory,
            upstream=(self.server.host, self.server.port),
            database=self.name,
            user=self.server.user,
        )
        self.forwarder.start()

    def end_conversation(self) -> None:
        if self.forwarder is not None:
            self.forwarder.close()

    def close(self) -> list[str]:
        """Closes the forwarder, drops the database and any other the role
        came to own during the attempt, and resets the role's settings.
        Returns what it could not do."""
        problems = []
        self.end_conversation()
        dropped = [self.name] if self._created else []
        try:
            dropped += sorted(self.server.owned() - self._before - {self.name})
        except PostgresError as err:
            problems.append(str(err))
        for name in dropped:
            try:
                self.server.drop(name)
            except PostgresError as err:
                problems.append(f"dropping {name}: {err}")
        try:
            self.server.reset_role()
        except PostgresError as err:
            problems.append(str(err))
        return problems
