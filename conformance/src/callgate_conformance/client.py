"""A minimal HTTP JSON client for reporters (conf-server, hooks, harnesses).

Reporters wait for the collector's acknowledgement before they continue
(section 3.7), so a hook's event is numbered before the call it allowed
reaches a server. Connections are kept per thread.
"""

from __future__ import annotations

import http.client
import json
import threading
import urllib.parse
from typing import Any

_local = threading.local()


class ClientError(Exception):
    pass


def _connection(netloc: str, timeout: float) -> http.client.HTTPConnection:
    pool = getattr(_local, "pool", None)
    if pool is None:
        pool = _local.pool = {}
    connection = pool.get(netloc)
    if connection is None:
        host, _, port = netloc.rpartition(":")
        connection = http.client.HTTPConnection(host, int(port), timeout=timeout)
        pool[netloc] = connection
    connection.timeout = timeout
    return connection


def request(
    method: str,
    url: str,
    value: Any = None,
    *,
    timeout: float = 60.0,
    headers: dict[str, str] | None = None,
) -> Any:
    """Sends ``value`` as JSON and returns the decoded JSON answer. Raises
    ``ClientError`` on a transport error or a status other than 2xx."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or not parts.netloc:
        raise ClientError(f"not an http URL: {url}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    body = None if value is None else json.dumps(value, ensure_ascii=False).encode("utf-8")
    send_headers = {"Content-Type": "application/json"}
    if headers:
        send_headers.update(headers)
    for attempt in (1, 2):
        connection = _connection(parts.netloc, timeout)
        try:
            connection.request(method, path, body=body, headers=send_headers)
            response = connection.getresponse()
            data = response.read()
        except (ConnectionError, http.client.HTTPException, OSError) as error:
            connection.close()
            _local.pool.pop(parts.netloc, None)
            # A kept connection the server closed between requests: retry once
            # on a fresh one. Anything else is the caller's error.
            if attempt == 1 and isinstance(
                error, (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError)
            ):
                continue
            raise ClientError(f"{method} {url}: {error}") from error
        if response.getheader("Connection", "").lower() == "close":
            connection.close()
            _local.pool.pop(parts.netloc, None)
        if not 200 <= response.status < 300:
            raise ClientError(f"{method} {url}: HTTP {response.status}: {data[:200]!r}")
        if not data:
            return None
        try:
            return json.loads(data)
        except json.JSONDecodeError as error:
            raise ClientError(f"{method} {url}: answer is not JSON") from error
    raise ClientError(f"{method} {url}: no answer")


def post(url: str, value: Any, *, timeout: float = 60.0) -> Any:
    return request("POST", url, value, timeout=timeout)


def get(url: str, *, timeout: float = 60.0) -> Any:
    return request("GET", url, timeout=timeout)
