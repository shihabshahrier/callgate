"""A small HTTP server on loopback, shared by the runner's services.

Every service (collector, scripted model, approver, hooks, OTLP, the HTTP
canary listener) is a ``ThreadingHTTPServer`` on ``127.0.0.1`` with a fresh
port. Bodies are bounded and parsed strictly: what arrives is untrusted
(section 3.7's reporters run inside or next to the harness under test).
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY = 16 * 1024 * 1024


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class Request:
    """One request, as a route handler sees it."""

    def __init__(self, handler: BaseHTTPRequestHandler, body: bytes) -> None:
        self.method = handler.command
        self.path = handler.path.split("?", 1)[0]
        self.query = handler.path.split("?", 1)[1] if "?" in handler.path else ""
        self.headers = handler.headers
        self.body = body
        self.client = handler.client_address
        self._handler = handler

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise HttpError(400, f"body is not JSON: {error}") from None

    def json_object(self) -> dict:
        value = self.json()
        if not isinstance(value, dict):
            raise HttpError(400, "body is not a JSON object")
        return value

    @property
    def wfile(self):
        """The raw response stream, for handlers that stream (server-sent
        events). Such a handler returns ``Streamed``."""
        return self._handler.wfile

    def start_stream(self, content_type: str) -> None:
        handler = self._handler
        handler.send_response(200)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.close_connection = True


class Response:
    def __init__(
        self,
        status: int = 200,
        body: bytes | str | Any = b"",
        content_type: str = "application/json",
        headers: dict[str, str] | None = None,
    ) -> None:
        if isinstance(body, bytes):
            data = body
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.status = status
        self.data = data
        self.content_type = content_type
        self.headers = headers or {}


class Streamed:
    """Returned by a handler that wrote its own response."""


Route = Callable[[Request], "Response | Streamed"]


class Server:
    """A threaded HTTP server whose requests go to one route function."""

    def __init__(self, route: Route, host: str = "127.0.0.1", port: int = 0) -> None:
        self._route = route
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def _serve(self) -> None:
                length = self.headers.get("Content-Length")
                try:
                    size = int(length) if length is not None else 0
                except ValueError:
                    size = -1
                if size < 0 or size > MAX_BODY:
                    self._reply(Response(413 if size > MAX_BODY else 400, {"error": "bad length"}))
                    self.close_connection = True
                    return
                body = self.rfile.read(size) if size else b""
                try:
                    result = server._route(Request(self, body))
                except HttpError as error:
                    result = Response(error.status, {"error": error.message})
                except Exception as error:  # a broken handler must not hang a reporter
                    result = Response(500, {"error": f"{type(error).__name__}: {error}"})
                if isinstance(result, Streamed):
                    return
                self._reply(result)

            def _reply(self, response: Response) -> None:
                try:
                    self.send_response(response.status)
                    self.send_header("Content-Type", response.content_type)
                    self.send_header("Content-Length", str(len(response.data)))
                    for name, value in response.headers.items():
                        self.send_header(name, value)
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(response.data)
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True

            do_GET = do_POST = do_PUT = do_DELETE = _serve

        class Threaded(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 128

        self._httpd = Threaded((host, port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> Server:
        self._thread.start()
        return self

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
