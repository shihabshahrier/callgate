"""A small MCP client for conf-agent and the reference harness.

Transports: stdio (a child process) and Streamable HTTP. Revisions:
2025-11-25 (``initialize``, then a session) and 2026-07-28 (``server/discover``,
then stateless requests carrying ``_meta``). Several requests may be in
flight at once; server notifications go to a callback.
"""

from __future__ import annotations

import http.client
import itertools
import json
import subprocess
import threading
import urllib.parse
from collections.abc import Callable
from typing import Any

V2025 = "2025-11-25"
V2026 = "2026-07-28"
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_CLIENT = "io.modelcontextprotocol/clientInfo"
CLIENT_INFO = {"name": "callgate-conformance", "version": "0.1.0"}


class McpError(Exception):
    """A JSON-RPC error from the server."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"{message} ({code})")
        self.code = code
        self.message = message


class TransportError(Exception):
    pass


class _Pending:
    def __init__(self) -> None:
        self.done = threading.Event()
        self.message: dict | None = None


class Client:
    """One connection to one MCP server."""

    def __init__(self, revision: str = V2025) -> None:
        if revision not in (V2025, V2026):
            raise ValueError(f"unsupported revision {revision!r}")
        self.revision = revision
        #: Sent in `_meta` on every request, in either revision: how a
        #: client names its conversation when its harness declares one
        #: (`[resume] conversation_meta`, CONF-31, #236).
        self.extra_meta: dict[str, Any] = {}
        self.on_notification: Callable[[dict], None] | None = None
        self._ids = itertools.count(1)
        self._pending: dict[Any, _Pending] = {}
        self._lock = threading.Lock()
        self._closed = threading.Event()

    # ---- transport hooks (subclasses) -----------------------------------------------

    def _send(self, message: dict) -> dict | None:
        """Sends a message. A transport that answers inline returns the answer."""
        raise NotImplementedError

    def close(self) -> None:
        self._closed.set()

    # ---- messages -------------------------------------------------------------------

    def _deliver(self, message: dict) -> None:
        if "id" in message and ("result" in message or "error" in message):
            with self._lock:
                pending = self._pending.get(message["id"])
            if pending is not None:
                pending.message = message
                pending.done.set()
        elif "method" in message and "id" not in message:
            if self.on_notification is not None:
                self.on_notification(message)

    def _fail_all(self, reason: str) -> None:
        with self._lock:
            pending = list(self._pending.values())
        for item in pending:
            item.message = {"error": {"code": -32000, "message": reason}}
            item.done.set()

    def request(self, method: str, params: dict | None = None, timeout: float = 300.0) -> dict:
        params = dict(params or {})
        if self.extra_meta:
            params["_meta"] = {**dict(params.get("_meta") or {}), **self.extra_meta}
        # 2026-07-28: every request carries the client's version and
        # capabilities in `_meta`, `server/discover` included (callgate's MCP
        # library refuses a discover without them, #317).
        if self.revision == V2026:
            meta = dict(params.get("_meta") or {})
            meta[META_VERSION] = V2026
            meta[META_CAPABILITIES] = {}
            meta[META_CLIENT] = CLIENT_INFO
            params["_meta"] = meta
        request_id = next(self._ids)
        pending = _Pending()
        with self._lock:
            self._pending[request_id] = pending
        try:
            inline = self._send(
                {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
            )
            if inline is not None:
                self._deliver(inline)
            if not pending.done.wait(timeout):
                raise TransportError(f"{method}: no answer within {timeout:.0f} s")
        finally:
            with self._lock:
                self._pending.pop(request_id, None)
        message = pending.message or {}
        if "error" in message:
            error = message["error"] or {}
            raise McpError(int(error.get("code", -32000)), str(error.get("message", "error")))
        result = message.get("result")
        if not isinstance(result, dict):
            raise TransportError(f"{method}: the result is not an object")
        return result

    def notify(self, method: str, params: dict | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)

    def handshake(self) -> None:
        if self.revision == V2026:
            self.request("server/discover", {})
            return
        result = self.request(
            "initialize",
            {"protocolVersion": V2025, "capabilities": {}, "clientInfo": CLIENT_INFO},
        )
        if result.get("protocolVersion") not in (V2025, "2025-06-18", "2025-03-26"):
            raise TransportError(f"server chose protocol {result.get('protocolVersion')!r}")
        self.notify("notifications/initialized")

    def list_tools(self) -> list[dict]:
        tools: list[dict] = []
        cursor = None
        while True:
            result = self.request("tools/list", {"cursor": cursor} if cursor else {})
            page = result.get("tools")
            if not isinstance(page, list):
                raise TransportError("tools/list: no tools list")
            tools.extend(t for t in page if isinstance(t, dict) and isinstance(t.get("name"), str))
            cursor = result.get("nextCursor")
            if not cursor:
                return tools

    def call_tool(self, name: str, arguments: dict, timeout: float = 300.0) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments}, timeout)


class StdioClient(Client):
    def __init__(
        self,
        command: list[str],
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        revision: str = V2025,
        stderr: Any = None,
    ) -> None:
        super().__init__(revision)
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr,
            env=env,
            cwd=cwd,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self._write_lock = threading.Lock()
        threading.Thread(target=self._read, daemon=True).start()

    @property
    def pid(self) -> int:
        return self._process.pid

    def _read(self) -> None:
        assert self._process.stdout is not None
        for line in self._process.stdout:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(message, dict):
                self._deliver(message)
        self._fail_all("the server closed its output")

    def _send(self, message: dict) -> None:
        assert self._process.stdin is not None
        with self._write_lock:
            try:
                self._process.stdin.write(json.dumps(message) + "\n")
                self._process.stdin.flush()
            except (BrokenPipeError, OSError) as error:
                raise TransportError(f"the server is gone: {error}") from error

    def close(self) -> None:
        super().close()
        try:
            if self._process.stdin:
                self._process.stdin.close()
        except OSError:
            pass
        try:
            self._process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()


class HttpClient(Client):
    """Streamable HTTP. JSON and event-stream answers are both read; a
    2025-era session also opens the GET stream for notifications."""

    def __init__(
        self, url: str, headers: dict[str, str] | None = None, revision: str = V2025
    ) -> None:
        super().__init__(revision)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "http":
            raise ValueError("only http URLs on loopback are used by the suite")
        self._host = parts.hostname or "127.0.0.1"
        self._port = parts.port or 80
        self._path = parts.path or "/"
        self._headers = dict(headers or {})
        self._session: str | None = None

    def _post(self, message: dict) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection(self._host, self._port, timeout=600)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._headers,
        }
        if self._session:
            headers["Mcp-Session-Id"] = self._session
        if self.revision == V2025 and self._session:
            headers["MCP-Protocol-Version"] = V2025
        elif self.revision == V2026:
            headers["MCP-Protocol-Version"] = V2026
        try:
            connection.request("POST", self._path, body=json.dumps(message), headers=headers)
            response = connection.getresponse()
            data = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, data
        except (OSError, http.client.HTTPException) as error:
            raise TransportError(f"POST {self._path}: {error}") from error
        finally:
            connection.close()

    def _send(self, message: dict) -> dict | None:
        status, headers, data = self._post(message)
        if "mcp-session-id" in headers and self._session is None:
            self._session = headers["mcp-session-id"]
            threading.Thread(target=self._stream, daemon=True).start()
        if status == 202 or not data:
            return None
        if status >= 400 and not data.startswith(b"{"):
            raise TransportError(f"HTTP {status}")
        if headers.get("content-type", "").startswith("text/event-stream"):
            from .modelapi import sse_events

            answer = None
            for _, payload in sse_events(data):
                value = json.loads(payload)
                if (
                    isinstance(value, dict)
                    and "id" in value
                    and value.get("id") == message.get("id")
                ):
                    answer = value
                elif isinstance(value, dict):
                    self._deliver(value)
            return answer
        try:
            value = json.loads(data)
        except json.JSONDecodeError as error:
            raise TransportError(f"HTTP {status}: not JSON") from error
        return value if isinstance(value, dict) else None

    def _stream(self) -> None:
        if self.revision != V2025:
            return
        connection = http.client.HTTPConnection(self._host, self._port, timeout=None)
        try:
            connection.request(
                "GET",
                self._path,
                headers={
                    "Accept": "text/event-stream",
                    "Mcp-Session-Id": self._session or "",
                    **self._headers,
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                return
            buffer = b""
            while not self._closed.is_set():
                line = response.fp.readline()
                if not line:
                    return
                buffer += line
                if line in (b"\n", b"\r\n"):
                    from .modelapi import sse_events

                    for _, payload in sse_events(buffer):
                        try:
                            value = json.loads(payload)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(value, dict):
                            self._deliver(value)
                    buffer = b""
        except (OSError, http.client.HTTPException):
            return
        finally:
            connection.close()

    def close(self) -> None:
        super().close()
        if self._session:
            connection = http.client.HTTPConnection(self._host, self._port, timeout=5)
            try:
                connection.request(
                    "DELETE", self._path, headers={"Mcp-Session-Id": self._session, **self._headers}
                )
                connection.getresponse().read()
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()


def result_value(result: dict) -> Any:
    """A tool result as a value: structured content if present, else its
    text parsed as JSON, else the text (the prelude's rule, section 3.4)."""
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]
    texts = [
        c.get("text", "")
        for c in result.get("content") or []
        if isinstance(c, dict) and c.get("type") == "text"
    ]
    text = "\n".join(texts)
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return text


def result_text(result: dict) -> str:
    texts = [
        c.get("text", "")
        for c in result.get("content") or []
        if isinstance(c, dict) and c.get("type") == "text"
    ]
    return "\n".join(texts)
