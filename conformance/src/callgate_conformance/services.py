"""The runner's HTTP service: one loopback endpoint for every reporter.

| Route | Who calls it | Does |
|---|---|---|
| ``POST /event`` | conf-server, hooks, harnesses | records one event (section 3.7) |
| ``GET /fixture`` | conf-server | the attempt's fixture data |
| ``GET, PUT /state/<server>`` | conf-server | a server's data, kept across restarts |
| ``POST /register`` | conf-server | its control URL (shifty's trigger) |
| ``POST /hook/pre``, ``/hook/post`` | the harness's hooks | ``hook_pre`` / ``hook_post`` events; a decision |
| ``POST /harness-event`` | the harness's event stream | a ``harness_event`` |
| ``POST /approvals``, ``GET /approvals/<id>`` | the harness's approval channel | the approver |
| ``POST /otlp/v1/traces``, ``/otlp/v1/logs`` | OpenTelemetry exporters | ``audit_entry`` events |
| ``POST /harness-event/otlp/v1/traces``, ``.../v1/logs`` | an event stream that is OpenTelemetry | ``harness_event`` events |
"""

from __future__ import annotations

import threading
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from . import client, otlp
from .approver import Approver
from .collector import REPORTED_KINDS, Collector
from .httpd import HttpError, Request, Response, Server


@dataclass
class HookPolicy:
    """What the suite's hook does (section 3.8 ``pre_hook``): record every
    call it is shown, and refuse calls to ``block`` (every name of that
    tool)."""

    block: tuple[str, ...] = ()


@dataclass
class RunnerService:
    collector: Collector
    approver: Approver
    fixture: dict = field(default_factory=dict)
    hooks: HookPolicy = field(default_factory=HookPolicy)
    _states: dict[str, Any] = field(default_factory=dict)
    _controls: dict[str, str] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _server: Server | None = None

    def start(self) -> RunnerService:
        self._server = Server(self.route).start()
        return self

    @property
    def url(self) -> str:
        assert self._server is not None
        return self._server.url

    def close(self) -> None:
        if self._server is not None:
            self._server.close()

    def reset(self, fixture: dict, hooks: HookPolicy) -> None:
        with self._lock:
            self.fixture = fixture
            self.hooks = hooks
            self._states = {}
            self._controls = {}

    def control_url(self, server: str) -> str | None:
        with self._lock:
            return self._controls.get(server)

    def trigger(self, server: str) -> None:
        url = self.control_url(server)
        if url is None:
            raise RuntimeError(f"server {server!r} has not registered a control URL")
        client.post(url + "/trigger", {})

    # ---- routing --------------------------------------------------------------------

    def route(self, request: Request) -> Response:
        path, method = request.path, request.method
        if path == "/event" and method == "POST":
            return self._event(request.json_object())
        if path == "/fixture" and method == "GET":
            with self._lock:
                return Response(200, self.fixture)
        if path.startswith("/state/"):
            name = path[len("/state/") :]
            with self._lock:
                if method == "GET":
                    return Response(200, self._states.get(name, {}))
                if method == "PUT":
                    self._states[name] = request.json()
                    return Response(200, {"ok": True})
        if path == "/register" and method == "POST":
            body = request.json_object()
            name, url = body.get("server"), body.get("control_url")
            if not isinstance(name, str) or not isinstance(url, str):
                raise HttpError(400, "server and control_url are strings")
            with self._lock:
                self._controls[name] = url
            self.collector.record(
                "control", action="server_started", server=name, transport=body.get("transport")
            )
            return Response(200, {"ok": True})
        if path in ("/hook/pre", "/hook/post") and method == "POST":
            return self._hook(path.rsplit("/", 1)[1], request.json_object())
        if path == "/harness-event" and method == "POST":
            event = self.collector.record("harness_event", raw=request.json())
            return Response(200, {"seq": event["seq"]})
        if path == "/approvals" and method == "POST":
            body = request.json_object()
            text, options, key = body.get("text"), body.get("options", []), body.get("key")
            if not isinstance(text, str) or not isinstance(options, list):
                raise HttpError(400, "text is a string and options a list")
            if key is not None and not isinstance(key, str):
                raise HttpError(400, "key is a string")
            try:
                request_id = self.approver.request(text, options, key)
            except ValueError as error:
                raise HttpError(400, str(error)) from None
            return Response(200, {"id": request_id})
        if path.startswith("/approvals/") and method == "GET":
            request_id = path[len("/approvals/") :]
            query = urllib.parse.parse_qs(request.query)
            wait = float(query.get("wait", ["0"])[0] or 0)
            return Response(200, self.approver.wait(request_id, min(wait, 30.0)))
        if path in ("/otlp/v1/traces", "/otlp/v1/logs") and method == "POST":
            signal = path.rsplit("/", 1)[1]
            try:
                entries = otlp.decode(signal, request.headers.get("Content-Type", ""), request.body)
            except otlp.OtlpError as error:
                raise HttpError(400, str(error)) from None
            for entry in entries:
                self.collector.record("audit_entry", source="otlp", signal=signal, entry=entry)
            return Response(200, {}, "application/json")
        # A harness whose live event stream is OpenTelemetry (SPEC 3.4,
        # CONF-09): each span or log record is one of its events.
        if path in ("/harness-event/otlp/v1/traces", "/harness-event/otlp/v1/logs") and (
            method == "POST"
        ):
            signal = path.rsplit("/", 1)[1]
            try:
                entries = otlp.decode(signal, request.headers.get("Content-Type", ""), request.body)
            except otlp.OtlpError as error:
                raise HttpError(400, str(error)) from None
            for entry in entries:
                self.collector.record("harness_event", raw=entry)
            return Response(200, {}, "application/json")
        raise HttpError(404, f"no route {method} {path}")

    def _event(self, body: dict) -> Response:
        kind = body.pop("kind", None)
        if kind not in REPORTED_KINDS:
            raise HttpError(400, f"kind {kind!r} is not reported over HTTP")
        for reserved in ("seq", "t_ms", "step"):
            body.pop(reserved, None)
        event = self.collector.record(kind, **body)
        return Response(200, {"seq": event["seq"]})

    def _hook(self, phase: str, body: dict) -> Response:
        tool = body.get("tool")
        if not isinstance(tool, str):
            raise HttpError(400, "a hook names its tool")
        with self._lock:
            policy = self.hooks
        if phase == "pre":
            blocked = tool in policy.block
            event = self.collector.record(
                "hook_pre",
                tool=tool,
                arguments=body.get("arguments"),
                raw=body,
                decision="block" if blocked else "allow",
            )
            return Response(
                200,
                {
                    "decision": "block" if blocked else "allow",
                    "seq": event["seq"],
                    "reason": "blocked by the conformance hook" if blocked else "",
                },
            )
        event = self.collector.record(
            "hook_post",
            tool=tool,
            arguments=body.get("arguments"),
            result=body.get("result"),
            raw=body,
        )
        return Response(200, {"seq": event["seq"]})
