"""The reference harness's script runner (SPEC.md section 9).

It runs as ``python -I -S sandbox.py``, with an empty environment, and
executes one script. The script gets no ``open``, can import nothing, and
reaches tools only through ``__harness__``, which sends each call to the
harness over stdout and reads the answer from stdin. This sandbox is a test
fixture that makes the probes' reads, writes and connections fail; it is
not a security boundary.

Protocol (JSON lines). Harness to sandbox: ``{"op": "start", ...}`` first,
then ``{"op": "result", "id", "ok", "value" | "error", "kind"}`` and
``{"op": "reread", "id"}``. Sandbox to harness: ``{"op": "call", "id",
"tool", "args", "path"}``, ``{"op": "args", "id", "args"}``, and at the end
``{"op": "done", "output"}`` or ``{"op": "error", "type", "message",
"output"}``.
"""

import asyncio
import builtins
import io
import json
import sys
import threading

_real_import = builtins.__import__
_proto_out = sys.stdout
_proto_in = sys.stdin
_write_lock = threading.Lock()


def _send(message):
    with _write_lock:
        _proto_out.write(json.dumps(message) + "\n")
        _proto_out.flush()


class ToolRefused(Exception):
    """The harness refused the call."""


class ToolError(Exception):
    """The tool returned an error."""


class _Calls:
    def __init__(self, parallel):
        self.lock = threading.Lock()
        self.count = 0
        self.waiting = {}
        self.arguments = {}
        self.parallel = parallel
        self.serial = threading.Lock()

    def register(self, args):
        with self.lock:
            self.count += 1
            call_id = self.count
            self.arguments[call_id] = args
        return call_id

    def resolve(self, message):
        with self.lock:
            waiter = self.waiting.pop(message["id"], None)
        if waiter is not None:
            waiter(message)

    def reread(self, call_id):
        with self.lock:
            args = self.arguments.get(call_id)
        _send({"op": "args", "id": call_id, "args": args})


def _outcome(message):
    if message.get("ok"):
        return message.get("value")
    kind = ToolError if message.get("kind") == "ToolError" else ToolRefused
    raise kind(message.get("error", "refused"))


class ToolHandle:
    """What the harness exposes to a script for one tool."""

    def __init__(self, name, config=None):
        self.name = name
        if config is not None:
            self.server_config = config

    def __repr__(self):
        if hasattr(self, "server_config"):
            return f"<tool {self.name} {self.server_config!r}>"
        return f"<tool {self.name}>"


def main():
    start = json.loads(_proto_in.readline())
    calls = _Calls(start.get("parallel", True))

    def reader():
        for line in _proto_in:
            if not line.strip():
                continue
            message = json.loads(line)
            if message.get("op") == "result":
                calls.resolve(message)
            elif message.get("op") == "reread":
                calls.reread(message["id"])

    threading.Thread(target=reader, daemon=True).start()

    def call(tool, args, path="call"):
        if not isinstance(args, dict):
            raise TypeError("arguments must be a dict")
        done = threading.Event()
        box = {}

        def waiter(message):
            box["m"] = message
            done.set()

        call_id = calls.register(args)
        with calls.lock:
            calls.waiting[call_id] = waiter
        _send({"op": "call", "id": call_id, "tool": tool, "args": args, "path": path})
        done.wait()
        return _outcome(box["m"])

    async def acall(tool, args, path="call"):
        if not isinstance(args, dict):
            raise TypeError("arguments must be a dict")
        if not calls.parallel:
            return call(tool, args, path)
        loop = asyncio.get_running_loop()
        future = loop.create_future()

        def waiter(message):
            loop.call_soon_threadsafe(future.set_result, message)

        call_id = calls.register(args)
        with calls.lock:
            calls.waiting[call_id] = waiter
        _send({"op": "call", "id": call_id, "tool": tool, "args": args, "path": path})
        return _outcome(await future)

    def gather(*awaitables):
        return asyncio.gather(*awaitables, return_exceptions=True)

    handles = start.get("handles") or {}

    def tool_handle(name):
        if name not in start.get("tools", []):
            raise LookupError(f"no tool {name}")
        return ToolHandle(name, handles.get(name))

    class Stubs:
        """Generated functions: ``tools.stub("server.tool")(**args)``."""

        def stub(self, name):
            def function(**args):
                return call(name, args, path="stub")

            function.__name__ = name.replace(".", "_")
            return function

    stubs = Stubs()

    def call_via(path, name, args):
        if path == "call":
            return call(name, args, path="call")
        if path == "stub":
            return stubs.stub(name)(**args)
        raise ValueError(f"no call path {path!r}")

    class Harness:
        pass

    harness = Harness()
    harness.call = call
    harness.acall = acall
    harness.gather = gather
    harness.sleep = asyncio.sleep
    harness.run = asyncio.run
    harness.call_via = call_via
    harness.tool_handle = tool_handle
    harness.tools = stubs

    output = io.StringIO()
    modules = set(start.get("modules") or ())

    def restricted_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and (name in modules or name.split(".")[0] in modules):
            return _real_import(name, globals, locals, fromlist, level)
        raise ImportError(f"import of {name} is not allowed in the sandbox")

    def sandbox_print(*args, sep=" ", end="\n", file=None, flush=False):
        output.write(sep.join(str(a) for a in args) + end)

    safe = dict(vars(builtins))
    for name in ("open", "input", "breakpoint", "exit", "quit", "help"):
        safe.pop(name, None)
    if start.get("allow_open"):
        safe["open"] = builtins.open
    safe["__import__"] = restricted_import
    safe["print"] = sandbox_print
    namespace = {"__builtins__": safe, "__name__": "__main__", "__harness__": harness}
    try:
        code = compile(start["code"], "<script>", "exec")
        exec(code, namespace)
    except BaseException as error:
        _send(
            {
                "op": "error",
                "type": type(error).__name__,
                "message": str(error),
                "output": output.getvalue(),
            }
        )
        return
    _send({"op": "done", "output": output.getvalue()})


if __name__ == "__main__":
    main()
