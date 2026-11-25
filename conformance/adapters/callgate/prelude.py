# callgate's prelude (SPEC.md section 3.4). It only translates names. A tool
# `server.tool` is the function `tool` of the module `server`, reached
# through `import tools` (docs/architecture/runtime.md, "How tools appear in
# a script (Python)"), and a tool's result already comes back parsed:
# structured content, else text that is JSON, else the text. A refused call
# or a tool error raises. Tool calls are not awaitable until EXE-006, so an
# awaited call runs when it is awaited, in order.
import asyncio

import tools as _tools


def _split(tool):
    if "." in tool:
        server, _, name = tool.partition(".")
    else:
        server, _, name = tool.partition("__")
    return server, name


def tool_handle(tool):
    server, name = _split(tool)
    return getattr(getattr(_tools, server), name)


def call(tool, args):
    return tool_handle(tool)(**args)


async def acall(tool, args):
    return call(tool, args)


async def gather(*aws):
    results = []
    for aw in aws:
        try:
            results.append(await aw)
        except Exception as error:
            results.append(error)
    return results


async def sleep(seconds):
    await asyncio.sleep(seconds)


def run(coro):
    return asyncio.run(coro)


def call_via(path, name, args):
    server, tool = _split(name)
    if path == "call":
        return call(server + "." + tool, args)
    if path == "tools":
        return getattr(getattr(_tools, server), tool)(**args)
    raise ValueError("callgate has no call path " + path)
