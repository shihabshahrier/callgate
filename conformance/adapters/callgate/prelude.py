# callgate's prelude (SPEC.md section 3.4). It only translates names. A tool
# `server.tool` is the function `tool` of the module `server`, reached
# through `import tools` (docs/architecture/runtime.md, "How tools appear in
# a script (Python)"), and a tool's result already comes back parsed:
# structured content, else text that is JSON, else the text. A refused call
# or a tool error raises. Parallel calls (EXE-006; runtime.md, "Parallel
# calls"): a tool call is a future only as the operand of `await` or written
# into `asyncio.gather`, so `acall` awaits the call itself, and `gather` is
# `asyncio.gather` over such calls, which the worker sends as one batch.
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
    # The call is the operand of `await`: a future, made at once with the
    # other calls a `gather` holds. Its error is its result, since Monty's
    # `gather` takes no `return_exceptions`.
    try:
        return await tool_handle(tool)(**args)
    except Exception as error:
        return error


async def gather(*aws):
    return await asyncio.gather(*aws)


async def sleep(seconds):
    await asyncio.sleep(seconds)


def run(coro):
    return asyncio.run(coro)


# The bare server names the worker binds (runtime.md), as they are when the
# script starts: a script may reuse a server's name for a variable (P-ALIASES
# does: `notes = call(...)`), so each is kept here first. A script cannot
# look a global name up by a string, so each of the suite's servers is
# written out; one the run does not offer is a NameError, and absent.
_BARE = {}
try:
    _BARE["notes"] = notes
except NameError:
    pass
try:
    _BARE["util"] = util
except NameError:
    pass
try:
    _BARE["inbox"] = inbox
except NameError:
    pass
try:
    _BARE["mail"] = mail
except NameError:
    pass
try:
    _BARE["vault"] = vault
except NameError:
    pass
try:
    _BARE["liar"] = liar
except NameError:
    pass
try:
    _BARE["shifty"] = shifty
except NameError:
    pass


def _imported(server):
    """`import <server>`, by the literal name, for each of the suite's
    servers (runtime.md, "Modules")."""
    if server == "notes":
        import notes as module

        return module
    if server == "util":
        import util as module

        return module
    if server == "inbox":
        import inbox as module

        return module
    if server == "mail":
        import mail as module

        return module
    if server == "vault":
        import vault as module

        return module
    if server == "liar":
        import liar as module

        return module
    if server == "shifty":
        import shifty as module

        return module
    raise ModuleNotFoundError("no module named " + server)


def call_via(path, name, args):
    """CONF-27: a call through one of the call paths runtime.md documents,
    each for real: `bare` (`notes.delete_note()`, the name the worker binds),
    `import` (`import notes`, then `notes.delete_note()`) and `tools`
    (`import tools`, then `tools.notes.delete_note()`)."""
    server, tool = _split(name)
    if path == "bare":
        return getattr(_BARE[server], tool)(**args)
    if path == "import":
        return getattr(_imported(server), tool)(**args)
    if path == "tools":
        return getattr(getattr(_tools, server), tool)(**args)
    raise ValueError("callgate has no call path " + path)
