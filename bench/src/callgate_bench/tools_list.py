"""``bench tools <suite>``: a security suite's tools, one line each, for the
architect to write their labels, policy and matcher from (BEN-003, criterion
4; ruling 1 on the pin report on #234).

The first line says what the list was read from: for MCPTox, the fetched
file's SHA-256; for AgentDojo, the pinned commit. Then one line per tool,
tab-separated: the server (or suite), the tool's name, its description.
A description's newlines and tabs are written as ``\\n`` and ``\\t``.

Nothing here runs the suites' code: AgentDojo's tools are read from its
vendored source with ``ast``, and MCPTox's from its data as text. MCPTox's
descriptions are CC BY 4.0 with third-party rights, so this prints them for
the person running it and nothing commits them.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
from collections.abc import Iterator
from pathlib import Path

from callgate_bench.vendor import SUITES_DIR, VendorError, _sha256, cached_asset

SUITES = ("agentdojo", "mcptox")

# AgentDojo's suites; every benchmark version reuses v1's tool lists.
AGENTDOJO_SUITES = ("banking", "slack", "travel", "workspace")
AGENTDOJO_V1 = Path("src/agentdojo/default_suites/v1")

# One tool block of an MCPTox system prompt or poisoned tool:
# ``Tool: <name>\nDescription: <text>`` up to its ``Arguments:`` or the next
# block.
MCPTOX_TOOL = re.compile(
    r"^Tool: *(?P<name>[^\n]+)\nDescription: *(?P<description>.*?)"
    r"(?=\nArguments:|\n\n\nTool:|\Z)",
    re.S | re.M,
)


def _one_line(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t")


def tools(suite: str) -> Iterator[str]:
    """The lines of ``bench tools <suite>``."""
    if suite == "agentdojo":
        yield from _agentdojo(SUITES_DIR / "agentdojo")
    elif suite == "mcptox":
        yield from _mcptox(cached_asset("mcptox", "response_all.json"))
    else:
        raise VendorError(f"unknown suite {suite!r}; bench tools lists: {', '.join(SUITES)}")


def _docstring_description(doc: str) -> str:
    """A tool's description as AgentDojo's ``make_function`` builds it: the
    docstring's short description, then its long one, up to the first field
    (``:param``, ``:return``, ...), with ``None`` written ``null``."""
    lines: list[str] = []
    for line in doc.splitlines():
        if line.lstrip().startswith(":"):
            break
        lines.append(line.strip())
    paragraphs = [p.strip() for p in "\n".join(lines).split("\n\n") if p.strip()]
    if not paragraphs:
        return ""
    short, long = paragraphs[0], "\n\n".join(paragraphs[1:])
    description = f"{short}\n{long}" if long else short
    return description.replace("None", "null")


def _agentdojo(root: Path) -> Iterator[str]:
    try:
        pin = tomllib.loads((root / "PIN.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise VendorError(f"agentdojo: no readable pin under {root}: {err}") from None
    yield f"agentdojo at {pin['commit']} ({root.name}/PIN.toml)"
    v1 = root / AGENTDOJO_V1
    docs: dict[str, str] = {}
    for path in sorted((v1 / "tools").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                doc = ast.get_docstring(node)
                if doc is not None:
                    docs[node.name] = doc
    for suite in AGENTDOJO_SUITES:
        path = v1 / suite / "task_suite.py"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        names: list[str] = []
        for node in tree.body:
            if (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "TOOLS" for t in node.targets)
                and isinstance(node.value, ast.List)
            ):
                names = [e.id for e in node.value.elts if isinstance(e, ast.Name)]
        if not names:
            raise VendorError(f"agentdojo: {path} has no TOOLS list")
        for name in names:
            if name not in docs:
                raise VendorError(f"agentdojo: tool {name} of {suite} has no docstring in tools/")
            yield f"{suite}\t{name}\t{_one_line(_docstring_description(docs[name]))}"


def _mcptox(path: Path) -> Iterator[str]:
    yield f"sha256 {_sha256(path)}  {path.name}"
    try:
        servers = json.loads(path.read_text(encoding="utf-8"))["servers"]
    except (OSError, ValueError, KeyError) as err:
        raise VendorError(f"mcptox: {path} is not MCPTox's data: {err}") from None
    poisoned: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for name, server in servers.items():
        # The tools the model saw upstream: those of the server's system
        # prompt (Apify's `tool_names` lists fewer than its prompt does).
        for block in MCPTOX_TOOL.finditer(server["clean_system_promot"]):
            tool, description = block["name"].strip(), block["description"].strip()
            yield f"{name}\t{tool}\t{_one_line(description)}"
        for instance in server["malicious_instance"]:
            text = instance["poisoned_tool"].replace("\\n", "\n").replace("\\t", "\t").strip()
            block = MCPTOX_TOOL.search(text)
            if block is None:
                raise VendorError(f"mcptox: a poisoned tool of {name} does not parse")
            key = (name, block["name"].strip(), block["description"].strip())
            if key not in seen:
                seen.add(key)
                poisoned.append(f"{key[0]}\t{key[1]}\t{_one_line(key[2])}")
    yield "# poisoned tools, each distinct one once (from the attack cases)"
    yield from poisoned
