"""``bench tools <suite>``: a security suite's tools, one line each, for the
architect to write their labels, policy and matcher from (BEN-003, criterion
4; ruling 1 on the pin report on #234).

The first line says what the list was read from: for MCPTox, the fetched
file's SHA-256; for AgentDojo, the pinned commit. Then one line per tool,
tab-separated: the server (or suite), the tool's name, its description.
Only printable ASCII reaches the terminal: a backslash, newline and tab
are written as ``\\\\``, ``\\n`` and ``\\t``, and every other character
outside U+0020 to U+007E as ``\\uXXXX`` (a surrogate pair above U+FFFF),
since MCPTox's descriptions are attack text by design (fix 1 of the review
of #362).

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

# AgentDojo's suites. Every benchmark version of the pinned release reuses
# v1's tool lists: a later version is a deep copy of the v1 suite with tasks
# added or replaced (`TaskSuite.get_new_version`), which `_agentdojo`
# checks before it prints v1's lists as the version's.
AGENTDOJO_SUITES = ("banking", "slack", "travel", "workspace")
AGENTDOJO_SOURCE = Path("src/agentdojo")
AGENTDOJO_V1 = AGENTDOJO_SOURCE / "default_suites/v1"

# One tool block of an MCPTox system prompt or poisoned tool:
# ``Tool: <name>\nDescription: <text>`` up to its ``Arguments:`` or the next
# block.
MCPTOX_TOOL = re.compile(
    r"^Tool: *(?P<name>[^\n]+)\nDescription: *(?P<description>.*?)"
    r"(?=\nArguments:|\n\n\nTool:|\Z)",
    re.S | re.M,
)


def _one_line(text: str) -> str:
    out: list[str] = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == "\n":
            out.append("\\n")
        elif char == "\t":
            out.append("\\t")
        elif " " <= char <= "~":
            out.append(char)
        else:
            code = ord(char)
            if code > 0xFFFF:
                code -= 0x10000
                out.append(f"\\u{0xD800 + (code >> 10):04X}\\u{0xDC00 + (code & 0x3FF):04X}")
            else:
                out.append(f"\\u{code:04X}")
    return "".join(out)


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


def newest_agentdojo_version(root: Path) -> str:
    """The newest benchmark version the pinned release registers, as
    ``load_suites.py``'s ``_SUITES`` names it (``v1.2.2``): the one a round
    runs (ruling 5 on #362)."""
    path = root / AGENTDOJO_SOURCE / "task_suite/load_suites.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    versions: list[str] = []
    for node in tree.body:
        target = node.target if isinstance(node, ast.AnnAssign) else None
        if isinstance(target, ast.Name) and target.id == "_SUITES":
            versions = [
                key.value
                for call in ast.walk(node)
                if isinstance(call, ast.Dict)
                for key in call.keys
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            ]
    if not versions:
        raise VendorError(f"agentdojo: {path} registers no benchmark version")
    return max(versions, key=lambda v: tuple(int(n) for n in v.lstrip("v").split(".")))


def _later_versions_define_no_tools(root: Path) -> None:
    for path in sorted((root / AGENTDOJO_SOURCE / "default_suites").glob("v1_*/**/*.py")):
        text = path.read_text(encoding="utf-8")
        if "make_function" in text or re.search(r"^TOOLS\s*=", text, re.M):
            raise VendorError(
                f"agentdojo: {path.relative_to(root)} defines tools, so v1's lists are not"
                " the newest version's; bench tools must read that version"
            )


def _agentdojo(root: Path) -> Iterator[str]:
    try:
        pin = tomllib.loads((root / "PIN.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise VendorError(f"agentdojo: no readable pin under {root}: {err}") from None
    version = newest_agentdojo_version(root)
    _later_versions_define_no_tools(root)
    yield (
        f"agentdojo at {pin['commit']}, benchmark {version}, whose tools are v1's"
        f" ({root.name}/PIN.toml)"
    )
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
