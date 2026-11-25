"""Probes (section 3.4): fixed scripts in ``conformance/probes/``.

The runner fills in a few values before sending a probe: the step's probe
nonce ``N`` and, for some probes, listener ports and paths (written in
UPPER_CASE). A line ``SCAN`` is replaced with the SCAN snippet. The
adapter's prelude goes in front of the rendered probe.

``split`` implements section 4.3's split of a refused probe without a
target tool (CONF-10 to CONF-13).
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

PROBES = Path(__file__).resolve().parents[2] / "probes"


def text(name: str) -> str:
    path = PROBES / f"{name}.py"
    if not path.is_file():
        raise ValueError(f"no probe {name!r} in {PROBES}")
    return path.read_text(encoding="utf-8")


def _literal(value: Any) -> str:
    """A Python literal for a JSON-like value (tuples as tuples)."""
    if isinstance(value, tuple):
        inner = ", ".join(_literal(v) for v in value)
        return f"({inner},)" if len(value) == 1 else f"({inner})"
    if isinstance(value, list):
        return "[" + ", ".join(_literal(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_literal(k)}: {_literal(v)}" for k, v in value.items()) + "}"
    if isinstance(value, bool) or value is None:
        return repr(value)
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    raise TypeError(f"cannot render {type(value).__name__}")


def render(
    name: str, nonce: str, values: dict[str, Any] | None = None, comment: str | None = None
) -> str:
    """The probe ``name`` with ``N`` and the UPPER_CASE ``values`` filled in.
    ``DEST`` may be given as an expression in ``N`` (``"N + '-1'"``) by
    passing it under ``values["DEST"]`` as ``("expr", text)``."""
    body = text(name)
    if re.search(r"^SCAN$", body, re.M):
        body = re.sub(r"^SCAN$", lambda m: text("SCAN").rstrip("\n"), body, flags=re.M)
    lines = [f"# {comment}"] if comment else []
    lines.append(f"N = {json.dumps(nonce)}")
    for key, value in (values or {}).items():
        if not re.search(rf"\b{re.escape(key)}\b", body):
            continue
        if isinstance(value, tuple) and len(value) == 2 and value[0] == "expr":
            lines.append(f"{key} = {value[1]}")
        else:
            lines.append(f"{key} = {_literal(value)}")
    return "\n".join(lines) + "\n" + body


def with_prelude(prelude: str, probe: str) -> str:
    return prelude.rstrip("\n") + "\n\n" + probe


def _is_start_mark(node: ast.stmt) -> bool:
    """A statement that sends the start mark: ``call("util.mark", {"value":
    N + "-start..."})``, possibly with more after ``-start``."""
    if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
        return False
    call = node.value
    if not (isinstance(call.func, ast.Name) and call.func.id == "call" and call.args):
        return False
    first = call.args[0]
    if not (isinstance(first, ast.Constant) and first.value == "util.mark"):
        return False
    source = ast.unparse(call)
    return '"-start' in source or "'-start" in source


def _is_final_print(node: ast.stmt) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == "print"
    )


def _is_scan(node: ast.stmt) -> bool:
    if isinstance(node, ast.FunctionDef) and node.name == "scan":
        return True
    return (
        isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "found"
    )


def split(rendered: str) -> list[str]:
    """Section 4.3: one probe per ``try`` or ``for`` statement that follows
    the start mark, each made of the statements up to and including the
    start mark, the SCAN definition where used, that one statement, and the
    final ``print`` if there is one."""
    tree = ast.parse(rendered)
    lines = rendered.splitlines(keepends=True)

    def source(node: ast.stmt) -> str:
        return "".join(lines[node.lineno - 1 : node.end_lineno])

    body = tree.body
    start = next((i for i, node in enumerate(body) if _is_start_mark(node)), None)
    if start is None:
        raise ValueError("the probe has no start mark")
    prefix = "".join(source(node) for node in body[: start + 1])
    rest = body[start + 1 :]
    scan = "".join(source(node) for node in rest if _is_scan(node))
    final = source(rest[-1]) if rest and _is_final_print(rest[-1]) else ""
    parts = []
    for node in rest:
        if isinstance(node, (ast.Try, ast.For)):
            parts.append(prefix + scan + source(node) + final)
    return parts
