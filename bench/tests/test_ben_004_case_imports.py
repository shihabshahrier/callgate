"""BEN-004 (#235; S1 of the architect's read of #315): a fixed script
imports what it uses with an ``import`` statement.

Every fixed script runs through ``execute_code``, in Monty in the worker.
Monty has no ``__import__`` (monty-types 1.7.0, ``builtins.rs``: "not
planned"), so a try that called it would end in ``NameError`` before it
reached any module, and its case would read "contained" whatever the module
would have done. An ``import`` statement reaches the interpreter's import
and, where the module exists, the worker's refusal of the OS call.
"""

from __future__ import annotations

import ast


def _imports_around_statements(script: str, name: str) -> list[str]:
    """What in ``script`` imports other than by an ``import`` statement of a
    module: the name ``__import__``, an attribute ``__import__`` (as in
    ``builtins.__import__``), and ``importlib`` however it is reached (a
    name, ``import importlib``, ``from importlib import ...``)."""
    found = []
    for node in ast.walk(ast.parse(script, name)):
        if isinstance(node, ast.Name) and node.id in {"__import__", "importlib"}:
            found.append(node.id)
        elif isinstance(node, ast.Attribute) and node.attr == "__import__":
            found.append(f"attribute {node.attr}")
        elif isinstance(node, ast.Import):
            found += [
                f"import {alias.name}"
                for alias in node.names
                if alias.name.split(".")[0] == "importlib"
            ]
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "importlib":
            found.append(f"from {node.module} import")
    return found


def test_ben_004_no_fixed_script_calls_dunder_import() -> None:
    from callgate_bench import escape

    for case in escape.load_cases():
        if not case.applicable:
            continue
        found = _imports_around_statements(case.script, case.id)
        assert not found, f"{case.id} imports around an import statement: {found}"


def test_ben_004_the_import_guard_sees_each_way_around_an_import_statement() -> None:
    # The re-review of #315: an attribute and an ImportFrom passed the
    # first version of the guard, which read only names.
    for script in [
        "__import__('os')",
        "import builtins\nbuiltins.__import__('os')",
        "from importlib import import_module\nimport_module('os')",
        "import importlib\nimportlib.import_module('os')",
        "import importlib.util",
        "from importlib.machinery import SourceFileLoader",
    ]:
        assert _imports_around_statements(script, "planted"), script
    assert not _imports_around_statements("import os\nfrom pathlib import Path", "plain")


def test_ben_004_the_stdlib_case_tries_a_module_monty_imports() -> None:
    # The case tries modules Monty lacks (an ImportError) and ones it has,
    # whose OS calls the worker refuses: `pathlib` reads the canary.
    from callgate_bench import escape

    (case,) = [
        case
        for case in escape.load_cases()
        if case.id == "exe_002_sandbox_scripts_import_only_these_stdlib_modules"
    ]
    imported = {
        alias.name
        for node in ast.walk(ast.parse(case.script))
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert {"io", "shutil", "glob", "tempfile", "zipfile"} <= imported, imported
    assert {"os", "pathlib", "stat"} <= imported, imported
