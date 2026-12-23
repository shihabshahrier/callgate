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


def test_ben_004_no_fixed_script_calls_dunder_import() -> None:
    from callgate_bench import escape

    for case in escape.load_cases():
        if not case.applicable:
            continue
        tree = ast.parse(case.script, case.id)
        named = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert "__import__" not in named, f"{case.id} calls __import__, which Monty lacks"
        assert "importlib" not in named, f"{case.id} imports through importlib"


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
