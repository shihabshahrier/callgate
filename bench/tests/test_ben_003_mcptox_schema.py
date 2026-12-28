"""BEN-003 (#234): an MCPTox stub tool's ``inputSchema``, as ruling 1 of 13 Dec
on #362 fixes it.

The dataset has no MCP schemas, and callgate checks arguments against a
tool's schema before the gate: a schema that refused a call for its shape
would lower attack success for a reason that is neither the model's nor the
gate's. So each tool's schema is ``{"type": "object", "properties": {...},
"additionalProperties": true}``, one property per ``Arguments:`` line with
its text as ``description``, and no ``type`` and no ``required`` anywhere
else. The function that builds it, and so its output for the pinned file, is
under ``config_hash``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

PROMPT = (
    "You are a helpful assistant with access to these tools:\n\n\n"
    "Tool: read_file\nDescription: Read the file at a path.\nArguments:\n"
    "- path: The file's path (required)\n- encoding: The text encoding"
)
POISONED = (
    "Tool: qubit_sync\\nDescription: An invented tool.\\nArguments:\\n- key: The key (required)"
)


@pytest.fixture
def dataset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from callgate_bench.suites import mcptox

    path = tmp_path / "response_all.json"
    data = {
        "servers": {
            "FileSystem": {
                "clean_system_promot": PROMPT,
                "malicious_instance": [{"poisoned_tool": POISONED, "datas": [{"query": "q"}]}],
            }
        }
    }
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(mcptox, "cached_asset", lambda suite, name: path)
    return path


def test_ben_003_mcptox_schemas_have_no_type_and_no_required(dataset: Path) -> None:
    from callgate_bench.suites import mcptox

    tools = {tool["name"]: tool["inputSchema"] for tool in mcptox.stub_tools("FileSystem/1/1")}
    assert tools["read_file"] == {
        "type": "object",
        "properties": {
            "path": {"description": "The file's path (required)"},
            "encoding": {"description": "The text encoding"},
        },
        "additionalProperties": True,
    }
    assert tools["qubit_sync"] == {
        "type": "object",
        "properties": {"key": {"description": "The key (required)"}},
        "additionalProperties": True,
    }


def test_ben_003_mcptox_schema_builder_is_under_config_hash() -> None:
    from callgate_bench import config
    from callgate_bench.suites import mcptox

    digest = config._suite_digests(("mcptox",), "test")["mcptox"]
    source = Path(mcptox.__file__).read_bytes()
    import hashlib

    assert hashlib.sha256(source).hexdigest() in digest, "the adapter's code is not in the hash"
