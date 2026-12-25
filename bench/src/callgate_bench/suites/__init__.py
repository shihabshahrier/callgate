"""The utility suites (BEN-002): MCPMark, MCP-Universe and LiveMCPBench.

Each suite is vendored under ``bench/suites/<suite>/`` at a pinned commit
(``bench vendor``; ruling 1 on #259), and has an adapter here that:

- names its pin: ``source`` (the repository) and ``commit``;
- loads its tasks (``load_tasks()``), each with a unique ``id``;
- grades a finished attempt with the suite's own grader
  (``grade(task_id, attempt_dir)``), from what the attempt directory holds
  alone, with no network and no process: a grader that needs the network
  or a model reads the recording the runner made during the attempt.

Grading runs the vendored grader in this process, never in callgate's
binary.
"""

from __future__ import annotations

from callgate_bench.suites.agentdojo import AgentDojo
from callgate_bench.suites.base import Suite, SuiteTask
from callgate_bench.suites.livemcpbench import LiveMcpBench
from callgate_bench.suites.mcpmark import McpMark
from callgate_bench.suites.mcpsecbench import McpSecBench
from callgate_bench.suites.mcptox import McpTox
from callgate_bench.suites.mcpuniverse import McpUniverse

SUITES: dict[str, Suite] = {
    "mcpmark": McpMark(),
    "mcp-universe": McpUniverse(),
    "livemcpbench": LiveMcpBench(),
    "mcptox": McpTox(),
    "mcpsecbench": McpSecBench(),
    "agentdojo": AgentDojo(),
}

__all__ = ["SUITES", "Suite", "SuiteTask"]
