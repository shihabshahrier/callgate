# Recorded suite attempts

Each directory is a finished attempt as the runner keeps it, with
`expected.json` saying `{"task_id", "passed"}` (BEN-002, criterion 8). The
suite tests grade each one with the suite's own vendored grader, offline.

| Suite | Case | How it was made |
|---|---|---|
| `mcpmark` | `solved` | `filesystem/easy/file_context/uppercase`: the vendored initial state, with `uppercase/` holding files 1 to 5 in upper case and `answer.txt` listing each file's word count, as the task asks. |
| `mcpmark` | `untouched` | The same task's initial state, unchanged. |
| `mcp-universe` | `correct` | `financial_analysis/yfinance_task_0001` (MSFT, $25,000, 2023-01-09 to 2025-01-08): `answer.txt` holds the value and return the grader computes, and `grader-http.jsonl` the two Yahoo responses it read, recorded live on 2026-11-10 by `McpUniverse.record`. |
| `mcp-universe` | `wrong` | The same task with a value and return 20% off, recorded the same way. |
| `livemcpbench` | `judged-success` | Task `0e3287cb…`: `judge.json` holds the judge request the vendored prompt gives for an attempt, and an answer ending `Status: "success"`. |
| `livemcpbench` | `judged-failure` | The same request with an answer ending `Status: "failure"`. |
