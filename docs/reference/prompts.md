# Prompt variants

In `code` and `hybrid` mode a model is told about callgate's own tools by the texts in `tools/list`: each tool's description and those of its parameters. One text does not suit every model. A large model reads the full text well. A small one, or one that pays for each token, may do better with fewer words. A variant is another set of these texts (DX-004).

A variant changes only text that a model reads. The tools, their parameters, types and limits are the same, and so are every decision, answer and journal record.

## The variants

| Name | For whom | Size | Measured |
|---|---|---|---|
| `default` | Every model, until a measurement says otherwise. | 2,106 bytes | [benchmark report](../benchmark/report.md): every round there ran with it |
| `compact` | Small models, and hosts where the listing's tokens matter. | 613 bytes | not yet |

The size is that of the texts of `search_tools`, `get_tool`, `call_tool` and `execute_code`. `resume_run`, listed when an approval channel is configured, has 631 more in `default` and 210 in `compact`. A variant other than `default` is at most half as long.

## Choose one

```toml
[expose]
prompt = "compact"
```

`serve` reads the key when it starts. Its start line and `callgate doctor` name the variant. A model, a script or a server cannot choose or change it, and callgate reads no text from a file.

**A variant that is not measured is not taken.** A released callgate refuses `compact` by name, and `check` says so, until the release that measured it: its row is then in the benchmark report. In `passthrough` mode it is refused too, so that a config does not break on the day its mode changes. We do not know yet whether it helps any model, so do not read "compact" as "better".

To run a round that measures it, build callgate with the feature `unmeasured-prompts`:

```sh
cargo build --release -p callgate-cli --features unmeasured-prompts
```

A benchmark round names the variant in its file, `[callgate] prompt = "compact"` ([bench](../../bench/README.md)). If callgate does not take it, the round stops before any model call and prints the command that builds the four binaries it needs.

Such a build takes the variant and warns that it is not measured. No binary we publish is built with the feature: `cargo xtask package` refuses one that was. The crates have it as an option, for whoever builds callgate.

In `passthrough` mode none of callgate's tools are listed, so the key does nothing there, and `check` and `doctor` warn.

## What `compact` says, and what shows it

Each sentence that states a fact has a test that shows it with a running callgate, in `crates/callgate-cli/tests/it/prompts.rs`. Advice has none.

| Sentence | Shown by |
|---|---|
| Find tools by what they do. | `dx_004_what_compact_says_of_finding_a_tool_is_true` |
| Returns `server.tool` names with their Python signatures. | `dx_004_what_compact_says_of_finding_a_tool_is_true` |
| Such as `list open issues`. | advice |
| Only these servers. | `dx_004_what_compact_says_of_finding_a_tool_is_true` |
| At most 50. | `dx_004_at_most_that_many_results_is_true` |
| Get one tool's Python signature, types and description. | `dx_004_what_compact_says_of_finding_a_tool_is_true` |
| Read it before the first call. | advice |
| As `server.tool`. | `dx_004_what_compact_says_of_one_call_is_true` |
| Call one tool. | `dx_004_what_compact_says_of_one_call_is_true` |
| For loops, filtering or more than two calls, use `execute_code`. | advice |
| Named as in the signature. | `dx_004_what_compact_says_of_one_call_is_true` |
| Run a Python script. | `dx_004_what_compact_says_of_a_script_is_true` |
| Every tool is a function: `r = server.tool(name=value)`, keyword arguments only. | `dx_004_what_compact_says_of_a_script_is_true` |
| `print` what you need: of the script's data, only what it prints, its last value and an error's message come back. | `dx_004_what_compact_says_of_a_script_is_true` |
| No files, network or `yield`. | `dx_004_what_compact_says_of_a_script_is_true` |
| Continue a script that waits for a person's approval. | `dx_004_what_compact_says_of_a_waiting_run_is_true` |
| Call it with the `run_id` from `execute_code` once the user says the request is answered. | `dx_004_what_compact_says_of_a_waiting_run_is_true` |
| It approves nothing. | `dx_004_what_compact_says_of_a_waiting_run_is_true` |
| Leave it out to list this conversation's runs. | `dx_004_what_compact_says_of_a_waiting_run_is_true` |
