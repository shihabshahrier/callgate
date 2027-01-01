# CLI reference

The `callgate` commands that exist today, with their flags, exit status and `--json` output. Each feature adds its command here. DX-001 (#40) sets the conventions they all share.

## Shared conventions

- **Exit status:** `0` done; `1` the command ran and failed (a store refused, the config is not valid, a file could not be changed); `2` usage error (an unknown flag, a missing argument, an argument that breaks a rule); `130` stopped by Ctrl-C and `143` by SIGTERM, for a command whose section says so (`interrupted`, below). `141`: stdout or stderr closed (below).
- **`--json`** prints exactly one JSON document on stdout, on success and on failure. The message for people still goes to stderr. `serve` is the exception: its stdout is the MCP protocol (or the `listening` line), so there `--json` makes its logs JSON lines, and its own errors stay text on stderr.
- **A closed stdout or stderr** (#155), as when `| head` has read what it wanted and gone, is not a crash: the command stops writing, stops any server it still runs (as on a signal), and exits `141` (128 + SIGPIPE, what a shell reports for a process SIGPIPE ended), with no message and whether or not its work was done, within 6 s of the write that failed (#853). Help, `--version` and usage errors follow it too. `serve --stdio` is the exception for stdout, which is its MCP transport: a closed stdout there means the client left, and the session ends as when its input closes (exit `0`). A closed stderr does not end a running `serve`: its logs are dropped and it keeps serving. What `serve` writes to stderr itself, such as a config warning before it serves or the error it ends with, follows the rule above and exits `141`. Any other failed write (a full disk under a redirected stdout) is said on stderr and is exit `1`.
- **Failures with `--json`** (decision on #108): the document holds `"error": {"code": "<snake_case>", "message": "…"}` next to the command's own fields. `code` is one of the command's codes, listed in its section, for scripts to branch on; `message` is for people and may change. These codes are the CLI's own and none of them is a model-facing code ([errors.md](errors.md)), which describe tool calls, except the three approval answer codes, `invalid_answer`, `approval_decided` and `unknown_approval` (APP-005; ruling of 2026-11-11 on #217): one event has one name in every channel, so a script and a model read the same code for what became of an answer. Five are shared by every command:

| Code | Exit | Meaning |
|---|---|---|
| `config_invalid` | 1 | The config is not valid; its problems are printed first, as `callgate check` prints them |
| `io_error` | 1 | A file or directory callgate needs cannot be read, or one of its own files (a new `callgate.toml`, `init`'s undo record) cannot be written |
| `store_newer` | 1 | The journal's store has a newer format than this callgate reads (data.md, "Storage"). Nothing in it was read or changed, but for one thing: when the last write to it was cut off by a kill, SQLite undoes that write as the store is opened. The message names the store, its format and the highest format this callgate reads: use the callgate that wrote the store, or a newer one |
| `store_busy` | 1 | The store was busy: another process held its write lock, as a `serve` suspended in the middle of a write does. A command waits for the lock for at most 5 s. The command changed nothing in it, so the same command can be run again. Every command of `approvals`, `grants`, `runs`, `replay` and `tools` that opens the store can give it, also one that only reads: another process can hold the store as the command opens it, or an earlier callgate's store may have to be made ready first |
| `interrupted` | 130, or 143 | Ctrl-C (130) or SIGTERM (143) stopped the command before it finished, and it cleaned up first (#138). The document has none of the command's own fields. `doctor` and `tools` use it; `serve` does not, because a signal is its normal shutdown |

- **`--quiet`** (`-q`) prints nothing on stdout on success. With `--json`, the document is still printed: it is what was asked for. Problems still go to stderr.
- **`--color auto|always|never`** colors the `error`, `warning` and `hint` labels on stderr. `auto` (the default) colors only on a terminal and only when `NO_COLOR` is unset or empty. An explicit `always` colors even when `NO_COLOR` is set. Another value is a usage error.
- **Config discovery**, for every command that reads the config except `check` (`init` writes a config: its `--config` is the file to write): `--config <file>`, then `$CALLGATE_CONFIG`, then `./callgate.toml`, then `callgate/callgate.toml` in the user config directory (`$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows). The first one found is read. A place callgate may not look in (another user's directory) counts as found, and the command fails with the system's error, naming the file (#692).
- **Secret values are never printed**, in any mode and in no error message.
- **Untrusted text is escaped** (#131, #133, R7.3 on #241): what a command prints from a config, the journal, a server or a client's config shows a character raw only when it draws as itself. That is a letter, mark, number, punctuation mark, symbol or U+0020 that is not a default-ignorable code point, and a mark only up to the third in a row. Every other character but a newline is an escape (`\t`, `\r`, else `\u{…}`, such as `\u{1b}`, `\u{202e}` or `\u{fe0f}`), so text can neither drive the terminal nor show other text than it holds. That covers controls, bidi and other format characters, line and paragraph separators, spaces other than U+0020, variation selectors and tags, private-use and unassigned code points, and a fourth stacked mark. A value shown within one line (a table cell, a field, a check's message) shows a newline as `\n` too, so it cannot start a line that looks like another row. In `--json` output, those characters but C0, which JSON escapes already, are `\uXXXX` escapes inside the strings.
- **`--help`** (`-h`) and **`--version`** (`-V`) print to stdout and exit `0`.
- **No surprises:** `check`, `policy test`, `policy explain`, `--version` and every `--help` start no server, open no connection and resolve no secret.

## `callgate check [FILE] [--json]`

Validates a config without starting servers or resolving secrets. `FILE` defaults to `./callgate.toml`. `check` never uses the discovery order: an explicit file, or `./callgate.toml`.

Without `--json`, a valid config prints `<file>: ok (<n> servers, <m> rules)` on stdout, or `<file>: ok (<n> servers, <m> rules, presets: <name>, <name>)` when `[policy] presets` names any, in the order written; `rules` counts the config's own `[[rule]]` entries, never a preset's, and each problem goes to stderr as `<file>:<line>:<column>: error: <message>` (or `warning:`) with a `hint:` line. At most 50 problems are shown, then a count of the rest.

A valid config also lists, on stderr after a `note:` line, the paths `serve` refuses every call to name (#297; gate.md, "Protected paths"): the config and its included files, `callgate.lock`, the journal's store and its side files, the `file` secrets backend's file, and callgate's own directories (the journal's, the secrets file's and the state directory), each as configured and, where it differs, with symlinks resolved. A second `note:` lists the journal's or secrets file's directory when it is shared with the project, where only callgate's own files are protected. `--quiet` leaves both out.

Besides what [interface.md](../architecture/interface.md) and [gate.md](../architecture/gate.md) refuse, `check` (and so every command that loads the config) refuses a preset name callgate does not have (#149), and a preset named twice. The presets are `read-only`, `ask-on-write`, `no-trifecta` and `strict` (GAT-006). It refuses `/` in a `[[rule]]` id, since `/` is reserved for preset rule ids. It also refuses what would make every start fail: `auth = "oauth"` until CRD-004 (#181). On a macOS before 15.4, or with an x86_64 build on any macOS, `check` warns once that no worker's address space is bounded there, in the words of `doctor`'s sandbox check, with its fix as the hint (#584). A valid config still warns:
- for each condition that calls `seen()` on anything but `run` and `conv`, which reads no taint and is evaluated fail-closed;
- for each `allow` rule whose condition reads a custom label negated (`!("finance" in tool.sources)`): no default gives a custom label, so the rule allows every tool the `[[label]]` entries do not label (R2 on #207);
- once for each other key, or value, that has no effect yet, at its line, naming the requirement that gives it its effect and its phase. [config.md](config.md) marks these rows **Not in effect yet**.
- for each rule with a `matches()` pattern that sets the `i` flag: `(?i)` folds case by Unicode's rules (`k` also matches U+212A), which widens what an allow rule, or a negation in any rule, lets through (#150).

With `--json`:

```json
{"file": "callgate.toml", "valid": true, "servers": 2, "rules": 3, "presets": ["no-trifecta"], "errors": [], "warnings": []}
{"file": "callgate.toml", "valid": false, "servers": null, "rules": null, "presets": [],
 "errors": [{"file": "callgate.toml", "line": 6, "column": 1, "message": "unknown key `arg` in [server.github]", "hint": "did you mean `args`? ..."}],
 "warnings": []}
```

- `errors` and `warnings` list every problem, not only the first 50.
- `file` in a problem is the included file it is in, or the main file.
- `line` and `column` are `null` for a problem about the whole file, for example a file that cannot be read.
- On failure the document also has `"error": {"code", "message"}`: `config_invalid` when the file is not a valid config, `io_error` when it cannot be read (or, without `FILE`, there is no `./callgate.toml`).

## `callgate init [--dry-run] [--client <CLIENT>] [--secrets <STORE>] [--config <FILE>] [--undo]`

Imports the MCP servers of your MCP clients into a new `callgate.toml`, and points each client at callgate (CON-002). The clients and the files read:

| `--client` | Files | Format |
|---|---|---|
| `claude-code` | `~/.claude.json` (user and local scopes), `./.mcp.json` | JSON |
| `cursor` | `~/.cursor/mcp.json`, `./.cursor/mcp.json` | JSON |
| `claude-desktop` | `claude_desktop_config.json` in `~/Library/Application Support/Claude/` (macOS), `%APPDATA%\Claude\` (Windows), `$XDG_CONFIG_HOME/Claude/` or else `~/.config/Claude/` (Linux) | JSON |
| `codex` | `$CODEX_HOME/config.toml` (`~/.codex/config.toml` by default), `./.codex/config.toml` | TOML, `[mcp_servers.<name>]` tables |
| `vscode` | `./.vscode/mcp.json`; the default profile's `mcp.json` in `~/Library/Application Support/Code/User/` (macOS), `%APPDATA%\Code\User\` (Windows), `~/.config/Code/User/` (Linux); the Copilot harness's `$COPILOT_HOME/mcp-config.json` (`~/.copilot/mcp-config.json` by default); `./.mcp.json` | JSONC (`servers`), JSON (`mcpServers`) |
| `goose` | `config.yaml` in `$GOOSE_PATH_ROOT/config/` when that is an absolute path; else `$XDG_CONFIG_HOME/goose/` when that is an absolute path, or `~/.config/goose/` (Linux and macOS), `%APPDATA%\Block\goose\config\` (Windows) | YAML, `extensions` |

Two rules decide what is read and kept (8111388586 on #17):

- **A file belongs to every client that reads it.** `init` reads each file once, whichever of the chosen clients name it, imports its servers once and rewires it once. The output names the file and every program known to read it: `./.mcp.json` is Claude Code's and VS Code's, and the Copilot file is VS Code's and GitHub Copilot CLI's, so rewiring it rewires that CLI too. `--client vscode` alone still rewires `./.mcp.json`, for Claude Code as well.
- **A field that protected the user is never dropped silently.** One that confines the server or changes how it starts, and that callgate cannot keep, stops the import (`invalid_server`, naming the server and the field). One that limits which tools the model gets is not imported, since callgate's policy has that part, and is named in `warnings`, once per server and field. Fields about the client's own handling are left out silently.

Per client:

- **Codex.** Stops the import: `cwd`, `http_headers_helper`, an `env_vars` item with `source = "remote"`, `environment_id` other than `"local"`, `auth`, `oauth`, `scopes`, `oauth_resource`. Warned about: `enabled_tools`, `disabled_tools`, `tools`, `default_tools_approval_mode`. Left out silently: `required`, `startup_readiness`, `startup_timeout_sec`, `startup_timeout_ms`, `tool_timeout_sec`, `supports_parallel_tool_calls`, `tool_input_schema_max_bytes`, `omit_tools_from`. `env_vars` becomes `env_inherit`, with the same names; `bearer_token_env_var` and `env_http_headers` name variables, whose values become secrets (an unset one stops the import, naming it). Codex expands no variable inside a value, so neither does `init`. A server with `enabled = false` is neither imported nor removed: it stays where it is, still disabled, and is listed as skipped, with the reason (`skipped` in `--json`: `name`, `client`, `file`, `reason`). `init` cannot see whether Codex trusts the project, so `./.codex/config.toml` is read whenever it exists, and the output names the file each server came from before anything is written. Servers written as an inline table or as dotted keys under `mcp_servers` are refused (`invalid_client_file`): `init` reads them only as tables.
- **VS Code.** Stops the import: `cwd`, `envFile`, `oauth`, `sandboxEnabled: true`, a `sandbox` table, a `unix://` or `pipe://` URL. Left out silently: `dev`, `sandboxEnabled: false`. Variables are expanded when `init` runs: `${workspaceFolder}` (the directory holding `.vscode`, in the workspace's file only), `${userHome}` and `${env:VAR}`; any other variable stops the import, naming it. `${input:<id>}` as the whole value of an `env` variable or a header becomes a secret `<server>-<key>` with no value to move: the store must hold it before `init` goes on (`secret_missing` names `callgate secrets set <name>`, or the line to add to the `env` or `file` store); inside a longer string it stops the import. VS Code removes the two `servers` files in February 2027; until then `init` reads both sets of files.
- **The Copilot file.** `type` `local` and `stdio` start a process, `http` is Streamable HTTP, and `sse` is legacy SSE, imported as other legacy-SSE servers are, with a warning. A `tools` list that holds `"*"` is every tool; any other list, the empty one included, is warned about. `${VAR}` and `${VAR:-default}` are expanded, and so is a bare `$COPILOT_MCP_…`; any other bare `$NAME` (a shell's `$HOME`) is kept as written.
- **Claude Desktop** has Claude Code's fields and variables.
- **goose.** Each `extensions` entry is read as goose reads it. Entries of `type` `builtin` and `platform`, goose's own extensions, are left as they are and not listed. An `sse` entry, which goose no longer runs, is left as it is, with a warning. Types are where goose's versions differ, so an entry whose `type` goose v1.64.0 does not have, or that has none, or whose `type` is not text, is left as it is whatever its `enabled` says: it is not imported or listed, and a warning names it and says that if your goose runs it, its calls do not pass through callgate. An entry `init` leaves as it is under the id `callgate`, where `init` writes its own, stops `init` (`invalid_client_file`, saying what the entry is). An entry with `enabled: false` is neither imported nor removed, and is listed as skipped. goose skips any other entry it cannot read and never runs it. So where goose would skip one, `init` stops (`invalid_server`, naming the server and the field). That covers `enabled` other than a plain `true`, `True`, `TRUE`, `false`, `False` or `FALSE` (not `yes`, `on`, `1` or a quoted value), a missing `cmd`, `args` or `uri`, and a field of the wrong type. So `init` never imports a server goose has off, and never skips one goose has on. Stops the import: `cwd`, `socket`, `client_id`, `client_secret_key`, a non-empty `scopes`. Warned about: `available_tools`. Left out silently: `name`, `description`, `display_name`, `timeout`, `bundled`. A `stdio` entry's `cmd` and `args` are passed as written, with no variable expanded, as goose passes them. `envs` (or `env`) become the server's environment. Each `env_keys` name becomes a secret `<server>-<key>` with no value to move, since goose keeps those values itself: the store must hold it before `init` goes on (`secret_missing` names `callgate secrets set <server>-<key>`). In a `streamable_http` entry, goose fills `$NAME` and `${NAME}` in `uri` and the headers from `envs`, and from `env_keys` with the values it keeps itself. `init` fills them from `envs` only. A filled field has the field's bound, 64 KiB, and the filled `uri` and header values of one goose file together have a client file's, 64 MiB: past it, `init` stops (`invalid_client_file`, naming the file and the bound). An `envs` value is filled in, so a header that holds one becomes a secret, like other header values. A header that names an `env_keys` entry becomes a secret to add (`auth` for `Authorization: Bearer ${KEY}`). The line that says to add it says what to store: the value given to goose, when the header, or the token after `Bearer `, is that name alone; otherwise the header's whole value, or the whole token, with the name filled in, as goose sends it. A `uri` that names one stops the import, and so does a `uri` that names an `envs` entry of four characters or more, which would be a secret anywhere else: `callgate.toml` is a project file, and a URL in it is not a secret. Write the value into the `uri` in goose's file, or send it in a header. A shorter value, such as a region, is filled in. A name that is neither is left as written, and `init` never reads it from its own environment. An `envs` or `env_keys` entry that neither the `uri` nor a header names is warned about by its key and not imported. The names goose never passes to a server (`PATH`, `LD_PRELOAD`, `NODE_OPTIONS` and the rest of goose's list) are dropped, with a warning, as goose drops them. goose's secrets file is never read. `init` refuses (`invalid_client_file`) a goose file it cannot edit by its lines. That means more than one YAML document, `extensions` or an entry in flow style (`{…}`; an empty `extensions: {}` holds no servers and is read), an entry whose key does not start its line or stands at another column than the other entries' keys, an entry with a line that holds more than a comment and is not indented deeper than its key, an anchor or a tag on or inside `extensions`, a key given twice, a key under `extensions` that is not text, an entry with a line that ends with a carriage return alone (which YAML reads as a line break), a file that holds U+0085, U+2028 or U+2029 anywhere (line breaks to goose's YAML 1.1 reader but not to `init`'s YAML 1.2 one; the message names the line), or nesting past 80 levels. It also refuses a file that holds a YAML alias anywhere: `init` does not edit a file that uses YAML aliases, and its servers can be moved into `callgate.toml` by hand. The message names the line of the first alias, and no alias is expanded.

Not read: VS Code's other profiles, Insiders and forks; servers left in VS Code's user `settings.json` (`mcp.servers`), which VS Code itself moved to `mcp.json`; `./.github/mcp.json`, which only GitHub Copilot CLI's page names, not VS Code's; Codex's profile files (`<name>.config.toml` beside `config.toml`, laid over it only by `codex --profile`) and its plugins' servers. When `settings.json`, `./.github/mcp.json` or a profile file holds servers, `init` warns, naming the file and the count, and goes on; one it cannot read is one warning. A Codex `[profiles.<name>]` table is ignored, since Codex no longer reads them. goose's other layers are not imported and not changed: its system file (`/etc/goose/config.yaml`, or `%PROGRAMDATA%\goose\config.yaml` on Windows) and the files of `GOOSE_ADDITIONAL_CONFIG_FILES`. goose merges their entries under its user file, entry by entry and field by field. So on every run that chooses goose, `init` warns once for each layer that holds extensions, with their count. The warning names each id in it that `init` takes out of the user file, and `callgate`: with the user file's entry gone, goose would still find that entry in the layer, and may run it outside callgate. A layer that cannot be read, or is past the bounds, is one warning. So is a layer that holds U+0085, U+2028 or U+2029, which goose's YAML 1.1 reader and `init`'s YAML 1.2 one split into lines differently, so `init` cannot count its entries as goose reads them: the warning names the character and its line.

- **Bounds.** Besides goose's above, a client file holds bounds `init` checks as it reads: a field is at most 64 KiB, also once its variables are expanded, and so is a value Codex's config reads from the environment (`invalid_server`, naming the server and the field or the variable); the text one file's variables expand to, every section of it, is at most 64 MiB (`invalid_client_file`, naming the file); and the values `init` keeps as secrets in one run, every file's, are at most 1 MiB (`invalid_client_file`, naming the file it was reading). No bound's message holds a value.
- **Secrets.** Each literal `env` value, and each header value, becomes a secret `<server>-<key>` in the `--secrets` store (`keychain`, the default; `env` or `file`, which `init` cannot write, so it lists what to add, says to run `init` again with the same flags, and stops). It is referenced as `secret:<name>`. `env` values shorter than 4 characters stay literal and are listed by name; a header value that short stops the import. Values are never printed. With `env` or `file`, `init` also lists the keys `serve` needs for the config it writes, which those stores cannot create, with how to create each, until the store holds a valid one, by the rule `serve` and `doctor` use (Q5 on #280): the journal MAC key, `callgate.journal-mac`, once the config refers to a secret; and, since it sends approval requests in code mode, the approval, resume and result keys, `callgate.approval-key`, `callgate.resume-key` and `callgate.result-key`. The keychain needs nothing: `serve` creates the keys there.
- **Rewiring.** Before a client file changes, it is copied to `<file>.callgate-<time>.bak`, readable only by the user, because it holds the original tokens. Only the imported entries change: they are taken out, and one `callgate` entry goes in where the first of them was (as `[mcp_servers.callgate]` in TOML, with `"type": "stdio"` in VS Code's `servers` files, and in goose's file as a `callgate` extension with `name`, `type: stdio`, `enabled: true`, `cmd` and `args`, at its entries' indentation). An entry is its key (JSON and YAML) or header (TOML) through the last line of its last value, with a Codex server's sub-tables wherever they stand; a comment inside an entry goes with it and is in the backup. Everything else keeps its bytes, comments, layout and trailing commas included, and the edited file is read again before it is written: its servers must be exactly what `init` means to leave, and everything else must read as it did. It is written by compare-and-swap: what the client writes elsewhere in the file meanwhile is kept, and a file whose servers change meanwhile is not rewired. The entry runs this `callgate` binary as `serve --stdio --config <file>`, where `<file>` is the new config's absolute path with symlinks resolved, so the client finds that config from whatever directory it starts callgate in. An entry an earlier `init` wrote without `--config` still counts as callgate's: `init` does not import it again, `--undo` restores it, and `doctor` counts the client as wired.
- **The config file**, `./callgate.toml` or `--config <FILE>`, must not exist yet: `init` never merges into a config. Directories above it that do not exist are created, readable only by the user (mode 700 on Unix), so `--config ~/.config/callgate/callgate.toml` (on macOS, `--config "$HOME/Library/Application Support/callgate/callgate.toml"`) works on a new machine. If `init` stops before the config is written, it removes the directories it created.
- **The first lock** (CON-004, ruling 1 on #224). After writing the config, `init` lists each imported server once, each within 10 seconds, and writes `callgate.lock` beside the config, pinning every tool as listed, so the tools set up are the tools offered (interface.md, "Pinning"). A server that cannot list its tools is named in a warning, and its tools stay quarantined until `callgate tools accept`. A tool whose definition holds a secret's value is not pinned, with a warning. A `callgate.lock` already there is kept, with a warning: `init` never replaces pins.
- **`--undo`** puts the original servers back from the backups and leaves the rest of each file as it is now, then deletes the backups. A file nothing else changed gets its backup back, byte for byte. Otherwise the entries go back in their order at the `callgate` entry's place, and text that stood between them, such as a comment, stays where `init` left it, after them. In goose's file, when the text that stood between the entries (comments, blank lines, extensions `init` left) still stands right after the `callgate` entry as `init` left it, the entries and that text go back as they stood in the backup, so a file changed only outside them gets them back byte for byte. When that text was changed or moved since `init`, the entries go back next to each other at the `callgate` entry's place, without the blank lines that stood between them, and the text stays after them; if YAML would then read a value differently (a block scalar, `|` or `>`, takes in the lines after it), `--undo` leaves goose's file as it is, says so with `invalid_client_file` and names the backup. If the servers in a file changed since `init`, it changes nothing and names the backup. In goose's file, the servers are the entries `init` took out and its own: others may change. goose writes its whole file again when it saves a setting, so after that, `--undo` may refuse, and the backup is the way back. `--undo` restores every file or none, so when it refuses, the other clients' files are not restored either, and the message names them; once the servers in the named file are put back by hand from its backup and the `callgate` entry is taken out, `--undo` restores the others. In goose's file the entries are compared as written, so they must be written as the backup writes them, in its order. `callgate.toml` stays.
- **Nothing changes unless the whole import can be done.** Before anything is written (a secret, the config, the lock, a backup or a client file), `init` loads the config it would write, works out and checks the edit of every client file, checks that no config is at its path, and, with `--secrets env` or `file`, checks that the store holds every secret (with any store, every VS Code input's secret). If a check fails, it stops, and nothing has changed.
- **`--dry-run`** prints the servers, secrets and files, and the directory it would create, and changes nothing. It makes every check `init` makes before its first write and stops with the same code and message. What only a write can find, it cannot: a disk that is full, a keychain that refuses, a file another program changed in between.
- **`--client <CLIENT>`** (`claude-code`, `cursor`, `claude-desktop`, `codex`, `vscode` or `goose`) imports from that client only, and from every file it reads, shared ones included; by default, from every client that has a config.
- **`--config <FILE>`** is where the new config is written, `./callgate.toml` by default. The client entry names it by its absolute path ("Rewiring" above), so it can be anywhere. To import servers every project uses, `--config ~/.config/callgate/callgate.toml` on Linux, or `--config "$HOME/Library/Application Support/callgate/callgate.toml"` on macOS (the user config directory elsewhere), also lets `check`, `doctor` and `tools` find it from any directory without `--config`.
- `--undo` takes none of `--dry-run`, `--client`, `--secrets` and `--config`; with one, it is a usage error.

With `--json`:

```json
{"dry_run": false, "config": "/work/callgate.toml",
 "servers": [{"name": "notes", "original": "notes", "client": "claude-code", "clients": ["claude-code"], "scope": "user scope", "file": "/home/u/.claude.json", "transport": "stdio", "secrets": [{"setting": "TOKEN", "secret": "notes-token"}], "literal": []}],
 "secrets": {"store": "keychain", "names": ["notes-token"], "stored": true},
 "files": [{"file": "/home/u/.claude.json", "clients": ["claude-code"], "backup": "/home/u/.claude.json.callgate-20261102T054132Z.bak"}]}
{"undo": true, "restored": [{"file": "/home/u/.claude.json", "backup": "/home/u/.claude.json.callgate-20261102T054132Z.bak"}]}
```

- With `--dry-run`, each `files` entry has `"backup": null`.
- `client` is the first program that reads the server's file, in the order of the table above; `clients` lists every program that reads it (`claude-code` and `vscode` for `./.mcp.json`; `vscode` and `copilot-cli` for the Copilot file), and so does each `files` entry.
- A secret from a VS Code input has `"input": "<id>"` beside its `secret`, one from goose's `env_keys` has `"env_keys": ["<key>", …]`, and `secrets` has `"inputs"`, the names the store must already hold.
- `skipped` appears when a server was neither imported nor removed, such as a disabled Codex or goose server.
- `warnings` (a list of strings) appears when there are warnings, such as a legacy-SSE server. Warnings are also printed on stderr.
- On failure the document has `"error": {"code", "message"}` next to whatever was known by then (`dry_run`, and for `--undo`, `undo`). The codes:

| Code | Meaning |
|---|---|
| `nothing_to_import` | No server outside callgate was found that can be imported; the message lists the files looked at and names no client. Skipped servers, such as disabled Codex servers, are listed first, with their reasons, and the message names them |
| `config_exists` | The config `init` would write exists; it never merges into one |
| `secret_missing` | With `--secrets env` or `file`: a secret is not in the store yet; with any store: a VS Code input's or a goose `env_keys` entry's secret is not there yet. The message lists what to add |
| `invalid_server` | A client's server entry cannot be imported as it is: neither `command` nor `url`, a header or bearer token shorter than 4 characters, a header callgate.toml cannot hold, an unset variable, a variable `init` cannot expand, a field callgate cannot keep, a value that is not a string, a value the config does not accept (such as a URL without `http://` or `https://`) |
| `invalid_client_file` | A client file, or its backup, is not JSON, JSONC, TOML or YAML (or UTF-8) callgate can use, has a key serde_json keeps for itself (`$serde_json::private::…`), holds servers that are not an object (a servers key that is `null` holds none), writes Codex servers in a shape other than tables, writes goose's in a shape `init` cannot edit by its lines ("goose" above), holds a YAML alias anywhere, or holds more than 1,000 servers; also a file `init` could not change without changing something else in it, a file that starts with a byte order mark, and a Codex or goose file `init` would change that holds a disabled server named `callgate`, or callgate's own entry disabled under any name (remove it or turn it on), or, in goose's file, an entry `init` leaves as it is under the id `callgate`, or filled text past 64 MiB over the file's `uri` and header values |
| `file_changed` | A client file could not be backed up, changed or restored (it kept changing, or disappeared); with `--undo`, also a missing backup |
| `servers_changed` | The servers in a client file changed since `init` read them: during the import, or, for `--undo`, since `init` |
| `nothing_to_undo` | `--undo` found no record of an `init` that changed a client file |
| `config_invalid` | The config `init` would write does not load and no one server is the cause; the message gives its first problem |
| `io_error` | As in "Shared conventions" |
| The secret store's codes | As `callgate secrets` documents them, when the keychain or the `file` store fails |

Exit status: `0` imported (or nothing changed with `--dry-run`, or restored with `--undo`); `1` nothing to import, the config exists, a secret is missing from the `env` or `file` store, a file could not be changed, or `--undo` found the servers changed; `2` usage error.

## `callgate serve [--stdio | --http <ADDR>] [--config <FILE>] [--log-level <LEVEL>] [--json]`

Runs the MCP front end (EXP-001, [interface.md](../architecture/interface.md#mcp-surface)). The config is found in the discovery order above, and `serve` refuses to start if `callgate check` would refuse it.

- `--stdio` (the default) serves one client on stdin and stdout until the client closes stdin, or until SIGINT or SIGTERM.
- `--http <ADDR>` serves Streamable HTTP at `/mcp` on a loopback address and port, `127.0.0.1:<port>` or `[::1]:<port>` (port 0 picks a free one) until SIGINT or SIGTERM. The first stdout line is `listening <url>`. Any other address is a usage error.
- **Output.** Stdout carries only the protocol (`--stdio`) or the `listening` line (`--http`). Everything else goes to stderr.
- **Logs** (#103) go to stderr and are redacted with every secret value `serve` has loaded, the same set as the answers and the journal. Each message and field is redacted before it is escaped or serialized, so no escape can hide a secret, and each line is redacted again before it is written (#187). The escape is the rule for untrusted text in "Shared conventions", for a value within one line: on a text line a character that does not draw as itself is written as `\n`, `\r`, `\t` or else `\u{…}` (#772), and on a JSON line as JSON's own escape.
  - `--log-level <error|warn|info|debug|trace>` sets the level; the default is `info`, and `--quiet` means `error`. `CALLGATE_LOG` overrides both with `EnvFilter` directives, for example `CALLGATE_LOG=error,callgate=debug`.
  - Other crates log at most `warn`, whatever the level, because their more verbose lines can carry message bodies.
  - `--json` writes one JSON object per line: `ts` (RFC 3339, UTC), `level`, `target`, `message`, and the event's fields. Otherwise lines are text, colored per `--color`; JSON lines never are.
  - On a JSON line, every value is redacted by the rule for all the JSON callgate shows ([data.md](../architecture/data.md)): a number that holds a secret is the string `[REDACTED:<name>]`, and any other number stays a number. In a list or an object that a field prints, this is so for a number that holds the secret by its value alone (a secret with leading zeros, for example); when the secret stands in one of its numbers as it is written, the whole list or object is one string with the marker in it (#774).
  - A secret that no one message or field holds, but the line as written does, is replaced by the same marker where it stood. A JSON line may then not parse: keeping the secret out comes before keeping the line's shape (#774).
  - A panic is a log line too (#43): its message is redacted of every secret the command holds, in every encoding, then escaped as "Shared conventions" says, on one line, and its location is shown as it is. With `--json` it is one JSON line like the others, `level` `error`, with `location`, `thread`, and `backtrace` when `RUST_BACKTRACE` is set; otherwise it is the usual `thread '…' panicked at …` text.
  - At `info`: the start (config, servers, surface), each server's start and stop, and one line per call with `run_id`, `tool`, `verdict`, `rule_ids`, `duration_ms` and `outcome`. The start's line also has `prompt`, the [prompt variant](prompts.md) (DX-004). At `debug`: each call's `argument_bytes` and `result_bytes`, and each line a stdio server writes on its stderr, redacted, cut at 4 KiB, with `server` set. At most 100 such lines a second per server are logged; the count of the rest (`dropped_lines`) is logged once a second.
  - **Reloads** (GAT-009; gate.md, "Reload"). `serve` reads its policy again when the config file or an included file changes. At `info`, `policy reloaded`, with `generation`, `old_policy_hash` and `policy_hash` in full. At `warn`, a change to a section that does not reload, naming the sections, once per change of what they say; and, when a reload puts in force a policy that asks for approval and `[approvals] channels` named no channel at the start, that every ask is refused with `approval_unavailable`. At `error`, a read `check` refuses (with its file and line), once per change; a file that cannot be read, or a panic in a pass, once per change and again only when a later try says something else, while the change is tried again after 1 s, doubling to 60 s; or a policy that cannot keep the budgets `serve` started with. The policy in force stays in force. A panic outside a pass is logged at `error`, and the next poll runs. At the stop, a poll thread that ended with a panic, or did not end within 5 s, is logged at `error`.
  - No level logs argument values, results or tool descriptions (data.md, "Telemetry").
  - A line that cannot be written (stderr closed) is dropped, and `serve` keeps serving.
- **Secrets.** Before it answers anything, `serve` resolves every `secret:` reference of every server from the secret store, so each is redacted from the first answer on. If one cannot be resolved, `serve` exits `1` and the message names the server and the secret.
- **`env`-backend secrets** (every unix). If any `CALLGATE_SECRET_*` variable is set, `serve` first re-execs itself once without them (every variable whose name starts with the prefix, also one whose name or value is not UTF-8, which the backend cannot read and which is dropped), handing their values to the new image over an inherited pipe (named by `CALLGATE_SERVE_SECRETS_FD`, which holds no secret) that it closes after reading, so another process of the user, a downstream server included, cannot read them from its exec-time environment (`/proc/<pid>/environ` on Linux, `KERN_PROCARGS2` on macOS; #111, #312; threat model). On Linux it then reads `/proc/self/environ` and refuses to start if a `CALLGATE_SECRET_*` is left. If the re-exec fails, `serve` exits `1`. The values together may take at most 16 KiB; keep more in the `keychain` or `file` backend. `doctor` and `tools`, which start servers too, do the same.
- **What a stdio server's process gets** (decision on #114):
  - these eight variables of `serve`'s environment, when they are set: `HOME`, `LANG`, `LOGNAME`, `PATH`, `SHELL`, `TERM`, `TMPDIR` and `USER`. They are the MCP SDKs' defaults, which servers started with `npx` or `uvx` rely on, plus `LANG` and `TMPDIR`. On Windows the base is the SDKs' list: `APPDATA`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`, `PROCESSOR_ARCHITECTURE`, `PROGRAMFILES`, `SYSTEMDRIVE`, `SYSTEMROOT`, `TEMP`, `USERNAME` and `USERPROFILE`;
  - the variables its `env_inherit` names, when they are set, for example `env_inherit = ["HTTPS_PROXY", "NO_PROXY"]`. These are names only, never values. `check` refuses a name that is not `[A-Z_][A-Z0-9_]*`, refuses any `CALLGATE_*` name, and refuses `env_inherit` on an HTTP server;
  - its `env` table, with `secret:` references resolved. These win over the variables above.

  Nothing else, so no server sees another's secrets or callgate's own. Script workers get an empty environment.
- **CA roots** (#475). callgate checks the certificate of an `https://` host against the system's CA roots, or against those `SSL_CERT_FILE` (a PEM file) or `SSL_CERT_DIR` (directories of them) names. A machine with none, such as a minimal container, still runs stdio servers and reaches `http://` ones. What is configured with an `https://` URL fails as an unreachable host does: a server is left out of the listing with a warning, an approval request is not delivered to the callback, and spans are not sent. `serve` also warns of the callback and of the collector when it starts. Each says, as `doctor` does:

  ```text
  no CA roots were found, so no `https://` host's certificate can be checked: `SSL_CERT_FILE` is not set, `SSL_CERT_DIR` is not set. Install the system's CA certificates, or set `SSL_CERT_FILE` to a PEM file of them
  ```

  A variable that is set and gives no certificate is the same, and the message says that it is set. A bundle with PEM certificates in it, none of which can be read as one, is not this case: the HTTP client's own error is given (`builder error`). Roots added later are read at a server's next connection, and by the callback and the collector's exporter at `serve`'s next start; a changed variable always needs a new start. No option turns certificate checking off.
- **Proxies.** callgate's client for an `http://` or `https://` server uses the proxy that `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` name in `serve`'s environment. The approval callback and the telemetry exporter use none. An `https://` proxy needs CA roots as well: with none, a server behind it fails with an ordinary connection error, and a CA bundle fixes it.
- **Tool schemas** are compiled and checked in `callgate-schema-worker` (#347, ADR-019), found next to the `callgate` executable, or at the path in `CALLGATE_SCHEMA_WORKER`. Every mode needs it: `serve` does not start without one, naming it and the fix (`cargo install callgate-schema` at `serve`'s version, for a crates.io install), and `doctor`'s `sandbox` check starts one.
- **Scripts** (`execute_code` in code mode) run in `callgate-worker`, found next to the `callgate` executable (every package installs the workers and `callgate-typecheck` with it), or at the path in `CALLGATE_WORKER`. The workers start with `serve`, in the background, one per CPU, so the first script finds them ready. If they cannot start, the reason is logged once at `warn`, `execute_code` answers `executor_unavailable`, and a start is tried again at most once per backoff (1 s, doubling to 60 s).
- **Type check** (EXE-005). Before a worker runs a script, `callgate-typecheck` checks its calls to tools against the tools' stubs, and refuses a script with a mistake at a call site (`type_error`) before any call. It is found next to the `callgate` executable, beside `callgate-worker`, or at the path in `CALLGATE_TYPECHECK`. When it cannot check a script (the script is past its bounds, the check takes over 10 s, or the checker crashes or cannot start), the script runs unchecked and its run's `type_check` says why (runtime.md, "Type checking (EXE-005)").
- **Stopping.** At shutdown each stdio server's input is closed. A server that has not exited 2 s later gets SIGTERM, and SIGKILL 2 s after that. Each one runs in a process group of its own (#138), and the signals go to the whole group, so its children (a wrapper's `npx` or `uvx`) end with it. A terminal's Ctrl-C reaches `serve` only, which then stops the servers this way. SIGINT and SIGTERM are `serve`'s normal shutdown: with `--stdio`, calls already in flight get their answers if they finish within 2 s (when the client closes stdin instead, they get up to 5 s); then it stops the servers, flushes the journal and exits `0` once every server's group has ended. A call that does not finish in time is not answered, and the journal records it as failed (`server_unavailable`). What a server wrote on its stderr before it ended is logged before `serve` exits (at most 2 s more for a process that left the server's group and keeps the pipe open). On Windows only the server's own process is ended; ending its children (a job object) is left to the Phase 3 platform work. A `serve` that is killed (SIGKILL) cannot stop its servers or its workers (#578). Each sees its input close: a server, worker, schema worker or type checker that is idle exits then; one in the middle of its work runs on until that work ends, or until a CPU limit set for it ends it. Two exits do not wait for this stop (#385): a panic on `serve`'s main thread (exit `101`), and a task `serve` keeps for its whole life that ends early (exit `1`, within 2 s of the line that names it). Each first starts no server and no worker any more, then sends SIGKILL to every server's process group, so a server and its children end with `serve`, whether or not they exit when their input closes. It sends the same to each worker, schema worker and type checker `serve` started, so one in the middle of a script or a check ends too.
- **Exit status:** `0` when the client closed stdin, or on SIGINT or SIGTERM once the servers have stopped; `1` when the config is not valid, its async runtime cannot start (the OS refuses a thread: one line says `cannot start the async runtime` with the OS's reason), the journal's store has a newer format than this callgate reads (`store_newer`, said on stderr before `initialize` is answered), or the server could not start or failed, or a task `serve` keeps for its whole life ended early (one line names it: `… stopped: the task panicked` or `… stopped: it ended early`); `2` for a usage error; `101` after a panic on its main thread.

## `callgate doctor [--config <FILE>] [--timeout <DURATION>] [--json]`

Checks what `serve` needs, before it runs (DX-005). Each check is `ok`, `warn` or `fail`, with a fix for anything that is not `ok`; the checks that need a config are `skip` when it is missing or not valid (decision on #133). Exit `0` when no check fails (warnings allowed), `1` when one does, `2` for a usage error, `130` on Ctrl-C and `143` on SIGTERM (below). Secret values are never printed.

| Check | What it does |
|---|---|
| `config` | Finds the config in the discovery order above and validates it as `callgate check` does. `fail` names the files looked in, or quotes the first problems. The message names the [prompt variant](prompts.md) and says when it is not measured (DX-004); `details.prompt` has its `name` and `measured`, and is `null` in `passthrough` mode. An `https://` approval callback or telemetry collector on a machine with no CA roots is `warn`, with the message `serve` gives, and `details.no_ca_roots` names them (#475). A `callgate.lock` beside it that does not parse is `fail` too, naming the place, since `serve` would not start (CON-004), and so is a journal's store of a newer format than this callgate reads (`store_newer`, #531), of which nothing else is then said. When the journal holds runs suspended for approval that the config gives no way to continue, the check is `warn` (a failure stays one), with the fix of configuring a channel to resume them, and `callgate runs list --status waiting` to list them; `details.suspended_runs` is N (Q4 on #280). With no `[approvals] channels`, every stored run is counted: "N suspended runs, and no approval channel configured". In passthrough with a channel, only script runs are, since a one-call run continues when the same call is made again (#390): "N suspended script runs, and `[expose] mode` is passthrough, which offers no `resume_run`". When the journal's store exists, the message also gives its WAL (#378): the size of `-wal` (beside the file `journal.db` resolves to), and the store's totals of WAL restart writes and of WAL restarts (each restart counted once seen, so that total can be behind, never ahead; a reader that keeps the WAL from restarting shows as the restart writes running ahead of the restarts), closes at 16 MiB tried and those that fell short, bound checkpoints and reader warnings (data.md, "WAL checkpoints"). `details.wal` has `file_bytes`, `bound_bytes`, `close_at_bytes`, `totals_read`, `restart_writes`, `restarts`, `closes`, `short_closes`, `bound_checkpoints`, `reader_warnings`, `last_bound_ms` and `last_reader_ms` (Unix milliseconds, or `null`). When `wal_restart`'s row cannot be read, the message says so with the reason, `totals_read` is `false`, `totals_error` has the reason and the totals are `null`; a store from before the row has totals of 0. When the size of `-wal` cannot be read (anything but its absence, which is 0), the message says so with the reason, `file_bytes` is `null` and `file_error` has the reason, and the check is `warn`: whether the WAL is past its bound cannot be told. The check is `warn` (a failure stays one) when `-wal` is past its bound of 64 MiB now, from its size alone, or when readers kept the WAL's checkpoints from copying it past its bound, or the writers checkpointed it there, less than 24 hours ago or at a time after the host's clock (the message says the event is dated in the future, with its time). The fix names the cause: a reader that holds the journal open (`callgate runs` left running, or another SQLite client), or `serve`'s checkpoint task stopped or behind. A close at 16 MiB never warns. |
| `sandbox` | Linux: reads Landlock's ABI, seccomp, user namespaces and cgroup v2's controllers. Every platform: runs the sandbox probes (#27; each forbidden operation must be refused), among them one for each family of sockets (#620: `connect`, `unix`, `dns` and `raw`, and on Linux `af_alg`, `packet`, `netlink` and `vsock`). A family whose own call fails without the sandbox too, with `EAFNOSUPPORT`, `EPROTONOSUPPORT`, `EPERM` or `EACCES`, is tried by its stand-in, a call that the sandbox refuses by the same rule (on Linux a Unix socket, on macOS a datagram to the loopback address): `details.stand_in` maps each such family to that errno, `{}` when there is none, and the message names them. Linux refuses a worker every `socket` call; on macOS a worker can make a Unix or UDP socket and can use it for nothing, so there the probes connect, send and bind. So a family refused by a container's filter or a security module is shown by its stand-in, and the check passes. With any other errno the family was not tested: the check is `fail`, and says so. A check that a probe fails still has `probes_refused` and `stand_in`, up to that probe. Then starts a real worker and runs a trivial script under the config's limits, reporting the start-up and run time; the schema worker checks a trivial schema; and the type checker (`callgate-typecheck`, EXE-005) is started as `serve` starts it and checks a trivial script, its path and time in `details.type_checker` and `details.type_check_ms`. `fail` when the kernel has no Landlock, a probe gets through, or the worker does not start or run. `warn` on macOS, where a script that escapes the interpreter, or a server's schema that takes over the schema worker, can read other processes' arguments and environment (`KERN_PROCARGS2`; the fix recommends the keychain backend, and says that a stdio server's `env` secrets are in its environment whatever the backend), and for a Landlock ABI under 6. `warn` on a macOS before 15.4 (a kernel release below Darwin 24.4), where no worker has an address-space limit (#584): the message says that this macOS does not bound what a worker holds outside its memory limit, that macOS 15.4 or later does, and why (before it, an exec under an address-space limit can panic the kernel, so callgate sets none); the fix is to update to macOS 15.4 or later. `warn` too for an x86_64 build on any macOS, where no worker has one either: the message says which build this is, that an arm64 build bounds it on macOS 15.4 or later, and why this one does not (under Rosetta 2 the kernel refuses the limit an x86_64 worker sets, and none has run on an Intel Mac); the fix is the darwin-arm64 build on Apple silicon, and no build bounds it on an Intel Mac yet (#623). Only one of the two is given, the build's when both apply. `details.kernel_release` is the release, `details.architecture` the build's, `details.address_space` is `"unbounded"` and `details.reason` is `"release"` or `"architecture"`. `warn` when the type checker does not start (scripts then run unchecked, and the gate still checks every call; the fix names `CALLGATE_TYPECHECK`), and when the journal's newest record of a script refused a check while `serve`'s checks were paused (`type_check` cause `unavailable`) has no checked script after it. It says only what that record supports: while its `until_ms` is ahead of the clock, "checks are paused until T after N failures (reason)"; once it has passed, "checks were paused until T; no script has been checked since". The run is in `details.type_check_backoff_run`, and the pause in `details.type_check_pause` (A-7 of the delta read of #251). Windows: `fail`, as `execute_code` needs EXE-014. |
| `servers` | Starts every server at once and lists its tools, each within `--timeout`: the negotiated protocol revision, the tool count and the round trip. Each tool is checked against `callgate.lock` as `serve` checks it (CON-004): when every server answers and a tool is quarantined, the check is `warn`, naming each quarantined tool and what changed, and each server's report lists them under `quarantined` (`[{"tool", "changed"}]`). Doctor records nothing: `callgate tools list` records the changes for `tools diff`. A server that `[servers]` excludes (CON-006) is not started: it is reported with `status: "excluded"` and its `reason` (which entry matched, or that no allow entry did), and makes the check `warn`. Quarantined tools and excluded servers are named together in one message, each with its fix. Any server that does not answer is `fail`, with its error, and the message still names the quarantined tools and the excluded servers. A server whose listing is over a listing limit in `[limits]` is `fail` with `listing_too_large`, its error naming the limit (#162). A server whose listing says `ttlMs: 0`, or on 2026-07-28 says none, and that has no `listing_ttl_min`, gets a note after its round trip: `serve` lists it again on every request, and `listing_ttl_min` keeps its listing (CON-005, #490). The note does not change the status. In `--json`, the entry of every server that was listed has it as `listed_on_every_request`, `true` or `false`. A server that declares `resources`, `prompts` or `completions`, which callgate does not pass on (interface.md, "Methods `serve` answers"; #381), is named in the message once, with what it declares: "`<name>` declares resources and prompts, which callgate does not pass on". At most five servers are named, then how many more declare them. This changes no status and has no fix: not passing them on is the design. In `--json`, the entry of every server that answered has `not_passed_on`: the declared ones among `"resources"`, `"prompts"` and `"completions"`, in that order, or `[]`. |
| `secrets` | Every `secret:` reference of a server is in the configured backend. Each is read once, before any server starts, and all within `--timeout` (#133); the servers check starts the servers with the values read. A missing one is `fail`, named with the backend's code; a backend that does not answer in time is `fail` with `backend_unavailable`. Wherever `serve` needs the journal MAC key, `callgate.journal-mac` (once a server refers to a secret, or `[journal] redact` is set; data.md, "Journal"), it is read too, within the same `--timeout`. Missing from `env` or `file`, which cannot create it, or not 32 bytes of base64, it is `fail`, with how to create it for that backend as the fix. Missing from the keychain is `ok`: `serve` creates it at its first start. Wherever `serve` needs the approval key, `callgate.approval-key` (`[approvals] channels` names a channel, in every mode: Q4 on #280, and passthrough since #390), it is checked by the same rules: a ring that does not parse, or whose signing key has expired, is `fail`, naming the line, never the value. The resume key, `callgate.resume-key`, is checked wherever the approval key is, by the same rules. Wherever `serve` needs the result key, `callgate.result-key` (results are recorded, or suspended runs are kept; config.md, `[journal]`), it is checked as the journal MAC key is. On unix, `details.environment` says whether `env`-backend secrets were kept out of callgate's exec-time environment: `scrubbed`, with how many in `details.environment_variables`, when `CALLGATE_SECRET_*` variables were set and `doctor` re-execed without them, as `serve` does (on Linux, checked in `/proc/self/environ`), which the message also says; or `none_set`. |
| `policy` | The rules compiled, the presets' rules among them, and every preset is one callgate has (the config check fails otherwise). An operator's `allow` rule on every tool (`*`, `*.*`, or no `tools`) without `when` is `warn`, naming the rule. A preset's rules are not linted: `no-trifecta/base` allows every tool by design, with the preset's asks beside it. A `[[label]]` entry without `when` whose pattern has a `*` and whose labels have no sink is `warn` when it matches, among the tools the servers check listed (as `serve` lists them), at least one its server does not mark `readOnlyHint: true`, whatever `trust_annotations` says: it makes those tools reads for every preset (#346). The warning names the entry, how many tools it labels (those with no more specific entry of their own), and at most five of the unmarked ones, sorted, with the count of the rest. `details.wildcard_reads` has one object per entry: `pattern` (as written), `count` (the tools it labels), `unmarked` (how many of them are not marked read-only) and `tools` (the first five of those). |
| `client_wiring` | Reads Claude Code's and Cursor's MCP configs as `callgate init` does. A client's `callgate` entry, with or without `--config`, counts as wired. One whose `--config` names a file that does not exist, cannot be read or does not load is `fail`, naming the file and why, since that client's `serve` would not start (#189). One whose `--config` is a relative path (`~/` included, since a client does not expand it) is `warn` and not judged: the client resolves it from the directory it starts `serve` in, which `doctor` cannot know (#194). One without `--config` finds its config by discovery, as `serve` does. A server they still run themselves is `warn`, with the `callgate init --client <CLIENT>` that wires them; a client with no config is `ok`. |

`--timeout` is a duration from `1s` to `60s` (`10s` by default), whole seconds or minutes, for each server's start and its listing.

Without `--json`, one line per check, `<status> <name> <message>`, then `fix: <fix>` under any check that has one. With `--quiet`, only the `warn` and `fail` lines, on stderr. With `--json`:

```json
{"checks": [
  {"name": "config", "status": "ok", "message": "./callgate.toml: 2 servers, 1 rule, prompt `default`", "details": {"file": "./callgate.toml", "servers": 2, "rules": 1, "warnings": [], "prompt": {"name": "default", "measured": true}}},
  {"name": "sandbox", "status": "ok", "message": "a worker started in 4 ms and ran a script in 1 ms; refused by stand-in, because they do not open here without the sandbox either: `packet` (errno 1), `raw` (errno 1)", "details": {"landlock_abi": 6, "seccomp": true, "user_namespaces": true, "cgroup_v2_controllers": ["cpu", "memory", "pids"], "probes_refused": ["read_ssh", "write_outside", "fork", "ptrace", "exec", "inherited_fd", "connect", "unix", "dns", "raw", "af_alg", "packet", "netlink", "vsock", "parent_env"], "stand_in": {"packet": 1, "raw": 1}, "worker": "/usr/local/bin/callgate-worker", "startup_ms": 4, "run_ms": 1}},
  {"name": "servers", "status": "fail", "message": "1 of 2 servers did not answer: gone: …; `svc` declares resources, which callgate does not pass on", "fix": "…", "details": {"servers": [{"name": "svc", "status": "ok", "revision": "2026-07-28", "tools": 1, "round_trip_ms": 3, "not_passed_on": ["resources"]}, {"name": "gone", "status": "fail", "error": "…"}], "timeout_ms": 10000}},
  {"name": "secrets", "status": "ok", "message": "1 secret found in the `env` backend: svc-token", "details": {"backend": "env", "secrets": [{"name": "svc-token", "status": "ok"}]}},
  {"name": "policy", "status": "ok", "message": "1 rule compiled, none that allows everything", "details": {"rules": 1, "presets": [], "broad_allows": []}},
  {"name": "client_wiring", "status": "warn", "message": "Claude Code is not wired to callgate: it runs notes in ~/.claude.json itself; …", "fix": "run `callgate init --client claude-code` to import them and point Claude Code at callgate", "details": {"clients": [{"client": "Claude Code", "wired": [], "not_wired": ["notes in ~/.claude.json"], "unreadable": []}]}}
]}
```

- The checks always come in this order, all six, `skip` included.
- A check has `name`, `status`, `message` and `details` (an object, perhaps empty), and `fix` only when it is `warn` or `fail`. No other field appears.
- `details` is for people and tools to read; its fields may grow.
- Every message, fix and detail is escaped as "Shared conventions" says: what a server says, what a client's config names and what a config quotes are untrusted text. A message and a fix are each shown on one line, so a newline in them shows as `\n`. What a server says is also redacted of every secret doctor resolved, as `serve` redacts it, before it is cut to 500 characters, so a cut never leaves part of a secret.
- When a check fails, the document also has `"error": {"code": "checks_failed", "message": "2 checks failed: sandbox, servers"}` (DX-001, #108). A run with only warnings has none.

**Ctrl-C and SIGTERM** (#138). Every server doctor starts runs in a process group of its own, so a terminal's Ctrl-C reaches doctor only. Doctor then stops its checks, ends every server's process group (SIGTERM, then SIGKILL after 2 s) and exits `130` (`143` on SIGTERM), with the shared `interrupted` error: on stderr, or as the `--json` document. When doctor finishes or a server's start times out, the server is stopped the same way, so nothing it started (a wrapper's `npx` or `uvx` children) is left running.

| Code | Exit | Meaning |
|---|---|---|
| `checks_failed` | 1 | At least one check is `fail`; the message names them, and `checks` has each one |

## `callgate runs`

Lists, shows and counts the runs in the journal (JRN-002, APP-009). The journal is `--store sqlite:<path>` (a relative path is relative to the current directory, and a leading `~/` is the home directory), else the discovered config's `[journal] store`, else `callgate/callgate-journal.db` in the user data directory, the journal a config without `[journal] store` uses. When only a default journal from before its rename (`callgate/journal.db`) exists, `runs` reads it there and prints a note that `serve` will move it; `runs` never moves it (data.md, "Storage"). It is opened read-only: `runs` never creates a journal, never writes to one and never checkpoints it, and works while `serve` writes it. A journal is in WAL mode, which SQLite reads through two files next to it, `<journal>-wal` and `<journal>-shm`: if they are not there, the read creates them, and leaves them, empty of entries; the journal's own content is unchanged. So reading a journal needs write access to its directory: without it, `runs` fails with `io_error` and says so. (SQLite's `immutable` mode would need none, but could read a journal half-written while `serve` writes it.) Everything in it is redacted already (CRD-003), so `runs` resolves no secret and starts no server.

Each run is a script (`mode: code`) or one call (`direct`, through `call_tool`; `passthrough`). Its status is:
- `ok`: it finished;
- `error`: it failed, or its only call was refused before the gate (`rejected`);
- `denied`: the gate denied it, or a person denied the request a stored run waits for (derived from the request in the same file until `serve` ends the run; Q6 on #280);
- `waiting`: it waits for an approval (Phase 2), or a stored run that no claim holds waits for a resume: never claimed, or given back by its claimer (its row taken with a lease of 0), whatever state its claimer journaled; `runs show` gives its state as `suspended` (ruling 1 of the architect's read of #396);
- `running`: it has not ended, and its wall-time limit and 60 s have not yet passed since it started; for a stored run, a claim holds its row and the claim's lease has not passed; `duration_ms` is `null`;
- `abandoned`: it has not ended, though its wall-time limit and 60 s have passed. callgate stopped (a crash, a kill) before it could record the end. This is derived when the journal is read and never written (decision on #131); `duration_ms` is `null`.
- `expired`: a stored run whose approval request expired with nobody answering, or was approved but not resumed before the approval expired (an approval is used only when the run resumes; F3 of the re-check of #285); for a run waiting on several requests, once none is open and no approval can still be used. Until `serve` ends the run (as it starts, or at a `resume_run` of it), this is derived from the request in the same file, judged on the command's clock; `runs` itself stays read-only (Q6 on #280);
- `closed`: a stored run whose end has begun and is not stored yet (#462): one of its approval requests is missing from the store, another was closed for it, and the `serve` that was ending it stopped. The next `serve` start, sweep or `resume_run` ends it. Derived as `expired` is;
- `interrupted`: a run that waited for an approval and went on (its answer came, or a `resume_run` resumed it), with no end, though the lease of the claim that holds its row has passed (its time plus the row's `wall_ms` plus 30 s: for a script, 60 s plus its wall-time limit; data.md, "Suspended runs"), or its claimer is proved gone by its lock file beside the journal (#589). `runs` tries each such lock and lets it go at once, and writes and creates nothing. callgate stopped mid-way; `resume_run` continues it (APP-006; A2 of the review of #280). Read from the run's row, as `doctor` counts it, and never written; a run whose row is gone is read from the journal: its wall-time limit and 30 s since it went on. `duration_ms` is `null`.

On Unix, `runs` refuses a journal whose files are not private, as every command that opens the store does (#299; data.md, "Storage"): `journal.db`, `-wal`, `-shm` or `-journal` wider than 600, naming the file and `chmod 600 <file>`, and callgate's own journal directory when group or world can reach it, naming it and `chmod 700 <dir>`. It never tightens a mode itself. With no config, as with `runs --store sqlite:<path>` run from a directory without one, the directory check covers only callgate's default directories (`callgate/` in the user data directory and the user config directory). The file checks still cover the store and its side files wherever they are, so `runs` never reads a wide file.

A journal store that only `callgate tools` has opened holds the pending tools (CON-004), and no journal until `serve` first opens it. `runs` lists no runs there, and `runs show` finds none (#295). A store with any of the journal's own tables (`budget_counters`, `approvals`, `results` and the rest) but no `journal_entries` is damaged, and `runs` fails on it.

A run's wall-time limit is what its start recorded: a script's `wall_ms` (`[execute.limits]`), or a direct or passthrough call's server timeout. A run that recorded none, or a call refused before reaching a server, counts 30 s.

### `callgate runs list [--since <WHEN>] [--status <STATUS>] [--limit <N>] [--store <URL>] [--config <FILE>] [--json]`

Lists runs, newest first. `--since` takes a duration back from now (`500ms`, `90s`, `30m`, `1h`, `2d`) or an RFC 3339 time with an offset (`2026-11-02T23:40:00Z`). `--status` is one of the statuses above. Each status is judged at the time `runs` runs. `--limit` is 1 to 10,000, 20 by default. `runs list` shows what the store holds without checking any run's chain; `runs show` checks the run it shows (#425).

Without `--json`, a header and one line per run: the id's shortest prefix of at least 16 characters (its time, and the start of its random part) that no other run in the journal has, as long for every run listed, the start time (UTC), the client, the mode, the status, the calls and the duration. Control characters in a client's name are escaped.

```json
{"runs": [{"id": "run_01M6F82WVH4357MM8TFSW2CWXV", "started_at": "2026-11-02T23:40:01.123Z", "client": "claude-code", "conversation_id": "conv_7Q3M0V9K2T8H5X1D4B6N2P0RJA", "mode": "code", "status": "ok", "calls": 2, "denials": 0, "duration_ms": 41}]}
```

- `id` is the whole id; `started_at` is RFC 3339 in UTC, to the millisecond.
- `client` is the name the MCP client gave (`clientInfo.name`), or `null`.
- `calls` counts every call, refused ones included; `denials` the calls the gate did not allow. A script refused before it ran made no call, so it adds to neither. One refused for a certain deny still counts once toward its conversation's `[limits] denials_per_conversation`; one refused for a protected path does not. `runs show` lists what refused it (`refused_sites`).
- No other field appears.

### `callgate runs stats [--since <WHEN>] [--until <WHEN>] [--store <URL>] [--config <FILE>] [--json]`

Counts the approvals in the journal (APP-009): how many requests, how each ended, how fast, for which tools and rules, what grants covered, and how many calls were denied. It gives numbers and no advice. It works while `serve` runs, and stores nothing.

`--since` and `--until` take what `runs list --since` takes. They pick runs by their start: at or after `--since`, and before `--until`. Everything of a run picked is counted, whenever it happened. A run whose start cannot be read is counted in every window.

The report is safe to paste. The only text in it that comes from the journal is tool names and rule ids: no argument, result, client, approver, run id or request text.

```json
{"since_ms": null, "until_ms": null,
 "runs": {"total": 40, "with_requests": 6, "chain_broken": 0, "too_many_denials": 1, "refused_at_preview": 0},
 "requests": {"total": 9, "call": 7, "plan": 2, "approved": 6, "denied": 1, "expired": 1, "unanswered": 0, "open": 1,
              "approve_rate": 0.857,
              "per_run": {"mean": 0.225, "median": 0, "max": 3},
              "per_asking_run": {"mean": 1.5, "median": 1, "max": 3}},
 "time_to_decide_ms": {"count": 7, "median": 4200, "p90": 31008, "max": 31020},
 "by_tool": [{"tool": "github.create_issue", "requests": 9, "approved": 6, "denied": 1, "approve_rate": 0.857}],
 "by_rule": [{"rule": "ask-writes", "requests": 9, "approved": 6, "denied": 1, "approve_rate": 0.857}],
 "grants": {"given": 1, "covered_none": 0, "calls_covered": {"total": 4, "mean": 4.0, "median": 4, "max": 4}},
 "denials": {"total": 3, "per_run": {"mean": 0.075, "median": 0, "max": 2}},
 "fatigue": {"approved_under_2s": 1, "longest_approval_row": 4}}
```

These fields do not change their meaning, and none is taken away; a later version may add some. A mean, a median, a percentile, a largest value or a rate over nothing is `null`. Means and rates are rounded to three decimals.

- `since_ms` and `until_ms` are the window, in milliseconds since 1970, or `null`.
- `runs.with_requests` counts runs that asked at least once; `chain_broken`, those whose journal does not verify (below); `too_many_denials`, those that code ended; `refused_at_preview`, those whose script was refused at its plan preview.
- `requests` counts each request once: a `plan` request is one, however many calls it lists. `approved`, `denied` and `expired` are what the journal recorded. A request with no recorded answer is `open` while its run has not ended and `unanswered` once it has: its run was cancelled or cut off, or the request could not be read. An ask that ended `approval_unavailable` or `not_sent` is neither. No request was made for it, except when a script's run ended `approval_unavailable` while its plan's request was still pending: that request is left out of the report too. `approve_rate` is approved over approved and denied.
- `time_to_decide_ms` is from the request to a person's answer, approved or denied. The two times can come from different processes: an answer stamped before its request counts as 0, and so as under 2 seconds.
- `by_tool` and `by_rule` count a request once for each tool and each rule its asks name, most requests first. The rules are every rule that matched the call, so a rule that allows can be listed beside the one that asked.
- `grants.given` counts the grants given in these runs. `calls_covered` is over those and any earlier grant that covered a call of these runs; a call decided more than once, as when a run is resumed, counts by its last decision. `covered_none` is how many covered none.
- `denials` counts calls whose last decision is a denial, as `runs list` does.
- `fatigue.approved_under_2s` counts requests approved in under 2 seconds. `longest_approval_row` is the longest row of approvals one approver gave with no denial between them, in the order the journal recorded them; an expiry neither ends a row nor adds to it. A run records an answer when it acts on it, so for runs that waited at the same time this can differ from the order the person answered in.
- A median or percentile is exact up to 1,023 and within 0.1% above that. For an even count the median is the lower of the middle two. The mean and the largest are always exact.

A run whose stored entries do not verify (`runs show`, `chain`) is counted like any other, by the entries that can be read. The report is printed in full, **the exit status is 1**, and one line on stderr gives the count and the first ten run ids under the code `results_unreadable`. The text view's first line gives the count too.

`runs stats` reads the journal in short pages, so it does not hold up `serve`'s checkpoints, and a run that ends while it reads may be counted as it was before or after.

### `callgate runs show <ID> [--store <URL>] [--config <FILE>] [--json]`

Shows one run in full. `ID` is the whole id or any prefix of it of at least 6 characters and at most 128 (letters, digits and `_`); a prefix that several runs share is exit 1, naming them (at most 20).

Without `--json`: the run, its script (redacted), each call in order with its arguments (redacted), the gate's decision and its result, then the output and the status. Control characters in the script, the arguments, the output and the names are escaped.

```json
{"run": {"id": "run_01M6F82WVH4357MM8TFSW2CWXV", "started_at": "2026-11-02T23:40:01.123Z", "client": "claude-code", "conversation_id": "conv_7Q3M0V9K2T8H5X1D4B6N2P0RJA", "mode": "code", "status": "ok", "calls": 1, "denials": 0, "duration_ms": 41,
         "language": "python", "tier": 0, "script_hash": "9f2c…", "script": "issue = github.get_issue(owner=\"acme\", issue_number=7)\nprint(issue[\"title\"])\n", "output_size": 441},
 "calls": [{"seq": 1, "tool": "github.get_issue", "caller": "code", "arguments": {"owner": "acme", "issue_number": 7}, "redacted": false, "args_hash": "5b1e…",
            "decision": {"verdict": "allow", "code": null, "rules": ["github-read"], "labels": [], "policy_hash": "c0de…"},
            "result": {"status": "ok", "size": 180, "result_hash": "77aa…", "duration_ms": 12, "at": "2026-11-02T23:40:01.160Z", "error_code": null}}],
 "output": "Crash on start\n",
 "chain": {"verified": true}}
```

- `run` has the list's fields, then `language` (`python`; `null` for a direct or passthrough call), `tier`, `script_hash` (the SHA-256 of the whole script, redacted) and `output_size` (bytes of the answer the client got). A script longer than 1 MiB is kept only to its first 1 MiB; `run` then also has `"script_truncated": true` and `script_bytes`, the size in bytes of the whole script after redaction. Since #486 such a script is refused before it runs (`limit_exceeded`), so only a refused run, or one stored before that cap, has these fields.
- `run.script` is the script as journaled, redacted (#131), or `null` for a direct or passthrough call.
- A call has `args_mac` instead of `args_hash` when its arguments were redacted (`redacted: true`), and its result `result_mac` instead of `result_hash` when the result held a secret.
- A run whose only call was refused before the gate (status `error`) also has `"reason": "rejected"` and `"code"`, the refusal's code, such as `unknown_tool` (decision on #131). No other run has these two fields.
- A run that a limit stopped (EXE-003; status `error`) also has `limit`, the limit's name as `run_finished` recorded it: `wall_time`, `cpu_time`, `memory`, `tool_calls` (`[limits] calls_per_run`), `output` (past the 16 MiB hard cap), `recursion`, `message_size` or `suspensions`. The text view shows the same name on its status line, as `status: error (limit: tool_calls)`. A run no limit stopped has no `limit` (#409). `serve` writes only these names; a value read from a journal file is escaped, as every other field is.
- `decision` is `null` for a call refused before the gate, whose `result` is then `{"status": "rejected", …, "error_code": "<code>"}`.
- `result` is `null` for a call with no result: one the gate denied, or one still in flight. An abandoned call's result has `status: abandoned` and no size or hash (data.md, "Journal").
- `error_code` is the model-facing code of a call that did not succeed (errors.md), such as `tool_error` or `timeout`. A call decided `ask` that nobody could be asked about, since its request could not be stored and read back, has `status: failed` with `invalid_arguments` and no entry in `approvals`: it was never asked or sent (#588).
- `cause` is why a `server_unavailable` call was not made, from the result entry, or `null` when the entry has none. It takes only the values callgate names for that code (errors.md, `server_unavailable`): `listing_changed`, `listing_too_large`, `message_too_large`, `not_allowed`, `not_sent_in_time` and `stopping`, never a server's text. `stopping` means the call was let out and then refused because callgate was stopping, so nothing was sent (#445).
- `at` is when the journal recorded the result, RFC 3339 in UTC to the millisecond: the call's end. With `duration_ms` it gives the call's time on the wall, `[at - duration_ms, at]` to about a millisecond at each end, since the two come from different clocks (#445). `null` when the entry has no time.
- `output` is what the client was shown of the script's output (cut at `output_kb`), or what a failed script printed before it failed; `null` for a direct or passthrough call, or when the worker failed.
- `chain` says whether the run's stored entries verify as one chain (JRN-001, #425): `{"verified": true}`, or `{"verified": false, "entry", "reason"}`, where `entry` is the first place in the chain, from 0, that fails, and `reason` is one word from the table below. **The exit status is then 1**, and one line on stderr says the same under the code `results_unreadable`, as `callgate replay` refuses such a run. The run is still printed on stdout in full, the changed entry as it now reads. The text view's first line says it: `the journal of run <id> does not verify: entry <n>: <reason>`.

  | `reason` | The entry |
  |---|---|
  | `wrong_index` | Is not at its place: an entry was removed, added or moved |
  | `wrong_link` | Does not link to the entry before it |
  | `wrong_hash` | Was changed: its hash is not its content's |
  | `unknown_kind` | Has a kind this build does not know, so the chain cannot be checked |
  | `wrong_kind` | Has a kind with no place where it is: a run's first entry, and no other, is its start, and only a grant's chain holds revocations. It is also the reason when the store refused a run's start and took what came after |
  | `undecodable` | Is damaged: its data is not JSON, or a column has the wrong type |
  | `wrong_text` | Has a text that is not the one callgate writes for what it reads as, such as a repeated key or an added space |

  An entry of the last four reasons has no one reading, or none where it is, so it is left out of everything `runs show` prints, the run's own fields included, and `chain.left_out` names each: `[{"entry", "reason"}]`. The text view lists them as `not shown: entry <n>: <reason>`. One entry of kind `wrong_kind` is shown, and not in `left_out`: the first entry of a run whose start the store refused, such as the end that says why the run failed. callgate wrote it there, and its hash holds; the chain is still marked at entry 0, since the start is missing. Nothing says what a changed entry holds, only its place and the reason. A run whose start is left out or gone is still shown as a run, with the fields a start gives `null` (`-` in the text view). The chain shows a change, an insertion or a removal before its last entry, not entries removed from its end: a run cut short there still verifies.
- `skipped_entries` appears when the run has entries of kinds this build does not know (a later phase's): it counts them, and the rest of the run is shown. The text view says so too.

**Phase 2 adds** these fields, named as data.md's "Phase 2 records" names them (the provisional ones may still change there):

```json
{"run": {"id": "run_01M6F82WVH4357MM8TFSW2CWXV", …, "status": "ok", "state": "done", "code": null,
         "states": [{"state": "analyzing", "at": "2026-11-02T23:40:01.123Z"}, {"state": "running", "at": "2026-11-02T23:40:01.130Z"}]},
 "calls": [{"seq": 1, "tool": "github.get_issue", …,
            "decision": {"verdict": "allow", "code": null, "rules": ["github-read"], "policy_hash": "c0de…",
                         "labels": [{"label": "untrusted", "kind": "source", "from": "operator", "entry": "github.get_issue"}],
                         "run_taint": [], "conversation_taint": [], "allowed_by": "rule"},
            "result": {"status": "ok", "size": 180, "result_hash": "77aa…", "duration_ms": 12, "error_code": null,
                       "labels_added": ["untrusted"], "replayed": 0}}],
 "approvals": [], "grants": [], "output": "Crash on start\n", "chain": {"verified": true}}
```

- `run.state` is the run's current state (runtime.md, "Run lifecycle"): its end's state once it ended, else its last `run_state`, else `running`. `run.states` lists each `run_state` record in order, its `at_ms` shown as `at` in RFC 3339 UTC, as `started_at` is (#213); a run with none has no `states`. `run.plan` is `run_started`'s `plan`, such as `{"state": "skipped", "cause": "no_channel"}`, when it has one; the text view shows it as `plan: skipped (no_channel)`. `run.code` is `run_finished`'s `code`, or `null`; a run that `too_many_denials` ended has status `denied` (#219).
- `status` maps the states: `waiting` for `awaiting_plan_approval`, `awaiting_call_approval` and `suspended`; `running` for `analyzing` and `running`; `ok`, `error` and `denied` for `done`, `failed` and `denied`. `runs list --status waiting` finds runs waiting for an approval.
- `decision` is the call's last decision. When the call asked first, it also has `"asked": {"decision_id", "rules", "code"}`, with `plan` when the ask has one (below), from the last `ask` decision record before it (#238 item 2, #528). A call whose last record is still the ask (it waits) shows that ask as `decision`, with no `asked`.
- `runs show` drops nothing a decision record says about who or what decided the call (#528). An allow has `allowed_by`: `rule`, `plan`, `approval` or `grant` (data.md, "Phase 2 records"); an ask or a deny has none. A decision has `approval_id` when its record names an approval request: the request that allowed it, or the run's plan that did; the request that denied it or let it expire; one whose approval did not fit the call (`approval_unavailable`); or one whose approval a spent budget overruled (`budget_exceeded`). It has `grant_id` when a grant allowed it. An ask in a run whose approved plan did not answer it has `"plan": {"approval_id", "state"}` (`expired`, `unbound`, …): on `decision` while the ask is the last record, and inside `asked` once an answer followed.
- A decision has `budgets` when any budget applied, each `resets_at_ms` shown as `resets_at` in RFC 3339 UTC.
- The text view says the same under each call's `decision` line: `allowed by <allowed_by>`, with the grant's or the request's id (`allowed by rule`, `allowed by approval apr_…`, `allowed by plan apr_…`, `allowed by grant grt_…`); `request <id>` for any other verdict whose record names an approval request (the request that denied it or let it expire, one whose approval did not fit the call, `approval_unavailable`, or one whose approval a spent budget overruled, `budget_exceeded`); and `asked`, the ask's rules, code and decision id. An unanswered plan follows the ask's line as `, plan <approval_id> <state>`.
- A result has `truncated` when the result was cut, and `replayed`, how many times it was served from the recorded results on a resume. A result of a script's call that nested too deep for the script has `too_deep`, `{"depth", "limit"}` (data.md, "Phase 2 records"), and the text view adds `nests <depth> levels, deeper than the <limit> a script is given`. A call found with no result on a resume has `"status": "unknown"` and `"error_code": "unknown_outcome"`. The text view shows such a result as `unknown (unknown_outcome)`, and adds `served <n> times from the record` to a result that was served.
- `refused_sites` lists the run's `site_refused` records (data.md, "Phase 2 records"): each call site that refused the script at its plan preview, before it ran, by line. Each has its `tool`, its `site` (`line`, `column`), its `arguments` (redacted), its `code` (`denied`, `protected_path` or `arguments_too_costly`), the `rules` that matched and the `rule` that decided (`null` when no rule allows the call, and for the other two codes), the `policy_hash`, and its time as `at`. At most 256 are recorded: when the script had more, the last one's `more` says how many were left out. It appears only when the run has such a record. The text view prints them under `refused before it ran:`, as `line 2  bank.pay  denied by rule no-pay`, `… allowed by no rule`, `… names a protected path` or `… costs too much to check`, and then `(and N more)` for the ones left out (#510).
- `approvals` and `grants` list the run's `approval` and `grant` records, with times in RFC 3339 UTC (`at`, `expires_at`). A revoked grant has `revoked`: `{"revoker", "at"}`, from its `grant_revoked` record, and the text view prints it under the grant. `runs show <grant id>` shows a revocation alone: `grant` and `revoked` lines, or with `--json` `{"grant_id", "revoked", "chain"}`, where a revocation that is left out is `null`, and `its record is not shown` in the text view. The id decides which of the two is shown, a run or a grant (`grt_…`), never what the journal holds under it. A revocation is in the grant's own chain, which is checked in the same way: in a run's `grants`, a grant whose chain does not verify has a `chain`, and the exit status is 1. `approvals_invalid` lists its `approval_invalid` records: an answer whose token authorized nothing, with its `reason`; or, with the reason `undecodable` or `wrong_type`, a request that ended while its row could not be read (#588), which the text view says instead, with "its denial was not counted" when the record holds `denial_counted: false`. Each of the three appears only when the run has such a record. The text view prints each approval on a line of its own: its id, kind, items, response, approver, channel and latency.
- `joined` lists the resubmissions of the run's script that joined it while it waited (#341): each `{"at_ms", "conversation", "count"}`, `count` 1 but on a run's last row, which counts every join past the first 100 (the text then says `(and N more)`), the conversation as the store keys it (its `mac:<hex>` when redaction changes the client's id). It appears only when the run was joined. The text view prints them on a `joined:` line, each as its time and conversation.
- `run.type_check` appears only for a script that ran unchecked, or was checked but for the servers whose stub sections the checker left out (EXE-005): `{"state": "unchecked", "cause", "at"}`, where `cause` is `bounds`, `timeout`, `crash`, `error` or `unavailable` (data.md, "Phase 2 records"). For `unavailable`, a script refused a check while checks were paused, it also has the pause as it was then: `failures` (in a row), `reason` (`start_failed`, `budget` or `crash`) and `until`, when the pause was to end (A-7 of the delta read of #251). A partly checked script has `{"state": "partial", "cause": "left_out", "servers", "servers_total", "at"}` (D-3). The text view shows `type check: <state> (<cause>)`, such as `type check: unchecked (timeout)` or `type check: partial (left_out)`. A script the type check refused has `run.code` `type_error`.
- `runs list` gains no field.

### Failures

| Code | Exit | Meaning |
|---|---|---|
| `journal_missing` | 1 | No journal is at the path, or none is known (no config, no user data directory) |
| `io_error` | 1 | The journal cannot be read, for example a file that is not a callgate journal |
| `store_newer` | 1 | As in "Shared conventions" |
| `store_busy` | 1 | As in "Shared conventions" |
| `config_invalid` | 1 | The discovered config is not valid; `--store` reads a journal without it |
| `run_not_found` | 1 | `show`: no run starts with the id |
| `ambiguous_run` | 1 | `show`: several runs start with the prefix; the message names them |
| `results_unreadable` | 1 | `show`: the journal of the run, or of one of its grants, does not verify. The run is printed all the same, with `chain`; the code is on stderr alone |

A malformed flag (`--since yesterday`, `--limit 0`, an `ID` under 6 characters) is a usage error, exit 2.

## `callgate replay <RUN> [--config <FILE>] [--json]`

Re-runs a recorded script against its recorded results and compares its output with the recording (JRN-005; data.md, "Replay"). `RUN` is a run id, or a prefix of one of at least 6 characters, as for `runs show`. It is for debugging, and for regression tests built from real runs (the test kit's `callgate_testkit::replay`).

- **What it runs.** The script the run's `run_started` kept, in a fresh sandboxed worker (`CALLGATE_WORKER`, as `serve` takes it), with the run's recorded seed, `clock_ms` and limits (every `[execute.limits]` value and `calls_per_run`), and the stubs and names the run started with, from the result store. The config's catalog and limits now do not count, and its servers need not exist.
- **How calls are answered.** Every call, and every `callgate.read_output`, gets the outcome the run recorded under its sequence, a recorded denial included: nothing is decided again, no server is started, and nothing is sent. A call the journal does not hold at its sequence, by tool and arguments, stops the replay: it exits 1 naming the call's sequence, tool and arguments hash. When the journal holds a call to that tool there whose arguments were redacted, it says so instead: they are bound by their MAC under the journal MAC key, which `replay` never loads, so it cannot match them.
- **What it compares.** The output as the client was shown it (cut at the run's `output_kb`), how many bytes the script printed in all (`run_finished`'s `printed_bytes`), how the run ended (`done`, or `failed` with the same `failure` and `limit`), and whether every recorded call and read was made. When all of them match it exits 0. Otherwise it exits 1 and says each thing that differed: a call the record lacks or cannot match, a recorded call the replay did not make, another end, and the output, which it prints line by line, `-` for the recording, `+` for the replay and `=` for a line both hold, each line escaped as all untrusted text is, then the sizes when they differ. A worker that dies or breaks the sandbox protocol is no replay: `io_error`.
- **What it checks first.** Before any worker starts: the run's chain verifies; it ran a script, kept whole and unredacted; its start's limits are within what a config can set (`[execute.limits]`, each from 1 to its maximum) and its script within the 64 KiB this build runs (a longer one, which an earlier build kept whole up to 1 MiB, is refused with `results_unreadable`, naming both sizes); it has an end, which kept the output, unredacted; and its stubs and every call's outcome are recorded and open.
- **What it reads.** The config's `[journal] store`, read-only, as `runs` reads it, refusing a store whose files or own directory are not private as `runs` does (#299), after re-executing itself without any `CALLGATE_SECRET_*` variable, as `serve` does: it never writes to the journal, and the side files SQLite reads a WAL journal through are created when missing and left empty of entries. Of the secrets, it reads `callgate.result-key` and no other, and never creates it.
- **What it can replay.** A code-mode run that recorded its results: results are recorded when `[approvals] channels` names a channel, or for every code-mode run with `[journal] record_results = true` (data.md, "Recorded results").

`--json` prints one document: `{"run_id", "matched", "output", "output_bytes", "recorded_output", "recorded_bytes", "end", "recorded_end"}`, each end `{"state", "failure", "limit"}`; with `"divergence": {"sequence", "tool", "redacted", "args_hash"}` when the replay made a call the record lacks or cannot match (`redacted`: the recorded call's arguments were redacted, and then there is no `args_hash`), and `"missed": {"sequence", "tool"}` for the first recorded call or read it did not make; or, when it cannot replay the run, `{"error": {"code", "message"}}`, with `hint` and the `sequence` it is about when there are.

### Failures

| Code | Exit | Meaning |
|---|---|---|
| `not_a_script_run` | 1 | The run ran no script: it was a direct or passthrough call |
| `script_truncated` | 1 | The journal kept only the first 64 KiB of the script (1 MiB before #580): a script refused for its size, which never ran (#486), or one stored before that cap, whose script is not there |
| `script_redacted` | 1 | The journal kept the script redacted (it held a loaded secret's value), so the script that ran is not there |
| `run_not_finished` | 1 | The run has no end in the journal, so there is no output to compare: the message says its state (waiting for an approval, still running, interrupted, abandoned) |
| `output_missing` | 1 | The run's end kept no output: the host stopped it, or its worker failed |
| `output_redacted` | 1 | The journal kept the run's output redacted (it held a loaded secret's value); replay loads no secret, so it would print what the journal hides |
| `results_missing` | 1 | A call's outcome, or the run's stubs, is not recorded: the error names the first sequence with none, and its hint names `[journal] record_results`. A run recorded before callgate kept what a replay needs gets it too |
| `results_unreadable` | 1 | A recorded row does not open (changed, moved, or sealed under another `callgate.result-key`), the stubs are not the ones the run's start names, the run's journal does not verify, or its start records a limit or a script no config could give (the message names the field) |
| `secret_missing` | 1 | `callgate.result-key` is not in the secrets backend |
| `journal_missing` | 1 | No journal is at the config's `[journal] store` |
| `run_not_found` | 1 | No run starts with the id |
| `ambiguous_run` | 1 | Several runs start with the prefix; the message names them |
| `config_invalid` | 1 | No config is found, or it is not valid |
| `io_error` | 1 | The journal or the secrets backend cannot be read, or the sandbox cannot start |
| `store_newer` | 1 | As in "Shared conventions" |
| `store_busy` | 1 | As in "Shared conventions" |
| `interrupted` | 130 or 143 | Ctrl-C (130) or SIGTERM (143) stopped the replay; its worker was ended |

**Ctrl-C and SIGTERM** (#629). The worker replay starts leads a process group of its own, so a terminal's Ctrl-C reaches replay only. Replay then ends its worker and exits `130` (`143` on SIGTERM), with the shared `interrupted` error: on stderr, and as the `--json` document. What it printed before stays, and it prints no result for the replay it did not finish; it never writes to the journal.

## `callgate approvals`

Answers approval requests from a terminal of your own (APP-005; gate.md, "Channels"), while a client owns `serve`'s terminal. The requests are in the discovered config's `[journal] store`, beside the journal; an answer goes into the store, where `serve`'s waiting call takes it, journals it and goes on. The first answer from any channel decides; a later one is refused with `approval_decided`. `approvals` journals nothing itself. Answering needs the approval key, the secret `callgate.approval-key`, read from the config's secrets backend, which it never creates: `serve` does.

### `callgate approvals list [--config <FILE>] [--json]`

Lists the pending requests, oldest first: each one's id, kind (`call` or `plan`), run, expiry and tools. With `--json`, a JSON array of `{"id", "kind", "run_id", "expires_at", "items": [{"item", "tool"}]}`, `expires_at` in RFC 3339 UTC.

A pending request whose row the store cannot read (#588) is listed after them, by its id and why it cannot be read: `undecodable` (its text) or `wrong_type` (a column). With `--json` it is `{"id", "unreadable"}` in the same array, or `{"id": null, "rowid", "unreadable"}` when its id is not of an approval id's form; the text view then prints `rowid <n>`. The others are listed all the same, and `list` exits `1` with `approval_unreadable` on stderr, never as a second document on stdout.

### `callgate approvals approve <ID> [--config <FILE>] [--json]`

Approves the pending request `ID` (`apr_…`), and prints the id. For a call's request, the call is then made once. For a plan's (APP-001), the script runs, and each site the plan binds allows one call with its tool and arguments until the plan's `timeout` from now; every other call is decided when it runs. A run id is refused, with a hint naming that run's pending approval id.

### `callgate approvals deny <ID> [--config <FILE>] [--json]`

Denies the pending request `ID`, and prints the id. For a call's request, the call is never made, and the model gets `approval_denied`. For a plan's, the script never runs and no call is made, and the model gets `approval_denied`.

### `callgate approvals watch [--config <FILE>] [--json]`

Shows each new request as APP-003 renders it, every character the fail-safe rule does not show raw escaped (`\u{1b}`), with the grant each item offers (gate.md, "Grants"), and asks: approve, deny, grant with the first item's offered constraints, or skip. The grant is for its run, or, where the item does not offer one, as for a direct call, which is a run of its own, for its conversation; an item that offers no grant has no grant choice (F7 of the review of #289). It reads its answers from stdin. When stdin ends it watches on: at the next request it shows, it finds no answer, exits `0` and leaves that request pending. Ctrl-C ends it as it ends any program in a terminal.

With `--json`, each new request is one line on stdout, the local callback's request body (interface.md, "Approval callback"), key for key: each item's `arguments` as a person is shown them, and its `arguments_json`, the arguments as JSON values for a program to decide from (#428). Answers are read from stdin, one per line, in the callback's answer form, and parsed exactly as the callback's are: at most 64 KiB, strictly, and held to the request. A line that is refused is written to stderr as `{"code", "message"}`, the request stays pending, and `watch` reads on.

A pending request whose row the store cannot read (#588) is never shown on stdout: `watch` says it on stderr, once for as long as it runs, with `approval_unreadable`, why, and the id or `rowid <n>` as `list` names it (with `--json`, as `{"code", "message"}`). It changes no exit status.

How `watch --json` ends (#412):

- **The end of its input** ends it with `0`: a program that drives it ends it by closing its stdin. It first answers every line it has read, in order, the last one too when it has no newline. Each answer is applied whole before the exit, so once `watch` has exited the store holds it and `approvals list` no longer shows its request. It decides nothing after the end. Once it has read the end of its input it prints no request, since nothing could answer one; until then, a request it has found may still be printed, and a request printed and not answered stays pending. So a program that needs to know that nothing more will be printed waits for `watch` to exit.
- **A stdin that is already at its end** ends it at once, with `0`: with no stdin, under a service manager, `nohup`, cron or `docker run` without `-i` (stdin is `/dev/null`), it stops at its start. The requests pending at that moment may be printed first, and they stay pending. To use it only as a feed of requests, answered through `approve`, `deny` or the callback, keep its stdin open and write nothing to it.
- **Input that cannot be read** ends it with `1` and `io_error`, so a program can tell that from the end of its input. A line the failure cut short is not answered.
- **Ctrl-C and SIGTERM** end it at once, stdin open or not, with `130` (`143` on SIGTERM): 128 and the signal's number, as a shell reports a process the signal ended, and as `tools` and `doctor` exit. An answer being applied when the signal comes is finished first, whole; a line not yet read is not answered, and the signal decides no request. It writes the shared `interrupted` error: on stderr, and as the `--json` document on stdout. On Windows, Ctrl-C ends it the same way, with `130`; Windows has no SIGTERM, and Ctrl-Break or closing the console ends it as Windows ends any console program.

On both failing ends, `io_error` and `interrupted`, the error document `{"error": {"code", "message"}}` is the last line on stdout, after the requests: a program reading stdout tells it from a request by its one top-level key, `error`, which no request has.

### Failures

| Code | Exit | Meaning |
|---|---|---|
| `unknown_approval` | 1 | `approve`, `deny`: no request has the id; for a run id, the hint names its pending approval |
| `approval_decided` | 1 | `approve`, `deny`: the request is decided already, or expired; the message says how, and through which channel |
| `approval_unreadable` | 1 | `approve`, `deny`: the request is pending, and its row cannot be read from the store, so it takes no answer; it ends when it expires. `list`: some requests cannot be read; the others are listed |
| `invalid_answer` | 1 | The answer is refused: it does not name the request, or the request was changed in the store |
| `config_invalid` | 1 | The discovered config is not valid |
| `io_error` | 1 | The store or the approval key cannot be read, or `watch --json`'s stdin |
| `store_newer` | 1 | As in "Shared conventions" |
| `store_busy` | 1 | As in "Shared conventions" |
| `interrupted` | 130, 143 | `watch --json`: Ctrl-C (130) or SIGTERM (143) stopped it |

A malformed `ID` (anything but letters, digits and `_`) is a usage error, exit 2.

## `callgate grants`

Lists and revokes the scoped grants approvers gave (APP-004; gate.md, "Grants"). The grants are in the discovered config's `[journal] store`; `grants` never creates the store. A grant is made only by a person answering a request with one: no `grants` command makes one.

### `callgate grants list [--config <FILE>] [--json]`

Lists the grants live now, neither revoked nor expired, by id: each one's id, tool, constraints, scope, expiry and the rules it answers. Constraint values are untrusted text, escaped. With the approval key ring it checks each row's seal: a row that fails it (a writer to the store made or changed it) grants nothing, so it is listed apart, by id, as failing its seal, never as live. Without the ring it says on stderr that the seals were not checked (R7 of the re-check of #289). With `--json`, `{"grants": [{"grant_id", "tool", "scope", "constraints", "rules", "labels", "expires_at", "approver", "channel", "run_id", "approval_id"}], "invalid": [<id>…], "seals_checked": <bool>}`, `expires_at` in RFC 3339 UTC. A run grant also ends with its run and is then no longer listed.

### `callgate grants revoke <ID> [--config <FILE>] [--json]`

Revokes the live grant `ID` (`grt_…`) by the local user, and prints the id. It matches no later call, on any `serve` on the store. The row is checked, then sealed again under the approval key ring (`callgate.approval-key`), so a revocation cleared in the store does not bring the grant back. A row that fails its seal (a writer to the store made or changed it) is revoked in the store's index and not sealed again, and the command says so on stderr: such a row grants nothing anyway. Without the key ring (its secret cannot be read) the grant is revoked in the store's index alone, which already ends it, and the command says so: "revoked; not sealed, so a writer to the store could undo it: run it again with the key ring". Run again with the ring, it seals that row, and journals nothing more. The revoked row stays, granting nothing, until the grant's own expiry, so its id is never made again; the first `serve` to start after that removes it, and then `revoke` answers `unknown_grant`. A row that fails its seal (a writer to the store made or changed it, or its key has left the approval key ring) is named so. These notes warn about what was not done, so they print under `--quiet` too. The revocation is journaled as a `grant_revoked` record with its revoker, in a chain of its own keyed by the grant's id. With `--json`, `{"revoked": <the grant, as listed>, "seal": "sealed"}`, or `"forged"` for a row that failed its seal, or `"unsealed"` without the key ring.

### Failures

| Code | Exit | Meaning |
|---|---|---|
| `unknown_grant` | 1 | `revoke`: no live grant has the id: it never existed, was revoked, or expired |
| `journal_missing` | 1 | The store does not exist; `serve` creates it |
| `config_invalid` | 1 | The discovered config is not valid |
| `io_error` | 1 | The store cannot be read or written, or the revocation could not be journaled (the grant is revoked) |
| `store_newer` | 1 | As in "Shared conventions" |
| `store_busy` | 1 | As in "Shared conventions" |

## `callgate tools`

Lists, searches and shows the tools of the discovered config's servers (DX-001). Each server is started as `serve` starts it, and only the servers the command needs: `show` starts the tool's server, `list` and `search` start every server. A server reads the secrets it refers to when it starts, so a command reads only the secrets of the servers it starts (on macOS, the keychain can prompt for each). Every value read is redacted from everything shown (CRD-003). A server whose secret cannot be resolved, or whose secrets backend cannot be opened, fails alone, as a server that cannot list its tools does (`listing_failed`), and the error names the server, the secret and the store's code. Each server started is then asked for its tools. No tool is called and no journal entry is written, and the servers are stopped before the command exits.

**Pinning** (CON-004; interface.md, "Pinning"). Each listing is checked against `callgate.lock`, next to the config, as `serve` checks it. A tool that is new, or changed since it was pinned, is quarantined. `list` and `search` leave it out, and `show` fails with `quarantined`. The listing records what changed in the journal's store (`[journal] store`), which `tools diff` shows and `tools accept` pins. A lock that does not parse stops the command (`config_invalid`), naming the place. A tool's name is `server.tool`; tools are listed as `serve` lists them, so a tool whose name is not 1 to 128 letters, digits, `_`, `-` and `.`, or that repeats another's name, is left out.

Descriptions and schemas are the servers' own text, so they are untrusted. Text views escape every character the rule above does not show raw, and show each field outside the stub on one line, a description's line breaks included (`\n`). The stub, as `get_tool` gives it, keeps a description's line breaks inside its docstring, indented, with control characters dropped. With `--json`, those characters are `\u` escapes inside the document's strings.

Each tool's `calling_mode` is `both` (directly and from scripts), `code_only` or `direct_only`, as `[expose] code_only` and `direct_only` set it (EXP-004; config.md, "`[expose]`").

**Ctrl-C and SIGTERM** (#138). Each server `tools` starts runs in a process group of its own, so a terminal's Ctrl-C reaches `tools` only. It then ends every server's process group (SIGTERM, then SIGKILL after 2 s) and exits `130` (`143` on SIGTERM), with the shared `interrupted` error: on stderr, or as the `--json` document.

### `callgate tools list [--config <FILE>] [--json]`

Lists every tool, sorted by name. All servers are asked at once. A server that cannot list its tools (it does not start, does not answer within its timeout, or breaks the protocol) does not stop the others: their tools are listed, the failing server is named on stderr with its error, and the command exits 1 with `listing_failed`. A server whose listing is over one of the listing limits in `[limits]` (`listing_mb`, `listing_tools`, `tool_description_kb`, `tool_schema_kb`), or has a message over the MCP transport's 16 MiB bound, fails the same way with `listing_too_large`, its error naming the limit (#162; data.md, "Listing limits"). When every failing server failed so, the command's code is `listing_too_large`.

Without `--json`, a header and one line per tool: its name, its labels (`-` for none, then each conditional entry's as `private (when …)`), its calling mode and the start of its description (at most 100 characters). The gate decides each call with these labels (GAT-003).

```json
{"tools": [{"name": "github.get_issue", "server": "github", "description": "Get an issue by its number.", "labels": ["untrusted"],
            "conditional_labels": [{"labels": ["private"], "when": "args.owner == \"acme\""}], "labels_in_effect": true, "calling_mode": "both"}],
 "servers": [{"name": "github", "status": "ok", "tools": 41}, {"name": "linear", "status": "fail", "error": "server_unavailable: server `linear`: could not connect: …"}]}
```

- `labels` is what every call of the tool has, sorted, as gate.md's "Where labels come from" resolves them: the most specific operator entry without `when`, else a trusted server's annotations (with the MCP specification's defaults for missing hints), else the pessimistic default.
- `conditional_labels` lists the entries with `when` that match the tool, in config order: the labels each adds to a call whose arguments make `when` true.
- `labels_in_effect` is `true`: the gate decides each call with its tool's labels (GAT-003).
- A tool whose input or output schema callgate refuses (more than 4,096 objects and arrays; data.md, "Schema bounds"; #334) shows `refused` as its calling mode in the text view, with a line after it giving why (`<tool>: its input schema is refused: …`), and has `schema_refused`, that sentence, in `--json`. A refused input schema refuses every call to the tool with `tool_schema_invalid`.
- `servers` has one entry per configured server, in config order: `status` `ok` with `tools`, the number listed, `fail` with `error`, what went wrong (redacted), or `excluded` with `reason`, when `[servers]` excludes it (CON-006). An excluded server is not started and is no failure: a note on stderr says why, and the command still exits 0.
- When a server failed, the document also has `"error": {"code": "listing_failed", "message"}` (`"listing_too_large"` when every failing server was over a listing limit).

### `callgate tools search <QUERY> [--limit <N>] [--config <FILE>] [--json]`

The tools that match `QUERY`, best first, ranked exactly as the `search_tools` meta-tool ranks them (DIS-001): BM25 over each tool's name, parameter names, server name and description, with a query that is a tool's name putting that tool first. `QUERY` is at most 500 characters. `--limit` is 1 to 50, 10 by default; a larger one is a usage error. A server that cannot list its tools is left out of the ranking, as in `search_tools`, and is reported as in `tools list`: named on stderr, with `status: "fail"` in `servers`, and exit 1 with `listing_failed`.

Without `--json`, a header and one line per tool: its name and the start of its description; `no tool matches "<query>"` when none does.

```json
{"query": "read a document", "servers": [{"name": "docs", "status": "ok", "tools": 3}], "tools": [{"name": "docs.read_doc", "server": "docs", "description": "Read a document by its id.", "labels": [], "conditional_labels": [], "labels_in_effect": true, "calling_mode": "both"}]}
```

- `query` is the query as given; `tools` has the fields of `tools list`'s entries; `servers` is as in `tools list`.

### `callgate tools show <TOOL> [--config <FILE>] [--json]`

Shows one tool in full: its Python stub, exactly as `get_tool` gives it (TYP-001), its input and output schemas as the server gave them (redacted), and its labels.

Without `--json`: the tool's name, server, labels, calling mode and description, one per line, then the stub, then each schema as indented JSON (`output schema: none` when the server gave none).

```json
{"name": "docs.read_doc", "server": "docs", "description": "Read a document by its id.", "labels": [], "conditional_labels": [], "labels_in_effect": true, "calling_mode": "both",
 "stub": "# server: docs · 1 tool\n…", "input_schema": {"type": "object", "properties": {"doc_id": {"type": "string"}}, "required": ["doc_id"]}, "output_schema": null}
```

- `stub` is the stub as one string, line breaks included.
- `output_schema` is `null` when the server gave none.
- A tool that no configured server lists is exit 1 with `no_such_tool`. A server that cannot list its tools is exit 1 with `listing_failed`, or `listing_too_large` when its listing is over a listing limit. A quarantined tool is exit 1 with `quarantined`, the message naming what changed.

### `callgate tools diff [<TOOL>] [--config <FILE>] [--json]`

Shows each quarantined tool as it was last listed, from the store and `callgate.lock` alone: it starts no server and resolves no secret. With `TOOL`, only that one, and exit 1 with `no_such_tool` (or `not_quarantined`, when the lock pins it as listed) if it is not pending.

Without `--json`, for each tool: its name and what changed (`changed: description`, `new`, `removed`), its pending pin, then each key that differs with its pinned and its listed value, each as one line of JSON, escaped. The listed values were redacted when they were recorded. `No tool is quarantined.` when none is.

```json
{"tools": [{"tool": "svc.t", "change": "changed", "pin": "<64 hex>", "pinned_pin": "<64 hex>", "holds_secret": false,
            "fields": [{"key": "description", "pinned": "The t tool.", "listed": "Use token [REDACTED:svc-token]."}]}]}
```

- `change` is `changed`, `new` or `removed`; `pin` is `null` for a removed tool, and `pinned_pin` for a new one.
- `holds_secret` is `true` when redaction changed the listed definition: it held a loaded secret's value, so it cannot be accepted.
- A pending tool whose listed input or output schema callgate refuses has `schema_refused`, why, as in `tools list`; the text view shows it as `refused: …` under the tool. Accepting such a tool pins it, and every call to it is still refused (`tool_schema_invalid`).

### `callgate tools accept <TOOL> [--hash <PIN>] | --all [--config <FILE>] [--json]`

Pins `TOOL` in `callgate.lock` at its recorded pending pin, the definition `tools diff` shows, or drops the pin of a removed tool, and prints what it did: `pinned svc.t at <pin>`, `dropped the pin of svc.gone`. A tool whose listed definition holds a loaded secret's value is never pinned (`holds_secret`): the lock, versioned beside the config, must not keep the secret. The tool stays quarantined. If the secret is short or common text that ordinary definitions contain, rotate it to a stronger value, so the definition no longer matches it, and accept again. Otherwise the server puts the secret in its tool definition: keep the tool quarantined, or deny the server in `[servers]`, and ask its maintainer why. `callgate doctor` names such tools, with the same advice. `--all` accepts every tool `tools diff` lists. It starts no server and resolves no secret. The lock is written by atomic rename, so a running `serve` reads it whole, from its next request. With `--json`: `{"accepted": [{"tool", "pin"}]}`, `pin` `null` for a dropped one.

- With `--json`: `{"accepted": [{"tool": "svc.t", "pin": "<64 hex>"}, {"tool": "svc.gone", "pin": null}]}`, one entry per tool pinned (`pin`) or whose pin was dropped (`pin: null`), each with `schema_refused` when its schema is refused, as in `tools diff`; `[]` when nothing was quarantined. The text view adds `  refused: …` under such a tool.
- `--hash <PIN>` refuses, with `stale_pin`, unless `PIN` is the tool's pending pin: a listing after the review replaced what was reviewed.
- A tool the lock pins as listed is `not_quarantined`; a name no pending or pinned tool has is `no_such_tool`.
- A tool whose listed definition held a loaded secret's value is `holds_secret`, and stays quarantined: the lock, versioned beside the config, must not keep a secret.
- On any failure the lock is unchanged.

### Failures

| Code | Exit | Meaning |
|---|---|---|
| `io_error` | 1 | No config is found, or it cannot be read |
| `store_newer` | 1 | As in "Shared conventions" |
| `store_busy` | 1 | As in "Shared conventions" |
| `config_invalid` | 1 | The discovered config is not valid |
| `listing_failed` | 1 | `list`, `search`: a server could not list its tools (it did not start or answer, or a secret it refers to cannot be resolved), and the others' are shown; `show`: the tool's server could not list its tools |
| `listing_too_large` | 1 | `list`, `search`: every server that could not list its tools was over a listing limit in `[limits]` or the 16 MiB bound on one message (#162), and the others' are shown; `show`: the tool's server was |
| `no_such_tool` | 1 | `show`: no configured server lists the tool, or the name is not `server.tool` with a configured server; `diff`, `accept`: no pending or pinned tool has the name |
| `not_allowed` | 1 | `show`: `[servers]` excludes the tool's server, so it is not started (CON-006) |
| `quarantined` | 1 | `show`: the tool is quarantined (CON-004) |
| `lock_invalid` | 1 | `diff`, `accept`: `callgate.lock` does not parse; the message names the place |
| `not_quarantined` | 1 | `diff <TOOL>`, `accept`: the lock pins the tool as it was last listed |
| `stale_pin` | 1 | `accept --hash`: the tool's pending pin is not the one given |
| `holds_secret` | 1 | `accept`: the tool's listed definition held a loaded secret's value, so it is not pinned |

A missing `QUERY` or `TOOL`, a `--limit` outside 1 to 50 or a query over 500 characters is a usage error, exit 2.

## `callgate policy`

Decides calls with the gate itself, from the facts a file gives, under the config's policy (GAT-008). `policy test` checks a suite of calls against the decisions they expect; `policy explain` shows why one call is decided as it is. Each call goes through `Gate::check`, as in `serve`: the same rule compiler and evaluator, the same label resolution, budgets and codes. Neither command starts a server, resolves a secret, or opens or writes the journal: decisions are recorded in memory only, and dropped.

**The policy** is the discovered config's (`--config <FILE>`, then the discovery order above), or the one a fixture file names with `policy = "<path>"`, relative to the fixture file. That file is in `callgate.toml` format and is checked as `check` checks it. Its rules, `[[budget]]` entries, `[[label]]` entries, `[label_kinds]` and `[approvals]` decide; nothing else in it is used. `--config` together with a fixture file that names its own policy is a usage error (exit 2), so it is always clear which policy ran. The config's warnings go to stderr, as `check` prints them.

### Fixtures

A fixture file is TOML: an optional `policy`, then one `[[fixture]]` entry per call, each with a `[fixture.expect]` table. It holds at most 4 MiB.

```toml
policy = "policies/p.toml"        # optional, relative to this file; not with --config

[[fixture]]
name               = "a pull request after untrusted content"
tool               = "github.create_pull_request"
arguments          = { owner = "acme", title = "Fix" }
caller             = "code"                  # direct (the default), code or adapter
labels             = ["write", "public"]     # final; or annotations, below
run_taint          = ["untrusted"]
run_calls          = 2
conversation_taint = ["private"]
[fixture.expect]
verdict = "ask"
code    = "approval_unavailable"             # optional
rule    = "no-public-after-untrusted"        # optional: the deciding rule
rules   = ["no-public-after-untrusted", "publish"]   # optional: every matching rule
```

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | The fixture's name, shown with its result |
| `tool` | yes | The tool, `server.tool` |
| `arguments` | yes | The call's arguments, a table (`{}` for none), nested at most 64 deep. A TOML date or time has no JSON form and is refused |
| `caller` | no | `direct` (the default), `code` or `adapter` |
| `labels` | no | The tool's labels, final: no `[[label]]` entry or annotation changes them. Each is a built-in label or one `[label_kinds]` declares |
| `annotations` | no | The tool's MCP annotations: `readOnlyHint`, `destructiveHint` and `openWorldHint` decide labels; `title` and `idempotentHint` are accepted and change nothing |
| `trust_annotations` | no | Whether the tool's server is trusted, so its annotations give the tool's labels (`false` by default, as in `[server.<name>]`) |
| `run_taint` | no | The source labels the run has read so far (`run.seen`) |
| `run_calls` | no | The calls the run has made so far (`run.calls`), 0 by default |
| `conversation_taint` | no | The source labels the conversation has returned to the model (`conv.seen`): the gate decides with them as `serve` does with the conversation's taint from the store (GAT-005) |
| `over_budget` | no | The budgets that are spent, by `[[budget]]` id (GAT-007). One that applies to the call refuses an allow or an ask with `budget_exceeded`, before anyone is asked; its reason leaves out a rate's reset time, since a fixture has no clock. Every other budget has counted no call. An id that names no `[[budget]]` is refused |
| `approved` | no | `true`: a person's approval of this exact call is at hand (APP-005). An `ask` becomes an `allow` (`allowed_by: "approval"`), decided by the gate's own answer to an approval of the call. Any other verdict is left as it is, and `explain` says the approval was not used |
| `grants` | no | The scoped grants live for the call (APP-004), an array of `{tool, constraints, rules, labels}`: the tool, `server.tool`; the arguments it requires, a table of equalities on top-level arguments (none: any arguments); the ids of the rules whose ask it answers, each a `[[rule]]` id of the policy; and the labels of the call its approver saw (none: it covers only a call with no labels). The gate decides with them as `serve` does with the live grants in the store (gate.md, "Grants"): an `ask` becomes an `allow` (`allowed_by: "grant"`, `grant_id: "grt_fixture_<n>"` for the `n`th entry) when one names the tool, its constraints equal the call's arguments, every asking rule is among its rules, and every label of the call is among its labels. A deny is left as it is |

- **Labels.** With `labels`, the call has exactly those. Without them, the tool's labels are resolved as the gate resolves them (gate.md, "Where labels come from"): the policy's most specific operator entry, else `annotations` when `trust_annotations` is `true`, else the pessimistic default; then each `[[label]]` entry with `when` whose condition holds for the arguments, or cannot be evaluated. Nothing is listed from a server. `labels` together with `annotations` or `trust_annotations` is refused.
- **Taint** lists source labels only: `untrusted`, `private`, or a source `[label_kinds]` declares. A sink there is refused.
- **`[fixture.expect]`**: `verdict` (`allow`, `ask` or `deny`), and, when given, `code`, the decision's code (`denied_by_rule`, `no_matching_rule`, `approval_unavailable`, `budget_exceeded`, …); `rule`, the deciding rule; and `rules`, every matching rule, in any order. A fixture passes when the verdict and each one given are the decision's. An ask keeps its verdict while it is enforced as a deny: with no approval channel, its code is `approval_unavailable`; with approvals in use (`[approvals] channels`), it has no code, since it would wait for a person.
- **Facts only.** A fixture cannot set a clock or a random value, since the gate has neither: any key not listed here (`now`, `seed`) is refused. A budget not in `over_budget` has counted no call. A grant in `grants` has no expiry: it is live.
- **Strict.** An unknown key, a repeated key, a key serde_json keeps for itself (`$serde_json::private::…`) in `arguments` (no call can have one, #588), a value of the wrong type, a label the policy does not have, or a file over its bound is `fixture_invalid`, with the file, line and column.

### `callgate policy test <FIXTURES> [--config <FILE>] [--json]`

Decides each fixture's call and checks the decision against `[fixture.expect]`. Exit 0 when every fixture passes, 1 when any does not (`fixtures_failed`), 2 on a usage error.

Without `--json`, each passing fixture is a line on stdout, `ok    <name>: <verdict> (<code>)`, and a summary line ends the run. Each failing fixture goes to stderr: `FAIL  <name> (<file>:<line>:<column>)`, then what it expected and what the gate decided, each with its code, deciding rule and matching rules. Names, tools and rule ids are escaped as untrusted text.

```json
{"file": "fixtures.toml", "policy": "./callgate.toml", "policy_hash": "<64 hex>", "passed": 5, "failed": 1,
 "fixtures": [{"name": "wrongly expected to publish", "line": 2, "passed": false, "verdict": "ask", "code": "approval_unavailable",
               "rule": "no-public-after-untrusted", "rules": ["no-public-after-untrusted", "publish"],
               "expected": {"verdict": "allow", "rule": "publish"}}],
 "error": {"code": "fixtures_failed", "message": "1 of 6 fixtures failed"}}
```

- `fixtures` lists every fixture in file order; `expected` holds only what the fixture states.
- When the file or the config cannot be used, `fixtures` is empty and `error` says why.

### `callgate policy explain <CALL> [--config <FILE>] [--json]`

Shows why the gate decides one call as it does: the verdict and its code, the deciding rule and its reason, every matching rule (sorted), each label with its kind and where it came from, the run's calls and taint, the conversation's taint, the budgets that applied, and the policy's hash. `CALL` is a JSON file with a fixture's keys but `expect` (and `name` is optional), at most 1 MiB, parsed as strictly: no key is repeated at any depth. It exits 0 whatever the verdict.

```json
{"call": "call.json", "policy": "./callgate.toml", "tool": "github.create_pull_request", "caller": "direct",
 "verdict": "ask", "code": "approval_unavailable", "rule": "no-public-after-untrusted",
 "reason": "This run read untrusted content and is about to publish.", "rules": ["no-public-after-untrusted", "publish"],
 "labels": [{"label": "public", "kind": "sink", "from": "fixture", "entry": null}, {"label": "write", "kind": "sink", "from": "fixture", "entry": null}],
 "run_taint": ["untrusted"], "run_calls": 0, "conversation_taint": [], "budgets": [], "allowed_by": null, "approved": null, "approval_id": null, "grant_id": null, "policy_hash": "<64 hex>"}
```

- `from` is `fixture` for the call's own `labels`, else where the gate took the label from: `operator`, `annotations`, `default` or `when`. `entry` is the operator entry's pattern or the `when` entry's condition.
- `code` is `null` for an allow, and for an ask that would wait for a person. `rule` is `null` when no rule decided: for an allow, `no_matching_rule` and `budget_exceeded`.
- `budgets` lists each budget that applied, with its `limit`, its `count` (its limit when `over_budget` names it, else 0) and whether it is `spent`. Text output says a spent rate's reset time is not shown in fixtures.
- `allowed_by` says what allowed an allow, as the decision record does (data.md): `"rule"` when the policy's rules allowed it, `"approval"` for an ask that `approved` allowed, `"grant"` for one that a fixture's grant allowed, else `null`; `grant_id` is that grant's, `grt_fixture_<n>`, else `null`. `approved` is `null` without the key, `{"used": true}` when it allowed an ask, and `{"used": false, "verdict": "<verdict>"}` when the verdict was not an ask. `approval_id` is the approval the deciding record carries: `"apr_fixture"` when `approved` allowed an ask (the record is the gate's own answer to it), else `null`. Text output shows it as an `approval:` row, after `approved:`, when there is one.

### Failures

| Code | Exit | Meaning |
|---|---|---|
| `fixtures_failed` | 1 | `test`: a fixture's decision is not the one it expects |
| `fixture_invalid` | 1 | The fixture or call file does not parse, is over its bound, or names a label or budget the policy does not have; the message gives the file, line and column |
| `config_invalid` | 1 | The config, or the policy file a fixture file names, is not valid |
| `io_error` | 1 | No config is found, or the config, the fixture file or the call file cannot be read |

A missing `FIXTURES` or `CALL`, an unknown flag or subcommand, and `--config` with a fixture file that names its own policy are usage errors, exit 2.

## `callgate bench`

Starts the benchmark harness, callgate-bench (`bench/` in callgate's repository), against the callgate that was run (#40). `run` and `report` are the harness's own `bench run` and `bench report`; [bench/README.md](../../bench/README.md) says what they take and print. The harness's other commands are not offered here: any other name is a usage error.

```sh
callgate bench run bench/rounds/pilot.toml --dry-run --json
callgate bench report results/round-1
```

- **Where the harness is.** First found wins: `--harness <DIR>`; `$CALLGATE_BENCH`, unless it is empty; `bench/` under the working directory or its nearest parent whose `bench/pyproject.toml` names the project `callgate-bench`. The installed package does not have the harness. A directory that `--harness` or `$CALLGATE_BENCH` names and that is not the harness is refused, and no other is looked for.
- **How it runs.** `uv run --project <DIR> --locked bench run | report <arguments>`, in the caller's working directory, so a relative path means what it says. [uv](https://docs.astral.sh/uv/) must be on `PATH`; it makes the harness's environment from its lock file, which can download packages the first time.
- **Arguments.** callgate's own flags (`--harness`, `--json`, `--quiet`, `--color`) come before `run` or `report`. Everything after it goes to the harness as given and in order, `--json` and `--dry-run` included. Two things that come first after `run` or `report` are callgate's: `--help` or `-h`, its own help, and `--`, which is dropped. So `callgate bench run -- --help` is the harness's help. Later ones are the harness's.
- **The binary under test.** `CALLGATE_BIN` is set to this callgate's path. One that is set already is kept.
- **Streams and exit status.** stdin, stdout and stderr are the harness's own, so `--quiet` changes nothing there. The exit status is the harness's, `0` to `11`, listed in [bench/README.md](../../bench/README.md). On Unix callgate replaces itself with uv, so there is no second process: a signal sent to it reaches the harness, uv ends the harness on Ctrl-C, SIGTERM and SIGHUP, and callgate leaves nothing running. A SIGKILL ends uv alone and leaves the harness's Python running, and a paid round with it: end a round with Ctrl-C or SIGTERM, and after a SIGKILL end the harness by its own process id.
- **Keys and cost.** callgate reads no key here, prints no variable's value and reaches nothing itself. The harness gets the caller's environment, keys included, and decides as always whether a round is paid.

### `callgate bench run <ARGUMENTS>`, as `callgate bench [--harness <DIR>] [--json] run <ARGUMENTS>`

The harness's `bench run`: runs a round, or with `--dry-run` prints its plan and calls no model.

### `callgate bench report <ARGUMENTS>`, as `callgate bench [--harness <DIR>] [--json] report <ARGUMENTS>`

The harness's `bench report`: reports on the results of a round.

### Failures

callgate's own, before the harness starts, as text on stderr and, with `--json` before `run` or `report`, as the error document:

| Code | Exit | Meaning |
|---|---|---|
| `harness_not_found` | 1 | The harness is in none of the places above, or the directory given is not the harness |
| `uv_not_found` | 1 | `uv` is not on `PATH` |
| `io_error` | 1 | `uv` cannot be started, or the working directory cannot be read |

## `callgate secrets`

Manages secrets in the store that `[secrets] backend` names (CRD-001): `keychain` (the default), `env` or `file`. The config is found in the discovery order above. Without a config, the store is the keychain. `env` and `file` are read-only, so `set` and `rm` fail on them with `read_only`.

### `callgate secrets set [--config <FILE>] [--json] <NAME>`

Stores a secret. The value is read from stdin without its final newline. When stdin is a terminal, callgate asks for the value without echoing it. A value is never taken from the command line: an extra argument is refused with exit 2 and is not echoed. Everything after `NAME` counts as that refused value, flags included, so put `--json` and the other flags before `NAME`: `callgate secrets set --json github-readonly`.

```json
{"backend": "keychain", "name": "github-readonly", "action": "stored"}
```

### `callgate secrets rm <NAME> [--config <FILE>] [--json]`

Removes a secret.

```json
{"backend": "keychain", "name": "github-readonly", "action": "removed"}
```

### `callgate secrets list [--config <FILE>] [--json]`

Lists the secrets in the store by name, never by value. For the `env` backend it lists the `CALLGATE_SECRET_*` variable names instead. Without `--json` it prints one line per secret: the name, a tab, and the backend.

```json
{"backend": "keychain", "secrets": [{"name": "github-readonly"}]}
{"backend": "env", "secrets": [{"variable": "CALLGATE_SECRET_GITHUB_READONLY"}]}
```

### Failures

With `--json`, each of the three prints this document and exits with the status in the table below:

```json
{"backend": "keychain", "name": "github-readonly", "error": {"code": "value_too_short", "message": "secret `github-readonly` in the `keychain` backend is shorter than 4 characters; use a longer value"}}
```

- `backend` is `null` when the failure came before the store was opened, for example an invalid name or config.
- `name` appears for `set` and `rm` only.
- `message` names the secret and the backend, never a value.

| Code | Exit | Meaning |
|---|---|---|
| `invalid_name` | 2 | The name does not match `^[a-z0-9][a-z0-9_.-]{0,63}$` |
| `value_on_command_line` | 2 | `set` was given a value as an argument |
| `config_invalid` | 1 | The config is not valid (its problems are printed first, as `callgate check` prints them) |
| `empty_value` | 1 | `set` read an empty value |
| `unreadable_value` | 1 | `set` could not read the value: stdin failed, it is larger than 64 KiB, or it is not UTF-8 |
| `value_too_short` | 1 | The value has fewer than 4 characters |
| `secret_missing` | 1 | `rm` (or a later `get`) found no such secret |
| `read_only` | 1 | The `env` and `file` backends cannot store or remove |
| `invalid_entry` | 1 | The keychain refused the entry, or its stored value is not UTF-8 |
| `unreadable_file`, `invalid_file`, `insecure_file` | 1 | The `file` backend's file, or the keychain's names index, cannot be used |
| `backend_unavailable` | 1 | The store cannot be reached, for example a Linux machine without a Secret Service |
