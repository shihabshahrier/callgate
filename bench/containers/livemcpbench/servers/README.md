# LiveMCPBench's servers

The image that runs LiveMCPBench's 69 verified servers (BEN-002; ruling 2 on #259). Every attempt starts all 69, as LiveMCPBench gives its agent the whole tool pool, so `search_tools` searches the real pool.

## What is pinned

LiveMCPBench (`bench/suites/livemcpbench/PIN.toml`, commit `36a51a1`) starts its servers with `npx -y <package>`, `uvx <package>` or `uv`, most of them unversioned or `@latest`. Whatever the registry held when an agent ran is what it got. `resolve.py pin` pins each server to the newest stable release published before the commit's date, 2025-12-18T12:17:13Z, so the image holds what the suite ran with then. A version the upstream command names is kept: `mcp-trends-hub@1.6.2`, `@modelcontextprotocol/server-filesystem@2025.8.18` and `mcp-simple-arxiv==0.2.3`. Two servers come from GitHub and are pinned at the default branch's last commit before that date: `flrngel/mcp-painter` and `microagents/mcp-weather-free`.

`servers.json` holds the result, one entry per server: its kind (`npm`, `npm-git`, `py`, `py-git`), the package and the version or commit, the bin or entry point, the arguments and environment the upstream command passes, the upstream command itself, and, for a Python server, its Python (3.12, or 3.13 for `osm-mcp-server`, which needs it).

`resolve.py lock` turns it into the lockfiles the build reads:
- `package.json` and `package-lock.json`, resolved with `npm --before=<that date>`, so every dependency is one that was published by then, each with its integrity hash;
- `py/<server>.in` and `py/<server>.txt`, from `uv pip compile --generate-hashes --exclude-newer <that date>`: one venv per server, since their dependencies conflict. Every package is pinned by hash, except a git source, which is pinned by its commit.

To move the pins, change `LIVEMCPBENCH_DATE` with the suite's pin, then run both steps from `bench/`:

```sh
python3 -I containers/livemcpbench/servers/resolve.py pin    # reads the registries
python3 -I containers/livemcpbench/servers/resolve.py lock   # runs npm and uv
uv run bench images build livemcpbench
```

## The image

- Base: `python:3.12-slim-bookworm` by digest, with Node from `node:22-bookworm-slim` and uv from `ghcr.io/astral-sh/uv:0.13.0`, each by digest. Python 3.13 comes from uv's managed builds.
- `npm ci` runs the packages' install scripts. They fetch playwright's browsers, ripgrep (which Desktop Commander's search uses) and the native modules' prebuilt binaries. `playwright install-deps chromium` adds the system libraries Chromium needs, from Debian's archive. These downloads are pinned by the package versions that fetch them, not by a hash of ours.
- `livemcp-server <name>` runs one server as `all_config.json` does, from what the image installed, with the environment the upstream entry sets.

## How an attempt runs it

The runner starts each server with `docker run --rm` and these settings:
- `--user <uid>:<gid>`, every capability dropped and `no-new-privileges`;
- on the attempt's internal network, with the egress proxy as its only way out (`containers.py`);
- `HOME` at `/tmp/home`, and the working directory `/LiveMCPBench`, where `annotated_data` links to `/root`, as upstream's `scripts/link_path.sh` sets it up.

`/root` is the attempt's own copy of the suite's `annotated_data` directories (`prepare`). The tasks name their files there, such as `/root/excel/...`. `all_annotations.json`, which holds the answers, is not copied.

## Checked on the box (2026-11-24)

Each server was started from the image behind the attempt's egress proxy, initialized and asked for its tools. 67 of 69 list them:
- **`12306-mcp` does not start behind a proxy.** Its HTTP client puts the proxy's port into the target URL (`GET https://kyfw.12306.cn:3128/…`), so no forward proxy can serve it. Upstream ran with `--net=host` and no proxy.
- **`howtocook-mcp` does not start, anywhere.** It fetches its recipes at start-up from `https://weilei.site/all_recipes.json`, which now answers `301` to itself. This is the live service's failure.
- **Some tool lists differ from the suite's `tools.json`,** at the versions pinned:
  - `git`: no `git_init`;
  - `trends-hub` (upstream's own `@1.6.2`): no `get-juejin-article-rank`, which one loaded task names;
  - `Bazi`: 3 of its 5 tools;
  - `basic-memory`: no project tools;
  - `desktop-commander`: `search_files` and `search_code` are gone, and other tools were added;
  - `opgg-mcp`, a remote service: tools added and removed.

A server that does not start is unavailable to the attempt in every condition, and callgate reports it as `server_unavailable`. The proxy lets an `https://` URL through only to port 443, which Node clients with `HTTPS_PROXY` send, and the image sets `NODE_USE_ENV_PROXY=1`, without which Node's own `fetch` ignores the proxy.

Known limits, each the same in every condition:
- `docker-mcp` never gets a Docker socket: a benchmark container must not control the host's Docker. Its tools are listed, and a call fails with the server's own error. No loaded task needs it.
- The Filesystem server serves `/` as upstream configures it. Inside the container, that is the image and the attempt's `/root`.
