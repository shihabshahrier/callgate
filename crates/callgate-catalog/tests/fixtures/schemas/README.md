# Real-world tool schemas (TYP-001, TYP-002)

Tool definitions from published MCP servers and from BikroyBuddy, callgate's test product, for the stub generator's snapshot tests. Never from live products (LetX, offSchool, admax): CLAUDE.md and testing.md.

| File | Source | Commit | Licence |
|---|---|---|---|
| `github.json` | [github/github-mcp-server](https://github.com/github/github-mcp-server), `pkg/github/__toolsnaps__/*.snap` | `f2a07cd13243ea9773a0ef42692e5b0e156f0951` | MIT, Copyright (c) 2025 GitHub |
| `slack.json` | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived), `src/slack/index.ts` | `9be4674d1ddf8c469e6461a27a337eeb65f76c2e` | MIT, Copyright (c) 2024 Anthropic, PBC |
| `google-maps.json` | same repository, `src/google-maps/index.ts` | same | same |
| `brave-search.json` | same repository, `src/brave-search/index.ts` | same | same |
| `bikroybuddy.json` | [shihabshahrier/bikroybuddy-v2](https://github.com/shihabshahrier/bikroybuddy-v2) (private), `callgate/fixtures/schemas/bikroybuddy.json`, the output of `bbscenario export-schemas` (#13) | `98a31432b7f62037d56ef30f489d393673f636bd` | The owner's own test product, used with the owner's permission (testing.md) |
| `filesystem.json` | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers), `src/filesystem`, npm `@modelcontextprotocol/server-filesystem` 2.1.0 | `cabf72d388c0b9a82d4ac77aee1843c215a23e8b` | MIT or Apache-2.0 (the project's licence transition), Copyright (c) Anthropic, PBC and contributors |
| `linear.json` | [jerhadf/linear-mcp-server](https://github.com/jerhadf/linear-mcp-server), `index.ts` | `5e2cb621c52762618eb015b4a8d6bf884021b29e` | MIT, Copyright (c) 2024 |

Changes from the sources:

- `github.json`: 17 tools chosen for variety (enums, `const`, `anyOf`/`oneOf`, `$defs`/`$ref`, nested objects, arrays, defaults, output schemas). Kept: `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`; dropped: `icons` (base64 images) and `_meta`. The output schemas of `list_issues`, `list_pull_requests` and `list_branches` come from their `*_output.snap` files.
- `slack.json`, `google-maps.json`, `brave-search.json` and `linear.json`: the `const <name>: Tool = {...}` object literals, converted to JSON without running the TypeScript (strings joined with `+` are joined).
- `bikroybuddy.json`: the export's 8 tools at that commit, with `_meta` dropped. It grows as BikroyBuddy adds tools; re-export it with `bbscenario export-schemas` at a newer commit and update the commit above and the snapshot.
- `filesystem.json`: the server's own `tools/list` answer (its schemas are written with zod, so they exist as JSON only at run time), taken by running the npm package's `dist/index.js` with an empty allowed directory, `_meta` dropped.

These licences permit this use; the copyright notices above and the MIT permission notice apply to the MIT files (Apache-2.0 parts of `filesystem.json` are under the Apache License, Version 2.0):

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions: The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.
