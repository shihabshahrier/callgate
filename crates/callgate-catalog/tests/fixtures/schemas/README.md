# Real-world tool schemas (TYP-001, TYP-002)

Tool definitions from published MCP servers, for the stub generator's snapshot tests. Never from live products (LetX, offSchool, admax): CLAUDE.md and testing.md. BikroyBuddy's schemas join these once its MCP server exports them (#13).

| File | Source | Commit | Licence |
|---|---|---|---|
| `github.json` | [github/github-mcp-server](https://github.com/github/github-mcp-server), `pkg/github/__toolsnaps__/*.snap` | `f2a07cd13243ea9773a0ef42692e5b0e156f0951` | MIT, Copyright (c) 2025 GitHub |
| `slack.json` | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived), `src/slack/index.ts` | `9be4674d1ddf8c469e6461a27a337eeb65f76c2e` | MIT, Copyright (c) 2024 Anthropic, PBC |
| `google-maps.json` | same repository, `src/google-maps/index.ts` | same | same |
| `brave-search.json` | same repository, `src/brave-search/index.ts` | same | same |

Changes from the sources:

- `github.json`: 17 tools chosen for variety (enums, `const`, `anyOf`/`oneOf`, `$defs`/`$ref`, nested objects, arrays, defaults, output schemas). Kept: `name`, `title`, `description`, `inputSchema`, `outputSchema` and `annotations`; dropped: `icons` (base64 images) and `_meta`. The output schemas of `list_issues`, `list_pull_requests` and `list_branches` come from their `*_output.snap` files.
- The other three: the `const <name>: Tool = {...}` object literals, converted to JSON without running the TypeScript (strings joined with `+` are joined).

Both licences permit this use; the copyright notices above and the MIT permission notice apply to these files:

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions: The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.
