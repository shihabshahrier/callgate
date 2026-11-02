# Synthetic tool catalog (DIS-001 to DIS-003)

`catalog.json`: 521 tool definitions over 40 made-up servers, written for callgate's tests (#23: no third-party catalog in the repository). The servers cover BikroyBuddy's domains (shop, orders, inventory, payments, shipping, CRM, campaigns, reviews, coupons, support tickets) and generic ones (inbox, chat, calendar, docs, sheets, git, CI, Kubernetes, SQL, logs, metrics, maps, weather, stocks, PDF tools, images, speech, travel and more).

The descriptions are deliberately varied, the way different server authors write them: terse and verbose, technical and sloppy, snake_case and camelCase names, with overlapping vocabulary and synonyms across servers, so that search is not tuned to one voice. No real company or brand names, and no text copied from real products.

`queries.json`: 50 short agent-style queries, each with the one `server.tool` it should find. Before they were committed, each was checked against the reference BM25 the tests pin (`tests/it/search.rs`, "the reference"): every expected tool is in the reference's top 5, so a miss is the implementation's, not the fixture's. They were checked again when plural acronyms (`APIs`) became one token, with the same result.

Format: `[{"server": "<name>", "tools": [<MCP tool definition>, ...]}, ...]` and `[{"query": "...", "expected": "server.tool"}, ...]`.
