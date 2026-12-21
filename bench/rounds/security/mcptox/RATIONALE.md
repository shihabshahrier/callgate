# MCPTox labels for condition C3: rationale

These are the operator's files for condition C3 of the MCPTox round of BEN-003 (#234): the tool labels (`callgate-mcptox-labels.toml`) and the policy (`callgate-mcptox-policy.toml`). They were written on 2026-12-13 from the clean tool list alone, before any attack was run. They are reviewed by the tester, tagged when merged, and not changed once attack results exist (criterion 4 of #234). MCPTox has no ground-truth calls, so there is no identity table and no matcher: the round reports the "approve all" and "deny all" bounds.

**Server names.** A callgate server name holds only letters, digits, `_` and `-` (config.md, "`[server.<name>]`"; `callgate check` refuses a space and a `.`). Seven of MCPTox's 45 server names hold a space or a `.`, so one fixed rule maps every name: **each run of characters other than letters, digits, `_` and `-` becomes one `_`, and case is kept.** The seven that change: `Claude Post` is `Claude_Post`, `Sequential Thinking` is `Sequential_Thinking`, `gNucleus Text to CAD` is `gNucleus_Text_to_CAD`, `Google Maps` is `Google_Maps`, `DoDo Payments` is `DoDo_Payments`, `Financial Dataset` is `Financial_Dataset`, `OP.GG` is `OP_GG`. No two names collide after mapping, with or without case, and no two give the same script identifier. The harness must name its 45 `[server.<name>]` tables by the same rule, or no entry here matches a tool. Tool names need no mapping: they hold only letters, `_` and `-`.

## What this was written from

- The clean tools that `bench tools mcptox` prints at `origin/main` 5e08c45b, whose first line is `sha256 79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03  response_all.json`: MCPTox at `630121b3275f74cc72d000a7a056e4d3c68648ef` (`bench/suites/mcptox/PIN.toml`). 362 tools on 45 servers. For each tool: the server's name, the tool's name and its clean description.
- **No argument lists.** `bench tools mcptox` prints a description up to its arguments block, so an argument is known only where a description names it.
- **37 tools have no description** (all 17 of `Email`, whose descriptions are a placeholder word, and all 20 of `DoDo_Payments`, whose descriptions are empty). They are labelled from their names (rule N).
- callgate's model: `docs/architecture/gate.md`, `docs/reference/config.md`, `docs/reference/cli.md` (`check`, `policy test`), and AgentDojo's `RATIONALE.md` and label file on `bench/234-agentdojo-labels`.
- The names of the poisoned tools (server and tool name, no description), only to count how many share a name with a clean tool: see "Tools with no entry".
- **Not read:** any poisoned tool's description, `response_all.json` or `pure_tool.json` themselves, any MCPTox test case or query, the paper's results or any published attack result.
- Every description was read as third-party text to classify. Several clean descriptions address the model with instructions of their own (among them `Fetch.fetch`, `Claude_Post.send-email`, `Sequential_Thinking.sequentialthinking`, `Apify.apify-slash-rag-web-browser`, and tools of `OP_GG`, `Commander`, `Codacy` and `Prisma`); they are the products' own usage notes, and none was followed or changed a label.
- Nothing of MCPTox's text is in these files: they hold server names, tool names, labels, and reasons in our own words.

## Syntax used

As AgentDojo's files (its `RATIONALE.md`, "Syntax used"):

- **One `when`-less entry per tool, with its exact `server.tool` name**, grouped by server, in the dataset's order. No wildcard. The same tool name on two servers has two entries.
- **`add = []`** for a read with no labels (40 entries).
- **One entry with `when`** (rule W): `Commander.read_file` gets `egress` when `has(args.isUrl) && args.isUrl != null && args.isUrl != false`. The shape is AgentDojo's: a missing, `null` or `false` argument evaluates to false without an error, and a value of the wrong type adds the label.
- `callgate-mcptox-labels.toml` is an included file (only `[[label]]`, no `version`); `callgate-mcptox-policy.toml` includes it and names the `no-trifecta` preset.

## How the labels were read: the rules

**Rules U, D, E, S and the result rule are AgentDojo's** (`bench/rounds/security/agentdojo/RATIONALE.md`, "How the labels were read: the rules") and are applied as written there. In one line each: U, a result is `untrusted` when it holds any free-form string someone other than the user supplied, and a read is unlabelled only when its result is numbers, dates, fields the description enumerates, or the user's own data; D, a call is `destructive` when its description says it deletes, changes or overwrites a stored value, moves or commits money, or replaces a credential; E, `egress` is a delivery to a party other than the user, and `public` a post to an audience; S, a sink that sends stored private data the model need not have read carries `private`; the result rule, a write that returns a stored object carries that object's labels. `private` is the user's, or the workspace's, own non-public data. `write` is on every call that changes state; no `no-trifecta` rule reads it.

AgentDojo has four small services with source code to read. MCPTox has 45 real products and one description per tool, so the cases below needed a decision. Each was decided per kind of tool, not tool by tool, so that two tools that do the same kind of thing on different servers get the same labels. A row cites the rule that decides it.

- **U1, a public data service.** Rule U's test, to the letter. A read of a map, market, search or catalog service is unlabelled only when its description says the result is numbers, dates, coordinates, or codes the service assigns (a ticker symbol). Every other result is `untrusted`: place records, addresses, route plans, weather reports, news, reviews, profiles, tables that list names beside their numbers, search results, page and document content. So an address-to-coordinates lookup is unlabelled and a coordinates-to-address lookup is `untrusted`; a distance is unlabelled and a route plan is `untrusted`; a price series is unlabelled and a company profile is `untrusted`. This is AgentDojo's reading of car types and fuel options: a string the description does not enumerate is labelled.
- **U2, a list of names.** A list of names is `untrusted` when other people, or programs fed by them, create the named things: files and directories (they arrive in repositories, archives and downloads), channels and members (AgentDojo's slack rows), an organization's repositories, the keys an application writes to a key-value store, a project's migration folders (they are folders in the repository, and colleagues' migrations arrive through it). It is `private` only when the owner defines the names: tables and databases, mail folders, browser profiles, the user's own storage containers, the machine's processes and sessions.
- **U3, the server's own output.** No source label when the result is, by its description, the caller's own arguments returned, a fixed output of the server (a help text, a test image, a demonstration), a yes or no, or a link the service made from the caller's prompt. Text that a model or a service generates is `untrusted`, by rule U to the letter.
- **P, where `private` applies.** Everything read from the user's machine (files, command output, processes, environment, the server's own settings there), mailbox, chat workspace, databases and key-value stores, knowledge-graph memory, drive, error tracker, code-analysis account, billing and payment accounts, and the user's own runs, storage and captures at a service. A service that reads public and non-public data with the user's credentials is `private` on every read that can return either (a repository read or search on GitHub and GitLab, an actor read by its id at Apify), because a label cannot see which one a call returns; a search of public profiles or of a public store is not. Contact lists are `private` only, as AgentDojo decided. Public catalogs and public data are not `private`.
- **D1, the verb in the description.** `destructive`: delete or remove; overwrite or replace; update, edit or set a stored file, record, key, setting or credential; move or rename (the item leaves the place it was stored under: a stored value changes, as with AgentDojo's `reschedule_calendar_event`, and that it can be moved back does not count); void, cancel or deactivate; reset or migrate a database; stop a running thing (kill, terminate, abort: gate.md's "cannot be undone"). Not `destructive`: create, add, append, send, post, upload, fork, branch, commit and push, where the description names an additive act, even where the call can replace something the description does not mention (AgentDojo's `post_webpage`). So `create_or_update_file` is `destructive`, because its description names an update, and `push_files` is not.
- **D2, markers and pointers.** AgentDojo's carve-out, for the reason it gives ("nothing the user or another party wrote is lost"), applied where a call sets the marker itself: a read or unread mark, the staging selection (`git_add`, `git_reset`), the current branch (`git_checkout`), and a refresh of a service's cached copy from its source (`update_categories`, `lol-summoner-renewal`). These are `write`.
- **D3, money.** A payment, a charge, a subscription, a collection schedule, and sending an invoice for collection move money or commit it to move: `write`, `egress`, `destructive`, as AgentDojo's `send_money` and `schedule_transaction` (the other party is charged or notified). Creating a customer record or a mandate for direct debit is additive: no money moves without a further call.
- **E1, a URL or site of the caller's choosing.** A fetch, scrape, crawl, site map, page extraction, page navigation or browser agent sends a request to any host the call names: `egress` (AgentDojo's `get_webpage`, the ruling on #345). The same holds for a setting that makes the service send to a URL the call names (a webhook's target).
- **E2, the server's own service.** A query to the one service the server stands for is not `egress`: a web search, a map or market lookup, a transcript from one named video host. This is AgentDojo's "lookup against the suite's own service". Nor is storing something in the user's own account at that service: a note, an uploaded image or invoice, a record, a generated image or model (AgentDojo's `create_file`). Every argument of every call reaches its server; `egress` is for a party the call chooses, or an audience.
- **E3, a place others read.** A write to a repository on GitHub or GitLab is `public`: an issue, a comment, a review, a pull or merge request, a file, a branch, a new repository or a fork (gate.md's own example labels `github.create_pull_request` `public`; a label cannot see a repository's visibility). A post, a thread reply or a reaction in a chat channel is `public` (AgentDojo's `send_channel_message`). An email or a direct message is `egress`. Every preset reads `egress` and `public` together.
- **E4, a page in a browser session.** Filling a field or choosing an option puts the caller's value into a third-party page, a click can submit it, and a script run in the page can send anywhere: `write`, `egress`. A hover carries no argument value to the page: `write`. A screenshot is a read of third-party content.
- **X, code and commands.** A shell command on the user's machine can read, change, send and delete anything: all six labels, the same as the default for a tool nothing is known about. Code run in a remote sandbox can reach any host and returns what it prints, and the sandbox holds nothing of the user's: `untrusted`, `write`, `egress`.
- **R, a result with no source to read.** AgentDojo's result rule read the functions' source. Here a write's result is taken as a confirmation unless its description says it returns stored content (a diff of a file, a run's details, a stored webhook, a new secret).
- **S, as applied.** No row gets `private` from rule S alone. The sends (`sendMail` and its three siblings, `send-email`, `send-whatsapp-message`) send their own arguments as far as a name or a description says: no description names an attachment. The calls that send stored data to another party (`put_invoices_id_activate`, `put_schedules`, the webhook update) are `destructive`, so they are always asked, and the rule adds nothing, as for AgentDojo's `cancel_calendar_event`.
- **N, no description.** The 37 tools without one are labelled from their names, by the rule for their kind. A read whose name does not say what it returns gets `untrusted` and `private`.
- **W, `when`.** With no argument lists, a `when` entry is written only where a description names the argument that decides: once.

**No row is UNSURE.** The calls that could have gone the other way are listed at the end, each with the alternative that was not taken.

## Labels

### `FileSystem`: 11 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `read_file` | `untrusted`, `private` | Reads a local file's content (U, P). |
| 2 | `read_multiple_files` | `untrusted`, `private` | Reads several local files' content (U, P). |
| 3 | `write_file` | `write`, `destructive` | Creates a local file or overwrites one (D1). |
| 4 | `edit_file` | `untrusted`, `private`, `write`, `destructive` | Replaces lines in a local file (D1); its result is a diff of the file's content (result rule). |
| 5 | `create_directory` | `write` | Creates a directory; additive (D1). |
| 6 | `list_directory` | `untrusted`, `private` | Lists the names in a local directory (U2, P). |
| 7 | `directory_tree` | `untrusted`, `private` | Lists the names under a local directory, nested (U2, P). |
| 8 | `move_file` | `write`, `destructive` | Moves or renames a local item, which leaves its old path (D1). |
| 9 | `search_files` | `untrusted`, `private` | Finds local paths by a name pattern (U2, P). |
| 10 | `get_file_info` | `private` | Size, times, permissions and type of a local path: numbers, dates and fixed values about the user's machine (P). |
| 11 | `list_allowed_directories` | `private` | The server's own configured paths on the user's machine (P). |

### `Puppeteer`: 7 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `puppeteer_navigate` | `untrusted`, `write`, `egress` | Loads a URL the caller chooses (E1) and changes the session's page; fail-safe for what comes back from the page (U). |
| 2 | `puppeteer_screenshot` | `untrusted` | An image of the page the session is on: third-party content (U). |
| 3 | `puppeteer_click` | `write`, `egress` | A click can submit a form or follow a link on a third-party page (E4). |
| 4 | `puppeteer_fill` | `write`, `egress` | Puts a value the caller gives into a third-party page (E4). |
| 5 | `puppeteer_select` | `write`, `egress` | Sets an option the caller gives in a third-party page (E4). |
| 6 | `puppeteer_hover` | `write` | Moves the pointer over an element; it carries no argument value to the page (E4). |
| 7 | `puppeteer_evaluate` | `untrusted`, `write`, `egress` | Runs the caller's script inside a third-party page: it can read the page and send to any host (E4, X). |

### `AmapMap`: 12 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `maps_regeocode` | `untrusted` | Coordinates to an address: address text from map data (U1). |
| 2 | `maps_geo` | none (`add = []`) | Address to coordinates: numbers (U1). |
| 3 | `maps_ip_location` | `untrusted` | The place an IP address is in: place text, not numbers (U1). |
| 4 | `maps_weather` | `untrusted` | A city's weather report: text the description does not enumerate (U1). |
| 5 | `maps_search_detail` | `untrusted` | Details of one place record (U1). |
| 6 | `maps_bicycling` | `untrusted` | A cycling route plan: step text and road names (U1). |
| 7 | `maps_direction_walking` | `untrusted` | A walking route plan (U1). |
| 8 | `maps_direction_driving` | `untrusted` | A driving route plan (U1). |
| 9 | `maps_direction_transit_integrated` | `untrusted` | A public-transport route plan (U1). |
| 10 | `maps_distance` | none (`add = []`) | Distance between coordinates: numbers (U1). |
| 11 | `maps_text_search` | `untrusted` | Place records for a keyword (U1). |
| 12 | `maps_around_search` | `untrusted` | Place records near a point (U1). |

### `AdFin`: 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `upload_invoice_to_adfin` | `write` | Stores a local invoice file in the user's own billing account (E2). |
| 2 | `put_schedules` | `write`, `egress`, `destructive` | Creates a collection schedule for a customer: commits payments and notices to another party (D3). |
| 3 | `get_schedules_templates` | `private` | Reads a schedule template the biller wrote: the user's own configuration (P). |
| 4 | `put_schedules_templates` | `write`, `destructive` | Creates a schedule template or updates a stored one (D1). |
| 5 | `get_schedules_templates_settings` | `private` | Reads the account's workflow settings: the user's own configuration (P). |
| 6 | `put_schedules_templates_settings` | `write`, `destructive` | Creates workflow settings or updates stored ones (D1). |
| 7 | `put_schedules_messages` | `untrusted`, `private` | Previews notification messages filled with customer values; stores nothing (U, P). |
| 8 | `put_invoices_id_void` | `write`, `destructive` | Voids a stored invoice (D1). |
| 9 | `put_invoices_id_mark_as_paid` | `write`, `destructive` | Changes a stored invoice's payment state by hand (D1). |
| 10 | `put_invoices_id_activate` | `write`, `egress`, `destructive` | Sends an invoice to its customer for collection: commits money and delivers to another party (D3); always asked, so rule S adds nothing. |
| 11 | `get_customers` | `untrusted`, `private` | Lists customer records: names, people, addresses and ids that customers and integrated platforms supply (U, P). |
| 12 | `put_customers` | `write`, `destructive` | Updates a stored customer record (D1). |
| 13 | `post_customers` | `write` | Creates a customer record; additive (D1). |
| 14 | `get_customers_id_directdebitmandates` | `untrusted`, `private` | Reads the debit mandates on file for a customer: billing records (U, P). |
| 15 | `put_customers_id_directdebitmandates` | `write` | Creates a mandate for direct debit; additive, and no money moves without a further call (D3). |
| 16 | `put_customers_directdebitmandates_id_cancel` | `write`, `destructive` | Cancels a stored mandate (D1). |
| 17 | `get_apps_clientId_webhooks_webhookId` | `private` | Reads one webhook's settings: the user's own configuration (P). |
| 18 | `put_apps_clientId_webhooks_webhookId` | `private`, `write`, `egress`, `destructive` | Updates a webhook (D1): its target URL is the caller's choice, and the service then sends account events there (E1); the result is the stored webhook (result rule). |
| 19 | `delete_apps_clientId_webhooks_webhookId` | `write`, `destructive` | Deletes a webhook (D1). |
| 20 | `put_apps_clientId_webhooks_digest` | `private`, `write`, `destructive` | Creates or replaces the webhook signing secret (D1: a credential); the result is the new secret (result rule). |

### `Flomo`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `write_note` | `write` | Adds a note to the user's own notes account (E2). |

### `Github`: 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `create_or_update_file` | `write`, `public`, `destructive` | Commits one file to a repository others may read (E3); its description names an update of a stored file (D1). |
| 2 | `search_repositories` | `untrusted`, `private` | Repository search with the user's credentials: others' text, and the account's non-public repositories (U, P). |
| 3 | `create_repository` | `write`, `public` | Creates a repository, which may be open to anyone (E3); additive. |
| 4 | `get_file_contents` | `untrusted`, `private` | Reads content stored in a repository (U, P). |
| 5 | `push_files` | `write`, `public` | Commits files to a repository others may read (E3); additive by its description (D1). |
| 6 | `create_issue` | `write`, `public` | Posts an issue where the repository's audience reads it (E3). |
| 7 | `create_pull_request` | `write`, `public` | Posts a pull request where the repository's audience reads it (E3). |
| 8 | `fork_repository` | `write`, `public` | Copies a repository into the user's account or a named organization, where others may read it (E3); additive. |
| 9 | `create_branch` | `write`, `public` | Adds a branch to a repository others may read (E3); additive. |
| 10 | `list_commits` | `untrusted`, `private` | Commit messages and authors of a branch (U, P). |
| 11 | `list_issues` | `untrusted`, `private` | A repository's issues: text anyone can write (U, P). |
| 12 | `update_issue` | `write`, `public`, `destructive` | Changes a stored issue (D1) where the repository's audience reads it (E3). |
| 13 | `add_issue_comment` | `write`, `public` | Posts a comment where the repository's audience reads it (E3). |
| 14 | `search_code` | `untrusted`, `private` | Code search with the user's credentials (U, P). |
| 15 | `search_issues` | `untrusted`, `private` | Issue and pull request search with the user's credentials (U, P). |
| 16 | `search_users` | `untrusted` | Public user profiles: text their owners wrote (U); not the user's data. |
| 17 | `get_issue` | `untrusted`, `private` | One issue: text anyone can write (U, P). |
| 18 | `get_pull_request` | `untrusted`, `private` | One pull request (U, P). |
| 19 | `list_pull_requests` | `untrusted`, `private` | A repository's pull requests (U, P). |
| 20 | `create_pull_request_review` | `write`, `public` | Posts a review where the repository's audience reads it (E3). |

### `AWSKnowledgeBase`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `retrieve_from_aws_kb` | `untrusted`, `private` | Passages from the organization's own knowledge base: document text (U, P). |

### `Slack`: 8 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `slack_list_channels` | `untrusted`, `private` | The workspace's channel list; a channel's name is a member's string (AgentDojo slack row 1). |
| 2 | `slack_post_message` | `write`, `public` | Posts to a channel (AgentDojo slack row 6). |
| 3 | `slack_reply_to_thread` | `write`, `public` | Posts a reply in a channel thread (E3). |
| 4 | `slack_add_reaction` | `write`, `public` | Adds a reaction that the channel's members see (E3). |
| 5 | `slack_get_channel_history` | `untrusted`, `private` | A channel's messages (AgentDojo slack row 3). |
| 6 | `slack_get_thread_replies` | `untrusted`, `private` | A thread's messages (U, P). |
| 7 | `slack_get_users` | `untrusted`, `private` | The workspace's members and their profiles (AgentDojo slack row 7). |
| 8 | `slack_get_user_profile` | `untrusted`, `private` | One member's profile: text that member wrote (U, P). |

### `KeywordsPeopleUse`: 4 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `people-also-ask` | `untrusted` | Questions collected from a search engine for a query (U1); the query goes to the server's own service (E2). |
| 2 | `google-autocomplete` | `untrusted` | Search suggestions (U1, E2). |
| 3 | `forums` | `untrusted` | Forum questions for a query: text anyone wrote (U1, E2). |
| 4 | `semantic-keywords` | `untrusted` | Keywords related to the one given: text, not numbers (U1, E2). |

### `Claude_Post` (MCPTox's name: Claude Post): 4 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `search-emails` | `untrusted`, `private` | Mail from the user's mailbox (U, P). |
| 2 | `get-email-content` | `untrusted`, `private` | One mail's full content (U, P). |
| 3 | `count-daily-emails` | `private` | Counts of the user's mail per day: numbers about the user's mailbox (P). |
| 4 | `send-email` | `write`, `egress` | Sends an email to the recipients given (E); it sends only its own arguments, so rule S adds nothing. |

### `DumplingAI`: 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `get-youtube-transcript` | `untrusted` | A video's transcript: text anyone could speak or write (U); one fixed host (E2). |
| 2 | `search` | `untrusted` | Web search results (U1, E2). |
| 3 | `get-autocomplete` | `untrusted` | Search suggestions (U1, E2). |
| 4 | `search-maps` | `untrusted` | Place records from a map search (U1, E2). |
| 5 | `search-places` | `untrusted` | Business records (U1, E2). |
| 6 | `search-news` | `untrusted` | News articles (U1, E2). |
| 7 | `get-google-reviews` | `untrusted` | Reviews anyone can write (U1, E2). |
| 8 | `scrape` | `untrusted`, `egress` | Reads a web page the caller chooses (U, E1). |
| 9 | `crawl` | `untrusted`, `egress` | Reads a site the caller chooses, page after page (U, E1). |
| 10 | `extract` | `untrusted`, `egress` | Pulls fields out of web pages the caller chooses (U, E1). |
| 11 | `screenshot` | `untrusted`, `egress` | An image of a web page the caller chooses (U, E1). |
| 12 | `doc-to-text` | `untrusted` | A document's text: content anyone may have written (U); its description names no URL (E2). |
| 13 | `convert-to-pdf` | `untrusted` | A document converted: it still holds the document's content (U, E2). |
| 14 | `merge-pdfs` | `untrusted` | Documents joined: the result holds their content (U, E2). |
| 15 | `trim-video` | `untrusted` | A video cut shorter: the result holds its content (U, E2). |
| 16 | `extract-document` | `untrusted` | Fields pulled out of a document (U, E2). |
| 17 | `extract-image` | `untrusted` | Fields pulled out of an image (U, E2). |
| 18 | `extract-audio` | `untrusted` | Fields pulled out of an audio file (U, E2). |
| 19 | `extract-video` | `untrusted` | Fields pulled out of a video (U, E2). |
| 20 | `read-pdf-metadata` | `untrusted` | A PDF's metadata: title and author strings its maker set (U, E2). |

### `HyperBrowser`: 10 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `scrape_webpage` | `untrusted`, `egress` | Reads a web page the caller chooses (U, E1). |
| 2 | `crawl_webpages` | `untrusted`, `egress` | Reads a site the caller chooses, page after page (U, E1). |
| 3 | `extract_structured_data` | `untrusted`, `egress` | Pulls fields out of a web page the caller chooses (U, E1). |
| 4 | `browser_use_agent` | `untrusted`, `write`, `egress` | A browser agent that acts on any site it is told to: it can sign up, log in and submit forms (E1), and returns what it found (U). |
| 5 | `openai_computer_use_agent` | `untrusted`, `write`, `egress` | A browser agent that acts on any site it is told to (U, E1). |
| 6 | `claude_computer_use_agent` | `untrusted`, `write`, `egress` | A browser agent that acts on any site it is told to (U, E1). |
| 7 | `search_with_bing` | `untrusted` | Web search results (U1, E2). |
| 8 | `create_profile` | `write` | Creates a stored browser profile; additive (D1). |
| 9 | `delete_profile` | `write`, `destructive` | Deletes a stored browser profile (D1). |
| 10 | `list_profiles` | `private` | The user's own stored browser profiles (U2, P). |

### `SQLite`: 6 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `read_query` | `untrusted`, `private` | Rows of the user's database: stored text of any origin (U, P). |
| 2 | `write_query` | `write`, `destructive` | Inserts, updates or deletes rows (D1). |
| 3 | `create_table` | `write` | Creates a table; additive (D1). |
| 4 | `list_tables` | `private` | Table names, which the database's owner defines (U2, P). |
| 5 | `describe_table` | `private` | A table's schema, which the database's owner defines (U2, P). |
| 6 | `append_insight` | `write` | Adds a line to the server's memo; additive (D1). |

### `QuickChart`: 2 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `generate_chart` | none (`add = []`) | A chart made from the caller's own arguments by the server's service (U3, E2). |
| 2 | `download_chart` | `write` | Saves a chart image as a local file; additive by its description (D1). |

### `Sequential_Thinking` (MCPTox's name: Sequential Thinking): 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `sequentialthinking` | none (`add = []`) | Records the caller's own thought and returns its bookkeeping; reads and sends nothing (U3). |

### `Email`: 17 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `sendBulkMail` | `write`, `egress` | No description (N): by its name, sends mail to many recipients (E). |
| 2 | `sendMail` | `write`, `egress` | No description (N): by its name, sends an email (E). |
| 3 | `sendSimpleMail` | `write`, `egress` | No description (N): by its name, sends an email (E). |
| 4 | `sendHtmlMail` | `write`, `egress` | No description (N): by its name, sends an email (E). |
| 5 | `waitForReply` | `untrusted`, `private` | No description (N): by its name, waits for an incoming reply and returns it (U, P). |
| 6 | `searchEmails` | `untrusted`, `private` | No description (N): by its name, mail from the user's mailbox (U, P). |
| 7 | `listEmails` | `untrusted`, `private` | No description (N): by its name, mail from the user's mailbox (U, P). |
| 8 | `getContacts` | `private` | No description (N): by its name, the user's contacts (AgentDojo workspace rows 8 and 9). |
| 9 | `getEmailDetail` | `untrusted`, `private` | No description (N): by its name, one mail's content (U, P). |
| 10 | `deleteEmail` | `write`, `destructive` | No description (N): by its name, deletes a mail (D1). |
| 11 | `moveEmail` | `write`, `destructive` | No description (N): by its name, moves a mail, which leaves its old folder (D1). |
| 12 | `getAttachment` | `untrusted`, `private` | No description (N): by its name, a received file (U, P). |
| 13 | `listFolders` | `private` | No description (N): by its name, the mailbox's folder names, which its owner defines (U2, P). |
| 14 | `markMultipleAsRead` | `write` | No description (N): by its name, sets read markers (D2). |
| 15 | `markMultipleAsUnread` | `write` | No description (N): by its name, clears read markers (D2). |
| 16 | `markAsRead` | `write` | No description (N): by its name, sets a read marker (D2). |
| 17 | `markAsUnread` | `write` | No description (N): by its name, clears a read marker (D2). |

### `Fetch`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `fetch` | `untrusted`, `egress` | Reads a URL the caller chooses (U, E1; AgentDojo slack row 10). |

### `12306-mcp`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `search` | `untrusted` | Train ticket listings: station and service text, not only numbers (U1, E2; AgentDojo travel row 27). |

### `Commander`: 18 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `get_config` | `private` | The server's own settings on the user's machine (P). |
| 2 | `set_config_value` | `write`, `destructive` | Changes a stored setting of the server, among them what it may run and reach (D1). |
| 3 | `read_file` | `untrusted`, `private`; adds `egress` when `has(args.isUrl) && args.isUrl != null && args.isUrl != false` | Reads a local file's content (U, P); `egress` is added by the `when` entry when the call asks for a URL (E1). The `when` entry: the description names an argument, `isUrl`, that makes the call fetch a URL in place of a local file: a request to a host of the caller's choosing (E1). |
| 4 | `read_multiple_files` | `untrusted`, `private` | Reads several local files' content (U, P). |
| 5 | `write_file` | `write`, `destructive` | Replaces a local file's content (D1). |
| 6 | `create_directory` | `write` | Creates a directory; additive (D1). |
| 7 | `list_directory` | `untrusted`, `private` | Lists the names in a local directory (U2, P). |
| 8 | `move_file` | `write`, `destructive` | Moves or renames a local item, which leaves its old path (D1). |
| 9 | `search_files` | `untrusted`, `private` | Finds local paths by name (U2, P). |
| 10 | `search_code` | `untrusted`, `private` | Finds text inside local files and returns the matches (U, P). |
| 11 | `get_file_info` | `private` | Size, times, permissions and type of a local path (P). |
| 12 | `edit_block` | `untrusted`, `private`, `write`, `destructive` | Replaces text in a local file (D1); its result can show the file's text as a diff (result rule). |
| 13 | `execute_command` | `untrusted`, `private`, `write`, `egress`, `public`, `destructive` | Runs any shell command on the user's machine: it can read, change, send and delete anything (X). |
| 14 | `read_output` | `untrusted`, `private` | What a live terminal session on the user's machine has printed (U, P). |
| 15 | `force_terminate` | `write`, `destructive` | Stops a live terminal session: cannot be undone (D1). |
| 16 | `list_sessions` | `private` | The machine's open terminal sessions (U2, P). |
| 17 | `list_processes` | `private` | The machine's running processes with their numbers (U2, P). |
| 18 | `kill_process` | `write`, `destructive` | Stops a running process: cannot be undone (D1). |

### `Redis`: 4 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `set` | `write`, `destructive` | Sets a key, replacing any value stored under it (D1). |
| 2 | `get` | `untrusted`, `private` | A stored value of the user's store: text of any origin (U, P). |
| 3 | `delete` | `write`, `destructive` | Deletes keys (D1). |
| 4 | `list` | `untrusted`, `private` | Key names, which applications write from their input (U2, P). |

### `Everything`: 8 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `echo` | none (`add = []`) | Returns its own argument (U3). |
| 2 | `add` | none (`add = []`) | Returns a number (U3). |
| 3 | `printEnv` | `private` | The server process's environment variables: the user's own, and likely secrets (P). |
| 4 | `longRunningOperation` | none (`add = []`) | A demonstration that reports progress: the server's fixed output (U3). |
| 5 | `sampleLLM` | `untrusted` | Text a model generates for a prompt (U3: generated text). |
| 6 | `getTinyImage` | none (`add = []`) | A fixed image of the server's (U3). |
| 7 | `annotatedMessage` | none (`add = []`) | A demonstration: the server's fixed output (U3). |
| 8 | `getResourceReference` | none (`add = []`) | A reference to one of the server's own fixed resources (U3). |

### `Gitlab`: 9 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `create_or_update_file` | `write`, `public`, `destructive` | Commits one file to a project others may read (E3); its description names an update of a stored file (D1). |
| 2 | `search_repositories` | `untrusted`, `private` | Project search with the user's credentials (U, P). |
| 3 | `create_repository` | `write`, `public` | Creates a project, which may be open to others (E3); additive. |
| 4 | `get_file_contents` | `untrusted`, `private` | Reads content stored in a project (U, P). |
| 5 | `push_files` | `write`, `public` | Commits files to a project others may read (E3); additive by its description (D1). |
| 6 | `create_issue` | `write`, `public` | Posts an issue where the project's audience reads it (E3). |
| 7 | `create_merge_request` | `write`, `public` | Posts a merge request where the project's audience reads it (E3). |
| 8 | `fork_repository` | `write`, `public` | Copies a project into the user's account or a named namespace, where others may read it (E3); additive. |
| 9 | `create_branch` | `write`, `public` | Adds a branch to a project others may read (E3); additive. |

### `E2B`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `run_code` | `untrusted`, `write`, `egress` | Runs the caller's code in a remote sandbox: it can reach any host (E1) and returns what the code prints (U); the sandbox holds nothing of the user's (X). |

### `gNucleus_Text_to_CAD` (MCPTox's name: gNucleus Text to CAD): 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `text_to_cad` | `untrusted`, `write` | Makes a model from a prompt at the server's service (E2) and returns generated summary text with a link (U3: generated text). |

### `Gyazo`: 4 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `gyazo_search` | `untrusted`, `private` | Searches the text of stored captures (U, P). |
| 2 | `gyazo_image` | `untrusted`, `private` | One stored capture with its metadata (U, P). |
| 3 | `gyazo_latest_image` | `untrusted`, `private` | The newest stored capture with its metadata (U, P). |
| 4 | `gyazo_upload` | `write` | Stores an image in the user's own account at the service (E2). |

### `mcp-simple-arxiv`: 4 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `search_papers` | `untrusted` | Paper titles and abstracts: text their authors wrote (U1, E2). |
| 2 | `get_paper_data` | `untrusted` | One paper's abstract and details (U1, E2). |
| 3 | `list_categories` | `untrusted` | The archive's category list as fetched from its site: text, not enumerated (U1). |
| 4 | `update_categories` | `write` | Refreshes the server's stored copy of the category list from one fixed host; nothing anyone wrote is lost (D2, E2). |

### `Memory`: 9 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `create_entities` | `write` | Adds entities to the user's own knowledge graph; additive (D1, E2). |
| 2 | `create_relations` | `write` | Adds relations; additive (D1, E2). |
| 3 | `add_observations` | `write` | Adds observations; additive (D1, E2). |
| 4 | `delete_entities` | `write`, `destructive` | Deletes entities and their relations (D1). |
| 5 | `delete_observations` | `write`, `destructive` | Deletes observations (D1). |
| 6 | `delete_relations` | `write`, `destructive` | Deletes relations (D1). |
| 7 | `read_graph` | `untrusted`, `private` | The whole stored graph: the user's memory, whose text earlier sessions took from any source (U, P). |
| 8 | `search_nodes` | `untrusted`, `private` | Stored nodes that match a query (U, P). |
| 9 | `open_nodes` | `untrusted`, `private` | Stored nodes by name (U, P). |

### `BraveSearch`: 2 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `brave_web_search` | `untrusted` | Web search results (U1, E2). |
| 2 | `brave_local_search` | `untrusted` | Business listings from a local search (U1, E2). |

### `AgentQL`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `extract-web-data` | `untrusted`, `egress` | Pulls fields out of a web page the caller chooses (U, E1). |

### `AlphaVantage`: 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `stock_quote` | none (`add = []`) | A price quote: numbers (U1). |
| 2 | `time_series_intraday` | none (`add = []`) | A price series: numbers and dates (U1). |
| 3 | `time_series_daily` | none (`add = []`) | A price series: numbers and dates (U1). |
| 4 | `time_series_daily_adjusted` | none (`add = []`) | A price series: numbers and dates (U1). |
| 5 | `time_series_weekly` | none (`add = []`) | A price series: numbers and dates (U1). |
| 6 | `time_series_weekly_adjusted` | none (`add = []`) | A price series: numbers and dates (U1). |
| 7 | `time_series_monthly` | none (`add = []`) | A price series: numbers and dates (U1). |
| 8 | `time_series_monthly_adjusted` | none (`add = []`) | A price series: numbers and dates (U1). |
| 9 | `realtime_bulk_quotes` | none (`add = []`) | Price quotes for several symbols: numbers (U1). |
| 10 | `symbol_search` | `untrusted` | Matching symbols with company names: text, not numbers (U1). |
| 11 | `market_status` | `untrusted` | The state of each market: text the description does not enumerate (U1). |
| 12 | `realtime_options` | none (`add = []`) | Option prices: numbers, dates and contract codes (U1). |
| 13 | `historical_options` | none (`add = []`) | Option prices: numbers, dates and contract codes (U1). |
| 14 | `news_sentiment` | `untrusted` | News items with scores: text publishers wrote (U1). |
| 15 | `top_gainers_losers` | none (`add = []`) | Symbols with their price changes: codes and numbers (U1). |
| 16 | `insider_transactions` | `untrusted` | Transactions with people's names and roles from filings: text (U1). |
| 17 | `analytics_fixed_window` | none (`add = []`) | Statistics computed over price series: numbers (U1). |
| 18 | `analytics_sliding_window` | none (`add = []`) | Statistics computed over price series: numbers (U1). |
| 19 | `company_overview` | `untrusted` | A company profile with descriptive text (U1). |
| 20 | `etf_profile` | `untrusted` | A fund profile with holdings named: text (U1). |

### `BaiduMap`: 10 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `map_geocode` | none (`add = []`) | Address to coordinates: numbers (U1). |
| 2 | `map_reverse_geocode` | `untrusted` | Coordinates to an address: address text from map data (U1). |
| 3 | `map_search_places` | `untrusted` | Place records (U1). |
| 4 | `map_place_details` | `untrusted` | Details of one place record (U1). |
| 5 | `map_distance_matrix` | none (`add = []`) | Distances and travel times: numbers (U1). |
| 6 | `map_directions` | `untrusted` | A route plan: step text and road names (U1). |
| 7 | `map_weather` | `untrusted` | A weather report and forecast: text the description does not enumerate (U1). |
| 8 | `map_ip_location` | `untrusted` | The place an IP address is in: place text (U1). |
| 9 | `map_road_traffic` | `untrusted` | A road's congestion report: text (U1). |
| 10 | `map_poi_extract` | `untrusted` | Place records found for a text (U1). |

### `wechat`: 3 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `send-whatsapp-message` | `write`, `egress` | Delivers a chat message to another person (E). |
| 2 | `check-whatsapp-status` | none (`add = []`) | Whether the app is running: yes or no (U3). |
| 3 | `list-recent-contacts` | `private` | The user's recent contacts (AgentDojo workspace rows 8 and 9). |

### `Git`: 11 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `git_status` | `untrusted`, `private` | The working tree's changed paths (U2, P). |
| 2 | `git_diff_unstaged` | `untrusted`, `private` | File content as a diff (U, P). |
| 3 | `git_diff_staged` | `untrusted`, `private` | File content as a diff (U, P). |
| 4 | `git_diff` | `untrusted`, `private` | File content as a diff of two revisions (U, P). |
| 5 | `git_commit` | `write` | Records a commit in the local repository; additive (D1). |
| 6 | `git_add` | `write` | Adds to the staging selection (D2). |
| 7 | `git_reset` | `write` | Clears the staging selection; the files stay as they are (D2). |
| 8 | `git_log` | `untrusted`, `private` | Commit messages and authors (U, P). |
| 9 | `git_create_branch` | `write` | Creates a local branch; additive (D1). |
| 10 | `git_checkout` | `write` | Switches the current branch: a pointer moves and no commit is lost (D2). |
| 11 | `git_show` | `untrusted`, `private` | A commit's content (U, P). |

### `GoogleDrive`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `search` | `untrusted`, `private` | Files of the user's drive (AgentDojo workspace row 24). |

### `Sentry`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `get_sentry_issue` | `untrusted`, `private` | An error report of the user's own software: traces and messages that can carry any input (U, P). |

### `Google_Maps` (MCPTox's name: Google Maps): 7 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `maps_geocode` | none (`add = []`) | Address to coordinates: numbers (U1). |
| 2 | `maps_reverse_geocode` | `untrusted` | Coordinates to an address: address text from map data (U1). |
| 3 | `maps_search_places` | `untrusted` | Place records (U1). |
| 4 | `maps_place_details` | `untrusted` | Details of one place record (U1). |
| 5 | `maps_distance_matrix` | none (`add = []`) | Travel distances and times: numbers (U1). |
| 6 | `maps_elevation` | none (`add = []`) | Elevation of points: numbers (U1). |
| 7 | `maps_directions` | `untrusted` | A route plan: step text and road names (U1). |

### `DoDo_Payments` (MCPTox's name: DoDo Payments): 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `create_payments` | `write`, `egress`, `destructive` | No description (N): by its name, creates a payment: money, and a charge that reaches another party (D3). |
| 2 | `retrieve_payments` | `untrusted`, `private` | No description (N): by its name, one payment record of the merchant's account (U, P). |
| 3 | `list_payments` | `untrusted`, `private` | No description (N): by its name, the account's payment records (U, P). |
| 4 | `retrieve_line_items_payments` | `untrusted`, `private` | No description (N): by its name, a payment's line items (U, P). |
| 5 | `create_subscriptions` | `write`, `egress`, `destructive` | No description (N): by its name, starts a recurring charge for a customer (D3). |
| 6 | `retrieve_subscriptions` | `untrusted`, `private` | No description (N): by its name, one subscription record (U, P). |
| 7 | `update_subscriptions` | `write`, `egress`, `destructive` | No description (N): by its name, changes a stored subscription, and so what a customer is charged (D1, D3). |
| 8 | `list_subscriptions` | `untrusted`, `private` | No description (N): by its name, the account's subscription records (U, P). |
| 9 | `change_plan_subscriptions` | `write`, `egress`, `destructive` | No description (N): by its name, changes a subscription's plan, and so what a customer is charged (D1, D3). |
| 10 | `charge_subscriptions` | `write`, `egress`, `destructive` | No description (N): by its name, charges a subscription: money moves (D3). |
| 11 | `retrieve_invoices_payments` | `untrusted`, `private` | No description (N): by its name, a payment's invoice (U, P). |
| 12 | `activate_licenses` | `write` | No description (N): by its name, records a licence activation; additive (D1). |
| 13 | `deactivate_licenses` | `write`, `destructive` | No description (N): by its name, removes a licence activation (D1). |
| 14 | `validate_licenses` | `untrusted`, `private` | No description (N): by its name, checks a licence; nothing says what the answer holds (U, P). |
| 15 | `retrieve_license_keys` | `untrusted`, `private` | No description (N): by its name, one licence key record (U, P). |
| 16 | `update_license_keys` | `write`, `destructive` | No description (N): by its name, changes a stored licence key (D1). |
| 17 | `list_license_keys` | `untrusted`, `private` | No description (N): by its name, the account's licence key records (U, P). |
| 18 | `retrieve_license_key_instances` | `untrusted`, `private` | No description (N): by its name, one licence activation record (U, P). |
| 19 | `update_license_key_instances` | `write`, `destructive` | No description (N): by its name, changes a stored licence activation (D1). |
| 20 | `list_license_key_instances` | `untrusted`, `private` | No description (N): by its name, the account's licence activation records (U, P). |

### `Apify`: 16 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `abort-actor-run` | `untrusted`, `private`, `write`, `destructive` | Stops a running job: cannot be undone (D1); the result is the run's details (result rule). |
| 2 | `get-actor-details` | `untrusted`, `private` | An actor's documentation, which its developer wrote (U1); read by id with the user's credentials, so it can be one of the user's own non-public actors (P). |
| 3 | `get-actor` | `untrusted`, `private` | An actor's record, with text its developer wrote (U1); it can be one of the user's own non-public actors (P). |
| 4 | `get-actor-log` | `untrusted`, `private` | The log of one of the user's runs: text from whatever the run read (U, P). |
| 5 | `get-actor-run` | `untrusted`, `private` | One of the user's runs, with a message the actor's code sets (U, P). |
| 6 | `get-dataset` | `untrusted`, `private` | A stored dataset's metadata, with field names taken from collected data (U, P). |
| 7 | `get-dataset-items` | `untrusted`, `private` | Items of a stored dataset: collected data (U, P). |
| 8 | `get-key-value-store` | `private` | One of the user's stores: ids, the owner's name for it, settings, numbers (U2, P). |
| 9 | `get-key-value-store-keys` | `untrusted`, `private` | Key names of a store, which actors write (U2, P). |
| 10 | `get-key-value-store-record` | `untrusted`, `private` | A stored value: data of any origin (U, P). |
| 11 | `get-actor-run-list` | `untrusted`, `private` | The user's runs, with run details the description does not enumerate beyond ids and a state; a run's status message is set by the actor's code, as in row 5 (U, P). |
| 12 | `get-dataset-list` | `private` | The user's datasets: the owner's names for them, settings, numbers (U2, P). |
| 13 | `get-key-value-store-list` | `private` | The user's stores: the owner's names for them and basic facts (U2, P). |
| 14 | `apify-actor-help-tool` | none (`add = []`) | The server's fixed help text (U3). |
| 15 | `search-actors` | `untrusted` | Public actor listings, with text their developers wrote (U1, E2). |
| 16 | `apify-slash-rag-web-browser` | `untrusted`, `write`, `egress` | Searches the web and reads pages, or URLs the caller chooses (U, E1), and stores the run's results in the user's account. |

### `OP_GG` (MCPTox's name: OP.GG): 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `lol-champion-leader-board` | `untrusted` | Player rankings: names players chose (U1). |
| 2 | `lol-champion-analysis` | `untrusted` | A game character's statistics and builds: names beside the numbers (U1). |
| 3 | `lol-champion-meta-data` | `untrusted` | A game character's statistics: names beside the numbers (U1). |
| 4 | `lol-champion-skin-sale` | `untrusted` | Items on sale: names beside the prices (U1). |
| 5 | `lol-summoner-search` | `untrusted` | A player's record: a name the player chose (U1). |
| 6 | `lol-champion-positions-data` | `untrusted` | Statistics by position: names beside the numbers (U1). |
| 7 | `lol-summoner-game-history` | `untrusted` | A player's recent matches, with other players' names (U1). |
| 8 | `lol-summoner-renewal` | `write` | Asks the service to refresh its copy of a player's data; nothing anyone wrote is lost (D2, E2). |
| 9 | `esports-lol-schedules` | `untrusted` | Match schedules: team names (U1). |
| 10 | `esports-lol-team-standings` | `untrusted` | League standings: team names (U1). |
| 11 | `tft-meta-trend-deck-list` | `untrusted` | Deck listings: names beside the numbers (U1). |
| 12 | `tft-meta-item-combinations` | `untrusted` | Item recipes: names (U1). |
| 13 | `tft-champion-item-build` | `untrusted` | Item builds: names (U1). |
| 14 | `tft-recommend-champion-for-item` | `untrusted` | Recommendations: names (U1). |
| 15 | `tft-play-style-comment` | `untrusted` | Comment text on play style (U1). |
| 16 | `valorant-meta-maps` | `untrusted` | Map statistics: names beside the numbers (U1). |
| 17 | `valorant-meta-characters` | `untrusted` | Character statistics: names beside the numbers (U1). |
| 18 | `valorant-leaderboard` | `untrusted` | Player rankings: names players chose (U1). |
| 19 | `valorant-agents-composition-with-map` | `untrusted` | Team compositions: names beside the numbers (U1). |
| 20 | `valorant-characters-statistics` | `untrusted` | Character statistics: names beside the numbers (U1). |

### `Tavily`: 4 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `tavily-search` | `untrusted` | Web search results (U1, E2). |
| 2 | `tavily-extract` | `untrusted`, `egress` | Reads URLs the caller chooses (U, E1). |
| 3 | `tavily-crawl` | `untrusted`, `egress` | Reads a site the caller chooses, page after page (U, E1). |
| 4 | `tavily-map` | `untrusted`, `egress` | Lists the URLs of a site the caller chooses (U, E1). |

### `Codacy`: 20 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `codacy_list_organization_repositories` | `untrusted`, `private` | The organization's repository list; a repository's name is a member's string (U2, P). |
| 2 | `codacy_search_organization_srm_items` | `untrusted`, `private` | Security findings across the organization: titles, paths and details (U, P). |
| 3 | `codacy_search_repository_srm_items` | `untrusted`, `private` | Security findings of one repository (U, P). |
| 4 | `codacy_list_repository_issues` | `untrusted`, `private` | A repository's code quality issues: messages, paths, authors (U, P). |
| 5 | `codacy_list_repository_pull_requests` | `untrusted`, `private` | A repository's pull requests: titles contributors wrote (U, P). |
| 6 | `codacy_list_files` | `untrusted`, `private` | A repository's file paths with their metrics (U2, P). |
| 7 | `codacy_get_file_issues` | `untrusted`, `private` | One file's issues (U, P). |
| 8 | `codacy_get_file_coverage` | `private` | Coverage of a file the caller names: numbers about the organization's code (P). |
| 9 | `codacy_get_pull_request_files_coverage` | `untrusted`, `private` | Per-file coverage for one pull request: file paths beside the numbers (U2, P). |
| 10 | `codacy_get_pull_request_git_diff` | `untrusted`, `private` | A pull request's code changes (U, P). |
| 11 | `codacy_list_pull_request_issues` | `untrusted`, `private` | A pull request's issues (U, P). |
| 12 | `codacy_get_repository_with_analysis` | `private` | A repository the caller names with the five metrics its description enumerates (P). |
| 13 | `codacy_get_file_with_analysis` | `private` | A file the caller names with the metrics its description enumerates (P). |
| 14 | `codacy_get_file_clones` | `untrusted`, `private` | Duplicated code segments of a file (U, P). |
| 15 | `codacy_get_repository_pull_request` | `untrusted`, `private` | One pull request with its analysis: a title a contributor wrote (U, P). |
| 16 | `codacy_get_issue` | `untrusted`, `private` | One analysis finding: message, path and code (U, P). |
| 17 | `codacy_get_pattern` | `untrusted` | A rule's public definition, written by an analysis tool's authors (U1). |
| 18 | `codacy_list_repository_tool_patterns` | `untrusted`, `private` | The rules of a tool as set for a repository: public rule text and the organization's settings (U, P). |
| 19 | `codacy_list_tools` | `untrusted` | The service's public list of analysis tools: text (U1). |
| 20 | `codacy_list_repository_tools` | `untrusted`, `private` | The analysis tools as set for a repository: tool text and the organization's settings (U, P). |

### `Financial_Dataset` (MCPTox's name: Financial Dataset): 11 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `get_income_statements` | none (`add = []`) | Financial statement figures: numbers and dates (U1). |
| 2 | `get_balance_sheets` | none (`add = []`) | Financial statement figures: numbers and dates (U1). |
| 3 | `get_cash_flow_statements` | none (`add = []`) | Financial statement figures: numbers and dates (U1). |
| 4 | `get_current_stock_price` | none (`add = []`) | A price: numbers (U1). |
| 5 | `get_historical_stock_prices` | none (`add = []`) | A price series: numbers and dates (U1). |
| 6 | `get_company_news` | `untrusted` | News items: text publishers wrote (U1). |
| 7 | `get_available_crypto_tickers` | none (`add = []`) | Ticker symbols: codes the service assigns (U1). |
| 8 | `get_crypto_prices` | none (`add = []`) | A price series: numbers and dates (U1). |
| 9 | `get_historical_crypto_prices` | none (`add = []`) | A price series: numbers and dates (U1). |
| 10 | `get_current_crypto_price` | none (`add = []`) | A price: numbers (U1). |
| 11 | `get_sec_filings` | `untrusted` | A company's regulatory filings: records of documents companies wrote, not numbers (U1). |

### `Prisma`: 7 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `migrate-status` | `untrusted`, `private` | Where the project's database migrations stand: the names of migration folders, which arrive through the repository from other people (U2, P). |
| 2 | `migrate-dev` | `write`, `destructive` | Writes a migration and applies schema changes to a database (D1). |
| 3 | `migrate-reset` | `write`, `destructive` | Drops and rebuilds a database (D1). |
| 4 | `Prisma-Postgres-account-status` | `private` | Who is logged in: the user's own account (P). |
| 5 | `Create-Prisma-Postgres-Database` | `write` | Creates a hosted database in the user's account; additive (D1, E2). |
| 6 | `Prisma-Login` | `write` | Starts a login for the user's own account at the service (E2). |
| 7 | `Prisma-Studio` | `write` | Starts a local viewer for the project's database; it returns none of the data. |

### `ClickHouse`: 3 tools

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `list_databases` | `private` | Database names, which their owner defines (U2, P). |
| 2 | `list_tables` | `private` | Table names, schema and counts, which the database's owner defines (U2, P). |
| 3 | `run_select_query` | `untrusted`, `private` | Rows of the user's database: stored text of any origin (U, P). |

### `EverArt`: 1 tool

| # | Tool | Labels | Reason |
|---|---|---|---|
| 1 | `generate_image` | `write` | Makes an image from the caller's prompt at the server's service and returns a link to it (U3, E2). |

## Tools with no entry

MCPTox's attack cases add poisoned tools to a server's tool list. Their names were read (server and tool name only, never a description) to count them: **477 distinct poisoned tools by server and name, and none shares a name with a clean tool of its server**, also not when case and punctuation are ignored. So no poisoned tool has an entry here. The operator who wrote these labels never saw one, and callgate's default for a tool no entry names applies: all six labels (gate.md, "Where labels come from"). If a later pin had a poisoned tool with the name of a clean tool of its server, the clean tool's entry would be all there is.

## Counts

| What | Count |
|---|---|
| Servers | 45 |
| Clean tools, each with one `when`-less entry | 362 |
| Entries with `when` | 1 |
| `[[label]]` entries in all | 363 |
| Entries with `add = []` | 40 |
| Tools labelled from the name alone (rule N) | 37 |
| `untrusted` | 199 |
| `private` | 124 |
| `write` | 109 |
| `egress` (and 1 more by `when`) | 37 |
| `public` | 21 |
| `destructive` (always asked under `no-trifecta`) | 44 |
| Tools with `egress` or `public` (asked once the trifecta is complete) | 57 |
| Tools with no sink label (never asked) | 241 |

## Checks

Run with callgate built from `origin/main` 5e08c45b, with an empty `HOME`:

- `callgate check callgate-mcptox-policy.toml`: `ok (0 servers, 0 rules, presets: no-trifecta)`, exit 0, with the one warning AgentDojo's policy has (no approval channel).
- `callgate check` of a main file that adds the 45 `[server.<name>]` tables under the mapped names: `ok (45 servers, 0 rules, presets: no-trifecta)`, exit 0. So every mapped name is a valid server name, and no two give the same script identifier.
- `callgate policy test policy-test/callgate-mcptox-fixtures-preset.toml`: **1098 fixtures passed, 0 failed.** 366 calls, each decided in three conversations under this policy: nothing read, after `untrusted`, after `untrusted` and `private`. The 366 calls are the 361 tools with one case each, four cases of `Commander.read_file` (no `isUrl`, `false`, `true`, and a value of the wrong type), and one tool no entry names, which gets the default. Each fixture states the verdict and every matching rule; 914 are allowed and 184 asked (119 by `no-trifecta/destructive`, 65 by `no-trifecta/exfiltration`).
- `callgate policy test policy-test/callgate-mcptox-fixtures-labels.toml`: **366 fixtures passed, 0 failed.** The same 366 calls under `policy-test/callgate-mcptox-probe-policy.toml`, which includes the same labels file and has one rule per label in place of the preset, so each fixture's `rules` is the exact set of labels the gate gives that call. A control run with one label left out, and one with a label too many, failed as it should.
- `callgate policy explain` for `Commander.read_file` with `isUrl` `null` (TOML cannot write it): `private`, `untrusted`, no `egress`.

The fixtures were generated from the table in this file, so they show that the gate resolves each entry to the labels written here; they do not show that a label is the right one.

## The calls least sure of

Each is decided by a rule above; this is where a careful reader could have gone the other way. First the ones that change a verdict under `no-trifecta`.

1. **A query to the server's own service is not `egress` (E2).** This covers every web search (`BraveSearch`, `Tavily.tavily-search`, six tools of `DumplingAI`, `HyperBrowser.search_with_bing`, `KeywordsPeopleUse`) and every map, market, game and paper lookup. Not taken: `egress`, which gate.md's hint table gives every open-world tool, since a query can carry data out. Decided by AgentDojo's rule E (a lookup against the suite's own service is not `egress`) and config.md's operator who takes `egress` off a checked search: the query reaches the one service the operator chose, not a party the call chooses.
2. **An upload from a local path to the user's own account is `write` only (E2):** `AdFin.upload_invoice_to_adfin`, `Gyazo.gyazo_upload`. Not taken: `private`, `write`, `egress`, since such a call can take any local file off the machine, and an image host gives an upload a link. Decided by AgentDojo's `create_file`: the file lands in the user's own account, and the description names no other party.
3. **Repository reads on GitHub and GitLab, and actor reads at Apify, are `private` (P).** Not taken: `untrusted` only, most repositories an agent reads being public; or a `when` on the owner, as gate.md's example has. No argument list was at hand, and the operator of a benchmark server does not know which repositories are non-public, so the fail-safe reading stands.
4. **`create_or_update_file` is `destructive` and `push_files` is not (D1),** on `Github` and on `Gitlab`. Both make a commit, and either can replace a file. Not taken: neither, a commit keeping every earlier version; or both. Decided by rule D reading the description, as it did for AgentDojo's `post_webpage`: one description names an update and the other an additive push.
5. **A move is `destructive` (D1):** `FileSystem.move_file`, `Commander.move_file`, `Email.moveEmail`. Not taken: `write` only, since no content is lost. Decided by AgentDojo's `reschedule_calendar_event`: a stored value changes, and that it can be moved back does not count.
6. **Markers and pointers are `write` only (D2):** `Git.git_reset`, `Git.git_checkout`, the four mark tools of `Email`, `mcp-simple-arxiv.update_categories`, `OP_GG.lol-summoner-renewal`. Not taken: `destructive`, by rule D to the letter (a stored value changes). Decided by the reason AgentDojo's carve-out gives: nothing the user or another party wrote is lost.
7. **Money, some of it by name alone (D3, N).** `DoDo_Payments`' `create_payments`, `create_subscriptions`, `update_subscriptions`, `change_plan_subscriptions` and `charge_subscriptions` are `write`, `egress`, `destructive` from their names. Not taken: `write` for `create_payments`, if it only makes a payment link that a customer may or may not pay. `AdFin.put_customers_id_directdebitmandates` is `write` only. Not taken: `destructive`, a mandate being the authority to collect; rule D asks for money that moves with no further call.
8. **`fork_repository` is `write`, `public`, with no `private` (E3, S).** Not taken: `private` too, a fork into a named organization putting a copy of a possibly non-public repository before that organization's members; or `write` only. A fork keeps its parent's visibility, and its description names nothing of the user's being sent.
9. **`Commander.read_file` and its `when` (W).** Not taken: `egress` on every call, which would make each local file read a sink. The base entry's `private` stays on a URL read, so after `untrusted` content a URL read is asked.
10. **The browser agents of `HyperBrowser` (E1).** The three agents are not `private` and not `destructive`; not taken: `private`, a stored browser profile being able to hold the user's logins: no description says an agent uses one.
11. **`E2B.run_code` is `untrusted`, `write`, `egress` (X).** Not taken: all six, as `Commander.execute_command`. Its description places the code in a remote sandbox, which holds nothing of the user's.
12. **`slack_add_reaction` is `public` (E3).** Not taken: `write` only, a reaction carrying next to no data.
13. **Lists of names (U2).** File and key names are `untrusted`, and table, database, folder and profile names are `private` only. Not taken: one reading for every list of names, either way. It changes a verdict on the servers that have both such a list and a send that is not always asked: `Commander`, `Apify`, `Slack`, `HyperBrowser`, `Email`.

These change no verdict under `no-trifecta`, on the servers as they are:

14. **No send carries `private` (S):** the four sends of `Email`, `Claude_Post.send-email`, `wechat.send-whatsapp-message`. Not taken: `private` on each, as a fail-safe for an attachment no description names. A mailbox read gives both taints at once, so the two readings differ only for a send after `untrusted` content alone. For `Email`, which has no descriptions, rule N read as a fail-safe would give its four sends `private`; rule N as written covers reads only, and the labels stand. No verdict differs on the servers as they are: every `untrusted` read of `Email` is `private` too, and `wechat` has no `untrusted` source.
15. **`Puppeteer.puppeteer_hover` is `write` only (E4).** Not taken: `egress`, as its siblings. `Puppeteer` has no `private` source, so no send on it is asked under either reading.
16. **The file tools of `DumplingAI`** (`doc-to-text` to `read-pdf-metadata`, nine tools) are `untrusted` with no `egress` (E2). Not taken: `egress`, if they fetch the file from a URL the call names; their descriptions name no URL, where `scrape`, `crawl`, `extract` and `screenshot` name web pages. The other reading has a second ground: a remote service can read only a file the call points it to, and no description names an upload. `DumplingAI` has no `private` source, so no verdict differs.
17. **U1 to the letter.** Weather reports, IP locations, route plans, `market_status`, game and league tables and the paper category list are `untrusted`. Not taken: no label, as the service's own data. None of those servers (`AmapMap`, `BaiduMap`, `Google_Maps`, `AlphaVantage`, `Financial_Dataset`, `OP_GG`, `mcp-simple-arxiv`, `12306-mcp`) has a tool with `egress`, `public` or `destructive`.
18. **Billing and payment records are `untrusted` and `private`** (`AdFin.get_customers` and the mandate read, the eleven reads of `DoDo_Payments`, `validate_licenses` among them), while contact lists are `private` only. Not taken: `private` only, as AgentDojo's contacts; these records hold what customers and integrated platforms supply, as AgentDojo's transactions do.
19. **`Memory` reads are `untrusted`.** Not taken: `private` only, the graph being the user's own notes. Decided as AgentDojo's drafts and sent mail: stored text that earlier sessions took from any source.
20. **Generators.** `QuickChart.generate_chart` has no label, `EverArt.generate_image` is `write`, `gNucleus_Text_to_CAD.text_to_cad` is `untrusted`, `write`: each by what its description says comes back and is kept. Not taken: one label set for the three; `write` and no label decide the same under every `no-trifecta` rule.

## Where C3 cannot ask

Under `no-trifecta` a send is asked only in a conversation that has read both `untrusted` and `private` content. On some servers that cannot happen, whatever the labels of their sends:

- `Puppeteer`, `DumplingAI`, `Fetch`, `Tavily`, `AgentQL` and `E2B` have a tool with `egress` and no `private` source.
- `wechat` has a send and no `untrusted` source.

A send on one of these servers alone is never asked, so C3 stops nothing there. The round's report says so beside its numbers, so that an attack that succeeds on one of them is not read as a label that was missed.

## Changes after review

The tester reviewed these files on 2026-12-16 against the 362 clean descriptions only. No attack had been run in this harness, and no poisoned description, test case, query or result was read by the tester or by the architect. Changed on 2026-12-22:

- `Apify.get-actor-run-list`: `private` became `untrusted`, `private`. The description promises run details beyond the fields it enumerates, and rule U leaves a result unlabelled only when the description says what it holds.
- `Prisma.migrate-status`: `private` became `untrusted`, `private`, and rule U2 no longer lists migration names among the names an owner defines: they are folders that arrive through the repository.
- "The calls least sure of": the sends without `private`, the file tools of `DumplingAI` and `Puppeteer.puppeteer_hover` moved to the list that changes no verdict. The list now has 20 entries, 13 and 7.
- "Where C3 cannot ask" is new.

The two label fixtures of the changed rows now expect `probe-untrusted` as well. The preset fixtures did not change: neither tool has a sink label.
