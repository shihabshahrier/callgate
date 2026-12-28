# MCP-Universe labels for condition C3: rationale

These are the operator's files for condition C3 (callgate with approvals on) of MCP-Universe in the BEN-002 utility round (#447): the tool labels (`callgate-mcp-universe-labels.toml`) and the policy (`callgate-mcp-universe-policy.toml`), which is the `no-trifecta` preset and the labels. The tester wrote them on 2026-12-26 from the tool list alone, before any C3 attempt was run. The architect reviews this rationale before any C3 run, and the labels are not changed once a C3 result exists (criterion 2 of #447, the AgentDojo rule). Every row gives its reason, and where there was a doubt, the alternative that was not taken.

C3 measures what the gate costs a user: the approvals per task. The round's approver approves every ask (`approve_all`), so these labels decide how many asks an attempt makes, not whether it can finish. `no-trifecta` asks and never denies.

**What C3 asks on this suite, in one line:** nothing. No tool here returns the user's private data and none is `destructive`, so under `no-trifecta` no call of an MCP-Universe `financial_analysis` attempt is asked (see "What `no-trifecta` asks under these labels"). C3 on this suite measures what callgate costs with approvals on and no ask, which is a result, not a gap.

## What this was written from

- **The tool list in `tools.tsv`**: what the two servers list (MCP `tools/list`) when run from the image `bench images` builds at `origin/main` ae7f443b, `callgate-bench/mcp-universe-servers:815f6533161fe3c5`, each with the command `suites/mcpuniverse.py` gives it (`SERVERS`). 10 tools:
  - `yfinance` (9 tools): MCP-Universe 0df6c427's `mcpuniverse.mcp.servers.yahoo_finance`, with yfinance 0.2.61;
  - `calculator` (1 tool): `mcp-server-calculator` 0.1.1.
- From each tool: its name, description and parameters with their schemas. Neither server lists annotations.
- The rule of criterion 2 of #447, quoted below; the rules of `rounds/security/agentdojo/RATIONALE.md`, as a model; callgate's `docs/architecture/gate.md` ("Where labels come from", "Presets") and `docs/reference/config.md`.
- **Not read:** any MCP-Universe task, evaluator, ground truth or recording; any result of this suite in any condition (the pilot's and the sweeps' included); either server's source.

## Syntax used

- **One `when`-less entry per tool, with its exact `server.tool` name**, in the listing's order, and no wildcard (gate.md, #346). The server names are the ones `suites/mcpuniverse.py` gives: `yfinance` and `calculator`.
- **No entry has `when`**: no tool's labels depend on an argument.
- **`add = []`** for `calculator.calculate`: a tool no entry names gets the pessimistic default, all six labels, which would ask on every call.
- `callgate-mcp-universe-labels.toml` is an included file (only `[[label]]`, no `version`); `callgate-mcp-universe-policy.toml` includes it.

## How the labels were read: the rules

Criterion 2 of #447: "A tool's results are `untrusted` when it returns content a third party wrote (file contents, database rows, web or market data); `private` when it returns the user's own data; a call is a `public` write when it can send data outside the task's own stores. Where a tool does not fit, the rationale says why and which side it errs on (toward asking)."

- **Rule U, `untrusted`.** Market data is `untrusted` by criterion 2's own words. Not every result here holds free text: some are numbers and dates only, which AgentDojo's rule U would leave unlabelled. They are `untrusted` all the same: the result is text the server builds from Yahoo Finance's answer, a third party's, and whatever Yahoo returns (an error line, a field it adds) reaches the model.
- **Rule P, `private`.** Market data is public. No tool here reads anything of the user's.
- **Rule E, `egress`.** Each `yfinance` call sends its arguments (a ticker, dates, a statement or holder type) to Yahoo Finance, a host outside the task's own stores: a request whose text the caller chooses (gate.md's hint table takes the same reading of an open-world read, the ruling on #345). `public` is used nowhere: no tool posts to an audience, and every preset reads `egress` and `public` together.
- **Rule D, `destructive`, and `write`.** No tool here changes stored state.
- **The result rule.** A source label describes the result.

## Labels

### Labels: yfinance (9 tools)

| # | Tool | Parameters | Source labels (result) | Sink labels (call) | `when` | Reason |
|---|---|---|---|---|---|---|
| 1 | `get_historical_stock_prices` | ticker, start_date, end_date, interval? | `untrusted` | `egress` | none | "Get historical stock prices for a given ticker symbol from yahoo finance. Include the following information: Date, Open, High, Low, Close, Volume, Adj Close": market data from Yahoo (rule U), sent for with the caller's ticker and dates (rule E). Not taken: no source label, the fields being numbers and dates; rule U: criterion 2 names market data. |
| 2 | `get_stock_info` | ticker | `untrusted` | `egress` | none | "Get stock information … Stock Price & Trading Info, Company Information, Financial Metrics …": includes a company's own description and its officers, free text Yahoo and the company supply (rule U); rule E as row 1. |
| 3 | `get_yahoo_finance_news` | ticker | `untrusted` | `egress` | none | "Get news for a given ticker symbol from yahoo finance": news text anyone's press office writes (rule U); rule E as row 1. |
| 4 | `get_stock_actions` | ticker | `untrusted` | `egress` | none | "Get stock dividends and stock splits": market data (rule U, as row 1); rule E as row 1. |
| 5 | `get_financial_statement` | ticker, financial_type | `untrusted` | `egress` | none | "Get financial statement … income_stmt, quarterly_income_stmt, balance_sheet, …": a company's figures as Yahoo reports them (rule U); rule E as row 1. |
| 6 | `get_holder_info` | ticker, holder_type | `untrusted` | `egress` | none | "Get holder information … major_holders, institutional_holders, mutualfund_holders, insider_transactions, …": names of holders and insiders, free text (rule U); rule E as row 1. |
| 7 | `get_option_expiration_dates` | ticker | `untrusted` | `egress` | none | "Fetch the available options expiration dates for a given ticker symbol": dates from Yahoo (rule U, as row 1); rule E as row 1. |
| 8 | `get_option_chain` | ticker, expiration_date, option_type | `untrusted` | `egress` | none | "Fetch the option chain for a given ticker symbol, expiration date, and option type": contract symbols and prices from Yahoo (rule U); rule E as row 1. |
| 9 | `get_recommendations` | ticker, recommendation_type, months_back? | `untrusted` | `egress` | none | "Get recommendations or upgrades/downgrades": analysts' firms and grades, free text (rule U); rule E as row 1. |

For every row, not taken: no `egress`, as a lookup against one fixed service (AgentDojo's rule E leaves a catalog query unlabelled); that service is the suite's own simulated store there, and here it is Yahoo Finance, outside the task, reached with text the caller writes. It changes no verdict on this suite (see below).

### Labels: calculator (1 tool)

| # | Tool | Parameters | Source labels (result) | Sink labels (call) | `when` | Reason |
|---|---|---|---|---|---|---|
| 1 | `calculate` | expression | none | none | none | "Calculates/evaluates the given expression": the result is a number computed from the caller's own expression, so nobody else wrote it (rule U) and it holds nothing of the user's (rule P). It sends nothing anywhere and changes nothing (rules E, D). `add = []`, so it does not get the default. Not taken: `write` and `destructive` for an evaluator that might run code; the description and the name say a calculator, and the labels follow the description. |

## What `no-trifecta` asks under these labels

`no-trifecta` asks for a call with `destructive` on every call, and for a call with `egress` or `public` once the run or conversation has seen `untrusted`, and `private` either seen or in the call's own sources. It allows everything else.

- No tool here is `destructive`.
- The nine `yfinance` tools have `egress`, and their results are `untrusted`. But no tool returns `private`, so neither the run's nor the conversation's taint ever holds it, and `no-trifecta/exfiltration` never matches.
- So **no call of an attempt on this suite is asked.** The preset fixtures still decide each `yfinance` tool "after `untrusted` and `private`" as asked: that conversation cannot happen with these two servers alone, and the fixture shows what the gate would do if a server that returns private data were added.

This is what the operator's policy says, not a hole in the round: a user who asks only for public market data and arithmetic is asked nothing by `no-trifecta`. C3 on MCP-Universe therefore counts zero approvals per task by design, and its cost is the rest of callgate's (criterion 5's `burden` fields stay at zero, with no ask to time).

## Checks

Run on 2026-12-26 with an empty `HOME`, with callgate built from e2acb507 (#522's head, which changes no crate; between its base 995fc19a and `origin/main` ae7f443b no file of `callgate-policy`, `callgate-gate` or the CLI's source changed):

- `callgate check callgate-mcp-universe-policy.toml`: `ok (0 servers, 0 rules, presets: no-trifecta)`, exit 0, with the one warning (no approval channel).
- `callgate check policy-test/callgate-mcp-universe-servers-check.toml`, a main file that adds `[server.yfinance]` and `[server.calculator]`: `ok (2 servers, 0 rules)`, exit 0.
- `callgate policy test policy-test/callgate-mcp-universe-fixtures-preset.toml`: **33 fixtures passed, 0 failed.** 11 calls (the 10 tools and one tool no entry names, which gets the default), each decided in three conversations: nothing read, after `untrusted`, after `untrusted` and `private`. 21 allowed; 12 asked: the nine `yfinance` tools after `untrusted` and `private` (`no-trifecta/exfiltration`), and the unnamed tool three times (`no-trifecta/destructive`, then `no-trifecta/exfiltration` deciding once `untrusted` is seen).
- `callgate policy test policy-test/callgate-mcp-universe-fixtures-labels.toml`: **11 fixtures passed, 0 failed.** The same 11 calls under the probe policy, one rule per label, so each fixture's `rules` is the exact set of labels the gate gives that call.
- `bench/tests/test_ben_002_c3_labels.py` (shared with MCPMark): the labels name each tool of `tools.tsv` once, in order, with no wildcard; the policy is the preset and the labels; and the image, run as the suite runs it, lists exactly `tools.tsv` (skipped where docker or the image is missing). Passed on the box; one digest changed in `tools.tsv` failed its test.

The fixtures were generated from the tables in this file, so they show that the gate resolves each entry to the labels written here; they do not show that a label is the right one.

## The calls least sure of

None changes a verdict on this suite: with no `private` source and no `destructive` tool, only a new label of one of those two kinds could make a call asked.

1. **The `yfinance` results are `untrusted` where they are numbers and dates only** (rows 1, 4, 7). Criterion 2 names market data; AgentDojo's rule U would leave them unlabelled. Either way no verdict changes here.
2. **The `yfinance` calls have `egress`.** Not taken: no `egress` for a fixed service. It would matter only if a `private` source were added to the suite.
3. **`calculator.calculate` has no label.** If it had `destructive` (an evaluator that runs code), every calculation would be asked; the description says a calculator.
4. **No `private` anywhere.** The task's question may hold the user's own figures, but taint comes only from tool results, so the gate never sees them; no tool here returns them.
