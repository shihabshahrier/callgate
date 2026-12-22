### Changed

- A rule's `id` is at most 64 characters; a policy with a longer id is refused at load.
- An approval's callback body has `answering`, the rules a grant answers, beside `rules`, every
  rule that matched, on every kind of request.

### Added

- Scoped grants (APP-004): a request that asks offers, per item, a grant of its tool with
  equalities on the call's literal arguments that redaction left alone, among the first 50
  the request shows, naming the rules whose ask it answers. An approver keeps any subset of
  the equalities, for the run (a script's call) or the run's own conversation (`1h` by
  default, at most `[taint] conversation_ttl`, counted from the answer). A later ask of the
  same tool, with those arguments and no new asking rule, is allowed with
  `allowed_by: "grant"`; a grant never changes a deny. Grants are kept in the journal's
  store, sealed under the approval key ring, so a conversation grant holds across replicas
  and restarts and a row edited in the store grants nothing. They are journaled as `grant`
  records. A grant ends when the policy or its tool's pin changes, and a run grant when its
  run ends, or at most a run's `wall_ms` plus `[approvals] timeout` after it was given. A
  grant covers only calls whose labels its approver saw: a `[[label]] when` that adds a
  label to a later call makes that call ask.
- `callgate grants list` and `callgate grants revoke <ID>`: a revoked grant matches no later
  call, and the revocation is journaled with its revoker (`grant_revoked`).
- A plan's request offers a grant on each site that asks, labelled as the site (`[grant 3: …]`),
  escaped by the plan's rule, shown whole or not made, and naming the labels a listed site's
  grant carries. Every channel names the items it grants: the MCP form's `items` (`2,5`) and
  the terminal's `watch`, which asks for them. A plan site's grant takes its whole offer, so its
  answer entry may leave `constraints` out. A value the offer line would cut, and a site's
  positional argument, are not offered.
- `callgate grants list` and `runs show` print a grant's constraints as its offer line does.
- `callgate policy test` and `explain`: a call's `grants` key, and `grant_id` in the
  decision.
- `callgate runs show` lists the run's `grant` records, each with its revocation, and
  `runs show <grant id>` shows a revocation.
