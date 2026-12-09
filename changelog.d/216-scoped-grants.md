### Added

- Scoped grants (APP-004): a request that asks offers, per item, a grant of its tool with
  equalities on the call's literal arguments that redaction left alone, naming the rules
  whose ask it answers. An approver keeps any subset of the equalities, for the run or the
  conversation (`1h` by default, at most `[taint] conversation_ttl`). A later ask of the
  same tool, with those arguments and no new asking rule, is allowed with
  `allowed_by: "grant"`; a grant never changes a deny. Grants are kept in the journal's
  store, so a conversation grant holds across replicas and restarts, and are journaled as
  `grant` records.
- `callgate grants list` and `callgate grants revoke <ID>`: a revoked grant matches no later
  call, and the revocation is journaled with its revoker (`grant_revoked`).
- `callgate policy test` and `explain`: a call's `grants` key, and `grant_id` in the
  decision.
- `callgate runs show` lists the run's `grant` records.
