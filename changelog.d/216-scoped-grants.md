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
  run ends.
- `callgate grants list` and `callgate grants revoke <ID>`: a revoked grant matches no later
  call, and the revocation is journaled with its revoker (`grant_revoked`).
- `callgate policy test` and `explain`: a call's `grants` key, and `grant_id` in the
  decision.
- `callgate runs show` lists the run's `grant` records, each with its revocation, and
  `runs show <grant id>` shows a revocation.
