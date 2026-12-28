### Security

- A script's call to a parameter its stub renamed (a property that is not a Python
  identifier, or is a keyword: `from` is `from_` in the stub, `pull-request` is
  `pull_request`) reached the gate, the journal and the server under the stub's name. A rule
  with a `when` on `args.from` did not see the script's `from_=`, while it saw the same call
  made directly (#399). The host now maps a script call's keywords back to the tool's property
  names before anything decides on it, with the renaming the run's stubs were written with: the
  policy, the plan preview, approval requests, the journal and the server all see `from`. A
  keyword that is no parameter name of the stub stays as written.
- Two keywords that land on one property (`from_=1, **{"from": 2}`) are a `TypeError` in the
  script; the call is not made and no decision is recorded. The worker protocol is version 3
  (a new `type_error` call error kind).
- A run suspended by an earlier build, or recorded by one, called renamed parameters under the
  stub's names. Resumed now, its replay diverges at its first such call and ends as a divergence
  does; nothing is sent with other arguments. `callgate replay` of such a run replays its
  calls as it recorded them.
