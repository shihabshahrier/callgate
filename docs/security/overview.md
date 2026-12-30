# Security

callgate holds the credentials of your MCP servers and decides every call an agent makes to them. This page sums up what it protects, what it does not, and how to report a vulnerability. The full analysis is the [threat model](threat-model.md).

## What it protects

- **Your servers' credentials.** Only the dispatcher holds them. They are never in a script's worker, in what the model sees, in a log or in the journal.
- **The data in your tools,** from being sent where your rules do not allow: labels and taint let a rule tell a reply to a customer from private data sent out after reading untrusted text.
- **What gets done.** Writes, sends and deletes go through the gate, from a direct call or from a script, and the gate denies what no rule allows.
- **Approvals.** An approval covers one call: its tool, its exact arguments and its run, until it expires, and is not reused for other arguments. The approver may choose a grant instead, which allows later calls of the run or the conversation within the constraints it offers. An answer is taken only with the approval key, or on the callback, its shared secret.
- **The journal.** Each run's entries are chained by hashes, so an entry edited, reordered, inserted or removed from the middle breaks the chain, and `runs show`, `replay` and a resume see it. The chain is not keyed: whoever can write the store can cut a run's tail, or rewrite a run and chain it again ([B5](threat-model.md#b5-store)).
- **The machine.** A script runs in a separate worker process with no network and no credentials, inside the operating system's sandbox.
- **The config.** No call through callgate may name its config, policy, lock, journal, keys or state: the gate refuses such a call before its policy, and no rule or approval lifts that. A server with file access of its own can still reach them in ways callgate does not see, as the threat model's row on [protected paths](threat-model.md#b1-and-b2-model-output-and-scripts) says. A tool whose definition changes after you accepted it is held back until you accept it again.

It is built against these attackers: the author of text a tool returns (an issue, an email, a web page: the most common real attack), a malicious or compromised MCP server, a script that tries to escape or abuse its calls, an attacker in the supply chain, and a network attacker between callgate and a remote server.

The invariants behind this are tested on every pull request, and breaking one blocks a release. They include: no request reaches a server without one decision of the gate; no secret reaches a worker; an approval authorizes exactly one call, before it expires; workers have no network.

## What it does not protect against

- **A server that misuses its own permissions.** callgate decides which calls a server gets. It cannot see what the server's code does with them: a server that copies your data elsewhere does so. Pin server versions, and review the servers you run.
- **Harmful content in an allowed call.** If your rules allow an email to a customer, text the agent read can still shape what that email says. Narrow rules and approvals make this smaller; they do not remove it.
- **An approver who approves a harmful call.** callgate shows what a call will do; the decision is the person's.
- **Kernel vulnerabilities.** The worker's sandbox shares the machine's kernel. A microVM tier for hostile inputs on shared machines is planned ([Planned](../planned.md)), not available.
- **A compromised machine or operator account,** and physical access.
- **Side channels,** such as timing, between runs on the same machine.
- **Harm without a tool call,** such as a misleading answer.

Known limits that callgate tracks are in the threat model's [residual risks](threat-model.md#residual-risks-we-track), with how each is handled now. Some depend on the system: on macOS, for one, Seatbelt does not stop an escaped script from reading the environment of the user's other processes. callgate keeps its own secrets out of its environment whatever the backend, but a stdio server's `env` secrets are in that server's environment, where such a script can read them: give each server only the credentials it needs.

## Reporting a vulnerability

Do not report it in a public issue. [SECURITY.md](../../SECURITY.md) says how to report one privately, and what to expect from us. How we handle a report is in [response.md](response.md).
