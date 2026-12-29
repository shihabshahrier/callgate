# Security policy

callgate sits between AI agents and the tools they call, and it holds the credentials for those tools. A way around the gate, out of the sandbox or to a secret is the most serious kind of bug it can have.

## Reporting a vulnerability

Do not open a public issue, pull request or discussion for it. Report it privately, one of two ways:

- **GitHub private vulnerability reporting** (preferred): the repository's **Security** tab, then **Report a vulnerability**.
- **Email:** shihab@shahriarlabs.com, with "callgate security" in the subject.

Please include the commit or version, your operating system, the config with secrets removed, the steps or a proof of concept, and what an attacker gains.

## What to expect

- We acknowledge a report within 3 days.
- After the acknowledgement we tell you whether we agree, how severe we think it is and why, which versions have it, and when we expect to fix it.
- A critical issue is fixed within 14 days of the acknowledgement: the release with the fix is out, or, when no release has the issue, the fix is on `main`. If we cannot meet that, we tell you before the day, with a new date.
- Every vulnerability that affects a release, and every critical one in a published 0.0.x package, gets a GitHub security advisory and a CVE. You are credited unless you ask not to be.
- We ask for the time to fix it before it is made public, and we tell you when that is.

How we handle a report from there, step by step, is in [docs/security/response.md](docs/security/response.md).

## Supported versions

callgate is pre-alpha, and its releases start at v0.1. A 0.0.x package is a pre-alpha snapshot, not a supported release: a vulnerability in one is fixed on `main`, and no patch release of 0.0.x is promised. When it is critical, the advisory is published once the fix is on `main`, and says which release will have it first. From v0.1, the latest minor release is supported until 1.0, and the latest two minor releases after that.

## Scope

The [threat model](docs/security/threat-model.md) says what callgate protects and against whom. In scope, for example:

- a downstream call that the gate did not permit, or a way to evade a policy rule, a label or taint;
- an escape from the worker's sandbox, or the worker reaching the network, files or a credential;
- a secret that reaches the worker, the model, a log or the journal;
- an approval that is forged, replayed or applied to other arguments than the ones shown;
- a change to a journaled run that its hash chain does not reveal;
- untrusted input (model output, a script, a tool result, a tool description, a protocol message) that crashes callgate or takes unbounded time or memory;
- anything that lets a release artifact differ from what the source builds.

Out of scope:

- what the threat model lists under [What callgate does not protect against](docs/security/threat-model.md#what-callgate-does-not-protect-against);
- a vulnerability in a downstream MCP server itself;
- the benchmark suites under `bench/suites/` and `bench/containers/`, which hold other projects' test servers, some of them malicious on purpose. They run only inside the harness's containers.
