# Approvals by callback

The job: let a program of yours, on the same machine, receive callgate's approval requests and send back the answers: to put them in front of a person in your own tool, or to answer some by your own logic.

callgate POSTs each request to a URL on this machine, and takes answers on a port of its own. Both directions are signed with a secret you share, so neither side takes a message it did not sign. A URL on another host is a webhook, which is planned ([Planned](../planned.md)).

## The config

<!-- recipe: config callgate.toml -->
```toml
version = 1

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }

[policy]
presets = ["ask-on-write"]

[[label]]
tools = ["github.get_*", "github.list_*", "github.search_*"]
add   = ["untrusted"]

[[label]]
tools = ["github.create_*", "github.update_*", "github.merge_*", "github.push_*"]
add   = ["write", "public"]

[approvals]
channels = ["callback", "terminal"]

[approvals.callback]
url    = "http://127.0.0.1:8090/approvals"
listen = "127.0.0.1:8091"
secret = "secret:approval-callback"
```

- `url` is where your program listens. It must be a loopback address, written as one (`127.0.0.1` or `[::1]`, not `localhost`).
- `listen` is where callgate takes answers, also on loopback only.
- `secret` names the shared secret, which stays in your secret store. Make it long and random, store it, and give your program the same value:

```sh
callgate secrets set approval-callback
```

With `terminal` beside `callback`, you can still answer from a shell when your program is down. The first answer from any channel decides.

## The request

For each request, callgate POSTs JSON like this to `url`, with a `Callgate-Signature` header. Any 2xx answer counts as delivered; otherwise callgate tries again, from 1 s doubling to 60 s, until the request expires.

<!-- recipe: not run: callgate sends it to your program -->
```json
{"id": "apr_01M6F8…", "kind": "call", "run_id": "run_01M6F82W…", "expires_at": "2026-11-07T16:40:00Z",
 "items": [{"item": 1, "seq": 3, "tool": "github.create_pull_request",
            "arguments": {"owner": "acme", "repo": "website", "title": "Fix the install link", "head": "fix-install-link", "base": "main"},
            "arguments_json": {"owner": "acme", "repo": "website", "title": "Fix the install link", "head": "fix-install-link", "base": "main"},
            "labels": ["public", "write"], "rule": "ask-on-write/sinks",
            "scopes": ["run", "conversation"], "offer": {"owner": "acme", "repo": "website"}}],
 "text": "Approval needed · …"}
```

- `arguments` is what a person is shown: redacted, escaped and cut. `arguments_json` is the same arguments as JSON values, for a program to decide from.
- `text` is the request as every channel shows it.
- A script's plan comes as `"kind": "plan"`, with one item per call ([Approving a script's plan](plan-preview.md)).

The interface documents every field: [interface.md](../architecture/interface.md#approval-callback-app-005).

## The answer

Your program POSTs the answer to `http://127.0.0.1:8091/approvals/<id>`, signed the same way:

<!-- recipe: not run: your program sends it to callgate -->
```json
{"id": "apr_01M6F8…", "answer": "approve"}
```

The answer is `approve`, `deny`, or `grant` with the item, a scope and constraints from the offer. callgate answers 204 when it takes it, and 400 (`invalid_answer`), 404 (`unknown_approval`) or 409 (`approval_decided`) when it does not.

## The signature

`Callgate-Signature: t=<unix seconds>,v1=<hex>`, where the hex is the HMAC-SHA256, under the shared secret, of `request.<t>.<body>` for a request and `answer.<t>.<body>` for an answer, over the body's exact bytes. callgate refuses an answer whose `t` is more than 5 minutes from its clock. Check every request the same way before you act on it, for example in Python:

<!-- recipe: not run: a part of your own program -->
```python
import hashlib
import hmac
import time


def signed(secret: bytes, direction: str, header: str, body: bytes) -> bool:
    fields = dict(part.split("=", 1) for part in header.split(","))
    if abs(time.time() - int(fields["t"])) > 300:
        return False
    mac = hmac.new(secret, f"{direction}.{fields['t']}.".encode() + body, hashlib.sha256)
    return hmac.compare_digest(mac.hexdigest(), fields["v1"])
```
