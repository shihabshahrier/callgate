# A remote server with a credential

The job: put a Streamable HTTP server, one that runs elsewhere, behind callgate, with its token kept in your secret store.

callgate connects to the server itself and adds the credential to each request. The client, the model and a script's worker never see it.

## The config

<!-- recipe: config callgate.toml -->
```toml
version = 1

[server.tracker]
url     = "https://tracker.example.com/mcp"
auth    = "secret:tracker-token"
headers = { "X-Workspace" = "secret:tracker-workspace" }
timeout = "30s"

[servers]
allow = [{ url = "https://tracker.example.com/mcp" }]

[[rule]]
id      = "read-tickets"
tools   = ["tracker.get_*", "tracker.list_*", "tracker.search_*"]
verdict = "allow"
```

- `url` is the server's endpoint.
- `auth` is sent as `Authorization: Bearer <value>`, and over `http://` only to a loopback host.
- `headers` adds other headers. Each value is a secret too, so the config holds no credential at all. callgate refuses the headers it sets itself (`Host`, `Mcp-Session-Id` and the others), and `Authorization` beside `auth`.
- `[servers] allow` lists the servers that may start, by name, command or URL. With it, a server added later, or one a shared config brings, does not start until it is listed. `deny` excludes one even when `allow` lists it.

Store the two secrets. `callgate secrets set` asks for each value, and does not show it:

```sh
callgate secrets set tracker-token
```

```sh
callgate secrets set tracker-workspace
```

```sh
callgate check
```

## Connect

Accept the server's tools, then restart your client ([Tool pins](tool-pins.md)):

<!-- recipe: not run: it needs the real server and an account on it -->
```sh
callgate tools list
callgate tools diff
callgate tools accept --all
```

`callgate doctor` checks that the server answers.

## Not yet

callgate sends a token you stored. It cannot sign in to a server for you: OAuth to servers is planned for Phase 4 ([Planned](../planned.md)), and `check` refuses `oauth` until then.
