# Docker

callgate as a container image, for linux/amd64 and linux/arm64 (OPS-004). It holds callgate's four static binaries, their license files and a set of CA roots. There is no shell, no package manager and no other program in it, and it runs as an unprivileged user.

The image is not in a registry yet (#538). `prerelease-build` makes it as an archive of the workflow run, and `docker load --input callgate-linux-amd64.oci.tar` loads that. The commands below call it `callgate`; put the name of your image there.

## What it can and cannot run

**The image has no Node and no Python**, so a stdio server started by `npx` or `uvx` does not start in it: `could not start `npx`: No such file or directory`. Two ways work:

- **Streamable HTTP servers** (`url = "https://…"`), which run somewhere else.
- **An image of your own, built from this one**, with your servers' runtime. Copy callgate into an image that has the runtime:

  <!-- recipe: not run: it builds an image of your own, which needs docker -->

  ```dockerfile
  FROM callgate AS callgate
  FROM node:22-slim
  COPY --from=callgate /usr/local/bin/ /usr/local/bin/
  COPY --from=callgate /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
  COPY --from=callgate /usr/share/doc/callgate/ /usr/share/doc/callgate/
  COPY --from=callgate --chown=65532:65532 /var/lib/ /var/lib/
  ENV XDG_CONFIG_HOME=/var/lib XDG_DATA_HOME=/var/lib HOME=/tmp
  WORKDIR /tmp
  USER 65532:65532
  ENTRYPOINT ["/usr/local/bin/callgate"]
  CMD ["serve", "--stdio"]
  ```

  The CA roots come along because a slim base may have none, and callgate then reaches no `https://` host: no server, approval callback or telemetry collector. An image whose config names only stdio servers and `http://` URLs needs no CA bundle ([cli.md](cli.md), "CA roots"). The license files go wherever the binaries go.

  callgate refuses a state directory that other users can read. `/var/lib/` in callgate's image holds only that directory, and its mode, 700, comes from there. Do not copy `/var/lib/callgate/` itself with `--chmod=700`: docker 28 makes the directory with mode 755 all the same.

  Install the servers in that image, at fixed versions, rather than have `npx` fetch them at each start.

`callgate init` is for a machine's own MCP clients: it reads and rewrites their files. Run it on the machine, not in the image.

## Run it

This is the recommended way. Every flag takes something away from the container, and callgate needs none of it:

<!-- recipe: not run: it needs docker and callgate's image -->

```sh
docker run -i --rm \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /tmp:mode=1777,size=64m,noexec,nosuid,nodev \
  -v callgate:/var/lib/callgate \
  -v "$PWD/callgate.toml:/var/lib/callgate/callgate.toml:ro" \
  callgate
```

- **`--tmpfs /tmp`** is the scratch root of the script workers. With `--read-only` and no tmpfs, no worker starts.
- **Docker's default seccomp profile stays on.** callgate never needs `--privileged`, an added capability or `seccomp=unconfined`. Scripts are confined in the container as they are outside one (Landlock and seccomp).
- **`-i`** keeps stdin open: the default command is `serve --stdio`, and it ends when its client closes stdin.
- **Do not set `--workdir` to `/var/lib/callgate`.** From there, every plain word in a call's arguments reads as a path in callgate's own directory, and the call is refused (`protected_path`, #696).

Check the setup the same way, with `doctor` at the end of the command. Its `sandbox` check is `ok`. It may add that some kinds of socket (`raw`, `packet`, `af_alg`, `vsock`) do not open there without the sandbox either: docker refuses those before callgate does.

### In a client

The same command is the client's entry. Claude Code (`.mcp.json`) and Cursor (`.cursor/mcp.json`) take the same form. Paths are absolute, since the client chooses the working directory:

<!-- recipe: not run: it is a client's entry, which runs docker -->

```json
{
  "mcpServers": {
    "callgate": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--tmpfs", "/tmp:mode=1777,size=64m,noexec,nosuid,nodev",
        "-v", "callgate:/var/lib/callgate",
        "-v", "/home/you/callgate.toml:/var/lib/callgate/callgate.toml:ro",
        "callgate"
      ]
    }
  }
}
```

## Files

**`/var/lib/callgate` holds everything callgate reads and writes.** Give it a volume, or a run's journal goes with its container:

| File | What it is |
|---|---|
| `callgate.toml` | The config. Mount it read-only, as above |
| `callgate.lock` | The pinned tools, written by `tools accept` |
| `callgate-journal.db` and its side files | The journal, the approvals and the stored runs |
| `secrets.toml` | The secrets of the `file` backend, if you use it |

The image sets three variables and no other: `HOME=/home/nonroot`, `XDG_CONFIG_HOME=/var/lib` and `XDG_DATA_HOME=/var/lib` (docker adds its default `PATH`). So these are callgate's ordinary places ([cli.md](cli.md)). `--config` and `$CALLGATE_CONFIG` still come first.

**The user is 65532:65532**, and only it can read `/var/lib/callgate` and its home, `/home/nonroot` (mode 700). Everything else in the image is root's, and `/tmp` is open to all as usual. A named volume gets that owner and mode from the image. A directory of the host keeps its own, so run the container as its owner:

<!-- recipe: not run: it needs docker and callgate's image -->

```sh
mkdir -m 700 state && cp callgate.toml state/
docker run -i --rm --user "$(id -u):$(id -g)" -v "$PWD/state:/var/lib/callgate" … callgate
```

Without `--user` there, callgate cannot enter the directory, and `doctor` says so: `cannot read /var/lib/callgate/callgate.toml: Permission denied (os error 13)`.

**Pin the tools first.** A new config's tools are quarantined until you accept them ([cli.md](cli.md), `callgate tools`). With the same flags and volume, run `tools list`, then `tools diff` to read what they are, then `tools accept --all`.

## Secrets

The `keychain` backend, the default, does not work: a container has no keychain. Set `[secrets] backend` to one of the others. Both also need the journal's key, `callgate.journal-mac`, which callgate cannot create for them: 32 random bytes as base64, for example from `openssl rand -base64 32`.

- **`env`.** Pass each variable by name, so that its value is on no command line. Docker takes the value from its own environment:

  <!-- recipe: not run: it needs docker and callgate's image -->

  ```sh
  docker run -i --rm -e CALLGATE_SECRET_GITHUB_TOKEN -e CALLGATE_SECRET_CALLGATE_JOURNAL_MAC … callgate
  ```

  Whoever may use docker on the machine can read a container's variables (`docker inspect`).
- **`file`.** `secrets.toml` in the volume, mode 600 and owned by the container's user. In a host directory, write it there. For a named volume, copy it in with its owner and mode:

  <!-- recipe: not run: it needs docker and callgate's image -->

  ```sh
  id=$(docker create -v callgate:/var/lib/callgate callgate)
  tar -c --owner=65532 --group=65532 --mode=600 secrets.toml | docker cp -a - "$id:/var/lib/callgate/"
  docker rm "$id"
  ```

Never put a secret in an image of your own: `ENV`, `ARG` and `COPY` all keep it in the image's layers or history.

## CA roots

The image's roots, at `/etc/ssl/certs/ca-certificates.crt`, are Mozilla's as the crate `webpki-root-certs` packages them. The file's first line gives the crate's version. Newer roots come with a newer callgate image.

A server whose certificate a private CA signed is refused. callgate does not say yet that the certificate is why (#701): `doctor` and `tools list` show `server_unavailable: … could not connect: … error sending request for url (https://…)`.

Give your own bundle for such a server. It replaces the image's roots, so it must hold every root you need: to keep the image's, append your CA to a copy of its file.

<!-- recipe: not run: it needs docker and callgate's image -->

```sh
-v "$PWD/ca.crt:/etc/ssl/certs/ca-certificates.crt:ro"
```

or, at another path, `-v "$PWD/ca.crt:/ca.crt:ro" -e SSL_CERT_FILE=/ca.crt`. No option turns certificate checking off.

## License files

`LICENSE`, `NOTICE`, `licenses/` and `THIRD-PARTY-NOTICES` are in `/usr/share/doc/callgate/`. The binaries are byte for byte those of the same version's npm platform package.
