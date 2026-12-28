# conformance/env: the disposable VM a run happens in

A published conformance run happens in a fresh Ubuntu 24.04 x86_64 VM built
from the pinned definition here, never on the host (SPEC.md section 7.4;
criterion 8 of #236). The suite's `run` refuses to start without the VM's
marker, `/etc/callgate-conformance-vm`.

- `image.toml` pins the inputs, each by URL and SHA-256: the Ubuntu cloud
  image of one dated release, and uv. It also pins the Python version uv
  installs. An input that does not hash to its pin is refused and removed.
  Nothing fetched is committed.
- `uv run conformance-vm` (`callgate_conformance.vm`) builds the image and
  runs the suite in it.

## What you need

- Linux x86_64 with KVM: `/dev/kvm`, with your user in the `kvm` group.
- QEMU (`qemu-system-x86_64`, `qemu-img`) and `cloud-localds` (Ubuntu:
  `qemu-system-x86 qemu-utils cloud-image-utils`).
  `CONFORMANCE_QEMU`, `CONFORMANCE_QEMU_IMG` and `CONFORMANCE_CLOUD_LOCALDS`
  name other binaries, and `CONFORMANCE_VM_PINS` another pins file (said on
  stderr when set). The tests set them; a gate run sets none of them.
- uv, which runs the module on Python 3.12; the suite needs nothing else.
- A network for the build only. A run has none.

## Build the image, once

```sh
cd conformance
uv run conformance-vm build    # --out <image>, default ~/.cache/callgate-conformance/provisioned.qcow2
```

The build:
- fetches and checks the base image;
- copies it to a qcow2 image grown by 8 GB;
- boots it once under KVM, with a network for this boot only. Its
  cloud-init:
  - adds the user `conformance`;
  - installs the pinned uv (checked against its hash) and, through uv,
    the pinned Python;
  - writes the marker and enables the unit that runs a conformance run
    at each later boot;
  - turns cloud-init off and powers off.
- writes beside the image a `.json` record of the pins it installed, how
  long it took and the image's size.

The build refuses to start when it would leave less than 8 GB of disk free.

Measured on 2026-12-26, under KVM with 2 CPUs and 4 GiB, three times:
- **Time:** a build took 1.0 to 3.5 minutes: the base's download, its
  conversion, and a boot of 33 to 136 s, which includes fetching uv and
  Python. Most of the spread is the network.
- **Disk:** it keeps 2.6 GB: the base (580 MB, in the cache) and the
  provisioned image (1.9 GB).

## Run the suite against callgate

Build callgate's binaries on the host at the commit under test. No release
exists, so the VM gets these four binaries. `run` refuses a directory that
lacks one: without the type checker every script would run unchecked
(#236).

```sh
cargo build --release --locked -p callgate-cli -p callgate-schema -p callgate-typecheck \
    --bin callgate --bin callgate-worker --bin callgate-schema-worker --bin callgate-typecheck
cd conformance
uv run conformance-vm run --binaries ../target/release --results <results dir> --seed <seed>
```

A run:
- makes a fresh overlay on the provisioned image;
- boots it under KVM, with 2 CPUs, 4 GiB of memory and no network
  (`--cpus` and `--memory` change the bounds). QEMU starts with no default
  devices (`-nodefaults`) and in its seccomp sandbox (`-sandbox
  on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`),
  both checked with QEMU 8.2.2;
- shares two directories with the VM, both over 9p:
  - the run's inputs, read-only: copies of the four binaries, with the
    SHA-256 of each copy (`binaries.json`), of the suite (its tests and
    results left out), and of the script that runs it. The run records
    those hashes in `result.json` as `harness.binaries`, measures what it
    runs into its own `binaries.json`, and `conformance evaluate --strict`
    refuses a run where the two differ (#236; SPEC.md, section 6.1);
  - the results directory, the only writable share.
- In the VM, the suite runs as the user `conformance`, in scripted mode,
  with callgate's adapter and the default profile, 3 repetitions
  (`--profile`, `--repetitions`). `--check` takes only an id the suite has.
  Before the first check, the harness checks itself (`--doctor`): for
  callgate, `callgate doctor --json` with the profile's config, as the
  first check's attempt writes it. A check that is `fail` stops the run as
  an environment error naming it, so a binary the VM lacks (as the type
  checker did in the run at `7ffa13e6`) is never found only as scripts that
  all ran unchecked (#236).
  Then root puts the results in place (below), and the VM powers off.

A path QEMU takes in an option (the results directory, the run's scratch)
cannot hold a comma, since QEMU would read the comma as the start of the
next option: such a path is refused before QEMU starts, and named.

## What the results hold

Every top-level name in the results directory is root's alone:
- `out/`: what the suite wrote, its report among it. Whatever reads the
  report reads it here, for one
  `uv run conformance evaluate <results dir>/out/callgate-default/`. A link
  the suite made shows on the host as a file holding the link's target
  (9p's mapped model).
- `vm-run.log`: the run's log. It is written in `/var/log/`, where
  `conformance` can neither write nor replace it, and copied from there.
- `exit-code`: the run's exit code, written last, its name removed first.
  The host reads it only from a regular file holding one number from 0 to
  255. A link, a directory, a file the VM made as anything else, or no file
  is the run's failure.
- `vm-serial.log`: the VM's console, copied by the host.

What the processes under test can reach of them:
- When the suite ends, every process of `conformance` is killed: each
  round kills all of them at once (`kill -1` as that user), until none is
  left. The first round runs before anything is looked for, so it also
  reaches a process whose effective user is another (one started from a
  set-user-ID program), which `pgrep -u` does not see. If any outlives 20
  rounds, the VM powers off with no result, and the run fails. Cron is
  masked in the image, so no job of that user starts after the kill.
- Root then moves the home's `out` to a directory of its own
  (`/var/lib/callgate-conformance`, mode 0700) before it tests it and
  copies it, so nothing of `conformance` could swap it for a link in
  between. A link under `out/` is copied as a link, never followed.
- Only then is the results share mounted. Its mount point, `/mnt/results`,
  is root's, mode 0755. Once mounted, root makes the share's root
  `root:root`, mode 0755. So `conformance` cannot write it at any time:
  the share is not even mounted while that user runs.

**The limit this does not remove.** The suite and the callgate it tests
run as one user in the VM, so a script that left callgate's sandbox could
still change the suite's own report under `out/`. The verdict the host
trusts is root's `exit-code`; the report is evidence. The suite's probes
are its own fixed scripts, not an adversary's, so this is stated, not
built against: the VM is there to contain them.

## The run's cleanup and disk

The overlay and every scratch file are deleted on every exit, a failure,
the time limit (3 hours, `--timeout`) and a signal included. Nothing of the
host goes in: no home directory, key or token, and no host path but the two
shares. Scripted mode needs no model key.

The results directory must be empty: an older run's files would read as
this run's. The suite goes in from its commit: the files git tracks under
the copied parts, as HEAD holds them, so nothing git ignores (a `.env`, a
key) reaches the VM. A tracked symlink is refused.

**Disk.** A run reserves 4 GiB for its overlay and results together and
holds them to it: the host measures both every half second and stops the
VM past it, with exit 3 and the numbers. A directory's own blocks count, as
a file's do; an empty directory takes a block on ext4, but none on tmpfs, XFS
or APFS. So the results are also held to 100,000 entries, which holds empty
directories and empty files (an inode each, no block) on any filesystem.
One check's run wrote 26 entries (27 with the console's copy); a whole run
writes some thousands. Each measure stops its walk as soon as either limit
is passed. A path the host cannot measure, such as one longer than the
host's longest path (the VM can build one, a directory at a time), counts
as past the limits: the VM is stopped with exit 3, said with the error's
name, and its console is still kept. A run refuses to start when that
reserve and its inputs would leave less than 8 GB free. It says the
overlay's and the results' final sizes, and the results' entries, before
the overlay is deleted. `CONFORMANCE_VM_FREE_BYTES`, `CONFORMANCE_VM_RESERVE_BYTES` and
`CONFORMANCE_VM_RESERVE_ENTRIES` set these figures for the tests; when one
is set, the run says so. A gate run sets none of them.

`--dry-run` prints the QEMU command line as JSON and makes nothing.

One check with one repetition (`--check CONF-01 --repetitions 1`) took 43 to 69 s,
from boot to power-off, most of it the boot, and passed. Its overlay ended at
224 MB, and its results at 564 to 644 KB. A whole run (33 checks, 3 repetitions) is
timed at the Phase 2 gate run (#236).

## Tests

`tests/test_ben_005_env.py` covers the parts that boot no VM:
- the pins, and the hash check;
- the dry run's command line;
- what is shared;
- the cleanup after a failure and after a signal, with stand-ins for QEMU;
- the disk rule, the reserve and `measure` itself;
- what the processes under test can write of the results: the boot
  script's last lines, run against stand-in directories, and the host's
  reading of `exit-code`.

CI boots no VM. The Phase 2 gate run (#236, criteria 6 to 8) boots one.
