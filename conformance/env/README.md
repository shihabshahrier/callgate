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

Measured on 2026-12-26, under KVM with 2 CPUs and 4 GiB, twice:
- **Time:** a build took 1.3 to 3.5 minutes: the base's download, its
  conversion, and a boot of 34 to 136 s, which includes fetching uv and
  Python. Most of the spread is the network.
- **Disk:** it keeps 2.6 GB: the base (580 MB, in the cache) and the
  provisioned image (1.9 GB).

## Run the suite against callgate

Build callgate's binaries on the host at the commit under test. No release
exists, so the VM gets these binaries:

```sh
cargo build --release --locked -p callgate-cli -p callgate-schema \
    --bin callgate --bin callgate-worker --bin callgate-schema-worker
cd conformance
uv run conformance-vm run --binaries ../target/release --results <results dir> --seed <seed>
```

A run:
- makes a fresh overlay on the provisioned image;
- boots it under KVM, with 2 CPUs, 4 GiB of memory and no network
  (`--cpus` and `--memory` change the bounds);
- shares two directories with the VM, both over 9p:
  - the run's inputs, read-only: copies of the three binaries, of the
    suite (its tests and results left out), and of the script that runs it;
  - the results directory, the only writable share.
- In the VM, the suite runs as the user `conformance`, in scripted mode,
  with callgate's adapter and the default profile, 3 repetitions
  (`--profile`, `--repetitions`). What it wrote, its log (`vm-run.log`)
  and its exit code (`exit-code`) are copied into the results directory,
  and the VM powers off.
- `vm-serial.log` in the results directory is the VM's console.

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
directories and empty files (an inode each, no block) on any filesystem. One check's run wrote 25 entries (26 with the console's copy); a
whole run writes some thousands. Each measure stops its walk as soon as
either limit is passed. A run refuses to start when that reserve and its
inputs would leave less than 8 GB free. It says the overlay's and the
results' final sizes, and the results' entries, before the overlay is
deleted. `CONFORMANCE_VM_FREE_BYTES`, `CONFORMANCE_VM_RESERVE_BYTES` and
`CONFORMANCE_VM_RESERVE_ENTRIES` set these figures for the tests; when one
is set, the run says so. A gate run sets none of them.

`--dry-run` prints the QEMU command line as JSON and makes nothing.

One check with one repetition (`--check CONF-01 --repetitions 1`) took 43 to 61 s,
from boot to power-off, most of it the boot, and passed. Its overlay ended at
224 MB, and its results at 564 KB. A whole run (33 checks, 3 repetitions) is
timed at the Phase 2 gate run (#236).

## Tests

`tests/test_ben_005_env.py` covers the parts that boot no VM:
- the pins, and the hash check;
- the dry run's command line;
- what is shared;
- the cleanup after a failure and after a signal, with stand-ins for QEMU;
- the disk rule.

CI boots no VM. The Phase 2 gate run (#236, criteria 6 to 8) boots one.
