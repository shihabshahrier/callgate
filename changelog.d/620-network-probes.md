### Added

- The sandbox probes cover every family of sockets, not only TCP and UDP (EXE-002, #620):
  `unix`, `dns` and `raw`, and on Linux `af_alg`, `packet`, `netlink` and `vsock`.
  `callgate doctor` runs them. A family that does not open without the sandbox either, for
  want of a capability or in a container that refuses it, is tried by a stand-in, and
  `doctor` names it, in its message and in `details.stand_in`. When a probe could not tell,
  the check says so, and shows what was refused before it.
