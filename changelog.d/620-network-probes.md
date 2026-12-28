### Added

- The sandbox probes cover every family of sockets, not only TCP and UDP (EXE-002, #620):
  `unix`, `dns` and `raw`, and on Linux `af_alg`, `packet`, `netlink` and `vsock`.
  `callgate doctor` runs them. A family that this user cannot open without the sandbox
  either is tried by a stand-in, and `doctor` names it, in its message and in
  `details.stand_in`.
