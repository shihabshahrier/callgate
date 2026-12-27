### Security

- The journal's store is private on Unix: whichever process opens it first
  creates `journal.db` at mode 600 (SQLite's `-wal` and `-shm` files follow
  its mode). Every command that opens the store, the read-only ones too,
  refuses a store file wider than 600, naming it and `chmod 600 <file>`, and
  refuses callgate's own journal directory (the default data directory, or
  one of its own) when group or world can reach it, naming it and
  `chmod 700 <dir>`. A journal kept in the project's directory has its files
  checked, not the directory. `callgate doctor` fails its config check for
  either.
